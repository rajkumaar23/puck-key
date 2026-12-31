// puck-key receiver (ESP32)
// -------------------------
// A Puck.js fob connects over BLE, reads a fresh random challenge, and writes
// back HMAC-SHA256(SECRET, challenge). This sketch verifies it (ble_auth) and,
// on success, tells SmartRent to unlock the door (smartrent). The TLS socket to
// SmartRent is warmed the instant a fob connects, so the handshake finishes
// behind the BLE auth exchange and the unlock is just the request itself.
//
//   crypto.*    - HMAC / base32 / TOTP helpers
//   auth_core.* - challenge-response logic (platform-independent, host-tested)
//   ble_auth.*  - ESP32 glue: TRNG challenge bytes + SECRET
//   smartrent.h - compile-time unlock backend switch:
//                 smartrent.cpp     - SmartRent login (+2FA), token refresh, unlock PATCH
//                 homeassistant.cpp - HA REST unlock (SmartRent client fully compiled out)
//   config.h    - non-secret tunables      secrets.h - your credentials (gitignored)

#include <WiFi.h>
#include <HTTPClient.h>
#include "http_push.h"   // one-retry-before-logging for LAN background pushes
#include <NimBLEDevice.h>
#include <Adafruit_NeoPixel.h>
#include <time.h>
#include "config.h"
#include "secrets.h"
#include "smartrent.h"
#include "ble_auth.h"
#include "notify.h"
#include "metrics.h"
#include "logs.h"

Adafruit_NeoPixel pixel(1, PIN_NEOPIXEL, NEO_GRB + NEO_KHZ800);
// Drive the on-board NeoPixel to a solid color (status indicator).
void setLED(uint8_t r, uint8_t g, uint8_t b) {
  pixel.setPixelColor(0, pixel.Color(r, g, b)); pixel.show();
}
#define LED_IDLE()      setLED(0, 0, 40)    // dim blue  = armed / waiting
#define LED_CONNECTED() setLED(60, 35, 0)   // amber     = fob connected
#define LED_SUCCESS()   setLED(0, 60, 0)    // green     = unlocked
#define LED_FAIL()      setLED(60, 0, 0)    // red       = rejected / error

volatile bool doUnlock = false;
volatile bool prewarm = false;         // set by onConnect -> loop() warms the TLS socket
volatile bool needAdvertise = false;
volatile bool authFailed = false;      // set by onWrite -> loop() fires the alert (never from the GATT task)
volatile bool clientConnected = false;
unsigned long tConnect = 0;
uint16_t connHandle = 0;
bool staleKicked = false;              // one stale-watchdog count/log per connection

// Log a labelled timestamp relative to the start of the current fob session.
void stamp(const char* label) {
  LOGF("[+%5lu ms] %s\n", millis() - tConnect, label);
}

#ifdef HEARTBEAT_URL
// Push a liveness heartbeat to a generic HTTP endpoint: Uptime Kuma push URLs
// (GET .../api/push/<token>?status=up...), Gatus (GET .../api/v1/endpoints/
// <key>/healthz?status=healthy with `push: true` on the endpoint), or any
// service needing a POST and/or custom headers - all selected in secrets.h
// (HEARTBEAT_METHOD / HEARTBEAT_HEADERS / HEARTBEAT_BODY), no code changes.
// Plain HTTP only (no TLS), so it never touches the warm SmartRent socket.
// Optional: undefine HEARTBEAT_URL to disable.
void sendHeartbeat() {
  WiFiClient c; HTTPClient http;
  http.setConnectTimeout(3000);
  // Self-contained attempt: begin -> headers -> request -> end, so the
  // transport retry in pushWithRetry() starts a fresh TCP connection.
  auto attempt = [&]() -> int {
    if (!http.begin(c, HEARTBEAT_URL)) { http.end(); return -1; }
#ifdef HEARTBEAT_HEADERS
    // One config string, headers newline-separated: "X-Api-Key: abc\nX-Env: prod".
    // Empty or malformed (no colon) lines are skipped.
    String hdrs = HEARTBEAT_HEADERS;
    for (size_t start = 0; start < hdrs.length(); ) {
      int nl = hdrs.indexOf('\n', (int)start);
      if (nl < 0) nl = (int)hdrs.length();
      String h = hdrs.substring((int)start, nl);
      h.trim();
      int colon = h.indexOf(':');
      if (colon > 0) http.addHeader(h.substring(0, colon), h.substring(colon + 1));
      start = (size_t)nl + 1;
    }
#endif
    int code;
#ifdef HEARTBEAT_METHOD
    if (String(HEARTBEAT_METHOD) == "POST") {
#ifdef HEARTBEAT_BODY
      code = http.POST(HEARTBEAT_BODY);
#else
      code = http.POST("");
#endif
    } else {
      code = http.GET();
    }
#else
    code = http.GET();   // Uptime Kuma push URL default
#endif
    http.end();
    return code;
  };
  int code = pushWithRetry(attempt);
  LOGF("[uptime] push -> HTTP %d\n", code);
}
#endif

// Run the SmartRent unlock and reflect the result on the LED. Called from loop()
// once a fob has authenticated, so it never blocks the BLE callbacks.
void performUnlock() {
  if (WiFi.status() != WL_CONNECTED) {
    LOGN("WiFi down"); LED_FAIL();
    notifyAlert("wifi", "unlock request blocked: WiFi down", nullptr, 2);
    return;
  }
  int code = backendUnlock();
  unsigned long spanMs = millis() - tConnect;   // connected -> request settled
  uint32_t statSnap = mClickToConnectMs;        // one consistent read: GATT task may reset it mid-PATCH
  LOGF("[+%5lu ms] %s unlock -> HTTP %d\n", spanMs, backendName(), code);
  if (code == 200) {
    if (statSnap != 0xFFFF) {                   // fob-reported click->connected + our span
      uint32_t e2e = (uint32_t)spanMs + statSnap;
      mE2eLastMs = e2e;
      if (e2e > mE2eMaxMs) mE2eMaxMs = e2e;
      LOGF("[+%5lu ms] e2e (fob click -> API 200: %lu + %u)\n", e2e, spanMs, (unsigned)statSnap);
    } else {
      LOGN("e2e: fob sent no STAT (click->connected unknown)");
    }
    LED_SUCCESS();
    notifyRecovered("unlock", "unlock OK (recovered)");
    notifyRecovered("auth", "fob auth OK (recovered)");
  } else {
    LED_FAIL();
    notifyAlert("unlock", code < 0 ? "unlock failed: connection error"
                                   : "unlock failed",
                code < 0 ? nullptr : (String(backendName()) + " HTTP " + String(code)).c_str(), 15);
  }
  delay(800);
  LED_IDLE();
}

// BLE server (GAP) callbacks: track connect/disconnect and start warming the
// TLS socket the instant a fob connects.
class ServerCallbacks : public NimBLEServerCallbacks {
  // A fob connected: note the handle, start a session timer, and warm the socket.
  void onConnect(NimBLEServer* s, NimBLEConnInfo& i) override {
    clientConnected = true;
    prewarm = true;                 // race the TLS handshake against the BLE exchange
    connHandle = i.getConnHandle();
    staleKicked = false;
    mClickToConnectMs = 0xFFFF;       // fresh session: fob must re-report its click delta
    mBleSessions++;
    tConnect = millis(); LOGN("---- fob session ----"); stamp("connected"); LED_CONNECTED();
  }
  // The fob (or the stale-link watchdog) dropped the connection: drop any
  // outstanding challenge and re-arm advertising.
  void onDisconnect(NimBLEServer* s, NimBLEConnInfo& i, int reason) override {
    char b[48]; snprintf(b, sizeof(b), "disconnected (reason %d)", reason);
    stamp(b); LED_IDLE();
    clientConnected = false;
    mLastDiscReason = reason;
    bleAuthClear();
    needAdvertise = true;
  }
};
// GATT callback for the challenge characteristic: NimBLE runs onRead *before*
// sending the attribute value, so arming here puts a fresh random challenge on
// the wire in the same ATT read response. Each read supersedes any earlier
// challenge on this connection.
class ChalCallbacks : public NimBLECharacteristicCallbacks {
  void onRead(NimBLECharacteristic* c, NimBLEConnInfo& i) override {
    bleAuthArm();
    const uint8_t* chal = bleAuthChallenge();
    if (chal) c->setValue(chal, 16);
  }
};
// GATT callback for the write characteristic: verify the fob's response to the
// outstanding challenge and, on success, flag an unlock for loop() to perform.
class RespCallbacks : public NimBLECharacteristicCallbacks {
  void onWrite(NimBLECharacteristic* c, NimBLEConnInfo& i) override {
    NimBLEAttValue v = c->getValue();
    if (bleAuthVerify(v.data(), v.length())) { stamp("authenticated"); mBleAuthOk++; doUnlock = true; }
    else if (v.length() == 32) {
      // Flag only: loop() fires the alert. notifyAlert() must not run from
      // a GATT callback (TLS stall on the NimBLE task + race on ncore state).
      stamp("AUTH FAILED (challenge mismatch)"); LED_FAIL();
      mBleAuthFail++;
      authFailed = true;
    }
    else {
      // Wrong length says nothing about the secret - log/LED only, no alert
      // (a passing device could otherwise spam pushes with 1-byte writes).
      stamp("bad response length"); LED_FAIL();
      mBleBadLen++;
    }
  }
};
// GATT callback for the latency/battery characteristic: the fob reports
// (uint16 LE click->connected ms[, optional battery % byte]). Written BEFORE
// RESP so it is always in place when performUnlock() composes the e2e number.
// A 2-byte write from an older fob is still accepted (click delta only);
// battery telemetry is advisory (the characteristic is unauthenticated, so a
// nearby BLE client could spoof the percentage - it can never affect the lock).
class StatCallbacks : public NimBLECharacteristicCallbacks {
  void onWrite(NimBLECharacteristic* c, NimBLEConnInfo& i) override {
    NimBLEAttValue v = c->getValue();
    if (v.length() == 2 || v.length() == 3) {
      mClickToConnectMs = (uint32_t)(uint8_t)v[0] | ((uint32_t)(uint8_t)v[1] << 8);
      if (v.length() == 3 && (uint8_t)v[2] <= 100) {
        mFobBatteryPercent = (uint8_t)v[2];
        char b[64];
        snprintf(b, sizeof(b), "stat click->connected received (fob battery %u%%)",
                 (unsigned)mFobBatteryPercent);
        stamp(b);
      } else {
        stamp("stat click->connected received");
      }
    }
  }
};

// Bring up LED, WiFi, NTP clock, an initial SmartRent token, and the BLE server.
void setup() {
  Serial.begin(115200); delay(1000); Serial.println();
  notifyBoot();
#if defined(NEOPIXEL_POWER)
  pinMode(NEOPIXEL_POWER, OUTPUT); digitalWrite(NEOPIXEL_POWER, HIGH);
#endif
  pixel.begin(); pixel.setBrightness(40); LED_IDLE();
  unlockBegin();

  Serial.printf("WiFi \"%s\" ", WIFI_SSID);
  // Disable WiFi modem-sleep: this device runs NimBLE (advertising) and
  // WiFi concurrently. With power-save ON (core default) the station sleeps
  // between beacons and outbound TCP then intermittently dies mid-handshake
  // (HTTPClient -1) or mid-response (-11), producing spurious
  // transport-failure lines on the background LAN pushes. Mains-powered
  // device, so the ~10 mA duty-cycle cost is free. Driver-level setting
  // (esp_wifi_set_ps); survives later WiFi.begin() reconnects.
  WiFi.mode(WIFI_STA); WiFi.setSleep(false); WiFi.begin(WIFI_SSID, WIFI_PASS);
  unsigned long t0 = millis();
  while (WiFi.status() != WL_CONNECTED && millis() - t0 < 60000) {
    delay(300); Serial.print(".");
  }
  if (WiFi.status() != WL_CONNECTED) {
    // No uplink: keep retrying from loop() and alert; the BLE server is still
    // brought up so a fob press gives immediate local (LED) feedback.
    LOGN(" - NOT connected, will keep retrying from loop()");
    notifyAlert("wifi", "WiFi not connected at boot",
                "retrying; receiver usable only when back online", 2);
  } else {
    Serial.print(" connected, IP "); Serial.println(WiFi.localIP());
  }

  configTime(0, 0, "pool.ntp.org", "time.nist.gov");   // UTC clock (2FA codes / log stamps)
  Serial.print("Syncing time");
  for (int i = 0; i < 20 && time(nullptr) < 1000000000; i++) { delay(300); Serial.print("."); }
  Serial.println();
  if (time(nullptr) < 1000000000)
#ifdef PK_BACKEND_HA
    notifyAlert("ntp", "NTP clock not synced",
                "Loki log timestamps and alert timing need the clock", 60);
#else
    notifyAlert("ntp", "NTP clock not synced",
                "SmartRent 2FA login will fail until the clock is set", 60);
#endif

  if (backendCheckReady()) {
    LOGF("%s ready\n", backendName());
  } else {
    LOGF("%s backend NOT ready\n", backendName());
    notifyAlert("login", "unlock backend unavailable at boot",
                (String(backendName()) + ": credentials, token, or network? unlocks will stay broken (" +
                 backendDiagString().c_str() + ")").c_str(), 15);
  }

  NimBLEDevice::init("");            // no advertised name -> nothing for scanners to identify
  NimBLEDevice::setMTU(100);
  NimBLEDevice::setPower(9);
  NimBLEDevice::setOwnAddrType(BLE_OWN_ADDR_PUBLIC);
  NimBLEServer* server = NimBLEDevice::createServer();
  server->setCallbacks(new ServerCallbacks());
  server->advertiseOnDisconnect(false);
  NimBLEService* svc = server->createService(SERVICE_UUID);
  // CHAL: the fob reads it to get a fresh 16-byte challenge (armed in onRead,
  // so NimBLE sends the value it just generated). RESP: the fob writes
  // HMAC-SHA256(SECRET, challenge) - 32 bytes - to authenticate.
  svc->createCharacteristic(CHAL_UUID, NIMBLE_PROPERTY::READ)->setCallbacks(new ChalCallbacks());
  svc->createCharacteristic(RESP_UUID, NIMBLE_PROPERTY::WRITE)->setCallbacks(new RespCallbacks());
  svc->createCharacteristic(STAT_UUID, NIMBLE_PROPERTY::WRITE)->setCallbacks(new StatCallbacks());
  svc->start();
  // Advertise connectable but anonymous (no name, no service UUID in the ad).
  NimBLEAdvertising* adv = NimBLEDevice::getAdvertising();
  adv->setMinInterval(32); adv->setMaxInterval(48);   // 20-30 ms (units of 0.625 ms) -> faster connect
  adv->start();
  Serial.print("BLE address: "); Serial.println(NimBLEDevice::getAddress().toString().c_str());
  LOGN("Advertising - ready");
}

// Track whether the wifi failure alert has fired this boot so we can send a
// single "recovered" ping the first time we're back online.
static bool wifiDownFlagged = false;
static unsigned long wifiLastBegin = 0;

// Main loop: service pending flags (unlock, re-advertise), keep the token and TLS
// socket fresh while idle, push the heartbeat, drop stale BLE links, and
// recover WiFi after a dropout.
void loop() {
  if (WiFi.status() != WL_CONNECTED) {
    // Reconnect; alert at 2 min until this is resolved. The 15 s gate only
    // limits redundant explicit WiFi.begin() calls - the ESP32 core keeps
    // trying on its own while disconnected.
    if (millis() - wifiLastBegin > 15000) {
      wifiLastBegin = millis();
      WiFi.begin(WIFI_SSID, WIFI_PASS);
    }
    notifyAlert("wifi", "WiFi down", "no uplink - unlocks impossible until reconnect", 2);
    wifiDownFlagged = true;
  } else if (wifiDownFlagged) {
    wifiDownFlagged = false;
    notifyRecovered("wifi", "WiFi back online");
  }
  notifyPump();   // deliver any queued alerts (no-op while offline)
  if (!clientConnected && WiFi.status() == WL_CONNECTED)
    backendMaintain();        // SR: keep the token fresh while idle (HA: no-op)
  if (notifyNotSent("login") && backendHasCredential())
    notifyRecovered("login", "unlock backend ready");
  if (!notifyNotSent("ntp") && time(nullptr) > 1000000000)
    notifyRecovered("ntp", "NTP clock synced");

  // One-shot alert if the heap is too low for a TLS handshake (OOM would crash
  // the device). Fires at most once per boot.
  if (notifyNotSent("heap") && !clientConnected &&
      ESP.getFreeHeap() < 40 * 1024) {
    notifyOnce("heap", "low free heap",
               ("ESP32 free heap " + String(ESP.getFreeHeap()) + " bytes - a TLS handshake may OOM and crash the receiver").c_str());
  }

  if (needAdvertise) { needAdvertise = false; NimBLEDevice::startAdvertising(); }
  if (prewarm)       { prewarm = false;       backendPrewarm(); }   // SR: warm TLS during the BLE write
  if (doUnlock)      { doUnlock = false;      performUnlock(); }
  if (authFailed) {
    authFailed = false;
    notifyAlert("auth", "fob rejected: wrong response to the challenge",
                "check the fob's SECRET matches the receiver's", 60);
  }

#ifdef HEARTBEAT_URL
  static unsigned long lastPush = 0;
  if (!clientConnected && WiFi.status() == WL_CONNECTED &&
      (lastPush == 0 || millis() - lastPush > HEARTBEAT_INTERVAL)) {
    lastPush = millis();
    sendHeartbeat();
  }
#endif

#ifdef PUSHGATEWAY_URL
  // Export current counters to the Pushgateway so Grafana can watch login
  // health, token age, unlock latency, and heap over time.
  static unsigned long lastMetrics = 0;
  if (!clientConnected && WiFi.status() == WL_CONNECTED &&
      (lastMetrics == 0 || millis() - lastMetrics > METRICS_INTERVAL)) {
    lastMetrics = millis();
    metricsPush();
  }
#endif

#ifdef LOG_URL
  // Push batched log lines to Loki so they are queryable in Grafana next to
  // the metrics. Skipped while a fob session is active (HTTP must not race
  // the unlock path): lines keep buffering in the ring and flush on the next
  // idle tick.
  static unsigned long lastLogs = 0;
  if (!clientConnected && WiFi.status() == WL_CONNECTED &&
      (lastLogs == 0 || millis() - lastLogs > LOG_INTERVAL)) {
    lastLogs = millis();
    logsFlush();
  }
#endif

  static unsigned long lastBeat = 0;
  if (millis() - lastBeat > 3000) {
    lastBeat = millis();
    Serial.printf("advertising=%d  connected=%d\n",
                  NimBLEDevice::getAdvertising()->isAdvertising(), clientConnected);
  }
  if (clientConnected && millis() - tConnect > BLE_STALE_MS) {   // dead link -> drop it
    if (!staleKicked) {                // one count + log per connection, not per loop pass
      staleKicked = true;
      mStaleKicks++;
      LOGN("stale connection - forcing disconnect");
    }
    NimBLEDevice::getServer()->disconnect(connHandle);           // fires onDisconnect -> re-advertise
  }
  if (!clientConnected && !NimBLEDevice::getAdvertising()->isAdvertising()) {
    NimBLEDevice::startAdvertising();     // keep it up whenever idle
  }
  delay(50);
}
