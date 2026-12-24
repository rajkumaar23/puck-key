#include "smartrent.h"   // PK_BACKEND_HA gate (compiles out entirely in HA mode)

#ifndef PK_BACKEND_HA

#include "ca_cert.h"
#include <Arduino.h>
#include <WiFiClientSecure.h>
#include <HTTPClient.h>
#include <time.h>
#include "mbedtls/base64.h"
#include "config.h"
#include "secrets.h"
#include "crypto.h"
#include "notify.h"
#include "metrics.h"
#include "logs.h"

const char* backendName() { return "SmartRent"; }

static String srToken = "";
static time_t srTokenExp = 0;    // epoch seconds when the current access token expires
static WiFiClientSecure srNet;   // persistent TLS socket, warmed on fob connect for fast unlocks
static uint32_t srFailStreak = 0;  // consecutive failed logins since the last success

// Browser-ish headers every SmartRent request needs to get past Cloudflare.
static void srCommonHeaders(HTTPClient& http) {
  http.setUserAgent(SR_USER_AGENT);
  http.addHeader("Accept", "application/json");
  http.addHeader("Accept-Language", "en-US;q=1.0");
  http.addHeader("Content-Type", "application/json");
}

// Pull a "key":"value" string field out of a JSON body ("" if absent).
static String extractStr(const String& b, const char* key) {
  String pat = String("\"") + key + "\":\"";
  int k = b.indexOf(pat);
  if (k < 0) return "";
  k += pat.length();
  int e = b.indexOf("\"", k);
  return (e < 0) ? "" : b.substring(k, e);
}

// Pull the "exp" (epoch seconds) claim from a JWT so we know when to refresh it.
static time_t parseJwtExp(const String& jwt) {
  int p1 = jwt.indexOf('.');
  int p2 = jwt.indexOf('.', p1 + 1);
  if (p1 < 0 || p2 < 0) return 0;
  String payload = jwt.substring(p1 + 1, p2);   // middle segment = claims
  payload.replace('-', '+');                     // base64url -> base64
  payload.replace('_', '/');
  while (payload.length() % 4) payload += '=';
  uint8_t buf[1024]; size_t olen = 0;
  if (mbedtls_base64_decode(buf, sizeof(buf) - 1, &olen,
                            (const uint8_t*)payload.c_str(), payload.length()) != 0) return 0;
  buf[olen] = 0;
  const char* p = strstr((const char*)buf, "\"exp\":");
  if (!p) return 0;
  return (time_t)strtoll(p + 6, nullptr, 10);
}

// Server-derived token fields are spliced straight into an Authorization
// header and a JSON body. They are attacker-influenced the moment TLS ever
// fails open, so refuse anything outside the JWT/base62 alphabet: no CR/LF
// header injection, no quote/backslash escape-out of the JSON string.
static bool isTokenSafe(const String& s) {
  if (s.isEmpty() || s.length() > 4096) return false;
  for (size_t i = 0; i < s.length(); i++) {
    char ch = s[i];
    if (!((ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') ||
          (ch >= '0' && ch <= '9') || ch == '.' || ch == '_' || ch == '-'))
      return false;
  }
  return true;
}

// One attempt of SmartRent's 2FA step: tfa_api_token + a TOTP code -> token.
// A negative status is a connection-level failure (Cloudflare stall -> -11
// read timeout); retry the POST on a fresh TLS connection before giving up,
// so one slow hop does not burn the whole token-validity window.
static String tfaAttempt(const String& tfaApiToken, const String& code, int* statusOut) {
  if (!isTokenSafe(tfaApiToken)) { *statusOut = -1; return ""; }
  String tok = "";
  int status = -1;
  for (int attempt = 1; attempt <= SR_TRANSPORT_RETRIES; attempt++) {
    HTTPClient http;
    WiFiClientSecure c; c.setCACert(TLS_CA_CERT_PEM);
    if (!http.begin(c, String(SR_BASE_URL) + "/authentication/sessions/tfa")) { *statusOut = -1; return ""; }
    srCommonHeaders(http);
    http.setTimeout(SR_HTTP_TIMEOUT_MS);
    status = http.POST(String("{\"tfa_api_token\":\"") + tfaApiToken + "\",\"token\":\"" + code + "\"}");
    if (status == 200 || status == 201) tok = extractStr(http.getString(), "access_token");
    http.end();
    if (status >= 0 || attempt == SR_TRANSPORT_RETRIES) break;
    LOGF("[auth] tfa transport error %d, retrying (%d/%d)\n", status, attempt + 1, SR_TRANSPORT_RETRIES);
    delay(750);
  }
  *statusOut = status;
  return tok;
}

// Complete SmartRent's 2FA step. On a 401 (wrong code) retry at ±30 s: an NTP
// drift of half a TOTP window otherwise fails every login until re-sync.
static String completeTfa(const String& tfaApiToken) {
  const int offsets[] = TOTP_RETRY_OFFSETS;
  time_t now = time(nullptr);
  String code = totpAt(SR_TFA_SECRET, now);
  if (code == "") { mTfaStatus = -1; LOGN("[auth] TOTP generation failed (bad seed or clock)"); return ""; }
  LOGF("[auth] TOTP generated (%d digits)  clock=%ld\n", code.length(), (long)now);
  int status = -1;
  String tok = tfaAttempt(tfaApiToken, code, &status);
  LOGF("[auth] tfa -> HTTP %d  token=%s\n", status, tok == "" ? "MISSING" : "ok");
  for (size_t i = 0; tok == "" && status == 401 && i < sizeof(offsets) / sizeof(offsets[0]); i++) {
    LOGF("[auth] tfa retry at %+d s clock offset (drift guard)\n", offsets[i]);
    tok = tfaAttempt(tfaApiToken, totpAt(SR_TFA_SECRET, now + offsets[i]), &status);
    LOGF("[auth] tfa -> HTTP %d  token=%s\n", status, tok == "" ? "MISSING" : "ok");
  }
  mTfaStatus = status;
  return tok;
}

// Send the unlock command over the warm socket (locked -> false). Returns HTTP code.
static int patchUnlock() {
  bool warm = srNet.connected();
  if (!warm) smartrentPrewarm();          // fall back to a cold handshake if it wasn't warmed
  if (!srNet.connected()) return -1;
  // The token is server-derived; only well-formed JWT characters may reach
  // the Authorization header (see isTokenSafe).
  if (!isTokenSafe(srToken)) {
    LOGN("[unlock] cached token rejected by charset check");
    return -1;
  }
  if (warm) mUnlockWarm++; else mUnlockCold++;

  unsigned long a = millis();
  String body = "{\"attributes\":[{\"name\":\"locked\",\"state\":\"false\"}]}";
  // Write straight to the warm TLS socket. "Connection: close" means the server
  // hangs up after replying, so there's no body to drain; the on-connect
  // prewarm reopens the socket for the next press.
  srNet.print(String("PATCH /api/v3/hubs/") + SR_HUB_ID + "/devices/" + SR_DEVICE_ID + " HTTP/1.1\r\n");
  srNet.print("Host: " SR_HOST "\r\n");
  srNet.print("User-Agent: " SR_USER_AGENT "\r\n");
  srNet.print("Accept: application/json\r\n");
  srNet.print("Content-Type: application/json\r\n");
  srNet.print("X-AppVersion: " SR_APP_VERSION "\r\n");
  srNet.print(String("Authorization: Bearer ") + srToken + "\r\n");
  srNet.print(String("Content-Length: ") + body.length() + "\r\n");
  srNet.print("Connection: close\r\n\r\n");
  srNet.print(body);

  // Parse the HTTP status out of the first response line ("HTTP/1.1 200 OK").
  unsigned long t0 = millis();
  while (srNet.connected() && !srNet.available() && millis() - t0 < 6000) delay(2);
  String line = srNet.readStringUntil('\n');
  int code = -1, sp = line.indexOf(' ');
  if (sp > 0) code = line.substring(sp + 1, sp + 4).toInt();
  srNet.stop();
  mUnlockLastMs = millis() - a;
  LOGF("[unlock] PATCH over %s socket -> %lu ms\n", warm ? "warm" : "cold", millis() - a);
  return code;
}

// One-time init: trust anchors for SmartRent TLS (see ca_cert.h).
void smartrentBegin() {
  srNet.setCACert(TLS_CA_CERT_PEM);
}

// Log in (handling 2FA) and cache the access token and its expiry. True on success.
bool smartrentLogin() {
  mLogins++;
  int code = -1;
  String body = "";
  // Same transport-retry policy as the 2FA step: a negative status (TLS stall,
  // -11 read timeout) gets retried on a fresh connection before the whole
  // login counts as failed.
  for (int attempt = 1; attempt <= SR_TRANSPORT_RETRIES; attempt++) {
    WiFiClientSecure c; c.setCACert(TLS_CA_CERT_PEM);
    HTTPClient http;
    if (!http.begin(c, String(SR_BASE_URL) + "/authentication/sessions")) { mSessionsStatus = -1; return false; }
    srCommonHeaders(http);
    http.setTimeout(SR_HTTP_TIMEOUT_MS);
    code = http.POST(String("{\"email\":\"") + SR_EMAIL + "\",\"password\":\"" + SR_PASS + "\"}");
    body = (code == 200 || code == 201) ? http.getString() : "";
    http.end();
    if (code >= 0 || attempt == SR_TRANSPORT_RETRIES) break;
    LOGF("[auth] sessions transport error %d, retrying (%d/%d)\n", code, attempt + 1, SR_TRANSPORT_RETRIES);
    delay(750);
  }
  mSessionsStatus = code;
  LOGF("[auth] sessions -> HTTP %d\n", code);

  srToken = extractStr(body, "access_token");           // no 2FA -> token straight away
  if (srToken == "") {                                   // 2FA enabled -> finish with a TOTP code
    String tfa = extractStr(body, "tfa_api_token");
    LOGF("[auth] tfa_api_token %s\n", tfa == "" ? "MISSING" : "received");
    if (tfa != "") srToken = completeTfa(tfa);
  }
  srTokenExp = (srToken != "") ? parseJwtExp(srToken) : 0;
  mTokenExp = srTokenExp;
  if (srToken != "") {
    srFailStreak = 0; mBackoffS = 0;
    mLastLoginOk = time(nullptr);
    return true;
  }
  mLoginFails++;
  return false;
}

// Whether a non-empty access token is currently cached.
bool smartrentHasToken() { return srToken != ""; }

// Snapshot of the last login outcome for alert text and console: which step
// failed with which HTTP code, when login last worked, and current heap.
String smartrentDiag() {
  char b[160];
  char okBuf[24];
  if (mLastLoginOk == 0) snprintf(okBuf, sizeof(okBuf), "never");
  else snprintf(okBuf, sizeof(okBuf), "%lds ago", (long)(time(nullptr) - (time_t)mLastLoginOk));
  snprintf(b, sizeof(b), "sessions=HTTP %d, tfa=HTTP %d, last ok: %s, heap=%lu, fail streak=%lu",
           mSessionsStatus, mTfaStatus, okBuf, (unsigned long)ESP.getFreeHeap(),
           (unsigned long)srFailStreak);
  return String(b);
}

// Open the persistent TLS socket if it isn't already (the expensive handshake).
void smartrentPrewarm() {
  if (srNet.connected()) return;
  unsigned long t0 = millis();
  if (srNet.connect(SR_HOST, 443)) {
    mTlsWarms++; mTlsLastMs = millis() - t0;
    LOGF("[tls] warmed (%lu ms)\n", millis() - t0);
  } else {
    mTlsFails++;
    LOGF("[tls] warm failed (%lu ms)\n", millis() - t0);
  }
}

// Whether the persistent TLS socket is currently connected.
bool smartrentSocketOpen() { return srNet.connected(); }

// Ensure a fresh token, send the unlock PATCH, and retry once if the token had
// expired mid-flight.
int smartrentUnlock() {
  time_t now = time(nullptr);
  bool expired = (srToken == "") ||
                 (now > 1000000000 && srTokenExp > 0 && now >= srTokenExp);
  if (expired) smartrentLogin();     // user-press path: login now, ignore the idle-refresh backoff
  int code = patchUnlock();
  mUnlockTotal++;
  if (code == 401) {                 // token expired mid-flight -> refresh and retry once
    LOGN("[unlock] token expired - refreshing");
    if (smartrentLogin()) code = patchUnlock();
  }
  if (code == 200) mUnlockOk++; else mUnlockFail++;
  return code;
}

// Refresh the token ahead of expiry so an unlock never pays a login cost. Frees
// the warm socket first so the login handshake has heap. Call while idle.
// Repeated failures back off exponentially (see tokenBackoffMs): hammering a
// Cloudflare-throttled endpoint only keeps the block alive.
void smartrentMaintainToken() {
  static unsigned long lastAttempt = 0;
  time_t now = time(nullptr);
  if (now < 1000000000) return;                                   // wait for NTP to set the clock
  // Deterministic per-token jitter: the expiry changes with every login, so
  // refresh times never align across reboots without needing an RNG.
  uint8_t jitter = (uint8_t)(srTokenExp % (TOKEN_REFRESH_JITTER + 1));
  bool needs = (srToken == "") ||
               (srTokenExp > 0 && now >= srTokenExp - (TOKEN_REFRESH_MARGIN + jitter));
  if (!needs) return;
  if (lastAttempt && millis() - lastAttempt < tokenBackoffMs(srFailStreak)) return;
  lastAttempt = millis();
  LOGF("[token] refreshing (free heap=%u, next retry in %lu s if this fails)\n",
                ESP.getFreeHeap(), tokenBackoffMs(srFailStreak + 1) / 1000UL);
  srNet.stop();   // free the warm socket's TLS memory so the login handshake has room
  if (smartrentLogin()) {
    LOGF("[token] refreshed, valid for %ld s\n", (long)(srTokenExp - now));
  } else {
    srFailStreak++;
    mBackoffS = tokenBackoffMs(srFailStreak) / 1000UL;
    LOGF("[token] refresh FAILED (backing off %lu s)\n", (unsigned long)mBackoffS);
    notifyAlert("login", "SmartRent login failing",
                (String("token expired and refresh keeps failing - unlocks will 401 until fixed (") +
                 smartrentDiag().c_str() + ")").c_str(), 15);
  }
}

#endif  // !PK_BACKEND_HA
