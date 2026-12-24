// Home Assistant unlock backend (selected when HA_SERVER/HA_TOKEN/HA_ENTITY_ID
// are defined in secrets.h; see smartrent.h for the selection rules).
//
// One plain-HTTP POST to HA's REST API:
//     POST http://<HA_SERVER>/api/services/lock/unlock
//     Authorization: Bearer <long-lived access token>
//     {"entity_id": "<lock entity>"}
// HA runs the service call synchronously, so the 200 means the integration
// has already driven the lock (its own SmartRent cloud leg is included in
// the measured time). There is nothing to prewarm and no token to maintain
// on this side - that all lives in Home Assistant.
//
// Compiled ONLY in HA mode; the whole SmartRent client compiles out.
#include "smartrent.h"   // PK_BACKEND_HA + unified declarations (includes secrets.h)

#ifdef PK_BACKEND_HA

#include <Arduino.h>
#include <WiFiClient.h>
#include <HTTPClient.h>
#include <time.h>
#include "config.h"
#include "ha_core.h"
#include "metrics.h"
#include "logs.h"
#include "notify.h"

static int mHaLastStatus = -1;      // HTTP code of the last unlock POST
static time_t mHaLastOk = 0;        // epoch of the last 200
static uint32_t mHaFailStreak = 0;  // consecutive non-200 unlocks

const char* backendName() { return "Home Assistant"; }

static String unlockUrl() {
  return String("http://") + HA_SERVER + "/api/services/lock/unlock";
}

// One unlock POST. A negative status is connection-level (WiFi/VLAN flake or
// HA down): retry once on a fresh connection before reporting the failure.
static int postUnlock() {
  int status = -1;
  for (int attempt = 1; attempt <= HA_TRANSPORT_RETRIES; attempt++) {
    WiFiClient c;
    HTTPClient http;
    if (!http.begin(c, unlockUrl())) {
      status = -1;
    } else {
      http.setConnectTimeout(HA_CONNECT_TIMEOUT_MS);
      http.setTimeout(HA_HTTP_TIMEOUT_MS);
      http.addHeader("Content-Type", "application/json");
      http.addHeader("Authorization", String("Bearer ") + HA_TOKEN);
      status = http.POST(String(ha_core::unlockBody(HA_ENTITY_ID).c_str()));
      http.end();
    }
    if (status >= 0 || attempt == HA_TRANSPORT_RETRIES) break;
    LOGF("[unlock] transport error %d, retrying (%d/%d)\n",
         status, attempt + 1, HA_TRANSPORT_RETRIES);
    delay(250);
  }
  return status;
}

void haBegin() {}   // nothing to initialise for plain LAN HTTP

bool haHasCredential() {
  // Configured at compile time; only a charset violation (typo/truncation)
  // can make it unusable. Surfaced via the boot check + every unlock.
  return ha_core::tokenSafe(HA_TOKEN) && ha_core::entityIdSafe(HA_ENTITY_ID);
}

// Boot probe: GET http://<HA_SERVER>/api/ with the Bearer token. HA >= 2026
// requires auth even on this endpoint (plain unauthenticated GET -> 401), so
// sending the token here verifies BOTH reachability and the token at boot -
// a revoked/expired token surfaces immediately instead of on first press.
bool haCheckReady() {
  if (!haHasCredential()) {
    LOGN("[ha] HA_TOKEN/HA_ENTITY_ID rejected by charset check");
    return false;
  }
  WiFiClient c;
  HTTPClient http;
  if (!http.begin(c, String("http://") + HA_SERVER + "/api/")) return false;
  http.setConnectTimeout(HA_CONNECT_TIMEOUT_MS);
  http.setTimeout(HA_HTTP_TIMEOUT_MS);
  http.addHeader("Authorization", String("Bearer ") + HA_TOKEN);
  int status = http.GET();
  http.end();
  mHaLastStatus = status;
  LOGF("[ha] boot probe -> HTTP %d%s\n", status,
       (status == 401 || status == 403) ? " (token rejected - recreate the long-lived token)" : "");
  return status == 200;
}

int haUnlock() {
  mUnlockTotal++;
  if (!ha_core::tokenSafe(HA_TOKEN) || !ha_core::entityIdSafe(HA_ENTITY_ID)) {
    LOGN("[unlock] HA credentials rejected by charset check");
    mUnlockFail++;
    mHaLastStatus = -1;
    return -1;
  }
  unsigned long t0 = millis();
  int status = postUnlock();
  mUnlockLastMs = millis() - t0;
  mHaLastStatus = status;
  using Out = ha_core::Outcome;
  switch (ha_core::classify(status)) {
    case Out::OK:
      mUnlockOk++;
      mHaLastOk = time(nullptr);
      mHaFailStreak = 0;
      LOGF("[unlock] HA service call -> HTTP %d (%lu ms)\n", status, mUnlockLastMs);
      break;
    case Out::BAD_TOKEN:
      mUnlockFail++; mHaFailStreak++;
      LOGF("[unlock] HA -> HTTP %d (long-lived token revoked/expired? recreate it in your HA profile)\n", status);
      break;
    case Out::NO_ENTITY:
      mUnlockFail++; mHaFailStreak++;
      LOGF("[unlock] HA -> HTTP %d (entity '%s' unknown? check HA_ENTITY_ID)\n", status, HA_ENTITY_ID);
      break;
    case Out::SERVER:
      mUnlockFail++; mHaFailStreak++;
      LOGF("[unlock] HA -> HTTP %d\n", status);
      break;
    case Out::TRANSPORT:
    default:
      mUnlockFail++; mHaFailStreak++;
      LOGF("[unlock] HA -> %d (transport; HA down or unreachable?)\n", status);
      break;
  }
  return status;
}

String haDiag() {
  char b[160];
  char okBuf[24];
  if (mHaLastOk == 0) snprintf(okBuf, sizeof(okBuf), "never");
  else snprintf(okBuf, sizeof(okBuf), "%lds ago", (long)(time(nullptr) - (time_t)mHaLastOk));
  snprintf(b, sizeof(b), "ha=HTTP %d, last ok: %s, heap=%lu, fail streak=%lu",
           mHaLastStatus, okBuf, (unsigned long)ESP.getFreeHeap(),
           (unsigned long)mHaFailStreak);
  return String(b);
}

#endif  // PK_BACKEND_HA
