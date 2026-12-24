#pragma once
// Non-secret, tweakable configuration shared across the receiver modules.
// Anything account- or deployment-specific lives in secrets.h instead.
#include <stdint.h>

// ---- Home Assistant backend (see smartrent.h + secrets.h.example) ----------
// When HA_SERVER/HA_TOKEN/HA_ENTITY_ID are defined the receiver unlocks via
// HA's REST API instead of the SmartRent cloud, and the whole SmartRent
// client below compiles out. The request is synchronous on HA's side, so the
// timeout must cover HA's own SmartRent cloud leg.
#define HA_HTTP_TIMEOUT_MS    15000  // per-request read timeout (includes HA's cloud leg)
#define HA_CONNECT_TIMEOUT_MS 3000   // LAN connect budget
#define HA_TRANSPORT_RETRIES  2      // total attempts on a negative status

// ---- SmartRent cloud API ---------------------------------------------------
#define SR_HOST        "control.smartrent.com"
#define SR_BASE_URL    "https://control.smartrent.com"
#define SR_APP_VERSION "safari-resweb-18.3.0"
// SmartRent sits behind Cloudflare, which 1010-bans non-browser User-Agents.
// Present as Safari so requests aren't blocked.
#define SR_USER_AGENT  "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.3 Safari/605.1.15"
// The resident API has no token-refresh endpoint (the reference homebridge
// client re-logins the same way), so every refresh is a full password+TOTP
// login. Cloudflare throttles the auth endpoints now and then: the 2FA POST
// stalls past HTTPClient's 5 s default and returns a connection-level error
// (e.g. -11 read timeout). Allow 15 s and retry the POST itself on any
// negative status - each attempt uses a fresh TLS connection, so one stalled
// hop no longer fails the whole login (and one failed login no longer takes
// the door down - see TOKEN_REFRESH_MARGIN).
#define SR_HTTP_TIMEOUT_MS   15000  // per-request read/connect timeout for auth POSTs
#define SR_TRANSPORT_RETRIES 3      // total attempts per auth POST on negative status
// SmartRent access tokens are short-lived (TTL 900 s). The refresh margin is
// how far ahead of expiry we start trying, so it must cover the cumulative
// backoff (30+60+120+240 s): throttled logins then fail and retry *while the
// cached token is still valid*, and an unlock only 401s if every attempt in
// that whole window fails. Jitter spreads the refresh time per token so
// reboots and refresh cycles never align.
#define TOKEN_REFRESH_MARGIN 240   // s: start refreshing this many seconds before expiry
#define TOKEN_REFRESH_JITTER 60    // s: randomized extra lead time per token
#define TOKEN_BACKOFF_BASE   30    // s: first retry delay after a failed login
#define TOKEN_BACKOFF_MAX    900   // s: retry delay ceiling
inline unsigned long tokenBackoffMs(uint32_t failStreak) {
  if (failStreak == 0) return 0;   // first attempt in a cycle is immediate
  unsigned long s = TOKEN_BACKOFF_BASE;
  for (uint32_t i = 1; i < failStreak && s < TOKEN_BACKOFF_MAX; i++) s *= 2;
  return (s > TOKEN_BACKOFF_MAX ? TOKEN_BACKOFF_MAX : s) * 1000UL;
}
// On a TOTP rejection, retry the 2FA step at these clock offsets (seconds).
// Tolerates NTP drift pushing the generated code outside its 30 s window.
#define TOTP_RETRY_OFFSETS { 30, -30 }

// ---- BLE ---------------------------------------------------------------------
// The fob connects by address and discovers this service after connecting, so it
// is deliberately NOT advertised (no name, no service UUID in the ad) to avoid
// telling passive scanners that this device is a door lock.
#define SERVICE_UUID "f1e2d3c4-0001-4a5b-8c9d-000000000001"
#define CHAL_UUID    "f1e2d3c4-0002-4a5b-8c9d-000000000001"  // fob reads the 16-byte challenge here
#define RESP_UUID    "f1e2d3c4-0003-4a5b-8c9d-000000000001"  // fob writes HMAC(SECRET, challenge) here
#define STAT_UUID    "f1e2d3c4-0004-4a5b-8c9d-000000000001"  // fob writes uint16 LE click->connected ms (+ optional battery % byte)
#define BLE_STALE_MS 4000  // drop a fob connection that lingers this long without authing

// ---- Uptime heartbeat --------------------------------------------------------
#define HEARTBEAT_INTERVAL 30000  // ms between uptime pushes (keep under 1 minute)

// ---- Prometheus metrics (see metrics.cpp) --------------------------------------
#define METRICS_INTERVAL 60000  // ms between metric pushes to the Pushgateway

// ---- Loki log push (see logs.cpp) ----------------------------------------------
#define LOG_INTERVAL 30000  // ms between log batch pushes to Loki
