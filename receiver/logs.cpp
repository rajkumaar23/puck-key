// Buffered log push to Loki (see logs.h).
//
// Collects the receiver's Serial log lines and POSTs them as a batch to a
// Loki /loki/api/v1/push endpoint over plain HTTP (no TLS, LAN IP — same
// transport style as the Pushgateway metrics push), so the door receiver's
// logs are queryable in Grafana with LogQL next to its metrics.
//
// Design notes:
// - Fixed ring, no heap growth: LOG_RING entries of LOG_LINE_MAX bytes in
//   BSS. Appends come from two contexts (main task + NimBLE task), so they
//   take a spinlock; the flush snapshot copy is the only thing done under
//   the lock beyond the swap itself (~tens of microseconds).
// - Overflow policy: NEWEST lines are dropped while the ring is full (the
//   count is reported on the next flush), so a Loki outage costs the oldest
//   buffered lines instead of growing memory or blocking the unlock path.
// - A failed push drops that batch (logged to Serial only, never re-buffered,
//   so there is no feedback loop); Loki is on the same LAN as the other
//   push endpoints and brief outages are rare.
// - With LOG_URL undefined everything here compiles to no-ops and LOGF/LOGN
//   in logs.h fall back to plain Serial calls.

#include "logs.h"
#include "config.h"
#include "secrets.h"    // LOG_URL (optional; #ifdef'd) — MUST come before the
                        // #ifdef below or the implementation compiles to stubs
                        // (same reason metrics.cpp includes it).
#include <WiFi.h>
#include <HTTPClient.h>
#include "http_push.h"   // one-retry-before-logging for LAN background pushes
#include <esp_system.h>
#include <stdarg.h>
#include <string.h>
#include <time.h>

#ifdef LOG_URL

#define LOG_RING      48     // entries held between flushes (~15 min idle)
#define LOG_LINE_MAX 176    // per-line payload cap (longer lines truncated)

struct LogEntry {
  uint32_t ts;                        // epoch seconds captured at append time
  char line[LOG_LINE_MAX];
};

static LogEntry sRing[LOG_RING];
static volatile uint32_t sCount = 0;    // entries currently buffered
static volatile uint32_t sDropped = 0; // overflowed since the last flush
static portMUX_TYPE sMux = portMUX_INITIALIZER_UNLOCKED;

// Copy one line into the ring under the spinlock. Formatting happened on the
// caller's stack; only the fixed-size copy runs with interrupts blocked.
static void append(uint32_t ts, const char* line) {
  portENTER_CRITICAL(&sMux);
  if (sCount < LOG_RING) {
    sRing[sCount].ts = ts;
    strncpy(sRing[sCount].line, line, LOG_LINE_MAX - 1);
    sRing[sCount].line[LOG_LINE_MAX - 1] = '\0';
    sCount++;
  } else {
    sDropped++;
  }
  portEXIT_CRITICAL(&sMux);
}

void logsPrintf(const char* fmt, ...) {
  char buf[LOG_LINE_MAX];
  va_list ap;
  va_start(ap, fmt);
  vsnprintf(buf, sizeof(buf), fmt, ap);
  va_end(ap);
  time_t ts = time(nullptr);
  // Clock not synced yet (lines logged before NTP in setup()): Serial only.
  // Loki rejects entries older than reject_old_samples_max_age with a 400 that
  // drops the WHOLE batch, so a single epoch-1970 boot line would poison every
  // line buffered alongside it. 1000000000 = 2001-09-09, the same "is the clock
  // set" threshold setup() and metrics.cpp use.
  if (ts < 1000000000) return;
  append((uint32_t)ts, buf);
}

void logsLine(const char* s) {
  if (!s) return;
  time_t ts = time(nullptr);
  if (ts < 1000000000) return;   // unsynced clock: see logsPrintf above
  append((uint32_t)ts, s);
}

void logsLine(const String& s) { logsLine(s.c_str()); }

// JSON-escape one line into b: quotes/backslashes escaped, control characters
// dropped (Loki values must stay single-line).
static void appendEscaped(String& b, const char* s) {
  for (const char* p = s; *p; p++) {
    char c = *p;
    if (c == '"' || c == '\\') { b += '\\'; b += c; }
    else if ((uint8_t)c >= 0x20) b += c;
  }
}

void logsFlush() {
  static LogEntry snap[LOG_RING];   // loop()-local: only loop() calls this
  uint32_t n, dropped;
  portENTER_CRITICAL(&sMux);
  n = sCount;
  memcpy(snap, sRing, n * sizeof(LogEntry));
  sCount = 0;
  dropped = sDropped;
  sDropped = 0;
  portEXIT_CRITICAL(&sMux);
  if (n == 0 && dropped == 0) return;

  String b;
  b.reserve(512 + n * (LOG_LINE_MAX + 48));
  b += "{\"streams\":[{\"stream\":{\"job\":\"puck-key\",\"device\":\"qt-py-esp32\"},\"values\":[";
  bool first = true;
  for (uint32_t i = 0; i < n; i++) {
    if (!first) b += ',';
    first = false;
    b += "[\"";
    b += String((uint64_t)snap[i].ts * 1000000000ULL);   // Loki wants ns epochs
    b += "\",\"";
    appendEscaped(b, snap[i].line);
    b += "\"]";
  }
  if (dropped) {
    if (!first) b += ',';
    b += "[\"";
    b += String((uint64_t)time(nullptr) * 1000000000ULL);
    b += "\",\"[logs] ";
    b += String(dropped);
    b += " buffered lines dropped (ring full while a push was pending)\"]";
  }
  b += "]}]}";

  WiFiClient c; HTTPClient http;
  http.setConnectTimeout(3000);
  // Self-contained attempt so the transport retry re-begins on a fresh TCP
  // connection (see http_push.h); begin() failure reads as -1 (cannot connect).
  auto attempt = [&]() -> int {
    if (!http.begin(c, LOG_URL)) { http.end(); return -1; }
    http.addHeader("Content-Type", "application/json");
    int code = http.POST(b);
    http.end();
    return code;
  };
  int code = pushWithRetry(attempt);
  // Raw Serial only: logging the failure through LOGF would re-buffer it.
  if (code != 204 && code != 200)
    Serial.printf("[logs] push -> HTTP %d (batch of %u dropped)\n", code, n);
}

#else  // LOG_URL not defined — keep the symbols, do nothing.

void logsPrintf(const char*, ...) {}
void logsLine(const char*) {}
void logsLine(const String&) {}
void logsFlush() {}

#endif