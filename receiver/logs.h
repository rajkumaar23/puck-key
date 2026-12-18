#pragma once
// Buffered log push for the receiver: every line printed through LOGF/LOGN
// below is mirrored to Serial AND buffered for a periodic batch push to a
// Loki endpoint (see logs.cpp), so the door receiver's logs are queryable in
// Grafana next to its Pushgateway metrics.
//
// With LOG_URL undefined in secrets.h the macros compile down to plain
// Serial.printf/println calls and logs.cpp becomes no-ops — zero overhead.
//
// Thread safety: lines may be appended from NimBLE task context (BLE
// callbacks) and the main task; appends take a spinlock, only loop() flushes.
#include <Arduino.h>

// Serial.printf + buffer one formatted line.
void logsPrintf(const char* fmt, ...);
// Serial.println + buffer one line.
void logsLine(const char* s);
void logsLine(const String& s);
// POST the buffered lines to LOG_URL (no-op when not defined). Call from
// loop() only — never from a BLE callback (it does blocking HTTP).
void logsFlush();

#ifdef LOG_URL
#define LOGF(...) do { Serial.printf(__VA_ARGS__); logsPrintf(__VA_ARGS__); } while (0)
#define LOGN(x)    do { Serial.println(x); logsLine(x); } while (0)
#else
#define LOGF(...) Serial.printf(__VA_ARGS__)
#define LOGN(x)   Serial.println(x)
#endif