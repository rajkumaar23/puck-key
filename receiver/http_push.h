#ifndef HTTP_PUSH_H
#define HTTP_PUSH_H

// One transport retry for the LAN background pushes
// (heartbeat -> Gatus, metrics -> Pushgateway, logs -> Loki).
//
// A negative HTTPClient code is a TRANSPORT failure, not a server answer:
// -1 = could not connect (HTTPC_ERROR_CONNECTION_REFUSED), -11 = read
// timeout (HTTPC_ERROR_READ_TIMEOUT). The ESP32's LAN WiFi produces isolated
// one-off negatives (measured ~2% of pushes on 2026-12-24) that always
// succeed on the next 30 s tick; logging each one to Loki fired the Grafana
// error-log alert for a blip the device had already recovered from. Retry
// once before the caller logs the code - same pattern as the SmartRent
// login retries (147d48f).
//
// `attempt` must be self-contained: begin() -> headers -> request -> end().
// begin() after end() re-establishes a fresh TCP connection (esp32 core
// 3.0.7 HTTPClient has no in-place reconnect: after disconnect/end the next
// request without begin() would just return NOT_CONNECTED). addHeader()
// replaces by name, so re-running headers on the retry is safe.
//
// Safe off the unlock path: all callers run only while idle (no fob session
// connected), so the worst case is one extra connect+read timeout (~6 s) on
// an otherwise idle loop tick.
template <typename AttemptFn>
inline int pushWithRetry(AttemptFn attempt) {
  int code = attempt();
  if (code < 0) {
    code = attempt();  // re-begin: fresh connection, one retry
  }
  return code;
}

#endif  // HTTP_PUSH_H
