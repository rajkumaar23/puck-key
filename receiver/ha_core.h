#pragma once
// Pure (platform-free) core of the Home Assistant unlock backend, following
// the notify_core.h / auth_core.h pattern: no Arduino includes, host-testable
// (see test/ha_core_test.cpp), used by homeassistant.cpp on the device.
#include <string>

namespace ha_core {

// The HA service call body. Entity IDs are [a-z0-9_.] (HA's own regex);
// anything else would corrupt the JSON, so refuse it.
inline bool entityIdSafe(const std::string& id) {
  if (id.empty() || id.size() > 128) return false;
  for (char c : id) {
    if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '.'))
      return false;
  }
  return true;
}

// Long-lived access tokens are JWTs (base64url + dots). They are spliced
// straight into an Authorization header, so refuse anything outside that
// alphabet: no CR/LF header injection. (Same rule as the SmartRent client.)
inline bool tokenSafe(const std::string& tok) {
  if (tok.empty() || tok.size() > 4096) return false;
  for (char c : tok) {
    if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
          (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-'))
      return false;
  }
  return true;
}

// POST body for lock.unlock (the whole payload HA needs).
inline std::string unlockBody(const std::string& entityId) {
  return std::string("{\"entity_id\":\"") + entityId + "\"}";
}

// Unlock POST outcome classification.
enum class Outcome {
  OK,              // 200: HA ran the service call (the integration's own
                   // SmartRent leg settles inside the request; 401/404 from
                   // the cloud side surface as HA 500s, not here)
  BAD_TOKEN,       // 401/403: long-lived token revoked/expired -> operator fix
  NO_ENTITY,       // 404: entity_id typo or lock entity removed -> operator fix
  SERVER,          // 5xx: HA itself failing (integration error page)
  TRANSPORT,       // negative: connection-level (WiFi/VLAN/HA down)
};

inline Outcome classify(int status) {
  if (status < 0) return Outcome::TRANSPORT;
  if (status == 200) return Outcome::OK;
  if (status == 401 || status == 403) return Outcome::BAD_TOKEN;
  if (status == 404) return Outcome::NO_ENTITY;
  if (status >= 500) return Outcome::SERVER;
  return Outcome::SERVER;   // any other 4xx: unexpected, surface like a fault
}

}  // namespace ha_core
