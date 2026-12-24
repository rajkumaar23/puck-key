// Host unit tests for the pure core of the Home Assistant unlock backend
// (ha_core.h): request-body building, input validation, status classification.
// Build & run via test/build_and_run_tests.sh (no Arduino needed).
#include <cassert>
#include <cstdio>
#include <string>
#include "../receiver/ha_core.h"

using namespace ha_core;

static int checks = 0;
#define CHECK(cond) do { checks++; if (!(cond)) { \
  std::printf("FAIL %s:%d  %s\n", __FILE__, __LINE__, #cond); return 1; } } while (0)

int main() {
  // ---- unlockBody ----------------------------------------------------------
  CHECK(unlockBody("lock.front_door") == "{\"entity_id\":\"lock.front_door\"}");
  CHECK(unlockBody("a.b_c").find("\"entity_id\"") == 1);

  // ---- entityIdSafe (HA's own [a-z0-9_.] entity-id alphabet) ---------------
  CHECK(entityIdSafe("lock.front_door_lock"));
  CHECK(entityIdSafe("lock.entrance_front_door_lock"));
  CHECK(!entityIdSafe(""));                       // empty
  CHECK(!entityIdSafe("Lock.Foo"));               // uppercase not HA-valid
  CHECK(!entityIdSafe("lock foo"));               // space
  CHECK(!entityIdSafe("lock.foo\"}"));            // quote/brace escape attempt
  CHECK(!entityIdSafe(std::string(129, 'a')));    // absurdly long
  CHECK(entityIdSafe(std::string(128, 'a')));     // at the cap

  // ---- tokenSafe (JWT alphabet; blocks CR/LF header injection) -------------
  CHECK(tokenSafe("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.abc-_123"));
  CHECK(!tokenSafe(""));
  CHECK(!tokenSafe("tok with spaces"));
  CHECK(!tokenSafe("tok\r\nX-Evil: yes"));        // header injection
  CHECK(!tokenSafe("tok\"quote"));
  CHECK(!tokenSafe(std::string(4097, 'a')));      // over cap
  CHECK(tokenSafe(std::string(4096, 'a')));

  // ---- classify --------------------------------------------------------------
  CHECK(classify(200) == Outcome::OK);
  CHECK(classify(401) == Outcome::BAD_TOKEN);
  CHECK(classify(403) == Outcome::BAD_TOKEN);
  CHECK(classify(404) == Outcome::NO_ENTITY);
  CHECK(classify(500) == Outcome::SERVER);
  CHECK(classify(502) == Outcome::SERVER);
  CHECK(classify(418) == Outcome::SERVER);        // unexpected 4xx surfaces as fault
  CHECK(classify(-1) == Outcome::TRANSPORT);      // HTTPClient connection error
  CHECK(classify(-11) == Outcome::TRANSPORT);     // read timeout

  std::printf("ok %d checks\n", checks);
  return 0;
}
