#pragma once
// Unlock-backend selection. Include this instead of a backend-specific header.
//
// The backend is chosen at COMPILE time from secrets.h:
//
//   HA_SERVER + HA_TOKEN + HA_ENTITY_ID all defined  -> Home Assistant
//       (POST /api/services/lock/unlock over plain LAN HTTP). The entire
//       SmartRent client - login, TOTP, token refresh, CA bundle, warm TLS
//       socket - compiles out, and vice versa. Only one backend's code is
//       ever in the binary. Defining a partial set is a build error.
//   none of them defined                              -> SmartRent cloud (default)
//
// The two backend sources (smartrent.cpp / homeassistant.cpp) each include
// this header first and gate their whole body on PK_BACKEND_HA, so a build
// only ever compiles one of them to object code.
#include <Arduino.h>   // String
#include "secrets.h"

#if defined(HA_SERVER) || defined(HA_TOKEN) || defined(HA_ENTITY_ID)
  #if !defined(HA_SERVER) || !defined(HA_TOKEN) || !defined(HA_ENTITY_ID)
    #error "Home Assistant backend selected but incomplete: HA_SERVER, HA_TOKEN and HA_ENTITY_ID must be defined together (see secrets.h.example)."
  #endif
  #define PK_BACKEND_HA 1
#endif

// Human-readable backend name for logs, alerts and metrics labels.
const char* backendName();

#ifdef PK_BACKEND_HA
// ---- Home Assistant backend (homeassistant.cpp) -----------------------------
void haBegin();            // one-time init (currently nothing to set up)
bool haCheckReady();       // boot probe: HA API answers and token is usable
bool haHasCredential();    // HA mode: token is static config, always present
int  haUnlock();           // POST /api/services/lock/unlock; returns HTTP code
String haDiag();           // last-outcome snapshot for alert text
inline void unlockBegin()       { haBegin(); }
inline bool backendCheckReady() { return haCheckReady(); }
inline bool backendHasCredential() { return haHasCredential(); }
// Plain LAN HTTP with a ~1 ms connect: nothing to prewarm, no token to keep
// alive (Home Assistant owns the SmartRent session).
inline void backendPrewarm()    {}
inline void backendMaintain()   {}
#else
// ---- SmartRent backend (smartrent.cpp) ---------------------------------------
void smartrentBegin();          // one-time init (TLS setInsecure on the persistent socket)
bool smartrentLogin();          // login (+2FA); caches the access token; true on success
bool smartrentHasToken();       // is there a cached access token?
int  smartrentUnlock();         // ensure token -> send unlock PATCH (retries once on 401)
void smartrentPrewarm();        // open the persistent TLS socket if it isn't already
bool smartrentSocketOpen();     // is the persistent socket connected?
void smartrentMaintainToken();  // refresh the token ahead of expiry (call while idle)
String smartrentDiag();         // last-outcome snapshot for alert text
inline void unlockBegin()          { smartrentBegin(); }
inline bool backendCheckReady()    { smartrentLogin(); return smartrentHasToken(); }
inline bool backendHasCredential() { return smartrentHasToken(); }
inline void backendPrewarm()       { smartrentPrewarm(); }
inline void backendMaintain()      { smartrentMaintainToken(); }
#endif

// Unified unlock call used by receiver.ino.
#ifdef PK_BACKEND_HA
inline int backendUnlock() { return haUnlock(); }
inline String backendDiagString() { return haDiag(); }
#else
inline int backendUnlock() { return smartrentUnlock(); }
inline String backendDiagString() { return smartrentDiag(); }
#endif
