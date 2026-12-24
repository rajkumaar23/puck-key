# puck-key

![ESP32](https://img.shields.io/badge/ESP32-Adafruit%20QT%20Py%20Pico-00979D)
![Puck.js](https://img.shields.io/badge/Puck.js-Espruino-6f42c1)
![BLE auth](https://img.shields.io/badge/Auth-BLE%20HMAC%20challenge--response-0082FC)
![SmartRent](https://img.shields.io/badge/SmartRent-unofficial%20cloud%20API-E85D24)
[![License MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

A [Puck.js](https://www.puck-js.com/) button that unlocks a
[SmartRent](https://smartrent.com/) apartment lock. Press the fob → an ESP32
receiver verifies it over BLE → the ESP32 calls the SmartRent cloud API to
unlock the door. Typical press-to-unlock is well under a couple of seconds.

<table align="center">
  <tr valign="middle">
    <td align="center"><img src="docs/images/puckjs.jpeg" alt="Puck.js" height="80"></td>
    <td align="center">&#10132;</td>
    <td align="center"><img src="docs/images/esp32.jpg" alt="ESP32" height="80"></td>
    <td align="center">&#10132;</td>
    <td align="center"><img src="docs/images/smartrent.jpeg" alt="SmartRent" height="80"></td>
  </tr>
  <tr valign="middle">
    <td align="center"><b>Puck.js fob</b><br><sub>button press</sub></td>
    <td align="center"><sub>BLE challenge-<br>response</sub></td>
    <td align="center"><b>ESP32 receiver</b><br><sub>verify &amp; unlock</sub></td>
    <td align="center"><sub>HTTPS<br>unlock PATCH</sub></td>
    <td align="center"><b>SmartRent</b><br><sub>cloud API</sub></td>
  </tr>
</table>

## How it works

- **Fob → receiver (BLE).** On a button press the fob connects, reads a fresh
  16-byte random challenge off the receiver, and writes back
  `HMAC-SHA256(SECRET, challenge)`. The receiver recomputes the same HMAC and
  only proceeds on a match. Each challenge is single-use — a sniffed exchange
  can't be replayed — and nothing depends on either device's clock. The
  receiver advertises anonymously (no name / service UUID) so a passive scan
  can't identify it.
- **Receiver → unlock backend.** Two backends, chosen at **compile time** in
  `secrets.h` — only the selected backend's code is in the binary, the other
  client compiles out entirely:
  - **SmartRent cloud (default, HTTPS).** The receiver logs in to SmartRent
    (handling TOTP 2FA), keeps the access token refreshed ahead of expiry, and
    holds a **pre-warmed TLS socket** so the unlock is just the request
    (~200 ms) rather than a fresh handshake. SmartRent's resident API has no
    token-refresh endpoint, so each refresh is a full login: the login/2FA
    POSTs use a 15 s timeout and auto-retry connection-level failures
    (Cloudflare occasionally stalls them past HTTPClient's 5 s default as a
    `-11` read timeout), and refreshing starts 4–5 minutes (plus per-token
    jitter) before expiry so the exponential-backoff retries happen while the
    old token is still valid.
  - **Home Assistant (LAN HTTP).** Define `HA_SERVER`, `HA_TOKEN` (a
    long-lived access token) and `HA_ENTITY_ID` in `secrets.h`: the receiver
    sends one `POST /api/services/lock/unlock` and HA's SmartRent integration
    drives the lock. No SmartRent credentials or token state live on the
    ESP32, and the unlock rides a sub-millisecond LAN hop instead of a WAN
    TLS handshake — HA's own cloud call is the same request either way.
- **Uptime heartbeat (optional).** The receiver can push a liveness ping to an
  [Uptime Kuma](https://github.com/louislam/uptime-kuma) monitor, a
  [Gatus](https://gatus.io) push endpoint, or any generic HTTP target — the
  method, headers, and body are all set in `secrets.h` (`HEARTBEAT_METHOD` /
  `HEARTBEAT_HEADERS` / `HEARTBEAT_BODY`), so switching monitors is a
  config-only change.
- **Telegram failure alerts (optional).** Anything the receiver notices —
  reboot/crash (with reset reason), WiFi loss/recovery, NTP clock failure,
  SmartRent login/token-refresh failure, unlock failure, fob auth rejection,
  or dangerously low free heap — is pushed to a Telegram bot, rate-limited per
  category, with a "recovered" message when it clears.
- **Loki log push (optional).** Every log line the receiver prints (auth and
  unlock events, SmartRent HTTP statuses, token refreshes, session timings) is
  buffered and POSTed in batches to a [Loki](https://grafana.com/loki/)
  endpoint over plain HTTP, so the logs are queryable in Grafana with LogQL
  (`{job="puck-key"}`) next to the Pushgateway metrics. Set `LOG_URL` in
  `secrets.h`; comment it out to disable (the log calls then compile down to
  plain Serial prints, zero overhead).
- **Fob battery telemetry (optional, metric push only).** On every press the
  fob appends its battery percentage (`E.getBattery()`, CR2032-calibrated) to
  the STAT telemetry characteristic. The receiver exports the last reported
  value as the `puck_fob_battery_percent` Pushgateway metric (omitted until a
  press reports one, so the series disappears on reboot instead of showing a
  sentinel). The Grafana rule `puck-fob-battery-low` fires when it drops to
  25% or below, routing to the same Telegram contact point as the other
  puck-key alerts — swap the CR2032 when it fires. Sampling happens only on a
  button press, so the metric reflects the last press, not a live reading.

## Setup

### Receiver (ESP32)

Built for the **Adafruit QT Py ESP32 Pico** (8 MB flash, 2 MB PSRAM), using its
on-board NeoPixel as the status LED. Any ESP32 with a NeoPixel works; boards
without one just won't show LED status.

1. In the Arduino IDE, install **ESP32 core 3.0.7** (Boards Manager → "esp32 by
   Espressif" → pick version 3.0.7) and select **Adafruit QT Py ESP32 Pico** as
   the board. Core 3.1.0 and newer overflow the ESP32's IRAM at link time
   (`iram0_0_seg` region overflow) once NimBLE + WiFi + TLS are linked in, so
   pin the version. Install libraries: **NimBLE-Arduino** and **Adafruit
   NeoPixel**.
2. `cp receiver/secrets.h.example receiver/secrets.h` and fill in your values:
   - WiFi credentials.
   - **Unlock backend** (see the compile-time switch in `secrets.h.example`):
     - **Home Assistant:** define `HA_SERVER` (`host:port`), `HA_TOKEN` (a
       long-lived access token from your HA profile page) and `HA_ENTITY_ID`
       (e.g. `lock.front_door_lock`, from Developer Tools → States). Done —
       the SmartRent block below is then unused and compiles out.
     - **SmartRent (default):** SmartRent email/password; `SR_HUB_ID` from
       `GET /api/v3/units` → `hub_id`, and `SR_DEVICE_ID` from
       `GET /api/v3/hubs/<hub>/devices` → your lock's `id`. SmartRent has no
       official public API; these endpoints are documented in
       [homebridge-smartrent](https://github.com/BitWise-0x/homebridge-smartrent/blob/main/src/lib/request.ts).
       `SR_TFA_SECRET`: the base32 TOTP seed from SmartRent 2FA (leave the
       placeholder if 2FA is off).
   - `SECRET`: a high-entropy shared secret (also goes on the fob).
   - `TG_BOT_TOKEN` / `TG_CHAT_ID`: optional — set these to get Telegram
     alerts on any failure (create a bot via @BotFather; send it one message
     and read your chat id from `getUpdates`). Empty token = disabled.
   - `HEARTBEAT_URL`: optional — comment it out to disable the heartbeat.
     Optional `HEARTBEAT_METHOD` / `HEARTBEAT_HEADERS` / `HEARTBEAT_BODY` make
     it a generic HTTP push (e.g. a Gatus `.../healthz?status=healthy` URL).
   - `LOG_URL`: optional — a Loki `/loki/api/v1/push` endpoint (plain HTTP,
     LAN IP:port) for batched log shipping; comment it out to disable.
3. Flash `receiver/`. Note the `BLE address:` it prints on boot — the fob needs it.

### Fob (Puck.js)

1. Open the [Espruino Web IDE](https://www.espruino.com/ide/) and connect to the Puck.
2. `cp fob/provision.example.js fob/provision.js`, set `secret` (matching the
   receiver's `SECRET`) and `door` (the receiver's BLE address). Paste/run it once
   in the console. No clock setup needed — auth is challenge-response, so the
   Puck's drifting RTC doesn't affect unlocking.
3. Upload `fob/puck.js` as the saved program.

Press the button: the LED blinks green when the response is sent, red on a
connection or protocol failure.

## Security notes

- The challenge is single-use, so a sniffed exchange can't be replayed — but
  this is not a substitute for building security; treat it as a convenience key
  for an already-secured entrance.
- Unlocking depends only on the shared secret — no clocks, no NTP, no fob
  `setTime` maintenance.
- `secrets.h` and `provision.js` are gitignored so no credentials are committed.

## References

- **SmartRent API endpoints** (unofficial) — enumerated in the
  [homebridge-smartrent](https://github.com/BitWise-0x/homebridge-smartrent)
  source: [`request.ts`](https://github.com/BitWise-0x/homebridge-smartrent/blob/main/src/lib/request.ts)
  (URLs) and [`api.ts`](https://github.com/BitWise-0x/homebridge-smartrent/blob/main/src/lib/api.ts)
  (unit/hub/device calls).
- [Espruino / Puck.js docs](https://www.espruino.com/Puck.js)
- [Adafruit QT Py ESP32 Pico](https://learn.adafruit.com/adafruit-qt-py-esp32-pico)
