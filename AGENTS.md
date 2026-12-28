# AGENTS.md — r00tstash

Open-source M5Stack Cardputer (ESP32-S3) PirateBox, Dead Drop, and mobile CTF node.

## Monorepo Layout
- `/firmware` — PlatformIO, C++/Arduino, M5Cardputer firmware
- `/webapp` — Full-stack web app on Google Cloud Run (Antigravity Apps) using Cloud Firestore, Firebase Auth, and 1 TB Google Drive (`https://r00tstash.cloud.run`)
- `/docs` — Architecture, protocol, and user documentation

## Firmware & Hardware Constraints
- **Target:** ESP32-S3 M5Stack Cardputer (v1.1 & ADV compatible), packaged as a `.bin` for M5Launcher.
- **SD Card Root:** `/r00tstash/` containing:
  - Directories: `/vault`, `/chat`, `/logs`, `/web`
  - Files: `config.json`, `README_VAULT.txt`, `signatures.txt`
- **Battery Target (6+ hours — "Convention Mode"):**
  - Auto-sleep TFT backlight after 20s of inactivity.
  - Enable CPU clock scaling.
  - Tune Wi-Fi TX power to preserve battery while maintaining local AP coverage.

## Security & ACLs
- **Server-Side Role Enforcement Only:** Enforce roles (`Guest`, `Member`, `Admin`) strictly on the server; never trust client-supplied role state.
- **Immutable Member Uploads:** `Member` role can **NEVER** delete or overwrite existing files.
- **Path Traversal Protection:** Sanitize and canonicalize all user-supplied paths before SD card or filesystem access; reject traversal sequences (`..`, null bytes, invalid characters).
- **Safe Vault Downloads:** Serve all `/vault` file downloads with:
  - `Content-Disposition: attachment`
  - `X-Content-Type-Options: nosniff`

## Offline UX & Captive Portal
- Keep the captive portal strictly a **briefing lobby** (do not serve the full app inside OS captive webviews).
- The lobby must include:
  - Clear no-internet / offline disclaimer.
  - QR code and URL to `https://r00tstash.cloud.run`.
  - Instructions to open the node's local IP directly in a real phone browser.

## Verification Gates
- **Firmware:** Every edit under `/firmware` MUST end by running `pio run` and confirming a clean build.
- **Webapp:** Every edit under `/webapp` MUST pass its local test and typecheck commands before completion.
