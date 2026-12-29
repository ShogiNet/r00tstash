```text
       ___   ___  _       _           _
 _ __ / _ \ / _ \| |_ ___| |_ __ _ __| |
| '__| | | | | | | __/ __| __/ _` / _` |
| |  | |_| | |_| | |_\__ \ || (_| \__ \|
|_|   \___/ \___/ \__|___/\__\__,_|___/
```

# r00tstash

**Pocket-sized M5Stack Cardputer (ESP32-S3) PirateBox, Dead Drop, and phone-native mobile CTF node.**

[![CI](https://github.com/ShogiNet/r00tstash/actions/workflows/ci.yml/badge.svg)](https://github.com/ShogiNet/r00tstash/actions/workflows/ci.yml)
[![Latest Release](https://img.shields.io/github/v/release/ShogiNet/r00tstash?label=Release&color=00ff41)](https://github.com/ShogiNet/r00tstash/releases/latest)
[![Live Hub](https://img.shields.io/badge/Live%20Hub-r00tstash.cloud.run-00ff41)](https://r00tstash.cloud.run)
[![ESP32-S3](https://img.shields.io/badge/ESP32--S3-Cardputer%20v1.1%20%26%20ADV-00ff41?logo=espressif&logoColor=white)](#download--flash)

**[Download & Flash](#download--flash)** · **[How It Works](#how-it-works)** · **[Seed Your Vault](#seed-your-vault)** · **[SSID Playbook](#ssid-playbook)** · **[Controls & Hotkeys](#controls--hotkeys)** · **[Central Hub](#central-hub)** · **[Offline Decryptor](#offline-decryptor)** · **[Architecture & Repo Map](#architecture--repo-map)**

---

Drop a battery-powered Cardputer on a bus, train, hackerspace table, or conference floor. Passersby spot an intriguing open Wi-Fi SSID, land in a lightweight offline briefing lobby, solve a **3-stage mobile CTF directly on their phone browser** (zero laptop or desktop DevTools needed), unlock an immutable **Dead Drop Vault** and **Local Chat**, and walk away with an **Ed25519-signed "Proof of Pwn" claim code** redeemable later at **[r00tstash.cloud.run](https://r00tstash.cloud.run)**.

---

## Download & Flash

### Downloads & Releases

| Channel | Binary | Where to Get It |
| :--- | :--- | :--- |
| **Stable Releases *(Recommended)*** | `r00tstash-cardputer-universal.bin` + `.sha256` | [**Latest GitHub Release**](https://github.com/ShogiNet/r00tstash/releases/latest) |
| **CI Dev Builds *(Latest `main`)*** | `r00tstash-cardputer-universal.bin` artifact | [**GitHub Actions CI Builds**](https://github.com/ShogiNet/r00tstash/actions/workflows/ci.yml) |

> **One Universal Binary:** `r00tstash-cardputer-universal.bin` auto-detects both **M5Stack Cardputer v1.1** (`74HC138` keyboard matrix) and **Cardputer ADV** (`TCA8418` I²C keypad + shared SPI bus guard) at boot. All you need is a **FAT32 microSD card**.

### Zero-Code Installation

#### Option A — M5Launcher (Recommended)
1. Download **`r00tstash-cardputer-universal.bin`** from [GitHub Releases](https://github.com/ShogiNet/r00tstash/releases/latest) (or the latest `firmware-build` CI artifact).
2. Copy the `.bin` onto your FAT32 microSD card (e.g., `/bins/` or the SD root).
3. Insert the SD card into your Cardputer, boot into **M5Launcher**, select `r00tstash-cardputer-universal.bin`, and choose **Install**.

#### Option B — M5Burner or PlatformIO USB Flash
- Flash `r00tstash-cardputer-universal.bin` via **M5Burner** (`m5stack-stamps3`, `default_8MB.csv` partition), or build & flash from source:
  ```bash
  cd firmware
  pio run -t upload
  ```

### First-Boot Auto-Provisioning & Setup Wizard

On first boot with a FAT32 microSD card inserted, r00tstash creates `/r00tstash/` (`/vault`, `/chat`, `/logs`, `/web`, `config.json`, `README_VAULT.txt`, `signatures.txt`), generates your node's **Ed25519 identity keypair** and **256-bit `backup_master_key`** inside ESP32-S3 NVS, and opens the **5-step Setup Wizard** on the TFT:

1. **Node Name** — Public handle shown on TFT & hub (e.g., `Shogi's r00tstash`, `BUS_42_STASH`).
2. **Wi-Fi AP SSID** — Default `R00T_ST4SH // [PWN_M3]` (see the [SSID Playbook](#ssid-playbook)).
3. **Per-User Upload Limit (MB)** — `5`–`512 MB` per device MAC (default `25 MB`).
4. **Admin PIN** — `4`–`16` chars, stored strictly as a **PBKDF2-HMAC-SHA256** hash in ESP32-S3 NVS (never written to the SD card).
5. **One-Time AES-256-GCM Backup Master Key (`SHOWN ONCE ONLY`)**

> **SAVE YOUR ONE-TIME BACKUP KEY QR!**
> Step 5 displays your node's 256-bit `backup_master_key` as a grouped **Crockford Base32 string**, a **4-character hex checksum (`CHK`)**, and a **`R00TBK1:<node_id>:<base32>:<chk>` QR code**.
>
> **Photograph or write this down offline before holding `Enter` for 2 seconds.** Once confirmed, the firmware permanently latches `backup_key_shown = true` and **never displays the key again**. Because `.r00tenc` Vault backups are encrypted client-side on the Cardputer before upload, neither `r00tstash.cloud.run` nor Google Drive can recover them if you lose both the Cardputer and this recovery key.

Press **`Fn+W`** anytime later to re-run Steps 1–4.

---

## How It Works

```text
Open Wi-Fi SSID ──► <12 KB Captive Lobby ──► http://192.168.4.1 (Real Browser)
                                                    │
                                                    ▼
                           3-Stage Phone-Native CTF (with Pocket Inspector)
                                                    │
                   ┌────────────────────────────────┴────────────────────────────────┐
                   ▼                                ▼                                ▼
            Dead Drop Vault                    Local Chat                    Ed25519 Proof-of-Pwn
    (Immutable Uploads + Guestbook)     (3–5s Short Poll + [SYSOP])       (R00T-... + Offline QR)
                                                                                     │
                                                                                     ▼ (Later Online)
                                                                          https://r00tstash.cloud.run
```

- **Captive Portal Briefing Lobby (`< 12 KB`):** Intercepts iOS, Android, Windows, and Firefox captive probes with a zero-dependency lobby — clear **NO INTERNET** disclaimer, inline SVG QR for `https://r00tstash.cloud.run`, and one-tap instructions to open `http://192.168.4.1` in Safari/Chrome/Firefox. The full app is never trapped inside fragile OS captive webviews.
- **3-Stage Mobile CTF + Pocket Inspector:** Ships a collapsible touch-friendly **Pocket Inspector** drawer (raw headers, cookies, query editor, offline decoders) so zero desktop DevTools are required:
  1. **Stage 1 — Recon & Signal Decode:** Inspect the `X-R00t-Beacon` response header, pivot through `/robots.txt`, and decode the per-session seeded signal at `/api/ctf/s1/signal`.
  2. **Stage 2 — Client-State Tampering:** Replay query parameters and challenge cookies via Pocket Inspector against a server-validated sandbox gate.
  3. **Stage 3 — Mobile `/sh` Terminal Escalation:** Inspect virtual `/etc/stash.conf` and combine Stage 1 + Stage 2 fragments to earn a single-use, MAC-bound `ctf_pass_token`.
- **Dead Drop Vault & Local Chat:** Members browse and download seeded loot, upload immutable files (`<= 5 MB` each, `25 MB/MAC` default), sign `/r00tstash/signatures.txt`, and chat over lightweight **3–5 s jittered short polling** (10 s background backoff, zero SSE/WebSockets so ESP32-S3 SoftAP sockets never exhaust).
- **Security & ACLs (Server-Side Only):**
  - **NVS vs. SD Secret Boundary:** Pulling the microSD card reveals **zero secrets** — `ed25519_privkey`, `backup_master_key`, `sysop_pin_hash`, `mac_hash_salt`, and uplink Wi-Fi credentials live exclusively in ESP32-S3 NVS; `config.json` is strictly non-secret.
  - **Server-Side RBAC (`Guest` / `Member` / `Admin`):** Enforced via `HttpOnly; SameSite=Strict` cookies; client-supplied role fields are ignored and logged.
  - **Immutable Member Uploads:** Members can never delete or overwrite files (`409 Conflict` on filename collision; `DELETE`/`PUT` are Admin-only).
  - **Traversal Defense & Safe Downloads:** `sanitizeVaultFilename()` blocks `..`, slashes, null bytes, dotfiles, FAT32 reserved names (`CON`, `NUL`, etc.), and > 64 chars. Every `/vault` download serves `Content-Disposition: attachment`, `X-Content-Type-Options: nosniff`, and `Content-Security-Policy: default-src 'none'`.
  - **SD Safety Floor & Hash-Chained Audit Log:** Staging uploads through `.part/` enforces a **`max(15%, 256 MiB)`** free-space floor (auto-flipping to `VAULT_READ_ONLY` on breach), while every security event appends to a SHA-256 hash-chained `/r00tstash/logs/audit.jsonl`.

---

## Seed Your Vault

### Rule #1: Never Deploy an Empty PirateBox

Cracking a 3-stage mobile CTF on a bus or in a conference hallway is way more rewarding when `/vault` is already stocked with genuinely cool, weird, or useful loot — encouraging visitors to drop something back and sign `signatures.txt`.

r00tstash continuously monitors `/r00tstash/vault/` (ignoring dotfiles, `.part/`, and `README_VAULT.txt`). Until at least 1 real file is present, the Cardputer TFT displays a persistent amber warning ribbon:

```text
[!] VAULT EMPTY - SEED BEFORE DEPLOY
```

Pop your microSD into a computer (or upload as Admin via `/vault`) and drop 5–15 small files (`<= 5 MB` each) into **`/r00tstash/vault/`** before deploying. Within 5 seconds the banner flips to `[OK] VAULT SEEDED // READY FOR DEPLOY`.

### Starter Loot Ideas
- **Offline Zines & Field Manuals:** Classic *Phrack* issues, *PoC||GTFO* PDFs, ham/SDR/Meshtastic frequency charts, lockpicking guides, or local indie zines.
- **Pocket Cheat Sheets:** `nmap`, `tmux`, `vim`, `tcpdump`, `jq`, Linux priv-esc notes, Wi-Fi/BLE frame references, or electronics pinouts.
- **Event Survival Kits:** Offline con floor maps, talk schedules, village directories, transit maps, or late-night food picks.
- **Tiny Tools & Scripts:** Single-file Python/Bash scripts, Flipper/Cardputer configs, or compact wordlists.
- **Culture & Easter Eggs:** A personal `00_WELCOME_FROM_SYSOP.txt`, chiptunes, ASCII art packs, pixel wallpapers, or a bonus mini-puzzle.

### The Guestbook (`signatures.txt`)
Every Member who unlocks the Vault can append a one-line note to **`/r00tstash/signatures.txt`** (`[boot_id:seq] <handle> | <claim_prefix> | <message>`). It acts like a physical geocache logbook and syncs to your node profile on `r00tstash.cloud.run`.

---

## SSID Playbook

Your SSID is the **only billboard** passersby see in their Wi-Fi list. Great SSIDs hook curious tinkerers without impersonating real venue networks.

| Environment | Suggested SSIDs (`<= 32` chars) | Vibe |
| :--- | :--- | :--- |
| **Default** | `R00T_ST4SH // [PWN_M3]` | Classic hacker dead drop |
| **Conferences (DEF CON / BSides / CCC)** | `DEAD_DROP // CTF_INSIDE`<br>`0x1337_PIRATEBOX [NO_NET]`<br>`/dev/stash — pwn 4 loot`<br>`LOCAL_VAULT // 192.168.4.1` | High solve rate, instant intrigue |
| **Buses, Trains & Commutes** | `BUS_42_DEAD_DROP [OFFLINE]`<br>`TRANSIT_STASH // MINI_CTF`<br>`OFFGRID_ZINES // NO_INET`<br>`POCKET_PIRATEBOX [OPEN]` | Clearly signals an off-grid PirateBox |
| **Hackerspaces & Campuses** | `CAP_THE_FLAG // FREE_ZINES`<br>`STASH_NODE // OPEN_VAULT`<br>`SSH_NOT_FOUND // TRY_HTTP` | Playful hook for makers & students |

> **Operator Etiquette:** Never clone or spoof real venue, hotel, airline, carrier, or corporate SSIDs (e.g., `Airport_Free_WiFi`, `Starbucks`). Keep your SSID unmistakably playful and off-grid.

---

## Controls & Hotkeys

### Convention Mode Battery & TX Power Tips

**Convention Mode** is enabled by default to clear **6+ hours (est. ~8–10 hours)** on battery (`1520 mAh` v1.1 / `1750 mAh` ADV):
1. **20 s TFT Auto-Sleep:** Backlight shuts off after 20 s of inactivity. **The first keypress wakes the screen safely without executing the underlying shortcut.**
2. **ESP32-S3 DFS Clock Scaling:** Idles at **`80 MHz`** and boosts to **`240 MHz`** on active HTTP/CTF/AEAD bursts.
3. **Tuned TX Power (`10.0 dBm` Default):** Cuts RF peak draw vs. `19.5 dBm` Normal Mode with a `200 ms` SoftAP beacon interval.

Dial TX power live between **`2.0 dBm` and `19.5 dBm`** using **`Fn+;`** (`+1.0 dBm`) and **`Fn+.`** (`-1.0 dBm`):
- **`6.0 – 8.0 dBm`:** Tight bus seat, train car, or café table — maximum battery life & close-range dead drop.
- **`10.0 dBm` *(Default)*:** Conference hallways, workshops, and villages — balanced coverage & 8–10 hr runtime.
- **`14.0 – 19.5 dBm`:** RF-crowded convention floors or large open rooms. Press **`Fn+C`** to toggle Convention Mode (`10.0 dBm`) ↔ Normal Mode (`19.5 dBm`) and clear custom overrides.

### Full 56-Key Hotkey Cheat Sheet

| Key / Chord | Scope | Action |
| :--- | :--- | :--- |
| **Any Key** *(TFT asleep)* | Global | Wakes TFT backlight safely (resets 20 s timer) without firing underlying command |
| `Tab` | Global | Cycle TFT views: **Live Stats** → **Wi-Fi Join QR** → **SysOp Chat & Audit** |
| `Fn + ,` *(Left)* / `Fn + /` *(Right)* | Global | Step backward / forward through TFT views |
| `Fn + C` | Global | Toggle **Convention Mode** (`ON`: `10.0 dBm` + 20 s sleep + DFS / `OFF`: `19.5 dBm`; clears custom TX override) |
| `Fn + ;` *(Up)* / `Fn + .` *(Down)* | Global | Step custom Wi-Fi TX power **`+1.0 dBm` / `-1.0 dBm`** (`2.0`–`19.5 dBm`, persisted to `config.json`) |
| `Fn + S` | Global | Trigger **v2 Cloud Sync** (`AP → STA` uplink to `https://r00tstash.cloud.run`, 20 s timeout for Cloud Run cold starts) |
| `Fn + G` | Global | Toggle **Geocacher Beacon** visibility (`GHOST` default ↔ `PUBLIC` 300–500 m fuzzed pin) |
| `Fn + Q` | Global | Jump directly to the **Wi-Fi Join QR** view |
| `Fn + L` | Global | Manually toggle **`VAULT_READ_ONLY`** lock (freeze/unfreeze uploads immediately) |
| `Fn + B` | Global | Force TFT backlight sleep / wake immediately |
| `Fn + W` | Global | Re-enter the on-device **Setup Wizard** (Node Name, SSID, Upload Quota, Admin PIN) |
| **Text + `Enter`** | View 3 *(SysOp Chat)* | Broadcast a highlighted **`[SYSOP]`** message straight into the live chat feed |
| `Fn + Backspace` *(Del)* | View 3 / Wizard | Clear the current compose or wizard input buffer |

---

## Central Hub

**[https://r00tstash.cloud.run](https://r00tstash.cloud.run)** is the centralized full-stack companion hub (`/webapp`, running on **Google Cloud Run** + **Cloud Firestore** + **Firebase Auth** + **1 TB Google Drive**):

- **Proof-of-Pwn Redemption (`/claim`):** Players paste or scan their offline `R00T-...` claim code once back online; the hub verifies the **Ed25519 signature** against the node's public key in Firestore and awards verified badges.
- **Privacy-First Geocacher Live Map (`/`):** Nodes default to **`ghost`** mode (zero location ever transmitted). Operators who opt into **`public`** mode (`Fn+G`) have coordinates fuzzed server-side to a **300 m–500 m privacy radius + H3 Resolution-8 hex**, raw coordinates are immediately discarded, and pins auto-expire via Firestore TTL.
- **Leaderboards, Node Profiles & Operator Dashboard:** Track top CTF hunters, browse node guestbooks (`signatures.txt`), claim node ownership via Firebase Auth, and sync telemetry/encrypted Vault backups on demand via `Fn+S` (signed with stateless Ed25519 headers).

---

## Offline Decryptor

When you run `Fn+S`, new `/r00tstash/vault` files are encrypted **on the Cardputer** before upload using **HKDF-SHA256** (`info = "r00tstash-v2-blob" || node_id`) + a 48-byte `R00T` v2 header + **64 KiB chunked AES-256-GCM** (52-byte per-chunk AAD) and saved to Google Drive as `<orig_sha256>.r00tenc`.

If your Cardputer is ever lost or wiped, decrypt any downloaded `.r00tenc` blob offline with the zero-runtime-dependency CLI in [`tools/decrypt-vault/`](tools/decrypt-vault/):

```bash
cd tools/decrypt-vault
npm ci && npm run build

# Decrypt using your Setup Wizard QR payload (R00TBK1:...)
node dist/cli.js \
  --input ./e3b0c442....r00tenc \
  --output ./recovered_zine.pdf \
  --key "R00TBK1:r00t-a9f3c210:ABCD-EFGH-JKLM-...:9F2A"

# Or decrypt using grouped Crockford Base32 key + Node ID + checksum
node dist/cli.js \
  --input ./e3b0c442....r00tenc \
  --output ./recovered_zine.pdf \
  --node-id r00t-a9f3c210 \
  --key "ABCD-EFGH-JKLM-NPQR-..." \
  --checksum 9F2A

# Inspect R00T v2 header metadata without decrypting
node dist/cli.js --inspect --input ./e3b0c442....r00tenc
```

> **Tip:** Pass `--key-file` or set `R00T_BACKUP_KEY` to keep your recovery key out of shell history. When the filename matches `<64-hex-sha256>.r00tenc`, plaintext SHA-256 verification runs automatically.

---

## Architecture & Repo Map

| Path | Stack | Description |
| :--- | :--- | :--- |
| [**`firmware/`**](firmware/) | PlatformIO, C++/Arduino, ESP32-S3 | Universal Cardputer v1.1 & ADV firmware, SoftAP, DNS/HTTP portal, 3-stage CTF, Vault, Chat, TFT UI, `Fn+S` v2 Sync client, and C++17 host test suite ([`firmware/test/`](firmware/test/)). |
| [**`webapp/`**](webapp/) | Express, React, Vite, Firestore, Firebase Auth | Full-stack centralized hub deployed on Google Cloud Run (`https://r00tstash.cloud.run`) with Geocacher map, `/claim` Ed25519 verification, v2 Sync API, and 1 TB Google Drive resumable backups. |
| [**`tools/decrypt-vault/`**](tools/decrypt-vault/) | Node.js / TypeScript (zero runtime deps) | Offline CLI for inspecting and decrypting `.r00tenc` R00T v2 AEAD backups using the owner's one-time Crockford Base32 recovery key. |
| [**`docs/architecture.md`**](docs/architecture.md) | Markdown + Mermaid | Complete architectural specification, SD/NVS secret boundary, ACL matrix, power budget, wire formats, and v2 API contracts. |
| [**`.github/workflows/ci.yml`**](.github/workflows/ci.yml) | GitHub Actions | Automated CI across firmware builds, host C++17 tests, cross-language CLI decryption, webapp tests, and `v*` tag releases. |

### Local Build & Test Commands

```bash
# 1. Build universal Cardputer firmware (.bin for M5Launcher)
cd firmware && pio run

# 2. Run C++17 host-side firmware security & crypto tests (Linux / macOS)
bash firmware/test/run_host_tests.sh
#    (Windows PowerShell)
powershell -ExecutionPolicy Bypass -File firmware/test/run_host_tests.ps1

# 3. Typecheck & test offline .r00tenc decryptor CLI (includes cross-language C++ -> TS test)
cd tools/decrypt-vault && npm ci && npm run typecheck && npm test

# 4. Typecheck, build & test centralized Cloud Run web app
cd webapp && npm install && npm run typecheck && npm run build && npm test
```

---

## Contributing & Responsible Use

Issues, PRs, zine packs, and hardware field reports are welcome! Every PR is verified by [GitHub Actions](.github/workflows/ci.yml) across firmware compilation, C++17 host security tests, cross-language AEAD decryption, and webapp tests.

r00tstash is built for **creative offline file sharing, educational mobile CTFs, and community networking**. Always follow local RF regulations, respect venue policies, and never deploy deceptive SSIDs or malicious payloads.
