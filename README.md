```text
       ___   ___  _       _           _
 _ __ / _ \ / _ \| |_ ___| |_ __ _ __| |
| '__| | | | | | | __/ __| __/ _` / _` |
| |  | |_| | |_| | |_\__ \ || (_| \__ \|
|_|   \___/ \___/ \__|___/\__\__,_|___/
```

# r00tstash

**An open-source M5Stack Cardputer (ESP32-S3) PirateBox, Dead Drop, and phone-native mobile CTF node.**

[![CI](https://github.com/ShogiNet/r00tstash/actions/workflows/ci.yml/badge.svg)](https://github.com/ShogiNet/r00tstash/actions/workflows/ci.yml)
[![Hardware](https://img.shields.io/badge/Hardware-M5Stack%20Cardputer%20v1.1%20%26%20ADV-00ff41?style=flat&logo=espressif&logoColor=white)](#zero-code-installation)
[![Hub](https://img.shields.io/badge/Companion%20Hub-r00tstash.cloud.run-00ff41?style=flat)](https://r00tstash.cloud.run)

Drop a pocket-sized ESP32-S3 wireless node on a bus, train, hacker space, or conference floor. Passersby spot an intriguing open SSID, land in a lightweight offline briefing lobby, solve a **3-stage mobile CTF right from their phone browser** (zero laptop or DevTools required), unlock an immutable **Dead Drop Vault** and **Local Chat**, and walk away with an **Ed25519-signed "Proof of Pwn" claim code** redeemable later at **[r00tstash.cloud.run](https://r00tstash.cloud.run)**.

---

## What Is r00tstash?

- **Universal Cardputer Firmware (`/firmware`):** A single `.bin` built for **M5Launcher** that auto-detects **M5Stack Cardputer v1.1** (`74HC138` matrix) and **Cardputer ADV** (`TCA8418` I²C keyboard + shared SPI bus guard) at boot.
- **Captive Portal Briefing Lobby:** Intercepts iOS, Android, Windows, and Firefox captive probes with a self-contained `< 12 KB` lobby — clear **NO INTERNET** disclaimer, QR code to `https://r00tstash.cloud.run`, and one-tap instructions to open `http://192.168.4.1` in a real phone browser (never trapping the full app inside fragile OS captive webviews).
- **3-Stage Phone-Native Mobile CTF + Pocket Inspector:** Ships a built-in collapsible **Pocket Inspector** drawer (headers, cookies, query editor, offline decoders) so anyone with a smartphone can solve all three stages in 3–5 minutes:
  1. **Stage 1 — Recon & Signal Decode:** Inspect `X-R00t-Beacon`, pivot through `/robots.txt`, and decode the per-session seeded signal.
  2. **Stage 2 — Client-State Tampering:** Replay query parameters and challenge cookies inside Pocket Inspector against a server-validated sandbox gate.
  3. **Stage 3 — Mobile `/sh` Terminal Escalation:** Inspect virtual `/etc/stash.conf` and combine Stage 1 + Stage 2 fragments to earn a single-use, MAC-bound `ctf_pass_token`.
- **Dead Drop Vault & Local Chat:** Authenticated Members browse and download seeded loot, upload immutable files (up to 5 MB/file, 25 MB/MAC default), sign `/r00tstash/signatures.txt`, and chat over lightweight **3–5 s jittered short polling** (zero SSE/WebSockets so ESP32-S3 SoftAP sockets never exhaust). Operators can type directly on the Cardputer's 56-key keyboard to broadcast highlighted `[SYSOP]` messages.
- **Offline Proof-of-Pwn & Centralized Hub (`/webapp`):** Every solver receives a deterministic **Ed25519-signed Crockford Base32 claim code (`R00T-...`) + offline SVG QR** redeemable once back online at **[https://r00tstash.cloud.run](https://r00tstash.cloud.run)** — featuring the opt-in fuzzed **Geocacher Live Map**, **Leaderboards**, **Node Profiles**, and **zero-knowledge AES-256-GCM Google Drive Vault backups** via `Fn+S`.

---

## Zero-Code Installation

No IDE or compiler required to get on the air. All you need is a **Cardputer v1.1 or ADV** and a **FAT32-formatted microSD card**.

### Option A — M5Launcher (Recommended)
1. Download the latest universal **`r00tstash-cardputer-universal.bin`** from [GitHub Releases](https://github.com/ShogiNet/r00tstash/releases) (or from the latest `firmware-build` artifact in [GitHub Actions](https://github.com/ShogiNet/r00tstash/actions/workflows/ci.yml)).
2. Copy `r00tstash-cardputer-universal.bin` onto your microSD card (for example, in `/bins/` or the SD root).
3. Insert the microSD card into your Cardputer, boot into **M5Launcher**, select `r00tstash-cardputer-universal.bin`, and choose **Install**.

### Option B — M5Burner / Direct USB Flash
- Flash `r00tstash-cardputer-universal.bin` using **M5Burner** (custom firmware / Stamp-S3 8 MB partition layout) or compile & flash directly from source:
  ```bash
  cd firmware
  pio run -t upload
  ```

### First-Boot Auto-Provisioning & Setup Wizard
On first boot with a FAT32 microSD card inserted, r00tstash automatically provisions `/r00tstash/` (`/vault`, `/chat`, `/logs`, `/web`, `config.json`, `README_VAULT.txt`, `signatures.txt`), generates your node's **Ed25519 identity keypair** and **256-bit `backup_master_key`** inside ESP32-S3 NVS, and launches the **5-step Setup Wizard** on the TFT:

1. **Node Name** — Your public node handle (e.g., `Shogi's r00tstash`, `BUS_42_STASH`).
2. **Wi-Fi AP SSID** — Default `R00T_ST4SH // [PWN_M3]` (see the [SSID Playbook](#ssid-playbook) below).
3. **Per-User Upload Limit (MB)** — `5`–`512 MB` per device MAC (default `25 MB`).
4. **Admin PIN** — `4`–`16` characters, hashed with **PBKDF2-HMAC-SHA256** and stored **strictly in ESP32-S3 NVS** (never written to the SD card).
5. **One-Time AES-256-GCM Backup Master Key (`SHOWN ONCE ONLY`)**

> **IMPORTANT — SAVE YOUR ONE-TIME BACKUP KEY QR!**
> Step 5 displays your node's 256-bit `backup_master_key` as a grouped **Crockford Base32 string**, a **4-character hex checksum (`CHK`)**, and a **`R00TBK1:<node_id>:<base32>:<chk>` QR code**.
>
> **Photograph or write this down offline before holding `Enter` for 2 seconds.** Once confirmed, the firmware permanently latches `backup_key_shown = true` and will **never display the key again**. Because Vault backups are encrypted client-side on the Cardputer before upload, neither `r00tstash.cloud.run` nor Google Drive can recover your `.r00tenc` files if you lose both the Cardputer and this recovery key.

You can re-run Steps 1–4 anytime later by pressing **`Fn+W`** on the Cardputer keyboard.

---

## Rule #1: Seed Your Vault Before Deploy

**Never deploy an empty PirateBox.**

The whole payoff of solving a 3-stage mobile CTF on a bus or in a conference hallway is cracking open `/vault` and discovering genuinely cool, useful, or weirdly delightful files waiting inside — inspiring travelers to drop something of their own and sign `signatures.txt`.

To make sure you never forget, r00tstash continuously monitors `/r00tstash/vault/` (ignoring dotfiles, `.part/`, and `README_VAULT.txt`). When the folder has **0 seeded files**, the Cardputer TFT displays a persistent amber warning ribbon:

```text
[!] VAULT EMPTY - SEED BEFORE DEPLOY
```

Pop your microSD card into a computer (or upload via `/vault` as Admin) and drop 5–15 small, high-value files (`<= 5 MB` each) into **`/r00tstash/vault/`** before heading out. The amber banner automatically flips to `[OK] VAULT SEEDED // READY FOR DEPLOY` within 5 seconds.

### Starter Loot Ideas
- **Offline Zines & Field Manuals:** Classic *Phrack* issues, *PoC||GTFO* PDFs, ham radio / Meshtastic / SDR frequency charts, lockpicking diagrams, or local hacker zines.
- **Cheat Sheets:** `nmap`, `tmux`, `vim`, `tcpdump`, `jq`, Linux privilege escalation, Wi-Fi/BLE frame breakdowns, or soldering pinouts.
- **Event Survival Kits:** Offline conference floor maps, talk schedules, village directories, transit maps, or curated late-night food spots.
- **Tiny Tools & Scripts:** Single-file Python/Bash utilities, `cyberchef`-style snippets, Flipper/Cardputer configs, or wordlists.
- **Culture & Easter Eggs:** A personal `00_WELCOME_FROM_SYSOP.txt`, chiptune MP3s/MODs, ASCII art packs, pixel wallpapers, or a bonus mini-puzzle file.

### The Guestbook (`signatures.txt`)
Every Member who unlocks the Vault can append a one-line note to **`/r00tstash/signatures.txt`** directly from the web UI (`[boot_id:seq] <handle> | <claim_prefix> | <message>`). Treat it like a physical geocache logbook — it survives reboots and syncs cleanly to your node profile on `r00tstash.cloud.run`.

---

## SSID Playbook

Your SSID is the **only billboard** people see when they open Wi-Fi settings on a train or in a con lobby. Good r00tstash SSIDs spark curiosity among tinkerers and infosec folks without impersonating real venue networks or tricking non-technical bystanders.

| Environment | Suggested SSIDs (<= 32 chars) | Vibe |
| :--- | :--- | :--- |
| **Default** | `R00T_ST4SH // [PWN_M3]` | Classic hacker dead drop |
| **Conferences (DEF CON / BSides / CCC)** | `DEAD_DROP // CTF_INSIDE`<br>`0x1337_PIRATEBOX [NO_NET]`<br>`/dev/stash — pwn 4 loot`<br>`LOCAL_VAULT // 192.168.4.1` | High solve rate, instant intrigue |
| **Buses, Trains & Commutes** | `BUS_42_DEAD_DROP [OFFLINE]`<br>`TRANSIT_STASH // MINI_CTF`<br>`OFFGRID_ZINES // NO_INET`<br>`POCKET_PIRATEBOX [OPEN]` | Signals zero-internet PirateBox clearly |
| **Hackerspaces & Campuses** | `CAP_THE_FLAG // FREE_ZINES`<br>`STASH_NODE // OPEN_VAULT`<br>`SSH_NOT_FOUND // TRY_HTTP` | Fun challenge hook for students & makers |

> **Operator Etiquette:** Never clone or spoof real venue, hotel, airline, carrier, or corporate SSIDs (e.g., `Airport_Free_WiFi`, `Starbucks`). Keep the SSID unmistakably playful, off-grid, and self-evident.

---

## Convention Mode, Battery & TX Power Tips

r00tstash is engineered to clear **6+ hours (est. ~8–10 hours)** on the Cardputer's built-in battery (`1520 mAh` on v1.1 / `1750 mAh` on ADV). **Convention Mode** is enabled by default and coordinates three power savers:

1. **20-Second TFT Auto-Sleep:** Backlight drops to `0` and screen redraws pause after 20 s of keyboard inactivity. **The first keypress on a sleeping screen wakes the display safely without firing any shortcut** (no pocket-triggered Syncs or Locks).
2. **ESP32-S3 Dynamic Frequency Scaling (DFS):** Runs at **`80 MHz`** while idling and boosts automatically to **`240 MHz`** during active HTTP/CTF/AEAD bursts.
3. **Tuned SoftAP TX Power & Beacon Interval:** Defaults to **`10.0 dBm`** with a `200 ms` beacon interval in Convention Mode (vs. `19.5 dBm` / `100 ms` in Normal Mode).

### Live TX Power Tuning (`Fn+;` and `Fn+.`)
Use **`Fn+;`** (`Fn + Up`, **`+1.0 dBm`**) and **`Fn+.`** (`Fn + Down`, **`-1.0 dBm`**) anytime to dial custom TX power between **`2.0 dBm` and `19.5 dBm`** (saved to `config.json` and marked with `*` on the dashboard):

| Setting | Recommended Use Case |
| :--- | :--- |
| **`6.0 – 8.0 dBm`** | Tight bus seat, train car, or café table — maximum battery life & tight proximity dead drop. |
| **`10.0 dBm` *(Default)*** | Conference hallways, workshops, and villages — balanced range & 8–10 hr runtime. |
| **`14.0 – 19.5 dBm`** | RF-crowded convention floors or large open rooms where 2.4 GHz noise floor is high. |

Press **`Fn+C`** at any time to toggle between **Convention Mode (`10.0 dBm`)** and **Normal Mode (`19.5 dBm`)** and clear any custom TX override.

---

## 56-Key Hotkey Cheat Sheet

| Key / Chord | Scope | Action |
| :--- | :--- | :--- |
| **Any Key** *(TFT asleep)* | Global | Wakes TFT backlight safely (resets 20 s sleep timer) without firing underlying command |
| `Tab` | Global | Cycle TFT views: **Live Stats** → **Wi-Fi Join QR** → **SysOp Chat & Audit** |
| `Fn + ,` *(Left)* / `Fn + /` *(Right)* | Global | Step backward / forward through TFT views |
| `Fn + C` | Global | Toggle **Convention Mode** (`ON`: `10.0 dBm` + 20 s sleep + DFS / `OFF`: `19.5 dBm`; clears custom TX override) |
| `Fn + ;` *(Up)* / `Fn + .` *(Down)* | Global | Adjust custom Wi-Fi TX power **`+1.0 dBm` / `-1.0 dBm`** (`2.0`–`19.5 dBm`, persisted to `config.json`) |
| `Fn + S` | Global | Trigger **v2 Cloud Sync** (`AP → STA` uplink to `https://r00tstash.cloud.run`, 20 s timeout for Cloud Run cold starts) |
| `Fn + G` | Global | Toggle **Geocacher Beacon** visibility (`GHOST` default ↔ `PUBLIC` 300–500 m fuzzed pin) |
| `Fn + Q` | Global | Jump directly to the **Wi-Fi Join QR** screen |
| `Fn + L` | Global | Manually toggle **`VAULT_READ_ONLY`** lock (freeze/unfreeze uploads immediately) |
| `Fn + B` | Global | Force TFT backlight sleep / wake immediately |
| `Fn + W` | Global | Re-enter the on-device **Setup Wizard** (Node Name, SSID, Upload Quota, Admin PIN) |
| **Text + `Enter`** | View 3 *(SysOp Chat)* | Broadcast a highlighted **`[SYSOP]`** message straight into the live chat feed |
| `Fn + Backspace` *(Del)* | View 3 / Wizard | Clear the current compose or wizard input buffer |

---

## Security & ACL Architecture

r00tstash assumes every device joining its open Wi-Fi network is untrusted and enforces defense-in-depth strictly on the ESP32-S3 server:

- **NVS vs. MicroSD Secret Boundary:** Pulling the microSD card yields **zero secrets**. `ed25519_privkey`, `backup_master_key`, `sysop_pin_hash` (PBKDF2), `mac_hash_salt`, and uplink Wi-Fi credentials live exclusively in ESP32-S3 NVS (`r00t_sec`). `/r00tstash/config.json` is strictly non-secret.
- **Server-Side RBAC Only:** Roles (`Guest`, `Member`, `Admin`) are resolved exclusively from server-side session state via `HttpOnly; SameSite=Strict` cookies — never from client-supplied headers or fields.
- **Immutable Member Uploads:** Members can **only create new files**. Filename collisions immediately return **`409 Conflict`**, and `DELETE`/`PUT` are strictly restricted to `Admin` (403 + `ACL_DENIED` logged).
- **Path Traversal & Safe Downloads:** Every filename passes through single-pass canonicalization (`sanitizeVaultFilename()` — blocking `..`, slashes, null bytes, dotfiles, FAT32 reserved names like `CON`/`NUL`, and names > 64 chars). All `/vault` downloads enforce:
  - `Content-Disposition: attachment; filename="..."`
  - `X-Content-Type-Options: nosniff`
  - `Content-Security-Policy: default-src 'none'`
- **Quotas & SD Free-Space Safety Floor:** Streaming uploads stage through `/r00tstash/vault/.part/` with a `5 MB` single-file cap, configurable per-MAC quota (default `25 MB`), and a global safety floor of **`max(15% of SD, 256 MiB)`**. Breaching the floor unlinks `.part/`, returns `507 Insufficient Storage`, and flips the Vault cleanly into `VAULT_READ_ONLY` so audit logs, chat, and downloads stay intact.
- **Tamper-Evident Audit Trail:** Security events append to `/r00tstash/logs/audit.jsonl` as a **SHA-256 hash chain** verified server-side during Cloud Sync.
- **Privacy-First Geocacher Beacons:** Nodes default to **`ghost`** mode (zero location transmitted). Opting into **`public`** mode (`Fn+G`) snaps coordinates on the server to a **300 m–500 m privacy radius + H3 Resolution-8 cell**, immediately discards raw coordinates, and expires pins automatically via Firestore TTL.

For the full protocol specification, see [docs/architecture.md](docs/architecture.md).

---

## Decrypting `.r00tenc` Backups Offline (`/tools/decrypt-vault`)

When you run `Fn+S`, new `/r00tstash/vault` files are encrypted **on the Cardputer** before upload using **HKDF-SHA256** (`info = "r00tstash-v2-blob" || node_id`) + a 48-byte `R00T` v2 header + **64 KiB chunked AES-256-GCM** (52-byte per-chunk AAD) and stored on Google Drive as `<orig_sha256>.r00tenc`.

If your Cardputer is ever lost, stolen, or wiped, you can decrypt any downloaded `.r00tenc` blob completely offline using the zero-dependency CLI in [`/tools/decrypt-vault`](tools/decrypt-vault):

### Setup
```bash
cd tools/decrypt-vault
npm ci
npm run build
```

### Decrypt with Your One-Time Recovery QR Payload (`R00TBK1:...`)
```bash
node dist/cli.js \
  --input ./e3b0c442....r00tenc \
  --output ./recovered_zine.pdf \
  --key "R00TBK1:r00t-a9f3c210:ABCD-EFGH-JKLM-...:9F2A"
```

### Decrypt with Grouped Base32 Key + Node ID
```bash
node dist/cli.js \
  --input ./e3b0c442....r00tenc \
  --output ./recovered_zine.pdf \
  --node-id r00t-a9f3c210 \
  --key "ABCD-EFGH-JKLM-NPQR-..." \
  --checksum 9F2A
```

> **Tip:** You can also pass the key via `--key-file` or the `R00T_BACKUP_KEY` environment variable to keep it out of shell history, and run `--inspect --input <file.r00tenc>` to inspect the 48-byte `R00T` v2 header without decrypting. If the input filename is `<64-hex-sha256>.r00tenc`, the CLI automatically verifies the decrypted plaintext SHA-256.

---

## Repository Structure & Local Development

```text
r00tstash/
├── firmware/             # PlatformIO C++/Arduino universal Cardputer v1.1 & ADV firmware + host C++17 tests
├── webapp/               # Centralized Cloud Run full-stack hub (https://r00tstash.cloud.run)
├── tools/decrypt-vault/  # Offline zero-dependency Node.js/TypeScript CLI for decrypting .r00tenc backups
├── docs/                 # System architecture, protocol contracts, and security specs
└── .github/workflows/    # CI for firmware builds, host C++ tests, decrypt-vault CLI, and webapp
```

### Build & Test Commands

```bash
# 1. Build universal Cardputer firmware (.bin for M5Launcher)
cd firmware && pio run

# 2. Run C++17 host-side firmware security & crypto tests (Linux/macOS)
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

Issues, PRs, zine packs, and hardware field reports are welcome! Every PR is automatically verified by [GitHub Actions](.github/workflows/ci.yml) across firmware compilation, host C++17 security tests, cross-language AEAD decryption, and web app tests.

r00tstash is built for **creative offline file sharing, educational mobile CTFs, and community networking**. Always follow local RF regulations, respect venue policies, and never deploy deceptive SSIDs or malicious payloads.
