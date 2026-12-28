# r00tstash System Architecture

> **Status:** Architectural Specification v1.1  
> **Target Platform:** M5Stack Cardputer v1.1 & Cardputer ADV (ESP32-S3, M5Launcher universal `.bin`)  
> **Cloud Companion:** Single Centralized Full-Stack Web App (`/webapp` on Google Cloud Run / Antigravity Apps) + Cloud Firestore + Firebase Auth + 1 TB Google Drive (`https://r00tstash.cloud.run`)

r00tstash is an open-source, battery-powered M5Stack Cardputer PirateBox, Dead Drop, and mobile Capture-The-Flag (CTF) node engineered for buses, conferences, and off-grid gatherings. Guests join an open Wi-Fi AP, land in an offline briefing lobby, solve a 3-stage phone-native CTF to earn Member privileges, exchange immutable files and short-polled local chat messages, and walk away with a cryptographically signed offline **Proof of Pwn** claim code redeemable once back online.

---

## System Overview & Monorepo Boundaries

| Directory | Stack | Responsibility | Verification Gate |
| :--- | :--- | :--- | :--- |
| `/firmware` | PlatformIO, C++/Arduino, `M5Cardputer >= 1.1.1` | SoftAP, DNS, HTTP server, 3-stage CTF, Vault, Chat, TFT UI, 56-key HAL, AEAD sync client | `pio run` clean build |
| `/webapp` | Full-stack web app on Google Cloud Run (Antigravity Apps), Cloud Firestore, Firebase Auth, Google Drive API (`https://r00tstash.cloud.run`) | Public Geocacher live map, Proof-of-Pwn redemption portal, v2 Sync API, Ed25519 verification, beacon fuzzing, centralized 1 TB Google Drive encrypted blob backups | Local test + typecheck |
| `/docs` | Markdown + Mermaid | Architecture, protocol contracts, and operator manuals | Spec review |

---

## 1. SD Card Layout, Secret Boundary & First-Boot Auto-Provisioning

### 1.1 Canonical SD Card Directory Tree

All persistent node data stored on the FAT32 microSD card MUST live strictly beneath `/r00tstash/`:

```text
/r00tstash/
├── config.json              # Non-secret public configuration (safe if SD card is pulled)
├── README_VAULT.txt         # Default manifesto, rules, and offline usage guide
├── signatures.txt           # Append-only guestbook / Proof-of-Pwn ledger
├── vault/                   # User-facing immutable Dead Drop files (seeded + Member uploads)
│   └── .part/               # Internal staging dir for in-flight streaming uploads (hidden from listings)
├── chat/                    # Local chat storage
│   └── messages.jsonl       # Append-only chat message ring/log
├── logs/                    # Security, quota, and session state
│   ├── audit.jsonl          # Immutable, SHA-256 hash-chained audit trail
│   ├── quotas.json          # Per-MAC and per-account byte accounting
│   ├── sessions.json        # Server-side active session & account registry (salted PIN hashes only)
│   └── sync_state.json      # Last synced audit_seq, signature offset, and uploaded blob manifests
└── web/                     # Optional SD-card static UI overrides (falls back to LittleFS/PROGMEM assets)
```

### 1.2 Security Boundary: ESP32-S3 NVS vs. MicroSD Card

To prevent an adversary who physically removes the microSD card from cloning the node's cryptographic identity, forging Proof-of-Pwn claim codes, or extracting uplink Wi-Fi credentials, **all secret material lives exclusively in ESP32-S3 NVS** (`r00t_sec` namespace), while `/r00tstash/config.json` remains strictly non-secret:

| Artifact | Storage Location | Purpose | Recoverability |
| :--- | :--- | :--- | :--- |
| `ed25519_privkey` (32 B) | ESP32-S3 NVS | Signs offline Proof-of-Pwn claim codes & v2 Sync HTTP requests | Non-exportable after provisioning |
| `backup_master_key` (32 B) | ESP32-S3 NVS | Root key for HKDF per-file AES-256-GCM Vault backup encryption | **Shown ONCE** during First-Boot Setup Wizard (Base32 + QR) |
| `sysop_pin_hash` (Argon2/PBKDF2) | ESP32-S3 NVS | Authenticates Admin/SysOp HTTP routes & keyboard unlock | Resettable via physical SysOp console |
| `uplink_ssid` / `uplink_pass` | ESP32-S3 NVS | Temporary STA-mode Wi-Fi credentials for manual v2 Cloud Sync | Editable via Cardputer keyboard |
| `mac_hash_salt` (16 B) | ESP32-S3 NVS | Per-node salt for privacy-preserving MAC hashing in `audit.jsonl` | Regenerated on factory reset |
| `node_id`, `ed25519_pubkey`, `ctf_seed`, quotas, beacon mode | `/r00tstash/config.json` | Operator-editable public settings | Plaintext JSON on SD |

### 1.3 Offline Monotonic Clock Strategy

Because the M5Stack Cardputer lacks a battery-backed RTC, the firmware **never trusts client-browser clocks** for audit logs, chat ordering, or claim codes:

- On every boot, the firmware increments a persistent 16-bit `boot_id` counter in NVS (`r00t_sys:boot_id`).
- Every event carries a strictly ordered tuple: `(boot_id, uptime_ms, monotonic_seq)`.
- During manual v2 Cloud Sync (`Fn+S`), the node fetches NTP/Cloud Run UTC time and uploads an anchor mapping `(boot_id, current_uptime_ms) <-> server_utc_ms`, allowing Cloud Firestore to retroactively project approximate wall-clock timestamps while preserving exact causal ordering.

### 1.4 Non-Secret `config.json` Schema

```json
{
  "schema_version": 1,
  "node_id": "r00t-a9f3c210",
  "node_handle": "BUS_42_STASH",
  "ed25519_pubkey": "base64url-encoded-32-byte-public-key",
  "wifi": {
    "ssid": "R00T_ST4SH // [PWN_M3]",
    "channel": 6,
    "ap_ip": "192.168.4.1",
    "max_clients": 8,
    "tx_power_normal_dbm": 19.5,
    "tx_power_convention_dbm": 10.0,
    "tx_power_custom_dbm": null
  },
  "power": {
    "convention_mode_default": true,
    "tft_sleep_sec": 20,
    "cpu_idle_mhz": 80,
    "cpu_active_mhz": 240
  },
  "ctf": {
    "enabled": true,
    "ctf_seed": "9f82e4b1c07a",
    "difficulty": "standard"
  },
  "quotas": {
    "max_single_file_bytes": 5242880,
    "max_per_mac_bytes": 26214400,
    "sd_floor_percent": 15,
    "sd_floor_min_bytes": 268435456
  },
  "beacon": {
    "visibility_mode": "ghost",
    "ttl_minutes": 30,
    "status_label": "Roaming Node"
  },
  "sync": {
    "endpoint": "https://r00tstash.cloud.run",
    "chunk_size_bytes": 65536,
    "http_timeout_ms": 20000
  }
}
```

> **Privacy Default:** `beacon.visibility_mode` ALWAYS defaults to `"ghost"`. No location data is ever collected or transmitted unless the operator explicitly opts into `"public"` mode.

### 1.5 Default Provisioned Files

#### Default `/r00tstash/README_VAULT.txt`
```text
============================================================
  r00tstash // OFFLINE PIRATEBOX & DEAD DROP
============================================================
Welcome, traveler. You are connected to a self-contained,
off-grid ESP32-S3 stash node with NO internet access.

RULES OF THE STASH:
1. All Member uploads are IMMUTABLE (no deletes/overwrites).
2. Max file size: 5 MB | Max per-device quota: 25 MB.
3. Downloads are served strictly as attachments (nosniff).
4. Claim your signed Proof-of-Pwn code later at:
   https://r00tstash.cloud.run
============================================================
```

#### Default `/r00tstash/signatures.txt`
```text
# r00tstash Guestbook & Proof-of-Pwn Ledger
# Format: [boot_id:seq] <handle> | <claim_prefix> | <one-line message>
```

### 1.6 First-Boot Auto-Provisioning & One-Time Backup Key Recovery

On boot, the firmware runs an idempotent provisioning pipeline before starting the SoftAP. If the NVS `backup_master_key` does not yet exist, it enters the **One-Time Offline Recovery Wizard** so the owner can safely archive the encryption key off-device in case the Cardputer is lost, stolen, or wiped.

```mermaid
flowchart TD
    A["Power On / M5Launcher Boot"] --> B["M5.getBoard(): Detect Cardputer v1.1 vs ADV"]
    B --> C["Init FreeRTOS SPI Mutex + Pull ADV EXT CS (GPIO 5) HIGH"]
    C --> D{"Mount MicroSD (CS=12)?"}
    D -- "Fail" --> E["Show Fatal SD Error on TFT + Halt AP"]
    D -- "OK" --> F["Ensure /r00tstash/{vault,chat,logs,web,.part} Exist"]
    F --> G["Idempotent Seed: config.json, README_VAULT.txt, signatures.txt, audit.jsonl"]
    G --> H{"NVS Keys Present?"}
    H -- "No (First Boot)" --> I["TRNG Generate Ed25519 Keypair + 256-bit backup_master_key + mac_hash_salt"]
    I --> J["Write Secrets to NVS + Write Public Key to config.json"]
    J --> K["ONE-TIME RECOVERY WIZARD: Show backup_master_key (Base32 + QR) on TFT"]
    K --> L{"Owner Holds Enter 2s to Confirm Offline Backup?"}
    L -- "No" --> K
    L -- "Yes" --> M["Latch nvs:backup_key_shown = true (Never Shown Again)"]
    H -- "Yes" --> N["Increment nvs:boot_id + Load Config"]
    M --> N
    N --> O["Scan /r00tstash/vault (Exclude dotfiles & README_VAULT.txt)"]
    O --> P{"Seeded File Count == 0?"}
    P -- "Yes" --> Q["Set empty_vault_warning = true (Amber Banner on TFT + SysOp + Admin API)"]
    P -- "No" --> R["Set empty_vault_warning = false"]
    Q --> S["Start SoftAP, DNS, HTTP Server & TFT Dashboard"]
    R --> S
```

#### Empty-Vault Warning Specification
When `/r00tstash/vault/` contains **0 seeded files** (ignoring `README_VAULT.txt`, `.part/`, and hidden dotfiles starting with `.`), the node sets `runtime.empty_vault_warning = true`:
- **Cardputer TFT:** Displays a persistent amber (`#FFB000`) status ribbon `[WARN: VAULT EMPTY - SEED /vault]` on the boot summary and main dashboard until at least 1 file exists.
- **SysOp / Admin API:** `/api/admin/status` returns `"empty_vault_warning": true`.
- **Member Web UI:** Displays an inviting prompt (*"Vault is fresh—be the first to drop a file!"*) instead of an empty table.

---

## 2. End-to-End Bus / Convention Flow & 3-Stage Mobile CTF

### 2.1 End-to-End User Journey

```mermaid
sequenceDiagram
    autonumber
    participant Phone as "Phone (CNA & Browser)"
    participant AP as "Cardputer SoftAP (192.168.4.1)"
    participant Web as "Cardputer HTTP & CTF Engine"
    participant Cloud as "r00tstash.cloud.run (Cloud Run, Later Online)"

    Phone->>AP: Scan & Join Open SSID "R00T_ST4SH // [PWN_M3]"
    Phone->>AP: DNS Query (captive.apple.com / connectivitycheck.gstatic.com)
    AP-->>Phone: Wildcard DNS A Record -> 192.168.4.1
    Phone->>Web: OS Captive Probe (/hotspot-detect.html, /generate_204, /connecttest.txt)
    Web-->>Phone: 200 OK Briefing Lobby ONLY (<12 KB: No-Internet Disclaimer + QR + Local IP Instructions)
    Note over Phone: User leaves OS Captive WebView & opens Safari / Chrome
    Phone->>Web: GET http://192.168.4.1/ (Real Browser)
    Web-->>Phone: Guest CTF Portal + Built-in "Pocket Inspector" Drawer
    Phone->>Web: Complete Stage 1 (Recon/Decode) -> Stage 2 (Param/Cookie Tamper) -> Stage 3 (/sh Terminal)
    Web-->>Phone: Issue single-use, MAC-bound ctf_pass_token
    Phone->>Web: POST /api/auth/register (ctf_pass_token, handle, PIN)
    Web-->>Phone: Set-Cookie: r00t_sid=... (HttpOnly; SameSite=Strict) -> Member Role
    Phone->>Web: Access Vault (Upload/Download), Chat (3-5s Short Poll), Sign signatures.txt
    Phone->>Web: GET /api/claim
    Web-->>Phone: Ed25519-Signed Base32 Claim Code (R00T-...) + Offline QR Code
    Note over Phone,Cloud: Hours later when phone regains internet connectivity
    Phone->>Cloud: POST /api/v2/claims/verify (R00T-... Claim Code)
    Cloud-->>Phone: Verify Ed25519 Signature via Firestore Public Key -> Award Badge & Map Pin
```

### 2.2 Captive Portal Briefing Lobby (Strict Offline UX)

Per `AGENTS.md`, the OS captive portal CNA webview MUST NEVER serve the full application (OS webviews aggressively terminate sessions, block file downloads, and lack storage).

- **Intercepted Probe Endpoints:**
  - Apple iOS/macOS: `/hotspot-detect.html`, `/library/test/success.html`
  - Android/ChromeOS: `/generate_204`, `/gen_204`
  - Windows: `/connecttest.txt`, `/ncsi.txt`
  - Firefox: `/canonical.html`
  - Any HTTP request whose `Host` header is NOT `192.168.4.1` returns `302 Found -> http://192.168.4.1/lobby`.
- **Lobby Payload Constraints:** Self-contained single HTML response (`< 12 KB`), inline CSS + inline SVG QR code, zero external fonts/CDNs.
- **Required Lobby Elements:**
  1. High-contrast **NO INTERNET / OFFLINE NODE** warning banner.
  2. Inline SVG QR code and clickable text URL to `https://r00tstash.cloud.run` (for bookmarking/later claim redemption).
  3. Step-by-step instructions to dismiss the captive sheet ("Use Without Internet" on iOS / "Keep Wi-Fi Connection" on Android) and open **`http://192.168.4.1`** directly in Safari, Chrome, or Firefox, with a one-tap copy button.

### 2.3 3-Stage Phone-Native Mobile CTF (3–5 Min Solve)

Mobile browsers do not expose desktop DevTools (`F12`). Every CTF page ships a collapsible bottom drawer called the **Pocket Inspector** (pure vanilla JS, `< 6 KB`), giving players mobile-friendly access to:
- Last HTTP response status & headers
- Active challenge cookies & query parameters (editable with one-tap replay)
- Quick offline codec helpers (Base64 / ROT13 / Hex scratchpad—optional hint mode)

All answers are dynamically derived from `SHA256(config.ctf.ctf_seed || session_nonce || stage_id)` so solutions cannot be trivially copy-pasted across different r00tstash nodes or rotated sessions.

| Stage | Theme | Mechanics (Pure Phone Browser) | Validation & Unlock |
| :--- | :--- | :--- | :--- |
| **Stage 1** | *Recon & Signal Decode* | Player opens Pocket Inspector to read custom response header `X-R00t-Beacon` pointing to `/robots.txt`, which reveals a hidden path `/api/ctf/s1/signal` containing a ROT13 + Base64 encoded 6-character passkey seeded per session. | `POST /api/ctf/s1/verify` validates passkey server-side and marks `stage_mask |= 0x01`. |
| **Stage 2** | *Client-State Tampering* | Server returns a simulated `ctf_clearance=guest` cookie and a `/api/ctf/s2/gate?debug=0` endpoint that leaks a hint in the response body when `debug=1`. Player uses Pocket Inspector to toggle the query param and set `ctf_clearance=operator`, demonstrating client-trust flaws against an isolated CTF sandbox. | `POST /api/ctf/s2/verify` confirms `stage_mask & 0x01` + tampered challenge payload; marks `stage_mask |= 0x02` and returns a 4-byte hex key fragment. |
| **Stage 3** | *Pocket Terminal Escalation* | Unlocks a touch-friendly web terminal (`/sh`) supporting `ls`, `cat`, `env`, `xor`, and `unlock`. Player inspects virtual `/etc/stash.conf`, combines their Stage 1 + Stage 2 fragments with the node's session salt via `unlock <token>`. | `POST /api/ctf/s3/verify` confirms `stage_mask == 0x03`, marks `0x07`, and mints a single-use, MAC-bound `ctf_pass_token` (valid 15 min). |

### 2.4 Account Registration, The Vault & Short-Polled Local Chat

- **Account Registration (`POST /api/auth/register`):** Consumes `ctf_pass_token`, validates a unique `handle` (`^[A-Za-z0-9_-]{3,20}$`) and 4–16 character `pin` (stored as salted SHA-256/PBKDF2 hash in `/r00tstash/logs/sessions.json`), creates a server-side session record with `role: "Member"`, and sets `Set-Cookie: r00t_sid=<32B_hex>; HttpOnly; SameSite=Strict; Path=/`.
- **The Vault (`/vault` UI):** Lists seeded and uploaded files (filename, size, uploader handle, boot/seq tag), supports single-file streaming uploads (`<= 5 MB`), and triggers safe attachment downloads.
- **Local Chat (Strict Short Polling — NO SSE/WebSockets):**
  - ESP32-S3 SoftAP (`lwIP`) has a tight concurrent TCP socket pool (~10–16 active sockets). Holding persistent SSE or WebSocket connections open would exhaust sockets during bus/convention bursts.
  - Therefore, Local Chat strictly uses **lightweight HTTP short polling**:
    - Endpoint: `GET /api/chat/messages?after_seq=<last_seen_seq>&limit=25`
    - Poll cadence: **`3–5s` active interval** (randomized jitter `3500ms ± 500ms` to prevent thundering-herd spikes across connected phones).
    - Background backoff: Drops to **`10s`** when `document.visibilityState === "hidden"`.
    - Bandwidth/CPU optimization: Returns `304 Not Modified` (or empty `204 No Content`) when `last_seen_seq == current_chat_seq`, and closes connections cleanly with `Connection: close` under high load.
    - SysOp messages typed on the Cardputer keyboard are injected server-side with `role: "Admin"` and rendered with a green `[SYSOP]` badge.
- **Guestbook Signing (`POST /api/signatures`):** Allows each Member to append one message line to `/r00tstash/signatures.txt`.

### 2.5 Offline Signed "Proof of Pwn" Claim Code

Upon Member registration (or via `GET /api/claim`), the Cardputer signs a deterministic binary claim payload with its NVS **Ed25519 private key**:

```text
Binary Payload (24 bytes):
[ 0x01 (version, 1B) | node_id_hash (8B) | handle_hash (8B) | stage_mask (1B) | claim_seq (4B) | boot_id (2B) ]

Signature (64 bytes):
Ed25519_Sign(nvs:ed25519_privkey, Binary_Payload)

Encoded Claim Code (Crockford Base32, grouped for copy/paste):
R00T-<BASE32(Payload)>-<BASE32(Signature)>
```

- Rendered both as copyable text and as an offline inline SVG QR code pointing to `https://r00tstash.cloud.run/claim?c=R00T-...`.
- Because verification uses Ed25519 public keys stored in Cloud Firestore, **no shared secrets exist between nodes**, and any offline tool or the centralized `https://r00tstash.cloud.run` web app can cryptographically verify that a player genuinely solved the CTF on a specific physical Cardputer.

---

## 3. Server-Side ACL Matrix, Quotas, Safety Floor & Immutable Audit Log

### 3.1 Server-Side Role Enforcement & ACL Matrix

Roles (`Guest`, `Member`, `Admin`) are resolved **exclusively on the server** by looking up the `r00t_sid` cookie against the in-memory/SD session table. Any client-supplied `role`, `X-Role`, or JSON privilege field is ignored and logged as a tamper attempt.

| Endpoint / Action | `Guest` | `Member` | `Admin` (SysOp) | Notes |
| :--- | :---: | :---: | :---: | :--- |
| `GET /lobby` & Captive Probes | Allow | Allow | Allow | Briefing lobby only |
| `GET /`, `POST /api/ctf/*` | Allow | Allow | Allow | 3-stage CTF + Pocket Inspector |
| `POST /api/auth/register` | CTF Token Req | Deny | Allow | Requires valid MAC-bound `ctf_pass_token` |
| `POST /api/auth/login` / `logout` | Allow | Allow | Allow | Re-authenticates returning Member or Admin |
| `GET /api/vault/list` | **Deny (403)** | Allow | Allow | CTF-gated Vault |
| `GET /vault/<filename>` | **Deny (403)** | Allow | Allow | Forced `attachment` + `nosniff` headers |
| `POST /api/vault/upload` | **Deny (403)** | **Create Only** | Allow | **Immutable for Member:** `409 Conflict` on collision |
| `DELETE /api/vault/<filename>` | **Deny (403)** | **Deny (403)** | Allow | Members can **NEVER** delete or overwrite |
| `GET /api/chat/messages` | **Deny (403)** | Allow | Allow | Short-polled (`3–5s`) delta feed |
| `POST /api/chat/messages` | **Deny (403)** | Allow (Rate-Ltd) | Allow (`[SYSOP]`) | Max 280 chars; HTML-escaped on output |
| `POST /api/signatures` | **Deny (403)** | Allow (1/acct) | Allow | Appends to `/r00tstash/signatures.txt` |
| `GET /api/claim` | **Deny (403)** | Allow | Allow | Returns Ed25519 Proof-of-Pwn code + QR |
| `GET/POST /api/admin/*` | **Deny (403)** | **Deny (403)** | Allow | Status, rotate `ctf_seed`, lock Vault, ban MAC |

### 3.2 Path Traversal Protection & Safe Vault Downloads

Every user-supplied filename passes through a strict canonicalization pipeline before touching the FAT32 VFS:
1. **Single-Pass Decode:** URL-decode once; reject any double-encoded `%` sequences.
2. **Rejection Rules:** Immediately reject with `400 Bad Request` if input contains `..`, `/`, `\`, `\0` (null byte), control characters (`< 0x20`), leading dot (`.`), or Windows/FAT32 reserved names (`CON`, `PRN`, `AUX`, `NUL`, `COM1-9`, `LPT1-9`).
3. **Allowlist Validation:** Enforce strict regex `^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$` (max 64 bytes).
4. **Canonical Prefix Check:** Construct `/r00tstash/vault/<sanitized>` and assert exact prefix match with `/r00tstash/vault/`.
5. **Atomic Immutability Guard:** Under a FreeRTOS VFS mutex, check `SD.exists(final_path)`. If true, **immediately reject with `409 Conflict`** for `Member` uploads—never open existing files with write/truncate flags. Stream incoming multipart bytes into `/r00tstash/vault/.part/<rand>.tmp` and `SD.rename()` atomically upon completion and SHA-256 verification.
6. **Mandatory Download Headers:** Every `GET /vault/<filename>` response MUST include:
   ```http
   Content-Type: application/octet-stream
   Content-Disposition: attachment; filename="<sanitized_filename>"
   X-Content-Type-Options: nosniff
   Content-Security-Policy: default-src 'none'; sandbox
   Cache-Control: no-store
   ```

### 3.3 Per-MAC Upload Quota Tracking

- **Limits:**
  - Maximum single file upload: **`5 MiB` (`5,242,880` bytes)**
  - Maximum cumulative upload per MAC: **`25 MiB` (`26,214,400` bytes)**
- **MAC Resolution on ESP32-S3:** For each HTTP upload request, the server extracts the peer IPv4 address from the socket, resolves its Link-Layer MAC via `lwIP` ARP table (`etharp_find_addr`) cross-checked against `esp_wifi_ap_get_sta_list()`, and keys quota accounting by `mac_hash = SHA256(nvs:mac_hash_salt || mac_bytes)[0..15]`.
- **MAC Randomization & Spoofing Mitigation:** Modern iOS/Android devices generate a stable randomized MAC per SSID (so legitimate phones keep one MAC across a convention). To prevent abusive clients from cycling MACs to bypass the 25 MiB cap:
  1. Every MAC change requires solving the 3-stage CTF again (creating friction via per-session nonces).
  2. Account handles carry a parallel `25 MiB` per-account cap.
  3. A global upload rate limiter caps node-wide ingestion (`max 1 upload / 10s / MAC`) and relies on the SD safety floor as the ultimate backstop.
- **Persistence:** Quotas are updated atomically in `/r00tstash/logs/quotas.json` after each committed upload.

### 3.4 Global SD Free-Space Safety Floor

To prevent Vault uploads from starving `audit.jsonl`, `messages.jsonl`, or `config.json` of disk space (or corrupting FAT32):

$$\text{SafetyFloor} = \max\left(\lfloor 0.15 \times \text{TotalSDBytes} \rfloor,\; 256\text{ MiB}\right)$$

1. **Pre-Flight Check:** Before accepting an upload, verify `FreeSDBytes - ContentLength >= SafetyFloor`. If violated, return `507 Insufficient Storage` immediately.
2. **Mid-Stream Guard:** During multipart chunked writes (defending against spoofed/chunked `Content-Length`), check remaining free bytes every `64 KiB` written. If the floor would be breached or the file exceeds `5 MiB`, abort the stream immediately, unlink the `.part` file, and return `507 Insufficient Storage` or `413 Payload Too Large`.
3. **Graceful Degradation:** When `FreeSDBytes <= SafetyFloor`, the node transitions into `VAULT_READ_ONLY` state (surfaced on TFT & Web UI). Existing Vault downloads, Local Chat, CTF, and Proof-of-Pwn claims continue operating normally.

### 3.5 Immutable Hash-Chained Audit Logging (`/r00tstash/logs/audit.jsonl`)

Every security-relevant action (CTF stage completion, registration, auth failure, upload, download, quota rejection, path-traversal attempt, Admin action, sync run) appends a single compact JSON line to `/r00tstash/logs/audit.jsonl`:

```json
{"seq":412,"boot_id":7,"uptime_ms":1849201,"evt":"VAULT_UPLOAD","role":"Member","actor":"n0mad","mac_hash":"7b3a9f10c2e4810a","path":"bus_zine.pdf","bytes":482910,"sha256":"e3b0c442...","status":201,"prev_hash":"9c41f2a8..."}
```

- **Tamper Evidence:** `prev_hash` is the hex `SHA-256` digest of the exact raw bytes of line `seq - 1` (genesis line uses 64 zeros). During v2 Sync, the Cloud Run `/webapp` API validates chain continuity across uploaded audit deltas.
- **Append-Only:** Opened strictly with `FILE_APPEND` under the VFS mutex; no HTTP route (including Admin) can truncate or edit historical entries.

---

## 4. Cardputer Hardware HAL (v1.1 & ADV), TFT UI, Convention Mode & Keyboard Controls

### 4.1 Universal Binary Hardware Abstraction (Cardputer v1.1 vs. ADV)

r00tstash ships as a **single universal M5Launcher `.bin`** built with `M5Cardputer >= 1.1.1`, `M5Unified >= 0.2.8`, and `M5GFX >= 0.3.0`. At startup, `M5.getBoard()` dynamically selects the keyboard driver while a shared HAL guards the SPI bus.

| Subsystem | Cardputer v1.1 (Stamp-S3) | Cardputer ADV (Stamp-S3A) | Firmware HAL Strategy |
| :--- | :--- | :--- | :--- |
| **Keyboard** | Direct `74HC138` GPIO matrix (3-key rollover) | `TCA8418` I²C Keypad IC (`0x34`, `SDA=8`, `SCL=9`, `INT=11`, N-key rollover) | Delegated to `M5Cardputer.Keyboard` runtime detection; zero hardcoded v1.1 matrix GPIOs |
| **MicroSD SPI** | `SCK=40, MOSI=14, MISO=39, CS=12` | `SCK=40, MOSI=14, MISO=39, CS=12` (Shared w/ Rear 14-pin EXT Header) | Guarded by FreeRTOS `SemaphoreHandle_t g_spi_mutex`; on ADV, pull EXT `GPIO 5` (`OUTPUT, HIGH`) before `SD.begin(12)` |
| **Display (TFT)** | ST7789 240×135 (`MOSI=35, SCK=36, CS=37, DC=34, RST=33`) | Identical dedicated LCD SPI bus | Independent of SD SPI bus; no contention during file transfers |
| **Battery** | 120 mAh + 1400 mAh base (1520 mAh total) | 1750 mAh integrated | Unified voltage/percentage monitor via `M5.Power.getBatteryLevel()` |

#### M5Launcher Packaging Constraints
- Compiled via PlatformIO (`board = m5stack-stamps3`) with a standard `default_8MB.csv` app partition compatible with M5Launcher's OTA app-slot flashing.
- Static web assets are embedded in PROGMEM/gzipped headers (no separate LittleFS flash image required when distributed as a single `.bin` for M5Launcher).

### 4.2 Battery Architecture: 6+ Hour "Convention Mode"

To reliably achieve **6+ hours** on battery during conventions or long transit rides, **Convention Mode** is enabled by default and enforces three coordinated power controls:

1. **TFT Backlight Auto-Sleep (20s):** Tracks `last_key_ms`. After `20,000 ms` of keyboard inactivity, ramps backlight PWM to `0` (`M5.Display.setBrightness(0)`) and suspends non-essential TFT redraws. **First keypress on a sleeping screen wakes the display cleanly without executing the key's action** (preventing accidental Sync or Lock triggers in a pocket).
2. **ESP32-S3 Dynamic Frequency Scaling (DFS):** Uses `esp_pm_configure()` with `max_freq_mhz = 240` (during active HTTP/AEAD/TLS bursts) and `min_freq_mhz = 80` (idle AP listening), reducing base MCU draw by ~35%.
3. **Wi-Fi TX Power Tuning:** Uses ESP-IDF's `esp_wifi_set_max_tx_power(int8_t(round(dbm * 4)))` (supporting fine-grained `0.25 dBm` steps clamped to `2.0–19.5 dBm`) to default Convention Mode to **`10.0 dBm`** (`40` quarter-dBm units — strong coverage across a bus or conference room while cutting RF peak current vs. `19.5 dBm` Normal Mode) and sets AP beacon interval to `200 ms`. Operators can set any custom TX power (`2.0–19.5 dBm`) via `config.json` (`wifi.tx_power_custom_dbm`), `/api/admin/config`, or live on the Cardputer keyboard (`Fn + Up/Down`).

#### Estimated Power Budget (Convention Mode vs. Normal Mode)

| Component | Normal Mode (Active) | Convention Mode (Default `10.0 dBm`) |
| :--- | :---: | :---: |
| ESP32-S3 MCU + SoftAP Radio | ~165 mA (`240 MHz`, `19.5 dBm`) | ~100–120 mA (`80/240 MHz` DFS, `10.0 dBm`) |
| ST7789 TFT + Backlight | ~55 mA (always on) | ~2 mA avg (auto-sleep after 20s) |
| MicroSD Idle + Burst R/W | ~20 mA avg | ~15 mA avg |
| **Total Average Draw** | **~240 mA** | **~120–140 mA** |
| **Est. Runtime (v1.1: 1520 mAh / ADV: 1750 mAh)** | ~5.0–5.8 hrs (derated 80%) | **~8.0–10.0 hrs (exceeds 6+ hr target)** |

### 4.3 TFT UI Design (240×135 Green-on-Black Terminal Theme)

- **Palette:** Background `#000000`, Primary Phosphor `#00FF41`, Muted Grid `#005F1A`, Warning Amber `#FFB000`, Alert Red `#FF3131`.
- **Views (cycled via `Tab`):**

```text
+------------------------------------------+  +------------------------------------------+
| r00tstash v1.0 [ADV]  [CONV:ON]  BAT 84% |  | JOIN WI-FI & PWN THE STASH               |
|------------------------------------------|  | +----------+  SSID:                      |
| SSID: R00T_ST4SH // [PWN_M3]  10.0dBm    |  | | [QR CODE |  R00T_ST4SH // [PWN_M3]    |
| IP:   192.168.4.1       BEACON: GHOST    |  | |  88x88   |  IP: http://192.168.4.1     |
|------------------------------------------|  | |  PX]     |  (Open in real browser)     |
| STAs: 5/8 | CTF: 12 | MBR: 9 | FILES: 14 |  | +----------+  WEB: r00tstash.cloud.run   |
| SD FREE: 28.4 GB (91%) [FLOOR: OK]       |  |                                          |
| [WARN: VAULT EMPTY - SEED /vault] *amber*|  | [Tab] Stats  [Fn+C] Conv  [Fn+S] Sync    |
+------------------------------------------+  +------------------------------------------+
        View 1: Live Session Stats                      View 2: Wi-Fi Join QR

+------------------------------------------+  +------------------------------------------+
| SYSOP CHAT & AUDIT   [LIVE]     BAT 84%  |  | !! FIRST-BOOT BACKUP KEY (SHOWN ONCE) !! |
|------------------------------------------|  | +--------+  ABCD-EFGH-JKLM-NPQR          |
| [n0mad] anyone got the bus zine?         |  | | [KEY   |  STUV-WXYZ-2345-6789          |
| [SYSOP] dropped in /vault now            |  | |  QR]   |  CHK: 9F2A                    |
| [AUDIT] +upload 482KB by n0mad (OK)      |  | +--------+  Save offline! Never shown    |
|------------------------------------------|  |             again after confirmation.    |
| > [SYSOP]: type here + Enter_            |  | [HOLD ENTER 2s TO CONFIRM SAVED]         |
+------------------------------------------+  +------------------------------------------+
       View 3: SysOp Chat & Audit Log            First-Boot One-Time Recovery Wizard
```

### 4.4 56-Key Keyboard Control Map

| Key / Chord | Scope | Action |
| :--- | :--- | :--- |
| **Any Key** (when TFT asleep) | Global | Wakes TFT backlight (resets 20s timer) without firing underlying command |
| `Tab` / `Fn + Left/Right` | Global | Cycle TFT views: `Stats` → `Wi-Fi QR` → `SysOp Chat & Audit` |
| `Fn + C` | Global | Toggle **Convention Mode** (`ON`: 10.0 dBm + 20s sleep + DFS / `OFF`: 19.5 dBm; clears custom override) |
| `Fn + Up/Down` | Global | Step custom Wi-Fi TX power (`2.0–19.5 dBm` in `1.0 dBm` steps; persists `tx_power_custom_dbm` to `config.json`) |
| `Fn + S` | Global | Trigger **v2 Cloud Sync** (prompts confirmation, transitions AP → STA uplink) |
| `Fn + G` | Global | Toggle **Geocacher Beacon Mode** (`GHOST` ↔ `PUBLIC`, persisted to `config.json`) |
| `Fn + Q` | Global | Jump directly to Wi-Fi Join QR screen |
| `Fn + L` | Global | Manually toggle `VAULT_READ_ONLY` lock (freeze uploads immediately) |
| `Fn + B` | Global | Force TFT backlight sleep / wake immediately |
| **Text + `Enter`** | View 3 (Chat) | Broadcast signed `[SYSOP]` message to `/r00tstash/chat/messages.jsonl` |
| `Fn + Backspace` | View 3 (Chat) | Clear current SysOp compose buffer |

---

## 5. Centralized Cloud Companion (`/webapp`), v2 Sync API & Opt-In Geocacher Beacon

r00tstash pairs the offline Cardputer hardware with a **single centralized, owner-hosted full-stack web application** in `/webapp`, deployed on **Google Cloud Run (Antigravity Apps)** at `https://r00tstash.cloud.run`. It combines **Cloud Firestore** for metadata/telemetry/beacons, **Firebase Authentication** for player/operator web sessions, and a **single centralized 1 TB Google Drive backend** (via OAuth 2.0 refresh token) for zero-knowledge encrypted Vault backups.

### 5.1 Hybrid Sync Architecture, AP → STA Transition & Cold-Start Timeout

To stay within ESP32-S3 RAM limits and avoid SoftAP channel-hopping instability during TLS 1.3 transfers, cloud sync runs on demand when the operator presses `Fn+S` (joining their phone hotspot or home Wi-Fi using uplink credentials stored strictly in ESP32-S3 NVS).

- **Cloud Run Cold-Start HTTP Timeout (`15–20s`):** Because Google Cloud Run instances scale to zero when idle, the Cardputer's `Fn+S` HTTP sync client MUST configure a **`15,000–20,000 ms` (`20,000 ms` default, `sync.http_timeout_ms`)** socket/response timeout (with one automatic retry on initial warm-up timeout) so the first request cleanly absorbs container cold starts before streaming telemetry, beacons, and encrypted blob chunks.

```mermaid
stateDiagram-v2
    [*] --> AP_RUNNING: Boot Complete
    AP_RUNNING --> SYNC_CONFIRM: Operator presses Fn+S
    SYNC_CONFIRM --> AP_RUNNING: Cancel (Esc)
    SYNC_CONFIRM --> STA_CONNECTING: Confirm (Enter) — Pause SoftAP
    STA_CONNECTING --> AP_RUNNING: Uplink Timeout (15s)
    STA_CONNECTING --> NTP_AND_TELEMETRY: Wi-Fi + TLS 1.3 (HTTP Timeout 15-20s for Cloud Run Cold Start)
    NTP_AND_TELEMETRY --> BEACON_PING: POST /api/v2/sync/telemetry (JSON -> Cloud Firestore)
    BEACON_PING --> BLOB_SYNC: If visibility == public -> POST /api/v2/beacons/ping
    BLOB_SYNC --> AP_RUNNING: Stream AES-256-GCM /vault Chunks -> 1 TB Google Drive -> Resume SoftAP
```

### 5.2 Request Authentication (Stateless Ed25519 Signing & Firebase Auth)

- **Device-to-Cloud (`/api/v2/sync/*`, `/api/v2/beacons/ping`, `/api/v2/nodes/register`):** Every Cardputer-to-Cloud-Run request is authenticated via stateless **Ed25519** signing without sending any shared bearer secret:

```http
X-Node-Id: r00t-a9f3c210
X-Timestamp: 1798482600
X-Nonce: 8f2c1b9e4a7d6031
X-Signature: <base64url(Ed25519_Sign(METHOD + "\n" + PATH + "\n" + TIMESTAMP + "\n" + NONCE + "\n" + SHA256(BODY)))>
```

  - The `/webapp` Cloud Run server loads `ed25519_pubkey` for `X-Node-Id` from Cloud Firestore (`nodes/{node_id}`), verifies `|now - X-Timestamp| <= 300s`, checks nonce uniqueness (5-min replay cache), and verifies the Ed25519 signature.
- **Browser-to-Cloud (Web Hub):** Player profiles, redeemed Proof-of-Pwn badge collections, and node operator dashboards on `https://r00tstash.cloud.run` authenticate via **Firebase Authentication** (ID tokens verified server-side via Firebase Admin SDK). Public read-only endpoints (`GET /api/v2/beacons/active`) and offline claim verification (`POST /api/v2/claims/verify`) remain accessible without sign-in, with optional Firebase Auth binding to attach badges to a player's profile.

### 5.3 Client-Side AEAD Backup Encryption (`/vault` Blobs)

All `/vault` files backed up to the owner's 1 TB Google Drive are **encrypted on the Cardputer before leaving the device**, ensuring zero-knowledge confidentiality against both the Cloud Run web app and Google Drive:

1. **Key Derivation (Per-Blob):** Generate random 16-byte `salt` and 12-byte `iv_prefix` via `esp_fill_random()`. Derive a unique 256-bit Data Encryption Key:
   $$\text{DEK} = \text{HKDF-SHA256}(\text{IKM}=\text{nvs:backup\_master\_key},\; \text{salt}=\text{salt},\; \text{info}=\text{"r00tstash-v2-blob"} \parallel \text{node\_id})$$
2. **Chunked AEAD Framing (`64 KiB` plaintext chunks):**
   - Header (`48 B`, AAD): `magic("R00T") | ver(0x02) | salt(16B) | iv_prefix(8B) | chunk_size(4B) | orig_size(8B) | flags(7B)`
   - Each chunk `i`: `AES-256-GCM(key=DEK, nonce=iv_prefix || uint32_be(i), aad=header || uint32_be(i), plaintext=chunk_i)` → outputs `ciphertext_i || tag_16B`.
3. **Offline Recovery:** If the Cardputer is lost or destroyed, the owner downloads `.r00tenc` objects from the Google Drive backup folder and decrypts them offline using the CLI tool + the **one-time recovery key** saved during the First-Boot Setup Wizard.

### 5.4 v2 Sync & Beacon REST API Endpoints (`https://r00tstash.cloud.run`)

#### 1. `POST /api/v2/nodes/register` (One-Time Provisioning)
Registers a new node's Ed25519 public key in Cloud Firestore (self-signed proof-of-possession + optional operator enrollment token).
```json
// Request
{
  "node_id": "r00t-a9f3c210",
  "node_handle": "BUS_42_STASH",
  "ed25519_pubkey": "base64url-32B",
  "hw_model": "cardputer_adv",
  "fw_version": "1.0.0"
}
// Response 201 Created
{ "registered": true, "node_id": "r00t-a9f3c210", "server_utc_ms": 1798482600123 }
```

#### 2. `POST /api/v2/sync/telemetry` (TLS JSON → Cloud Firestore)
Uploads non-secret telemetry, clock anchor, new `audit.jsonl` hash-chained delta, new `signatures.txt` entries, and issued Proof-of-Pwn claim metadata.
```json
// Request
{
  "boot_id": 7,
  "uptime_ms": 2150400,
  "stats": { "unique_macs": 24, "ctf_solves": 12, "vault_files": 14, "vault_bytes": 18420912, "sd_free_bytes": 30494267801 },
  "audit_delta": [ { "seq": 412, "boot_id": 7, "uptime_ms": 1849201, "evt": "FILE_UPLOAD", "role": "Member", "actor": "n0mad", "mac_hash": "7b3a9f10c2e4810a", "path": "bus_zine.pdf", "bytes": 482910, "status": 201, "prev_hash": "9c41f2a8..." } ],
  "signatures_delta": [ { "seq": 19, "handle": "n0mad", "claim_prefix": "R00T-7X9K", "message": "spotted on bus 42!" } ]
}
// Response 200 OK
{ "sync_run_id": "run_01J...", "ack_audit_seq": 412, "chain_valid": true, "server_utc_ms": 1798482602450 }
```

#### 3. Encrypted Blob Sync (`init` → `chunk` → `complete`)
Streams client-side encrypted `/vault` files in `64 KiB` chunks (safe for ESP32-S3 RAM) directly to the centralized 1 TB Google Drive backend via Google Drive v3 Resumable Uploads:
- `POST /api/v2/sync/blobs/init` → `{ "filename_hash", "orig_sha256", "ciphertext_bytes", "chunk_size": 65536, "header_b64" }` → Returns `{ "upload_id", "already_exists": false }` (deduplicates unchanged blobs via `orig_sha256` in Firestore).
- `PUT /api/v2/sync/blobs/:uploadId/chunk?index=<i>` (`application/octet-stream`, raw AEAD chunk + 16 B GCM tag) → Returns `{ "received_index": i, "next_index": i+1 }`.
- `POST /api/v2/sync/blobs/:uploadId/complete` → Finalizes the Google Drive resumable upload, records metadata in Firestore `vault_blobs`, returns `{ "stored": true, "drive_file_id": "..." }`.

#### 4. `POST /api/v2/claims/verify` (Public / Firebase-Auth-Enriched Endpoint on `r00tstash.cloud.run`)
Verifies an offline-generated Ed25519 Proof-of-Pwn claim code once a player regains internet access, optionally linking the badge to their signed-in Firebase Auth UID.
```json
// Request
{ "claim_code": "R00T-...", "claimer_handle": "n0mad" }
// Response 200 OK
{ "valid": true, "node_id": "r00t-a9f3c210", "node_handle": "BUS_42_STASH", "stage_mask": 7, "first_redemption": true }
```

#### 5. Opt-In Geocacher Live Map Beacon (`POST /api/v2/beacons/ping` & `GET /api/v2/beacons/active`)
Allows operators who explicitly opt out of **Ghost Mode** (`visibility_mode: "public"`) to broadcast a privacy-fuzzed presence pin on the `https://r00tstash.cloud.run` live map:

- **`POST /api/v2/beacons/ping`** (Ed25519-signed by node):
  ```json
  // Request (only sent when config.beacon.visibility_mode === "public")
  {
    "visibility_mode": "public",
    "lat": 37.774929,
    "lon": -122.419416,
    "ttl_minutes": 30,
    "status_label": "DEF CON Lobby",
    "online_clients": 5,
    "ctf_solves": 12
  }
  ```
  - **Ghost Mode Enforcement:** If `visibility_mode !== "public"`, the Cardputer never transmits coordinates; if a `"ghost"` ping is sent to clear an active beacon, the server immediately deletes `beacons/{node_id}` in Firestore and returns `200 OK { "active": false }`.
  - **Server-Side Coordinate Fuzzing (300 m–500 m Privacy Radius):** Before writing to Firestore, the Cloud Run handler:
    1. Snaps `(lat, lon)` to an **H3 Resolution-8 hexagon** (~461 m edge length) **and/or** applies a cryptographic random radial offset between **`300 m` and `500 m`** (`fuzz_radius_m` stored between `300` and `500`).
    2. **Immediately discards the raw `(lat, lon)`** — exact coordinates are NEVER written to Firestore or Cloud Logging.
    3. Clamps `ttl_minutes` to `[10, 120]` (default `30`) and sets `expires_at = Timestamp.fromMillis(now + ttl_minutes * 60_000)`.

- **`GET /api/v2/beacons/active`** (Public, `Cache-Control: public, max-age=30`, consumed by the `/webapp` live map UI):
  ```json
  {
    "beacons": [
      {
        "node_id": "r00t-a9f3c210",
        "node_handle": "BUS_42_STASH",
        "fuzzed_lat": 37.77781,
        "fuzzed_lon": -122.41620,
        "fuzz_radius_m": 420,
        "h3_cell": "8828308281fffff",
        "status_label": "DEF CON Lobby",
        "online_clients": 5,
        "ctf_solves": 12,
        "expires_at": "2026-12-28T23:01:00Z"
      }
    ]
  }
  ```
  Returns only documents where `visibility_mode == "public"` AND `expires_at > now`. Firestore native TTL policy on `beacons.expires_at` automatically purges expired documents.

### 5.5 Cloud Firestore Data Model

All structured cloud state lives in a single Cloud Firestore database (native mode) managed by `/webapp`:

| Collection / Document Path | Key Fields | Indexes & TTL |
| :--- | :--- | :--- |
| `nodes/{node_id}` | `node_handle`, `ed25519_pubkey`, `hw_model`, `fw_version`, `owner_uid` (optional Firebase Auth UID), `created_at`, `last_sync_at`, `latest_stats` | Unique lookup by `node_id` |
| `nodes/{node_id}/sync_runs/{sync_run_id}` | `boot_id`, `uptime_ms`, `server_utc_ms`, `ack_audit_seq`, `chain_valid`, `created_at` | Ordered by `created_at DESC` |
| `nodes/{node_id}/audit_events/{seq}` | `seq`, `boot_id`, `uptime_ms`, `evt`, `role`, `actor`, `mac_hash`, `path`, `bytes`, `status`, `prev_hash` | Document ID = zero-padded `seq` (idempotent upsert) |
| `nodes/{node_id}/signatures/{seq}` | `seq`, `handle`, `claim_prefix`, `message`, `synced_at` | Ordered by `seq DESC` |
| `nodes/{node_id}/vault_blobs/{orig_sha256}` | `blob_id`, `orig_sha256`, `ciphertext_bytes`, `drive_file_id`, `aead_header_b64`, `uploaded_at` | Deduplicated by `orig_sha256` |
| `claims/{claim_hash}` | `node_id`, `claim_seq`, `boot_id`, `stage_mask`, `claimer_handle`, `firebase_uid` (optional), `redeemed_at` | Composite index `(node_id, boot_id, claim_seq)` |
| `beacons/{node_id}` | `visibility_mode` (`"public"` \| `"ghost"`), `fuzzed_lat`, `fuzzed_lon`, `fuzz_radius_m` (`300..500`), `h3_cell`, `status_label`, `online_clients`, `ctf_solves`, `updated_at`, `expires_at` | Composite index `(visibility_mode, expires_at)` + **Firestore TTL on `expires_at`** |
| `replay_nonces/{node_id}_{nonce}` | `expires_at` (5-min window) | **Firestore TTL on `expires_at`** |

### 5.6 Centralized 1 TB Google Drive Storage Backend

Encrypted `/vault` backups are written directly to the owner's single **1 TB Google Drive** via the Google Drive v3 Resumable Upload API:

- **Authentication:** OAuth 2.0 refresh token flow using secrets injected into Google Cloud Run via Google Secret Manager (`GDRIVE_CLIENT_ID`, `GDRIVE_CLIENT_SECRET`, `GDRIVE_REFRESH_TOKEN`, `GDRIVE_ROOT_FOLDER_ID`). Short-lived OAuth access tokens are cached in Cloud Run instance memory and refreshed automatically before expiry.
- **Directory & Object Naming:** Each registered node gets a subfolder under `GDRIVE_ROOT_FOLDER_ID` named `<node_id>`, storing opaque client-side encrypted blobs named `<orig_sha256>.r00tenc` (`application/octet-stream`).
- **Chunked Resumable Streaming:** `POST /api/v2/sync/blobs/init` opens a Google Drive resumable upload session URI (stored transiently in Firestore/memory under `upload_id`), `PUT /chunk` forwards each `64 KiB`-aligned AEAD chunk with `Content-Range` (buffering to Google Drive's `256 KiB` multiple requirement in Cloud Run RAM when needed), and `POST /complete` commits the final range and records the resulting `drive_file_id` in `nodes/{node_id}/vault_blobs/{orig_sha256}`.

---

## 6. Architectural Invariants Checklist

- [x] **Single Universal `.bin`:** Supports M5Stack Cardputer v1.1 (`74HC138`) & ADV (`TCA8418` I²C + shared SPI mutex & `GPIO 5` guard) for M5Launcher.
- [x] **SD Layout & Safety:** Strictly rooted at `/r00tstash/`, non-secret `config.json`, secrets in NVS, one-time recovery display for `backup_master_key`, empty-vault amber warning.
- [x] **Offline UX:** Captive portal strictly a `< 12 KB` briefing lobby pointing to `https://r00tstash.cloud.run`; 3-stage phone-native CTF with Pocket Inspector; Local Chat strictly short-polled (`3–5s`, `10s` background backoff) to protect SoftAP TCP sockets.
- [x] **Zero-Trust Server Enforcement:** Server-side RBAC, immutable Member uploads, strict path canonicalization, forced `attachment` + `nosniff` + `Content-Security-Policy: default-src 'none'` Vault headers, `5 MB / 25 MB` MAC quotas, `max(15%, 256 MiB)` SD floor, hash-chained `audit.jsonl`.
- [x] **Centralized Privacy-First Cloud Companion (`/webapp`):** Single owner-hosted full-stack app on Google Cloud Run (`https://r00tstash.cloud.run`) with Cloud Firestore, Firebase Auth, 15–20s Cardputer sync timeout for cold starts, Ed25519-signed sync & claims, client-side AES-256-GCM encrypted backups to 1 TB Google Drive, and opt-in Geocacher beacons defaulting to Ghost Mode with 300–500 m server-side coordinate fuzzing & TTL expiry.
