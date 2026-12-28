#include "sync_client.h"

#include <ArduinoJson.h>
#include <HTTPClient.h>
#include <M5Cardputer.h>
#include <WiFi.h>
#include <WiFiClientSecure.h>
#include <esp_random.h>
#include <mbedtls/gcm.h>
#include <time.h>
#include <memory>
#include <vector>

#include "board_hal.h"
#include "cloud_root_ca.h"
#include "ui_theme.h"

namespace r00t {

namespace {

constexpr uint32_t STA_CONNECT_TIMEOUT_MS = 15000;  // 15s uplink timeout per spec 5.1
constexpr uint32_t NTP_SYNC_TIMEOUT_MS    = 8000;
constexpr time_t   MIN_VALID_EPOCH_S      = 1700000000;  // Nov 2023+ sanity floor
constexpr size_t   MAX_TELEMETRY_BATCH    = 24;
constexpr size_t   MAX_SYNCED_BLOBS       = 512;
constexpr size_t   AEAD_HEADER_BYTES      = 48;
constexpr size_t   AEAD_TAG_BYTES         = 16;

struct SyncedBlobRecord {
    String   sha256;
    String   filename_hash;
    uint64_t bytes = 0;
    String   drive_file_id;
};

struct SyncState {
    bool                          registered       = false;
    uint32_t                      last_audit_seq   = 0;
    uint32_t                      last_sig_offset  = 0;
    uint32_t                      last_sig_seq     = 0;
    uint32_t                      last_claim_seq   = 0;
    int64_t                       last_sync_utc_ms = 0;
    int64_t                       boot_epoch_ms    = 0;
    std::vector<SyncedBlobRecord> blobs;
};

struct ClaimIndexEntry {
    uint32_t claim_seq       = 0;
    uint16_t boot_id         = 0;
    String   handle;
    uint8_t  stage_mask      = 0x07;
    uint32_t created_uptime  = 0;
};

struct HttpResponse {
    int    status = 0;
    String body;
};

// Big-endian serialization helpers for the 48-byte AEAD header & per-chunk nonce/AAD
void writeBe32(uint8_t* dst, uint32_t v) {
    dst[0] = static_cast<uint8_t>((v >> 24) & 0xFF);
    dst[1] = static_cast<uint8_t>((v >> 16) & 0xFF);
    dst[2] = static_cast<uint8_t>((v >> 8) & 0xFF);
    dst[3] = static_cast<uint8_t>(v & 0xFF);
}

void writeBe64(uint8_t* dst, uint64_t v) {
    dst[0] = static_cast<uint8_t>((v >> 56) & 0xFF);
    dst[1] = static_cast<uint8_t>((v >> 48) & 0xFF);
    dst[2] = static_cast<uint8_t>((v >> 40) & 0xFF);
    dst[3] = static_cast<uint8_t>((v >> 32) & 0xFF);
    dst[4] = static_cast<uint8_t>((v >> 24) & 0xFF);
    dst[5] = static_cast<uint8_t>((v >> 16) & 0xFF);
    dst[6] = static_cast<uint8_t>((v >> 8) & 0xFF);
    dst[7] = static_cast<uint8_t>(v & 0xFF);
}

String truncateText(const String& s, size_t max_chars) {
    if (s.length() <= max_chars) {
        return s;
    }
    if (max_chars <= 2) {
        return s.substring(0, max_chars);
    }
    return s.substring(0, max_chars - 2) + "..";
}

void scrubString(String& s) {
    for (size_t i = 0; i < s.length(); ++i) {
        s.setCharAt(i, '\0');
    }
    s = "";
}

bool isCancelOrEscPressed() {
    M5Cardputer.update();
    if (!M5Cardputer.Keyboard.isChange() || !M5Cardputer.Keyboard.isPressed()) {
        return false;
    }
    auto st = M5Cardputer.Keyboard.keysState();
    for (char c : st.word) {
        if (c == 0x1B || c == '`' || c == '~') {
            return true;
        }
    }
    return false;
}

class SyncProgressUi {
public:
    void render(const String& phase, const String& detail, uint8_t pct, bool error_tone = false) {
        if (pct > 100) {
            pct = 100;
        }
        auto& d = M5Cardputer.Display;
        d.startWrite();
        d.fillScreen(theme::BG_BLACK);
        d.setTextFont(1);
        d.setTextSize(1);

        // Header bar
        uint16_t hdr_bg = error_tone ? theme::ALERT_RED : theme::MUTED_GREEN;
        uint16_t hdr_fg = error_tone ? theme::BG_BLACK : theme::PHOSPHOR;
        d.fillRect(0, 0, theme::SCREEN_W, 14, hdr_bg);
        d.setTextColor(hdr_fg, hdr_bg);
        d.setCursor(4, 3);
        d.print("r00tstash // v2 CLOUD SYNC");

        char pct_buf[8];
        snprintf(pct_buf, sizeof(pct_buf), "%u%%", static_cast<unsigned>(pct));
        int pw = static_cast<int>(strlen(pct_buf)) * 6;
        d.setCursor(theme::SCREEN_W - pw - 4, 3);
        d.print(pct_buf);

        // Phase title
        d.setTextColor(error_tone ? theme::WARN_AMBER : theme::PHOSPHOR, theme::BG_BLACK);
        d.setCursor(4, 20);
        d.print(truncateText(phase, 38));

        // Active detail line
        d.setTextColor(theme::DIM_GREEN, theme::BG_BLACK);
        d.setCursor(4, 32);
        d.print(truncateText(detail, 38));

        // Progress bar (y=44..54)
        constexpr int kBarX = 4;
        constexpr int kBarY = 44;
        constexpr int kBarW = theme::SCREEN_W - 8;
        constexpr int kBarH = 10;
        d.drawRect(kBarX, kBarY, kBarW, kBarH, theme::PHOSPHOR);
        int fill_w = ((kBarW - 2) * static_cast<int>(pct)) / 100;
        if (fill_w > 0) {
            d.fillRect(kBarX + 1, kBarY + 1, fill_w, kBarH - 2,
                       error_tone ? theme::ALERT_RED : theme::PHOSPHOR);
        }

        d.drawFastHLine(0, 59, theme::SCREEN_W, theme::MUTED_GREEN);

        // Scrolling 4-line status log (y=63..112)
        int y = 63;
        for (const auto& line : log_lines_) {
            d.setTextColor(theme::DIM_GREEN, theme::BG_BLACK);
            d.setCursor(4, y);
            d.print(truncateText(line, 38));
            y += 12;
        }

        d.drawFastHLine(0, 116, theme::SCREEN_W, theme::MUTED_GREEN);
        d.setTextColor(theme::DIM_GREEN, theme::BG_BLACK);
        d.setCursor(4, 122);
        d.print("[Esc / `] Abort & Restore SoftAP");
        d.endWrite();
    }

    void pushLog(const String& line) {
        if (log_lines_.size() >= 4) {
            log_lines_.erase(log_lines_.begin());
        }
        log_lines_.push_back(line);
    }

private:
    std::vector<String> log_lines_;
};

void showMissingUplinkScreen(WebPortal& web) {
    auto& d = M5Cardputer.Display;
    d.startWrite();
    d.fillScreen(theme::BG_BLACK);
    d.setTextFont(1);
    d.setTextSize(1);

    d.fillRect(0, 0, theme::SCREEN_W, 15, theme::WARN_AMBER);
    d.setTextColor(theme::BG_BLACK, theme::WARN_AMBER);
    d.setCursor(6, 4);
    d.print("[!] UPLINK WI-FI NOT CONFIGURED");

    d.setTextColor(theme::PHOSPHOR, theme::BG_BLACK);
    d.setCursor(6, 24);
    d.print("Cloud Sync (Fn+S) is blocked until");
    d.setCursor(6, 36);
    d.print("an uplink Wi-Fi SSID is saved.");

    d.setTextColor(theme::DIM_GREEN, theme::BG_BLACK);
    d.setCursor(6, 54);
    d.print("1. Open http://192.168.4.1/admin");
    d.setCursor(6, 66);
    d.print("2. Log in with your SysOp PIN");
    d.setCursor(6, 78);
    d.print("3. Save Uplink SSID + Pass (NVS)");

    d.setTextColor(theme::WARN_AMBER, theme::BG_BLACK);
    d.setCursor(6, 98);
    d.print("SoftAP remains active (no drop).");

    d.drawFastHLine(0, 114, theme::SCREEN_W, theme::MUTED_GREEN);
    d.setTextColor(theme::DIM_GREEN, theme::BG_BLACK);
    d.setCursor(6, 121);
    d.print("Press any key to return...");
    d.endWrite();

    delay(180);  // Debounce Fn+S release
    uint32_t start_ms = millis();
    while (millis() - start_ms < 4000) {
        web.tick();
        M5Cardputer.update();
        if (M5Cardputer.Keyboard.isChange() && M5Cardputer.Keyboard.isPressed()) {
            break;
        }
        delay(10);
    }
}

bool promptSyncConfirm(const NodeConfig& cfg,
                       const String&     uplink_ssid,
                       uint32_t          timeout_ms,
                       WebPortal&        web) {
    auto& d = M5Cardputer.Display;
    d.startWrite();
    d.fillScreen(theme::BG_BLACK);
    d.setTextFont(1);
    d.setTextSize(1);

    d.fillRect(0, 0, theme::SCREEN_W, 14, theme::MUTED_GREEN);
    d.setTextColor(theme::PHOSPHOR, theme::MUTED_GREEN);
    d.setCursor(4, 3);
    d.print("CONFIRM v2 CLOUD SYNC [Fn+S]");

    d.setTextColor(theme::DIM_GREEN, theme::BG_BLACK);
    d.setCursor(4, 22);
    d.print("UPLINK SSID:");
    d.setTextColor(theme::PHOSPHOR, theme::BG_BLACK);
    d.setCursor(82, 22);
    d.print(truncateText(uplink_ssid, 24));

    d.setTextColor(theme::DIM_GREEN, theme::BG_BLACK);
    d.setCursor(4, 35);
    d.print("ENDPOINT:");
    d.setTextColor(theme::PHOSPHOR, theme::BG_BLACK);
    d.setCursor(64, 35);
    d.print(truncateText(cfg.sync.endpoint, 28));

    d.setTextColor(theme::DIM_GREEN, theme::BG_BLACK);
    d.setCursor(4, 48);
    d.printf("HTTP TIMEOUT: %lus (Cloud Run)",
             static_cast<unsigned long>(timeout_ms / 1000UL));

    d.setCursor(4, 61);
    d.print("CRYPTO: Ed25519 + AES-256-GCM");

    d.fillRect(4, 77, theme::SCREEN_W - 8, 26, theme::BG_BLACK);
    d.drawRect(4, 77, theme::SCREEN_W - 8, 26, theme::WARN_AMBER);
    d.setTextColor(theme::WARN_AMBER, theme::BG_BLACK);
    d.setCursor(10, 82);
    d.print("SoftAP will pause briefly during");
    d.setCursor(10, 93);
    d.print("STA sync, then auto-restart.");

    d.drawFastHLine(0, 114, theme::SCREEN_W, theme::MUTED_GREEN);
    d.setTextColor(theme::PHOSPHOR, theme::BG_BLACK);
    d.setCursor(4, 121);
    d.print("[Enter] Start Sync   [Esc/`] Cancel");
    d.endWrite();

    delay(180);  // Debounce Fn+S release
    while (true) {
        web.tick();
        M5Cardputer.update();
        if (M5Cardputer.Keyboard.isChange() && M5Cardputer.Keyboard.isPressed()) {
            auto st = M5Cardputer.Keyboard.keysState();
            if (st.enter) {
                return true;
            }
            if (st.del) {
                return false;
            }
            for (char c : st.word) {
                if (c == 0x1B || c == '`' || c == '~' || c == 'n' || c == 'N' || c == 'q' || c == 'Q') {
                    return false;
                }
                if (c == 'y' || c == 'Y') {
                    return true;
                }
            }
        }
        delay(10);
    }
}

void showSyncResultScreen(const SyncSummary& summary, WebPortal& web) {
    auto& d = M5Cardputer.Display;
    d.startWrite();
    d.fillScreen(theme::BG_BLACK);
    d.setTextFont(1);
    d.setTextSize(1);

    uint16_t hdr_bg = summary.ok ? theme::PHOSPHOR
                                 : (summary.aborted ? theme::WARN_AMBER : theme::ALERT_RED);
    d.fillRect(0, 0, theme::SCREEN_W, 15, hdr_bg);
    d.setTextColor(theme::BG_BLACK, hdr_bg);
    d.setCursor(6, 4);
    if (summary.ok) {
        d.print("[OK] CLOUD SYNC COMPLETE");
    } else if (summary.aborted) {
        d.print("[!] CLOUD SYNC ABORTED");
    } else {
        d.print("[X] CLOUD SYNC FAILED");
    }

    d.setTextColor(theme::PHOSPHOR, theme::BG_BLACK);
    d.setCursor(6, 24);
    d.printf("Audit synced:  %lu events", static_cast<unsigned long>(summary.audit_events_synced));
    d.setCursor(6, 36);
    d.printf("Guestbook:     %lu entries", static_cast<unsigned long>(summary.signatures_synced));
    d.setCursor(6, 48);
    d.printf("Claims index:  %lu records", static_cast<unsigned long>(summary.claims_synced));
    d.setCursor(6, 60);
    d.printf("Vault blobs:   %lu up / %lu cached",
             static_cast<unsigned long>(summary.blobs_uploaded),
             static_cast<unsigned long>(summary.blobs_skipped));

    if (summary.error.length() > 0) {
        d.setTextColor(theme::WARN_AMBER, theme::BG_BLACK);
        d.setCursor(6, 78);
        d.print(truncateText(summary.error, 38));
    }

    d.setTextColor(theme::DIM_GREEN, theme::BG_BLACK);
    d.setCursor(6, 98);
    d.print("SoftAP + Captive Portal RESTORED.");

    d.drawFastHLine(0, 114, theme::SCREEN_W, theme::MUTED_GREEN);
    d.setCursor(6, 121);
    d.print("Returning to dashboard... [Any key]");
    d.endWrite();

    uint32_t start_ms = millis();
    while (millis() - start_ms < 2800) {
        web.tick();
        M5Cardputer.update();
        if (M5Cardputer.Keyboard.isChange() && M5Cardputer.Keyboard.isPressed()) {
            break;
        }
        delay(10);
    }
}

bool loadSyncState(StorageSD& storage, SyncState& out_state) {
    out_state = SyncState{};
    String raw;
    if (!storage.readFileLocked(SD_FILE_SYNC_STATE, raw, 65536)) {
        return false;
    }

    JsonDocument doc;
    if (deserializeJson(doc, raw)) {
        return false;
    }

    out_state.registered       = doc["registered"] | false;
    out_state.last_audit_seq   = doc["last_audit_seq"] | 0U;
    out_state.last_sig_offset  = doc["last_sig_offset"] | 0U;
    out_state.last_sig_seq     = doc["last_sig_seq"] | out_state.last_sig_offset;
    out_state.last_claim_seq   = doc["last_claim_seq"] | 0U;
    out_state.last_sync_utc_ms = doc["last_sync_utc_ms"] | 0LL;
    out_state.boot_epoch_ms    = doc["boot_epoch_ms"] | 0LL;

    JsonArray blobs = doc["blobs"];
    if (!blobs.isNull()) {
        for (JsonVariant v : blobs) {
            if (out_state.blobs.size() >= MAX_SYNCED_BLOBS) {
                break;
            }
            SyncedBlobRecord rec;
            if (v.is<const char*>()) {
                rec.sha256 = v.as<String>();
            } else if (v.is<JsonObject>()) {
                rec.sha256        = v["sha256"] | "";
                rec.filename_hash = v["filename_hash"] | "";
                rec.bytes         = v["bytes"] | 0ULL;
                rec.drive_file_id = v["drive_file_id"] | "";
            }
            if (rec.sha256.length() == 64) {
                out_state.blobs.push_back(rec);
            }
        }
    }
    return true;
}

bool saveSyncState(StorageSD& storage, const SyncState& state) {
    JsonDocument doc;
    doc["registered"]       = state.registered;
    doc["last_audit_seq"]   = state.last_audit_seq;
    doc["last_sig_offset"]  = state.last_sig_seq;
    doc["last_sig_seq"]     = state.last_sig_seq;
    doc["last_claim_seq"]   = state.last_claim_seq;
    doc["last_sync_utc_ms"] = state.last_sync_utc_ms;
    doc["boot_epoch_ms"]    = state.boot_epoch_ms;

    JsonArray blobs = doc["blobs"].to<JsonArray>();
    for (const auto& rec : state.blobs) {
        JsonObject o     = blobs.add<JsonObject>();
        o["sha256"]        = rec.sha256;
        o["filename_hash"] = rec.filename_hash;
        o["bytes"]         = rec.bytes;
        if (rec.drive_file_id.length() > 0) {
            o["drive_file_id"] = rec.drive_file_id;
        }
    }

    String out;
    serializeJson(doc, out);
    out += '\n';
    return storage.writeFileAtomicLocked(SD_FILE_SYNC_STATE, out);
}

bool isBlobAlreadySynced(const SyncState& state, const String& orig_sha256) {
    for (const auto& b : state.blobs) {
        if (b.sha256.equalsIgnoreCase(orig_sha256)) {
            return true;
        }
    }
    return false;
}

void recordSyncedBlob(SyncState&    state,
                      const String& orig_sha256,
                      const String& filename_hash,
                      uint64_t      orig_size,
                      const String& drive_file_id) {
    if (isBlobAlreadySynced(state, orig_sha256)) {
        return;
    }
    if (state.blobs.size() >= MAX_SYNCED_BLOBS) {
        state.blobs.erase(state.blobs.begin());
    }
    SyncedBlobRecord rec;
    rec.sha256        = orig_sha256;
    rec.filename_hash = filename_hash;
    rec.bytes         = orig_size;
    rec.drive_file_id = drive_file_id;
    state.blobs.push_back(rec);
}

// Loads non-secret Proof-of-Pwn claim metadata from /r00tstash/logs/sessions.json
// (NEVER includes pin_hash, sid, or mac_hash).
void loadClaimIndexDelta(StorageSD&                    storage,
                         uint32_t                      after_claim_seq,
                         std::vector<ClaimIndexEntry>& out_claims,
                         uint32_t&                     out_max_seq,
                         bool&                         out_has_more,
                         size_t                        max_entries) {
    out_claims.clear();
    out_max_seq  = after_claim_seq;
    out_has_more = false;

    String raw;
    if (!storage.readFileLocked(SD_FILE_SESSIONS, raw, 65536)) {
        return;
    }

    JsonDocument doc;
    if (deserializeJson(doc, raw)) {
        return;
    }

    std::vector<ClaimIndexEntry> pending;
    JsonObject accounts = doc["accounts"];
    if (!accounts.isNull()) {
        for (JsonPair kv : accounts) {
            JsonObject acc = kv.value().as<JsonObject>();
            uint32_t cseq  = acc["claim_seq"] | 0U;
            if (cseq > after_claim_seq) {
                ClaimIndexEntry entry;
                entry.claim_seq      = cseq;
                entry.boot_id        = acc["claim_boot_id"] | (acc["created_boot_id"] | 0U);
                entry.handle         = acc["handle"] | String(kv.key().c_str());
                entry.stage_mask     = acc["stage_mask"] | 0x07;
                entry.created_uptime = acc["created_uptime_ms"] | 0U;
                pending.push_back(entry);
            }
        }
    }

    // Simple ascending insertion sort by claim_seq so batches advance monotonically
    for (size_t i = 1; i < pending.size(); ++i) {
        ClaimIndexEntry key = pending[i];
        size_t j            = i;
        while (j > 0 && pending[j - 1].claim_seq > key.claim_seq) {
            pending[j] = pending[j - 1];
            --j;
        }
        pending[j] = key;
    }

    for (size_t i = 0; i < pending.size(); ++i) {
        if (out_claims.size() >= max_entries) {
            out_has_more = true;
            break;
        }
        out_claims.push_back(pending[i]);
        if (pending[i].claim_seq > out_max_seq) {
            out_max_seq = pending[i].claim_seq;
        }
    }
}

String normalizeBaseUrl(const String& raw) {
    String url = raw;
    url.trim();
    if (url.length() == 0) {
        url = DEFAULT_HUB_URL;
    }
    while (url.endsWith("/")) {
        url.remove(url.length() - 1);
    }
    return url;
}

// Performs a stateless Ed25519-signed HTTP/HTTPS request with Cloud Run cold-start timeout
// (20,000 ms default) and one automatic retry on initial warm-up timeout or 503/504.
bool signedHttpRequest(const NodeConfig& cfg,
                       const NvsVault&   vault,
                       const String&     custom_ca_pem,
                       const char*       method,
                       const String&     path,
                       const char*       content_type,
                       const uint8_t*    body,
                       size_t            body_len,
                       uint32_t          timeout_ms,
                       bool              allow_cold_start_retry,
                       SyncProgressUi&   progress_ui,
                       HttpResponse&     out_resp) {
    out_resp = HttpResponse{};
    const String base_url = normalizeBaseUrl(cfg.sync.endpoint);
    const String full_url = base_url + path;
    const bool   is_https = base_url.startsWith("https://");

    const String body_sha256 = NvsVault::sha256Hex(
        body ? body : reinterpret_cast<const uint8_t*>(""),
        body ? body_len : 0);

    const int max_attempts = allow_cold_start_retry ? 2 : 1;
    for (int attempt = 1; attempt <= max_attempts; ++attempt) {
        time_t now_s = time(nullptr);
        String ts    = String(static_cast<unsigned long long>(now_s));
        String nonce = NvsVault::randomHex(8);  // 16 hex chars

        // Canonical signing input per architecture spec Section 5.2:
        // METHOD + "\n" + PATH + "\n" + TIMESTAMP + "\n" + NONCE + "\n" + SHA256(BODY)
        String signing_input;
        signing_input.reserve(strlen(method) + path.length() + ts.length() + nonce.length() + 72);
        signing_input += method;
        signing_input += '\n';
        signing_input += path;
        signing_input += '\n';
        signing_input += ts;
        signing_input += '\n';
        signing_input += nonce;
        signing_input += '\n';
        signing_input += body_sha256;

        uint8_t sig[64] = {0};
        if (!vault.signEd25519(reinterpret_cast<const uint8_t*>(signing_input.c_str()),
                               signing_input.length(),
                               sig)) {
            out_resp.status = -100;
            out_resp.body   = "Ed25519 sign failed";
            return false;
        }
        String sig_b64url = NvsVault::encodeBase64Url(sig, sizeof(sig));

        WiFiClient       plain_client;
        WiFiClientSecure tls_client;
        HTTPClient       http;

        const uint32_t sock_timeout_s = (timeout_ms + 999UL) / 1000UL;
        bool begun = false;
        if (is_https) {
            if (custom_ca_pem.length() > 0) {
                tls_client.setCACert(custom_ca_pem.c_str());
            } else {
                tls_client.setCACert(kCloudRootCaPem);
            }
            tls_client.setTimeout(sock_timeout_s);
            begun = http.begin(tls_client, full_url);
        } else {
            plain_client.setTimeout(sock_timeout_s);
            begun = http.begin(plain_client, full_url);
        }

        if (!begun) {
            out_resp.status = -101;
            out_resp.body   = "HTTPClient begin failed";
            return false;
        }

        http.setReuse(false);
        http.setConnectTimeout(static_cast<int32_t>(timeout_ms));
        http.setTimeout(static_cast<uint16_t>(timeout_ms > 60000UL ? 60000UL : timeout_ms));

        http.addHeader("Content-Type", content_type);
        http.addHeader("X-Node-Id", cfg.node_id);
        http.addHeader("X-Timestamp", ts);
        http.addHeader("X-Nonce", nonce);
        http.addHeader("X-Signature", sig_b64url);
        http.addHeader("User-Agent", String("r00tstash/") + R00T_FW_VERSION);

        int code = 0;
        uint8_t empty_byte = 0;
        uint8_t* payload_ptr = (body && body_len > 0)
                                   ? const_cast<uint8_t*>(body)
                                   : &empty_byte;

        if (strcmp(method, "PUT") == 0) {
            code = http.PUT(payload_ptr, body ? body_len : 0);
        } else {
            code = http.POST(payload_ptr, body ? body_len : 0);
        }

        out_resp.status = code;
        out_resp.body   = (code > 0) ? http.getString() : HTTPClient::errorToString(code);
        http.end();

        bool transient_cold_start = (code < 0 || code == 503 || code == 504);
        if (transient_cold_start && attempt < max_attempts) {
            progress_ui.pushLog("Cloud Run waking... retry 1/1");
            progress_ui.render("WAITING ON CLOUD RUN...", "Cold-start warm-up retry...", 32);
            delay(500);
            continue;
        }
        return (code >= 200 && code < 300);
    }

    return false;
}

bool registerNode(const NodeConfig& cfg,
                  const NvsVault&   vault,
                  const String&     custom_ca_pem,
                  uint32_t          timeout_ms,
                  SyncProgressUi&   progress_ui,
                  SyncState&        state,
                  SyncSummary&      summary,
                  String&           out_error) {
    JsonDocument req;
    req["node_id"]        = cfg.node_id;
    req["node_handle"]    = cfg.node_handle;
    req["ed25519_pubkey"] = cfg.ed25519_pubkey;
    req["hw_model"]       = BoardHAL::getModelApiName();
    req["fw_version"]     = R00T_FW_VERSION;

    String body;
    serializeJson(req, body);

    HttpResponse resp;
    bool ok = signedHttpRequest(
        cfg,
        vault,
        custom_ca_pem,
        "POST",
        "/api/v2/nodes/register",
        "application/json",
        reinterpret_cast<const uint8_t*>(body.c_str()),
        body.length(),
        timeout_ms,
        true,
        progress_ui,
        resp);

    // Treat 200, 201, or 409 (already registered) as registered
    if (ok || resp.status == 409) {
        state.registered        = true;
        summary.node_registered = true;
        JsonDocument rdoc;
        if (!deserializeJson(rdoc, resp.body) && rdoc["server_utc_ms"].is<int64_t>()) {
            summary.server_utc_ms = rdoc["server_utc_ms"].as<int64_t>();
        }
        return true;
    }

    out_error = "Register HTTP " + String(resp.status) + ": " + truncateText(resp.body, 28);
    return false;
}

bool encryptAndUploadBlob(const NodeConfig&     cfg,
                          const NvsVault&       vault,
                          StorageSD&            storage,
                          const String&         custom_ca_pem,
                          const VaultFileEntry& file_entry,
                          uint32_t              timeout_ms,
                          size_t                file_idx,
                          size_t                total_files,
                          SyncProgressUi&       progress_ui,
                          SyncState&            state,
                          SyncSummary&          summary,
                          String&               out_error) {
    String sanitized;
    String canonical_path;
    if (!StorageSD::sanitizeVaultFilename(file_entry.name, sanitized, canonical_path)) {
        return true;  // Defensive skip on any invalid filename
    }

    uint8_t base_pct = static_cast<uint8_t>(55 + ((file_idx * 40) / (total_files > 0 ? total_files : 1)));
    progress_ui.render("HASHING VAULT FILE...",
                       String(file_idx + 1) + "/" + String(total_files) + ": " + sanitized,
                       base_pct);

    String   orig_sha256;
    uint64_t orig_size = 0;
    if (!storage.computeVaultFileSha256Locked(canonical_path, orig_sha256, orig_size)) {
        out_error = "SD read err: " + sanitized;
        return false;
    }

    if (isBlobAlreadySynced(state, orig_sha256)) {
        summary.blobs_skipped++;
        progress_ui.pushLog("Skip (synced): " + truncateText(sanitized, 22));
        return true;
    }

    if (isCancelOrEscPressed()) {
        summary.aborted = true;
        out_error       = "Aborted by operator";
        return false;
    }

    // Choose safe ESP32-S3 single-buffer chunk size (64 KiB preferred, fallback 32/16 KiB if heap tight)
    uint32_t chunk_size = cfg.sync.chunk_size_bytes;
    if (chunk_size < 16384 || chunk_size > 65536) {
        chunk_size = 65536;
    }

    std::unique_ptr<uint8_t[]> buf;
    while (chunk_size >= 16384) {
        uint8_t* raw = static_cast<uint8_t*>(malloc(chunk_size + AEAD_TAG_BYTES));
        if (raw != nullptr) {
            buf.reset(raw);
            break;
        }
        chunk_size /= 2;
    }
    if (!buf) {
        out_error = "Out of heap for AEAD chunk";
        return false;
    }

    // Per-blob key derivation (Section 5.3):
    // 1. Random 16-byte salt + random 8-byte iv_prefix (forms 96-bit chunk nonce iv_prefix || uint32_be(i))
    // 2. DEK = HKDF-SHA256(IKM=nvs:backup_master_key, salt=salt, info="r00tstash-v2-blob" || node_id)
    uint8_t salt[16]     = {0};
    uint8_t iv_prefix[8] = {0};
    uint8_t dek[32]      = {0};
    esp_fill_random(salt, sizeof(salt));
    esp_fill_random(iv_prefix, sizeof(iv_prefix));

    if (!vault.deriveBlobDek(salt, dek)) {
        memset(dek, 0, sizeof(dek));
        out_error = "HKDF-SHA256 DEK derivation failed";
        return false;
    }

    // Build 48-byte AEAD Header (Section 5.3):
    // magic("R00T") | ver(0x02) | salt(16B) | iv_prefix(8B) | chunk_size(4B) | orig_size(8B) | flags(7B)
    uint8_t header[AEAD_HEADER_BYTES] = {0};
    header[0] = 'R';
    header[1] = '0';
    header[2] = '0';
    header[3] = 'T';
    header[4] = 0x02;
    memcpy(header + 5, salt, 16);
    memcpy(header + 21, iv_prefix, 8);
    writeBe32(header + 29, chunk_size);
    writeBe64(header + 33, orig_size);
    // bytes 41..47 reserved flags = 0x00

    const uint32_t num_chunks = (orig_size == 0)
                                    ? 1U
                                    : static_cast<uint32_t>((orig_size + chunk_size - 1ULL) / chunk_size);
    const uint64_t ciphertext_bytes = orig_size + static_cast<uint64_t>(num_chunks) * AEAD_TAG_BYTES;
    const String   filename_hash    = NvsVault::sha256Hex(cfg.node_id + ":" + sanitized);
    const String   header_b64       = NvsVault::encodeBase64(header, sizeof(header));

    // Step 1: POST /api/v2/sync/blobs/init
    JsonDocument init_req;
    init_req["filename_hash"]    = filename_hash;
    init_req["orig_sha256"]      = orig_sha256;
    init_req["orig_size"]        = orig_size;
    init_req["ciphertext_bytes"] = ciphertext_bytes;
    init_req["chunk_size"]       = chunk_size;
    init_req["chunk_count"]      = num_chunks;
    init_req["header_b64"]       = header_b64;

    String init_body;
    serializeJson(init_req, init_body);

    HttpResponse init_resp;
    bool init_ok = signedHttpRequest(
        cfg,
        vault,
        custom_ca_pem,
        "POST",
        "/api/v2/sync/blobs/init",
        "application/json",
        reinterpret_cast<const uint8_t*>(init_body.c_str()),
        init_body.length(),
        timeout_ms,
        true,
        progress_ui,
        init_resp);

    if (!init_ok) {
        memset(dek, 0, sizeof(dek));
        out_error = "Blob init HTTP " + String(init_resp.status);
        return false;
    }

    JsonDocument init_doc;
    if (deserializeJson(init_doc, init_resp.body)) {
        memset(dek, 0, sizeof(dek));
        out_error = "Blob init invalid JSON";
        return false;
    }

    if (init_doc["already_exists"] | false) {
        memset(dek, 0, sizeof(dek));
        String drive_id = init_doc["drive_file_id"] | "";
        recordSyncedBlob(state, orig_sha256, filename_hash, orig_size, drive_id);
        saveSyncState(storage, state);
        summary.blobs_skipped++;
        progress_ui.pushLog("Deduped: " + truncateText(sanitized, 27));
        return true;
    }

    String upload_id = init_doc["upload_id"] | "";
    if (upload_id.length() == 0) {
        memset(dek, 0, sizeof(dek));
        out_error = "Blob init missing upload_id";
        return false;
    }

    // Step 2: Encrypt & stream each chunk via PUT /api/v2/sync/blobs/:uploadId/chunk?index=<i>
    mbedtls_gcm_context gcm;
    mbedtls_gcm_init(&gcm);
    int gcm_rc = mbedtls_gcm_setkey(&gcm, MBEDTLS_CIPHER_ID_AES, dek, 256);
    memset(dek, 0, sizeof(dek));  // Key schedule is now inside gcm ctx; scrub raw DEK immediately

    if (gcm_rc != 0) {
        mbedtls_gcm_free(&gcm);
        out_error = "AES-256-GCM setkey failed";
        return false;
    }

    bool chunk_failed = false;
    for (uint32_t i = 0; i < num_chunks; ++i) {
        if (isCancelOrEscPressed()) {
            summary.aborted = true;
            out_error       = "Aborted by operator";
            chunk_failed    = true;
            break;
        }

        const uint64_t offset  = static_cast<uint64_t>(i) * chunk_size;
        const size_t   to_read = (orig_size > offset)
                                     ? static_cast<size_t>((orig_size - offset) > chunk_size
                                                               ? chunk_size
                                                               : (orig_size - offset))
                                     : 0;

        size_t bytes_read = 0;
        if (to_read > 0) {
            if (!storage.readVaultFileChunkLocked(canonical_path, offset, buf.get(), to_read, bytes_read) ||
                bytes_read != to_read) {
                out_error    = "SD chunk read failed";
                chunk_failed = true;
                break;
            }
        }

        // Per-chunk 96-bit (12-byte) GCM nonce: iv_prefix(8B) || uint32_be(i)
        uint8_t nonce[12];
        memcpy(nonce, iv_prefix, 8);
        writeBe32(nonce + 8, i);

        // Per-chunk 52-byte AAD: header(48B) || uint32_be(i)
        uint8_t aad[AEAD_HEADER_BYTES + 4];
        memcpy(aad, header, AEAD_HEADER_BYTES);
        writeBe32(aad + AEAD_HEADER_BYTES, i);

        // In-place AES-256-GCM encryption: ciphertext in buf[0..bytes_read-1], 16-byte tag in buf[bytes_read..+15]
        gcm_rc = mbedtls_gcm_crypt_and_tag(
            &gcm,
            MBEDTLS_GCM_ENCRYPT,
            bytes_read,
            nonce,
            sizeof(nonce),
            aad,
            sizeof(aad),
            buf.get(),
            buf.get(),
            AEAD_TAG_BYTES,
            buf.get() + bytes_read);

        if (gcm_rc != 0) {
            out_error    = "AES-GCM encrypt failed";
            chunk_failed = true;
            break;
        }

        uint8_t chunk_pct = static_cast<uint8_t>(
            55 + (((file_idx * num_chunks + i + 1) * 40) /
                  ((total_files > 0 ? total_files : 1) * num_chunks)));
        progress_ui.render(
            "ENCRYPT & UPLOAD BLOB...",
            truncateText(sanitized, 22) + " [" + String(i + 1) + "/" + String(num_chunks) + "]",
            chunk_pct);

        String chunk_path = "/api/v2/sync/blobs/" + upload_id + "/chunk?index=" + String(i);
        HttpResponse chunk_resp;
        bool chunk_ok = signedHttpRequest(
            cfg,
            vault,
            custom_ca_pem,
            "PUT",
            chunk_path,
            "application/octet-stream",
            buf.get(),
            bytes_read + AEAD_TAG_BYTES,
            timeout_ms,
            false,
            progress_ui,
            chunk_resp);

        if (!chunk_ok) {
            out_error    = "Chunk " + String(i) + " HTTP " + String(chunk_resp.status);
            chunk_failed = true;
            break;
        }
    }

    mbedtls_gcm_free(&gcm);
    memset(buf.get(), 0, chunk_size + AEAD_TAG_BYTES);

    if (chunk_failed) {
        return false;
    }

    // Step 3: POST /api/v2/sync/blobs/:uploadId/complete
    JsonDocument comp_req;
    comp_req["orig_sha256"]      = orig_sha256;
    comp_req["chunk_count"]      = num_chunks;
    comp_req["ciphertext_bytes"] = ciphertext_bytes;

    String comp_body;
    serializeJson(comp_req, comp_body);

    HttpResponse comp_resp;
    bool comp_ok = signedHttpRequest(
        cfg,
        vault,
        custom_ca_pem,
        "POST",
        "/api/v2/sync/blobs/" + upload_id + "/complete",
        "application/json",
        reinterpret_cast<const uint8_t*>(comp_body.c_str()),
        comp_body.length(),
        timeout_ms,
        false,
        progress_ui,
        comp_resp);

    if (!comp_ok) {
        out_error = "Blob complete HTTP " + String(comp_resp.status);
        return false;
    }

    String drive_file_id;
    JsonDocument comp_doc;
    if (!deserializeJson(comp_doc, comp_resp.body)) {
        drive_file_id = comp_doc["drive_file_id"] | "";
    }

    recordSyncedBlob(state, orig_sha256, filename_hash, orig_size, drive_file_id);
    saveSyncState(storage, state);
    summary.blobs_uploaded++;
    progress_ui.pushLog("Backed up: " + truncateText(sanitized, 26));
    return true;
}

}  // namespace

SyncSummary SyncClient::runInteractive(NodeConfig&    cfg,
                                       RuntimeStats&  stats,
                                       NvsVault&      vault,
                                       StorageSD&     storage,
                                       WifiApManager& ap,
                                       PowerManager&  power,
                                       WebPortal&     web,
                                       UiDashboard&   ui,
                                       ChatManager&   chat) {
    SyncSummary summary;
    power.noteActivity(cfg, stats);

    // 1. Verify uplink Wi-Fi credentials exist in NVS BEFORE disturbing SoftAP
    String uplink_ssid;
    String uplink_pass;
    if (!vault.getUplinkCredentials(uplink_ssid, uplink_pass) || uplink_ssid.length() == 0) {
        scrubString(uplink_pass);
        summary.missing_uplink = true;
        summary.error          = "Uplink Wi-Fi not configured in /admin";
        showMissingUplinkScreen(web);
        ui.setToast("SYNC BLOCKED: SET UPLINK IN /admin", 3500);
        ui.markDirty();
        return summary;
    }

    const uint32_t timeout_ms =
        (cfg.sync.http_timeout_ms >= 15000 && cfg.sync.http_timeout_ms <= 30000)
            ? cfg.sync.http_timeout_ms
            : DEFAULT_SYNC_TIMEOUT_MS;

    // 2. Prompt operator confirmation while SoftAP stays live
    if (!promptSyncConfirm(cfg, uplink_ssid, timeout_ms, web)) {
        scrubString(uplink_pass);
        summary.aborted = true;
        summary.error   = "Sync cancelled";
        ui.setToast("CLOUD SYNC CANCELLED", 2000);
        ui.markDirty();
        return summary;
    }

    // 3. Boost CPU to 240 MHz & cleanly pause WebPortal + SoftAP
    power.boostCpu(cfg, stats);
    SyncProgressUi progress_ui;
    progress_ui.pushLog("Pausing SoftAP & DNS/HTTP...");
    progress_ui.render("SWITCHING TO STA UPLINK", "SSID: " + uplink_ssid, 5);

    web.stop();
    ap.stop();

    // Load optional custom CA override from SD if present (otherwise embedded GTS/ISRG Root CAs)
    String custom_ca_pem;
    storage.readFileLocked("/r00tstash/ca.pem", custom_ca_pem, 16384);

    // Execute STA sync inside scoped block; SoftAP is unconditionally restored afterward
    do {
        // 3a. Join NVS uplink Wi-Fi in STA mode (15s timeout)
        WiFi.persistent(false);
        WiFi.mode(WIFI_STA);
        WiFi.disconnect(true, true);
        delay(100);
        WiFi.begin(uplink_ssid.c_str(), uplink_pass.c_str());
        scrubString(uplink_pass);  // No longer needed in RAM after WiFi.begin()

        uint32_t sta_start = millis();
        uint8_t  dots      = 0;
        while (WiFi.status() != WL_CONNECTED) {
            if (isCancelOrEscPressed()) {
                summary.aborted = true;
                summary.error   = "Aborted while joining Wi-Fi";
                break;
            }
            uint32_t elapsed = millis() - sta_start;
            if (elapsed >= STA_CONNECT_TIMEOUT_MS) {
                summary.error = "Uplink Wi-Fi timeout (15s)";
                break;
            }
            dots = (dots + 1) % 4;
            String dstr = "Connecting to " + truncateText(uplink_ssid, 18);
            for (uint8_t k = 0; k < dots; ++k) dstr += '.';
            progress_ui.render("JOINING UPLINK WI-FI...", dstr, static_cast<uint8_t>(5 + (elapsed * 15) / STA_CONNECT_TIMEOUT_MS));
            delay(250);
        }
        if (summary.aborted || WiFi.status() != WL_CONNECTED) {
            break;
        }
        progress_ui.pushLog("STA IP: " + WiFi.localIP().toString());

        // 3b. Sync UTC clock via NTP & reconcile offline monotonic tuples
        progress_ui.render("SYNCING CLOCK VIA NTP...", "pool.ntp.org / time.google.com", 22);
        configTime(0, 0, "pool.ntp.org", "time.google.com", "time.cloudflare.com");

        uint32_t ntp_start = millis();
        time_t   now_s     = time(nullptr);
        while (now_s < MIN_VALID_EPOCH_S) {
            if (isCancelOrEscPressed()) {
                summary.aborted = true;
                summary.error   = "Aborted during NTP sync";
                break;
            }
            if (millis() - ntp_start >= NTP_SYNC_TIMEOUT_MS) {
                summary.error = "NTP time sync failed (timeout)";
                break;
            }
            delay(200);
            now_s = time(nullptr);
        }
        if (summary.aborted || now_s < MIN_VALID_EPOCH_S) {
            break;
        }

        summary.ntp_synced          = true;
        const int64_t sync_utc_ms   = static_cast<int64_t>(now_s) * 1000LL;
        const int64_t boot_epoch_ms = sync_utc_ms - static_cast<int64_t>(millis());
        progress_ui.pushLog("NTP UTC: " + String(static_cast<unsigned long long>(now_s)));

        // 3c. Load persisted /r00tstash/logs/sync_state.json
        SyncState sync_state;
        loadSyncState(storage, sync_state);
        sync_state.boot_epoch_ms = boot_epoch_ms;

        // 3d. POST /api/v2/nodes/register on first sync
        if (!sync_state.registered) {
            progress_ui.render("REGISTERING NODE...", cfg.node_id + " -> Cloud Run", 30);
            if (!registerNode(cfg, vault, custom_ca_pem, timeout_ms, progress_ui,
                              sync_state, summary, summary.error)) {
                break;
            }
            saveSyncState(storage, sync_state);
            progress_ui.pushLog("Node registered (Ed25519 OK)");
        }

        // 3e. Scan /r00tstash/vault files for stats & subsequent encrypted backup
        std::vector<VaultFileEntry> vault_files;
        storage.listVaultFilesLocked(vault_files);
        storage.refreshVaultAndDiskStats(cfg, stats);

        uint64_t total_vault_bytes = 0;
        for (const auto& vf : vault_files) {
            total_vault_bytes += vf.size_bytes;
        }

        // 3f. POST /api/v2/sync/telemetry (batched audit + signatures + claim_index + stats)
        bool first_batch        = true;
        bool auto_re_registered = false;
        bool telemetry_ok       = true;

        while (true) {
            if (isCancelOrEscPressed()) {
                summary.aborted = true;
                summary.error   = "Aborted during telemetry sync";
                telemetry_ok    = false;
                break;
            }

            std::vector<String>          audit_lines;
            uint32_t                     audit_max_seq = sync_state.last_audit_seq;
            bool                         audit_more    = false;
            storage.readAuditDeltaLocked(sync_state.last_audit_seq, audit_lines, audit_max_seq,
                                         audit_more, MAX_TELEMETRY_BATCH);

            std::vector<SignatureEntry>  sig_entries;
            uint32_t                     sig_max_seq = sync_state.last_sig_seq;
            bool                         sig_more    = false;
            storage.readSignaturesDeltaLocked(sync_state.last_sig_seq, sig_entries, sig_max_seq,
                                              sig_more, MAX_TELEMETRY_BATCH);

            std::vector<ClaimIndexEntry> claim_entries;
            uint32_t                     claim_max_seq = sync_state.last_claim_seq;
            bool                         claim_more    = false;
            loadClaimIndexDelta(storage, sync_state.last_claim_seq, claim_entries, claim_max_seq,
                                claim_more, MAX_TELEMETRY_BATCH);

            if (!first_batch && audit_lines.empty() && sig_entries.empty() && claim_entries.empty()) {
                break;
            }

            progress_ui.render(
                "SYNCING TELEMETRY...",
                "Audit:" + String(audit_lines.size()) + " Sigs:" + String(sig_entries.size()) +
                    " Claims:" + String(claim_entries.size()),
                42);

            JsonDocument tel;
            tel["boot_id"]       = stats.boot_id;
            tel["uptime_ms"]     = millis();
            tel["device_utc_ms"] = static_cast<int64_t>(time(nullptr)) * 1000LL;
            tel["boot_epoch_ms"] = boot_epoch_ms;

            JsonObject st_obj            = tel["stats"].to<JsonObject>();
            st_obj["unique_macs"]        = stats.unique_visitors;
            st_obj["ctf_solves"]         = stats.ctf_solves;
            st_obj["registered_members"] = stats.registered_members;
            st_obj["vault_files"]        = static_cast<uint32_t>(vault_files.size());
            st_obj["vault_bytes"]        = total_vault_bytes;
            st_obj["sd_free_bytes"]      = stats.sd_free_bytes;

            JsonArray audit_arr = tel["audit_delta"].to<JsonArray>();
            for (const auto& line : audit_lines) {
                audit_arr.add(serialized(line));
            }

            JsonArray sig_arr = tel["signatures_delta"].to<JsonArray>();
            for (const auto& s : sig_entries) {
                JsonObject so      = sig_arr.add<JsonObject>();
                so["seq"]          = s.seq;
                so["handle"]       = s.handle;
                so["claim_prefix"] = s.claim_prefix;
                so["message"]      = s.message;
            }

            JsonArray claim_arr = tel["claim_index"].to<JsonArray>();
            for (const auto& c : claim_entries) {
                JsonObject co           = claim_arr.add<JsonObject>();
                co["claim_seq"]         = c.claim_seq;
                co["boot_id"]           = c.boot_id;
                co["handle"]            = c.handle;
                co["stage_mask"]        = c.stage_mask;
                co["created_uptime_ms"] = c.created_uptime;
            }

            String tel_body;
            serializeJson(tel, tel_body);

            HttpResponse resp;
            bool ok = signedHttpRequest(
                cfg,
                vault,
                custom_ca_pem,
                "POST",
                "/api/v2/sync/telemetry",
                "application/json",
                reinterpret_cast<const uint8_t*>(tel_body.c_str()),
                tel_body.length(),
                timeout_ms,
                first_batch,  // Allow Cloud Run cold-start retry on first telemetry call
                progress_ui,
                resp);

            // Self-heal if cloud DB no longer has this node_id registered
            if (!ok && (resp.status == 401 || resp.status == 404) && !auto_re_registered) {
                auto_re_registered = true;
                progress_ui.pushLog("Re-registering node key...");
                if (registerNode(cfg, vault, custom_ca_pem, timeout_ms, progress_ui,
                                 sync_state, summary, summary.error)) {
                    saveSyncState(storage, sync_state);
                    continue;  // Retry same telemetry batch
                }
                telemetry_ok = false;
                break;
            }

            if (!ok) {
                summary.error = "Telemetry HTTP " + String(resp.status) + ": " + truncateText(resp.body, 22);
                telemetry_ok  = false;
                break;
            }

            // Advance persisted cursors only after 2xx ACK
            uint32_t ack_seq = audit_max_seq;
            JsonDocument rdoc;
            if (!deserializeJson(rdoc, resp.body)) {
                if (rdoc["ack_audit_seq"].is<uint32_t>()) {
                    uint32_t srv_ack = rdoc["ack_audit_seq"].as<uint32_t>();
                    if (srv_ack > sync_state.last_audit_seq && srv_ack <= audit_max_seq) {
                        ack_seq = srv_ack;
                    }
                }
                if (rdoc["server_utc_ms"].is<int64_t>()) {
                    summary.server_utc_ms = rdoc["server_utc_ms"].as<int64_t>();
                }
            }

            sync_state.last_audit_seq   = ack_seq;
            sync_state.last_sig_seq     = sig_max_seq;
            sync_state.last_sig_offset  = sig_max_seq;
            sync_state.last_claim_seq   = claim_max_seq;
            sync_state.last_sync_utc_ms = (summary.server_utc_ms > 0)
                                              ? summary.server_utc_ms
                                              : (static_cast<int64_t>(time(nullptr)) * 1000LL);
            saveSyncState(storage, sync_state);

            summary.audit_events_synced += static_cast<uint32_t>(audit_lines.size());
            summary.signatures_synced   += static_cast<uint32_t>(sig_entries.size());
            summary.claims_synced       += static_cast<uint32_t>(claim_entries.size());
            first_batch = false;

            if (!audit_more && !sig_more && !claim_more) {
                break;
            }
        }

        if (!telemetry_ok) {
            break;
        }
        progress_ui.pushLog("Telemetry OK (audit:" + String(summary.audit_events_synced) + ")");

        // 3g. Client-side AES-256-GCM encrypted chunked upload for new /r00tstash/vault files
        bool blobs_ok = true;
        if (vault_files.empty()) {
            progress_ui.render("VAULT BLOBS", "No /vault files to back up", 95);
            progress_ui.pushLog("Vault empty (0 blobs)");
        } else {
            for (size_t idx = 0; idx < vault_files.size(); ++idx) {
                if (!encryptAndUploadBlob(cfg,
                                          vault,
                                          storage,
                                          custom_ca_pem,
                                          vault_files[idx],
                                          timeout_ms,
                                          idx,
                                          vault_files.size(),
                                          progress_ui,
                                          sync_state,
                                          summary,
                                          summary.error)) {
                    blobs_ok = false;
                    break;
                }
            }
        }
        if (!blobs_ok) {
            break;
        }

        summary.ok = true;
        progress_ui.render("SYNC COMPLETE", "Restoring SoftAP...", 100);
    } while (false);

    // 4. Guaranteed STA teardown & SoftAP + DNS/HTTP server restart
    scrubString(uplink_pass);
    WiFi.disconnect(true, true);
    WiFi.mode(WIFI_OFF);
    delay(150);

    ap.start(cfg);
    power.applyWifiPowerPolicy(cfg, stats);
    web.start(cfg, stats, vault, storage, ap, power, ui, chat);
    storage.refreshVaultAndDiskStats(cfg, stats);

    // Record immutable audit event for the cloud sync attempt
    const char* evt = summary.ok ? "CLOUD_SYNC"
                                 : (summary.aborted ? "CLOUD_SYNC_ABORT" : "CLOUD_SYNC_FAIL");
    storage.appendAuditEvent(
        stats,
        evt,
        "Admin",
        "sysop_sync",
        "",
        cfg.sync.endpoint.c_str(),
        summary.blobs_uploaded,
        summary.ok ? 200 : (summary.aborted ? 499 : 502));

    // Show concise summary overlay (while SoftAP is already live!) then return to dashboard
    showSyncResultScreen(summary, web);

    if (summary.ok) {
        ui.setToast("SYNC OK: +" + String(summary.blobs_uploaded) + " BLOBS, +" +
                        String(summary.audit_events_synced) + " LOGS",
                    3200);
    } else if (summary.aborted) {
        ui.setToast("SYNC ABORTED (SOFTAP RESTORED)", 2600);
    } else {
        ui.setToast("SYNC ERR: " + truncateText(summary.error, 28), 3500);
    }

    power.noteActivity(cfg, stats);
    ui.markDirty();
    return summary;
}

}  // namespace r00t
