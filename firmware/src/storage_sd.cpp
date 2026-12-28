#include "storage_sd.h"

#include <ArduinoJson.h>
#include <SD.h>
#include <esp_random.h>
#include <mbedtls/sha256.h>
#include "board_hal.h"

namespace r00t {

namespace {

bool isReservedFatName(const String& upper_base) {
    if (upper_base == "CON" || upper_base == "PRN" || upper_base == "AUX" || upper_base == "NUL") {
        return true;
    }
    if (upper_base.length() == 4) {
        if ((upper_base.startsWith("COM") || upper_base.startsWith("LPT")) &&
            upper_base[3] >= '1' && upper_base[3] <= '9') {
            return true;
        }
    }
    return false;
}

}  // namespace

bool StorageSD::mount() {
    SpiLockGuard lock;
    if (!lock.locked()) {
        return false;
    }

    if (SD.begin(PIN_SD_CS, BoardHAL::sdSpi(), 20000000)) {
        mounted_ = (SD.cardType() != CARD_NONE);
        return mounted_;
    }

    // Fallback to lower SPI clock for older/high-capacity microSD cards
    if (SD.begin(PIN_SD_CS, BoardHAL::sdSpi(), 10000000)) {
        mounted_ = (SD.cardType() != CARD_NONE);
        return mounted_;
    }

    mounted_ = false;
    return false;
}

bool StorageSD::ensureDir(const char* path) {
    if (SD.exists(path)) {
        return true;
    }
    return SD.mkdir(path);
}

bool StorageSD::ensureFileWithContent(const char* path, const char* content) {
    if (SD.exists(path)) {
        return true;
    }
    File f = SD.open(path, FILE_WRITE);
    if (!f) {
        return false;
    }
    size_t len = strlen(content);
    if (len > 0) {
        f.write(reinterpret_cast<const uint8_t*>(content), len);
    }
    f.close();
    return true;
}

bool StorageSD::provisionFirstBoot(NodeConfig& cfg, const NvsVault& vault, RuntimeStats& stats) {
    if (!mounted_) {
        return false;
    }

    SpiLockGuard lock;
    if (!lock.locked()) {
        return false;
    }

    // 1. Ensure canonical /r00tstash/ directory tree exists
    bool ok = true;
    ok &= ensureDir(SD_ROOT);
    ok &= ensureDir(SD_DIR_VAULT);
    ok &= ensureDir(SD_DIR_VAULT_PART);
    ok &= ensureDir(SD_DIR_CHAT);
    ok &= ensureDir(SD_DIR_LOGS);
    ok &= ensureDir(SD_DIR_WEB);
    if (!ok) {
        return false;
    }

    // 2. Load existing config.json or seed fresh non-secret defaults
    bool freshly_seeded = false;
    if (SD.exists(SD_FILE_CONFIG)) {
        loadConfig(cfg);
    } else {
        freshly_seeded = true;
    }

    // Always bind public identity fields from NVS (never store secrets in config.json)
    bool config_dirty = freshly_seeded;
    if (cfg.node_id != vault.nodeId()) {
        cfg.node_id  = vault.nodeId();
        config_dirty = true;
    }
    if (cfg.ed25519_pubkey != vault.ed25519PubkeyB64Url()) {
        cfg.ed25519_pubkey = vault.ed25519PubkeyB64Url();
        config_dirty       = true;
    }
    if (cfg.ctf.ctf_seed.length() < 8) {
        cfg.ctf.ctf_seed = generateRandomHex(6);
        config_dirty     = true;
    }
    if (cfg.beacon.visibility_mode != "public" && cfg.beacon.visibility_mode != "ghost") {
        cfg.beacon.visibility_mode = "ghost";
        config_dirty               = true;
    }
    if (cfg.sync.endpoint.length() == 0 || cfg.sync.endpoint.indexOf("r00tstash.pages.dev") >= 0) {
        cfg.sync.endpoint = DEFAULT_HUB_URL;
        config_dirty      = true;
    }
    if (cfg.sync.http_timeout_ms < 15000 || cfg.sync.http_timeout_ms > 30000) {
        cfg.sync.http_timeout_ms = DEFAULT_SYNC_TIMEOUT_MS;
        config_dirty             = true;
    }
    if (config_dirty) {
        saveConfig(cfg);
    }

    // 3. Seed default README_VAULT.txt, signatures.txt, and log state files idempotently
    writeReadmeVault(cfg, false);
    ensureSignaturesFile();
    ensureFileWithContent(SD_FILE_CHAT_LOG, "");
    ensureFileWithContent(SD_FILE_QUOTAS, "{}\n");
    ensureFileWithContent(SD_FILE_SESSIONS, "{\"accounts\":{},\"sessions\":{}}\n");
    ensureFileWithContent(SD_FILE_SYNC_STATE, "{\"last_audit_seq\":0,\"last_sig_offset\":0,\"blobs\":[]}\n");
    cleanupPartDirLocked();

    // 4. Resume hash-chained audit trail & record boot/provision event
    loadLastAuditAnchor(stats);
    appendAuditEvent(
        stats,
        freshly_seeded ? "NODE_PROVISIONED" : "NODE_BOOT",
        "System",
        cfg.node_id.c_str(),
        "",
        SD_ROOT,
        0,
        200);

    // 5. Scan /r00tstash/vault and compute SD safety floor
    refreshVaultAndDiskStats(cfg, stats);
    return true;
}

bool StorageSD::loadConfig(NodeConfig& cfg) {
    SpiLockGuard lock;
    if (!lock.locked()) {
        return false;
    }

    File f = SD.open(SD_FILE_CONFIG, FILE_READ);
    if (!f) {
        return false;
    }

    JsonDocument doc;
    DeserializationError err = deserializeJson(doc, f);
    f.close();
    if (err) {
        return false;
    }

    cfg.schema_version = doc["schema_version"] | 1;
    cfg.node_id        = doc["node_id"] | cfg.node_id;
    cfg.node_handle    = doc["node_handle"] | DEFAULT_NODE_HANDLE;
    cfg.ed25519_pubkey = doc["ed25519_pubkey"] | cfg.ed25519_pubkey;

    JsonObject wifi = doc["wifi"];
    if (!wifi.isNull()) {
        cfg.wifi.ssid                    = wifi["ssid"] | DEFAULT_WIFI_SSID;
        cfg.wifi.channel                 = wifi["channel"] | DEFAULT_WIFI_CHANNEL;
        cfg.wifi.ap_ip                   = wifi["ap_ip"] | DEFAULT_AP_IP;
        cfg.wifi.max_clients             = wifi["max_clients"] | DEFAULT_MAX_CLIENTS;
        cfg.wifi.tx_power_normal_dbm     = wifi["tx_power_normal_dbm"] | TX_POWER_NORMAL_DBM;
        cfg.wifi.tx_power_convention_dbm = wifi["tx_power_convention_dbm"] | TX_POWER_CONVENTION_DBM;
        if (!wifi["tx_power_custom_dbm"].isNull()) {
            cfg.wifi.has_tx_power_custom = true;
            cfg.wifi.tx_power_custom_dbm = constrain(
                wifi["tx_power_custom_dbm"].as<float>(), TX_POWER_MIN_DBM, TX_POWER_MAX_DBM);
        } else {
            cfg.wifi.has_tx_power_custom = false;
        }
    }

    JsonObject power = doc["power"];
    if (!power.isNull()) {
        cfg.power.convention_mode_default = power["convention_mode_default"] | true;
        cfg.power.tft_sleep_sec           = power["tft_sleep_sec"] | DEFAULT_TFT_SLEEP_SEC;
        cfg.power.cpu_idle_mhz            = power["cpu_idle_mhz"] | DEFAULT_CPU_IDLE_MHZ;
        cfg.power.cpu_active_mhz          = power["cpu_active_mhz"] | DEFAULT_CPU_ACTIVE_MHZ;
    }

    JsonObject ctf = doc["ctf"];
    if (!ctf.isNull()) {
        cfg.ctf.enabled    = ctf["enabled"] | true;
        cfg.ctf.ctf_seed   = ctf["ctf_seed"] | "";
        cfg.ctf.difficulty = ctf["difficulty"] | "standard";
    }

    JsonObject quotas = doc["quotas"];
    if (!quotas.isNull()) {
        cfg.quotas.max_single_file_bytes = quotas["max_single_file_bytes"] | DEFAULT_MAX_SINGLE_BYTES;
        cfg.quotas.max_per_mac_bytes     = quotas["max_per_mac_bytes"] | DEFAULT_MAX_PER_MAC_BYTES;
        cfg.quotas.sd_floor_percent      = quotas["sd_floor_percent"] | DEFAULT_SD_FLOOR_PERCENT;
        cfg.quotas.sd_floor_min_bytes    = quotas["sd_floor_min_bytes"] | DEFAULT_SD_FLOOR_MIN;
    }

    JsonObject beacon = doc["beacon"];
    if (!beacon.isNull()) {
        cfg.beacon.visibility_mode = beacon["visibility_mode"] | "ghost";
        cfg.beacon.ttl_minutes     = constrain(beacon["ttl_minutes"] | 30, 10, 120);
        cfg.beacon.status_label    = beacon["status_label"] | "Roaming Node";
    }

    JsonObject sync = doc["sync"];
    if (!sync.isNull()) {
        cfg.sync.endpoint         = sync["endpoint"] | DEFAULT_HUB_URL;
        cfg.sync.chunk_size_bytes = sync["chunk_size_bytes"] | 65536;
        cfg.sync.http_timeout_ms  = sync["http_timeout_ms"] | DEFAULT_SYNC_TIMEOUT_MS;
    }

    return true;
}

bool StorageSD::saveConfig(const NodeConfig& cfg) {
    SpiLockGuard lock;
    if (!lock.locked()) {
        return false;
    }

    JsonDocument doc;
    doc["schema_version"] = cfg.schema_version;
    doc["node_id"]        = cfg.node_id;
    doc["node_handle"]    = cfg.node_handle;
    doc["ed25519_pubkey"] = cfg.ed25519_pubkey;

    JsonObject wifi                 = doc["wifi"].to<JsonObject>();
    wifi["ssid"]                    = cfg.wifi.ssid;
    wifi["channel"]                 = cfg.wifi.channel;
    wifi["ap_ip"]                   = cfg.wifi.ap_ip;
    wifi["max_clients"]             = cfg.wifi.max_clients;
    wifi["tx_power_normal_dbm"]     = cfg.wifi.tx_power_normal_dbm;
    wifi["tx_power_convention_dbm"] = cfg.wifi.tx_power_convention_dbm;
    if (cfg.wifi.has_tx_power_custom) {
        wifi["tx_power_custom_dbm"] = cfg.wifi.tx_power_custom_dbm;
    } else {
        wifi["tx_power_custom_dbm"] = nullptr;
    }

    JsonObject power                 = doc["power"].to<JsonObject>();
    power["convention_mode_default"] = cfg.power.convention_mode_default;
    power["tft_sleep_sec"]           = cfg.power.tft_sleep_sec;
    power["cpu_idle_mhz"]            = cfg.power.cpu_idle_mhz;
    power["cpu_active_mhz"]          = cfg.power.cpu_active_mhz;

    JsonObject ctf    = doc["ctf"].to<JsonObject>();
    ctf["enabled"]    = cfg.ctf.enabled;
    ctf["ctf_seed"]   = cfg.ctf.ctf_seed;
    ctf["difficulty"] = cfg.ctf.difficulty;

    JsonObject quotas               = doc["quotas"].to<JsonObject>();
    quotas["max_single_file_bytes"] = cfg.quotas.max_single_file_bytes;
    quotas["max_per_mac_bytes"]     = cfg.quotas.max_per_mac_bytes;
    quotas["sd_floor_percent"]      = cfg.quotas.sd_floor_percent;
    quotas["sd_floor_min_bytes"]    = cfg.quotas.sd_floor_min_bytes;

    JsonObject beacon         = doc["beacon"].to<JsonObject>();
    beacon["visibility_mode"] = cfg.beacon.visibility_mode;
    beacon["ttl_minutes"]     = cfg.beacon.ttl_minutes;
    beacon["status_label"]    = cfg.beacon.status_label;

    JsonObject sync          = doc["sync"].to<JsonObject>();
    sync["endpoint"]         = cfg.sync.endpoint;
    sync["chunk_size_bytes"] = cfg.sync.chunk_size_bytes;
    sync["http_timeout_ms"]  = cfg.sync.http_timeout_ms;

    const char* tmp_path = "/r00tstash/config.json.tmp";
    if (SD.exists(tmp_path)) {
        SD.remove(tmp_path);
    }

    File f = SD.open(tmp_path, FILE_WRITE);
    if (!f) {
        return false;
    }
    serializeJsonPretty(doc, f);
    f.println();
    f.close();

    if (SD.exists(SD_FILE_CONFIG)) {
        SD.remove(SD_FILE_CONFIG);
    }
    return SD.rename(tmp_path, SD_FILE_CONFIG);
}

bool StorageSD::writeReadmeVault(const NodeConfig& cfg, bool overwrite) {
    SpiLockGuard lock;
    if (!lock.locked()) {
        return false;
    }

    if (!overwrite && SD.exists(SD_FILE_README)) {
        return true;
    }

    uint32_t max_single_mb  = static_cast<uint32_t>(cfg.quotas.max_single_file_bytes / (1024ULL * 1024ULL));
    uint32_t max_per_mac_mb = static_cast<uint32_t>(cfg.quotas.max_per_mac_bytes / (1024ULL * 1024ULL));

    File f = SD.open(SD_FILE_README, FILE_WRITE);
    if (!f) {
        return false;
    }

    f.println("============================================================");
    f.println("  r00tstash // OFFLINE PIRATEBOX & DEAD DROP");
    f.println("============================================================");
    f.print("Node: ");
    f.println(cfg.node_handle);
    f.println("Welcome, traveler. You are connected to a self-contained,");
    f.println("off-grid ESP32-S3 stash node with NO internet access.");
    f.println();
    f.println("HOUSE RULES OF THE STASH:");
    f.println("1. Don't leech - drop a tool, guide, or sign signatures.txt.");
    f.println("2. All Member uploads are IMMUTABLE (no deletes/overwrites).");
    f.printf("3. Max file size: %lu MB | Max per-user quota: %lu MB.\n",
             static_cast<unsigned long>(max_single_mb),
             static_cast<unsigned long>(max_per_mac_mb));
    f.println("4. Downloads are served strictly as attachments (nosniff).");
    f.println("5. No malware, doxxing, or illegal content. Be excellent.");
    f.println("6. Claim your signed Proof-of-Pwn code later at:");
    f.print("   ");
    f.println(DEFAULT_HUB_URL);
    f.println("============================================================");
    f.close();
    return true;
}

bool StorageSD::ensureSignaturesFile() {
    static constexpr const char* kDefaultSignatures =
        "# r00tstash Guestbook & Proof-of-Pwn Ledger\n"
        "# Format: [boot_id:seq] <handle> | <claim_prefix> | <one-line message>\n";
    return ensureFileWithContent(SD_FILE_SIGNATURES, kDefaultSignatures);
}

uint64_t StorageSD::computeSafetyFloor(uint64_t total_bytes, const QuotaConfig& quotas) {
    uint64_t pct_floor = (total_bytes * quotas.sd_floor_percent) / 100ULL;
    return (pct_floor > quotas.sd_floor_min_bytes) ? pct_floor : quotas.sd_floor_min_bytes;
}

bool StorageSD::refreshVaultAndDiskStats(const NodeConfig& cfg, RuntimeStats& stats) {
    if (!mounted_) {
        return false;
    }

    SpiLockGuard lock;
    if (!lock.locked()) {
        return false;
    }

    uint32_t file_count = 0;
    File dir = SD.open(SD_DIR_VAULT);
    if (dir && dir.isDirectory()) {
        File entry = dir.openNextFile();
        while (entry) {
            if (!entry.isDirectory()) {
                String name = String(entry.name());
                int slash   = name.lastIndexOf('/');
                if (slash >= 0) {
                    name = name.substring(slash + 1);
                }
                // Exclude dotfiles (e.g. .part, .DS_Store) and README_VAULT.txt
                if (name.length() > 0 && !name.startsWith(".") &&
                    !name.equalsIgnoreCase("README_VAULT.txt")) {
                    file_count++;
                }
            }
            entry.close();
            entry = dir.openNextFile();
        }
        dir.close();
    }

    uint64_t total_bytes = SD.totalBytes();
    uint64_t used_bytes  = SD.usedBytes();
    uint64_t free_bytes  = (total_bytes >= used_bytes) ? (total_bytes - used_bytes) : 0;
    uint64_t floor_bytes = computeSafetyFloor(total_bytes, cfg.quotas);

    stats.vault_file_count    = file_count;
    stats.empty_vault_warning = (file_count == 0);
    stats.sd_total_bytes      = total_bytes;
    stats.sd_free_bytes       = free_bytes;
    stats.sd_floor_bytes      = floor_bytes;
    stats.vault_read_only     = stats.manual_vault_lock || (free_bytes <= floor_bytes);
    return true;
}

bool StorageSD::listVaultFilesLocked(std::vector<VaultFileEntry>& out_files) {
    out_files.clear();
    if (!mounted_) {
        return false;
    }

    SpiLockGuard lock;
    if (!lock.locked()) {
        return false;
    }

    File dir = SD.open(SD_DIR_VAULT);
    if (!dir || !dir.isDirectory()) {
        if (dir) {
            dir.close();
        }
        return false;
    }

    File entry = dir.openNextFile();
    while (entry) {
        if (!entry.isDirectory()) {
            String name = String(entry.name());
            int slash   = name.lastIndexOf('/');
            if (slash >= 0) {
                name = name.substring(slash + 1);
            }
            if (name.length() > 0 && !name.startsWith(".") &&
                !name.equalsIgnoreCase("README_VAULT.txt")) {
                VaultFileEntry item;
                item.name       = name;
                item.size_bytes = static_cast<uint64_t>(entry.size());
                out_files.push_back(item);
            }
        }
        entry.close();
        entry = dir.openNextFile();
    }
    dir.close();
    return true;
}

bool StorageSD::deleteVaultFileLocked(const String& raw_filename,
                                      String&       out_sanitized,
                                      uint64_t&     out_deleted_bytes) {
    out_deleted_bytes = 0;
    if (!mounted_) {
        return false;
    }
    String canonical;
    if (!sanitizeVaultFilename(raw_filename, out_sanitized, canonical)) {
        return false;
    }

    SpiLockGuard lock;
    if (!lock.locked()) {
        return false;
    }

    if (!SD.exists(canonical.c_str())) {
        return false;
    }
    File f = SD.open(canonical.c_str(), FILE_READ);
    if (!f) {
        return false;
    }
    if (f.isDirectory()) {
        f.close();
        return false;
    }
    out_deleted_bytes = static_cast<uint64_t>(f.size());
    f.close();
    return SD.remove(canonical.c_str());
}

bool StorageSD::checkDiskFloorLocked(const NodeConfig& cfg,
                                     RuntimeStats&     stats,
                                     uint64_t          additional_bytes) {
    if (!mounted_) {
        return false;
    }

    SpiLockGuard lock;
    if (!lock.locked()) {
        return false;
    }

    uint64_t total_bytes = SD.totalBytes();
    uint64_t used_bytes  = SD.usedBytes();
    uint64_t free_bytes  = (total_bytes >= used_bytes) ? (total_bytes - used_bytes) : 0;
    uint64_t floor_bytes = computeSafetyFloor(total_bytes, cfg.quotas);

    stats.sd_total_bytes = total_bytes;
    stats.sd_free_bytes  = free_bytes;
    stats.sd_floor_bytes = floor_bytes;

    if (free_bytes <= floor_bytes || (free_bytes - floor_bytes) < additional_bytes) {
        stats.vault_read_only = true;
        return false;
    }
    return true;
}

bool StorageSD::cleanupPartDirLocked() {
    if (!mounted_) {
        return false;
    }

    SpiLockGuard lock;
    if (!lock.locked()) {
        return false;
    }

    File dir = SD.open(SD_DIR_VAULT_PART);
    if (!dir || !dir.isDirectory()) {
        if (dir) {
            dir.close();
        }
        return false;
    }

    std::vector<String> to_remove;
    File entry = dir.openNextFile();
    while (entry) {
        if (!entry.isDirectory()) {
            String name = String(entry.name());
            int slash   = name.lastIndexOf('/');
            if (slash >= 0) {
                name = name.substring(slash + 1);
            }
            if (name.length() > 0) {
                to_remove.push_back(String(SD_DIR_VAULT_PART) + "/" + name);
            }
        }
        entry.close();
        entry = dir.openNextFile();
    }
    dir.close();

    for (const auto& p : to_remove) {
        SD.remove(p.c_str());
    }
    return true;
}

bool StorageSD::readAuditTailLocked(std::vector<String>& out_lines, size_t max_lines) {
    out_lines.clear();
    if (!mounted_ || max_lines == 0) {
        return false;
    }

    SpiLockGuard lock;
    if (!lock.locked()) {
        return false;
    }

    if (!SD.exists(SD_FILE_AUDIT_LOG)) {
        return true;
    }

    File f = SD.open(SD_FILE_AUDIT_LOG, FILE_READ);
    if (!f) {
        return false;
    }

    // Seek near end of file if large so reading audit tail stays fast and RAM-safe
    constexpr size_t kTailWindowBytes = 16384;
    size_t sz = f.size();
    if (sz > kTailWindowBytes) {
        f.seek(sz - kTailWindowBytes);
        // Discard partial first line after seek
        f.readStringUntil('\n');
    }

    while (f.available()) {
        String line = f.readStringUntil('\n');
        line.trim();
        if (line.length() > 0) {
            if (out_lines.size() >= max_lines) {
                out_lines.erase(out_lines.begin());
            }
            out_lines.push_back(line);
        }
    }
    f.close();
    return true;
}

bool StorageSD::readAuditDeltaLocked(uint32_t             after_seq,
                                     std::vector<String>& out_lines,
                                     uint32_t&            out_max_seq,
                                     bool&                out_has_more,
                                     size_t               max_entries) {
    out_lines.clear();
    out_max_seq  = after_seq;
    out_has_more = false;
    if (!mounted_ || max_entries == 0) {
        return false;
    }

    SpiLockGuard lock;
    if (!lock.locked()) {
        return false;
    }

    if (!SD.exists(SD_FILE_AUDIT_LOG)) {
        return true;
    }

    File f = SD.open(SD_FILE_AUDIT_LOG, FILE_READ);
    if (!f) {
        return false;
    }

    uint32_t fallback_seq = 0;
    while (f.available()) {
        String line = f.readStringUntil('\n');
        line.trim();
        if (line.length() == 0) {
            continue;
        }
        fallback_seq++;

        // Fast-path seq extraction ("seq":<N>) without full JSON deserialization
        uint32_t seq = fallback_seq;
        int pos = line.indexOf("\"seq\":");
        if (pos >= 0) {
            int start = pos + 6;
            while (start < static_cast<int>(line.length()) && line[start] == ' ') {
                start++;
            }
            uint32_t parsed = 0;
            bool has_digit  = false;
            while (start < static_cast<int>(line.length()) &&
                   line[start] >= '0' && line[start] <= '9') {
                parsed    = parsed * 10U + static_cast<uint32_t>(line[start] - '0');
                has_digit = true;
                start++;
            }
            if (has_digit) {
                seq = parsed;
            }
        }

        if (seq > after_seq) {
            if (out_lines.size() >= max_entries) {
                out_has_more = true;
                break;
            }
            out_lines.push_back(line);
            if (seq > out_max_seq) {
                out_max_seq = seq;
            }
        }
    }

    f.close();
    return true;
}

bool StorageSD::readSignaturesLocked(std::vector<String>& out_lines, size_t max_lines) {
    out_lines.clear();
    if (!mounted_ || max_lines == 0) {
        return false;
    }

    SpiLockGuard lock;
    if (!lock.locked()) {
        return false;
    }

    if (!SD.exists(SD_FILE_SIGNATURES)) {
        return true;
    }

    File f = SD.open(SD_FILE_SIGNATURES, FILE_READ);
    if (!f) {
        return false;
    }

    while (f.available()) {
        String line = f.readStringUntil('\n');
        line.trim();
        if (line.length() > 0 && !line.startsWith("#")) {
            if (out_lines.size() >= max_lines) {
                out_lines.erase(out_lines.begin());
            }
            out_lines.push_back(line);
        }
    }
    f.close();
    return true;
}

bool StorageSD::readSignaturesDeltaLocked(uint32_t                     after_sig_seq,
                                          std::vector<SignatureEntry>& out_entries,
                                          uint32_t&                    out_max_seq,
                                          bool&                        out_has_more,
                                          size_t                       max_entries) {
    out_entries.clear();
    out_max_seq  = after_sig_seq;
    out_has_more = false;
    if (!mounted_ || max_entries == 0) {
        return false;
    }

    SpiLockGuard lock;
    if (!lock.locked()) {
        return false;
    }

    if (!SD.exists(SD_FILE_SIGNATURES)) {
        return true;
    }

    File f = SD.open(SD_FILE_SIGNATURES, FILE_READ);
    if (!f) {
        return false;
    }

    uint32_t seq_idx = 0;
    while (f.available()) {
        String line = f.readStringUntil('\n');
        line.trim();
        if (line.length() == 0 || line.startsWith("#")) {
            continue;
        }
        seq_idx++;
        if (seq_idx <= after_sig_seq) {
            continue;
        }
        if (out_entries.size() >= max_entries) {
            out_has_more = true;
            break;
        }

        // Format: [boot_id:seq] <handle> | <claim_prefix> | <message>
        SignatureEntry entry;
        entry.seq = seq_idx;

        String body = line;
        int rb = line.indexOf(']');
        if (line.startsWith("[") && rb > 0) {
            body = line.substring(rb + 1);
            body.trim();
        }

        int p1 = body.indexOf('|');
        if (p1 >= 0) {
            entry.handle = body.substring(0, p1);
            entry.handle.trim();
            int p2 = body.indexOf('|', p1 + 1);
            if (p2 >= 0) {
                entry.claim_prefix = body.substring(p1 + 1, p2);
                entry.claim_prefix.trim();
                entry.message = body.substring(p2 + 1);
                entry.message.trim();
            } else {
                entry.message = body.substring(p1 + 1);
                entry.message.trim();
            }
        } else {
            entry.handle  = "anon";
            entry.message = body;
        }

        out_entries.push_back(entry);
        out_max_seq = seq_idx;
    }

    f.close();
    return true;
}

bool StorageSD::computeVaultFileSha256Locked(const String& canonical_path,
                                             String&       out_sha256_hex,
                                             uint64_t&     out_size_bytes) {
    out_sha256_hex = "";
    out_size_bytes = 0;
    if (!mounted_ || !canonical_path.startsWith(String(SD_DIR_VAULT) + "/") ||
        canonical_path.indexOf("..") >= 0) {
        return false;
    }

    SpiLockGuard lock;
    if (!lock.locked()) {
        return false;
    }

    File f = SD.open(canonical_path.c_str(), FILE_READ);
    if (!f || f.isDirectory()) {
        if (f) {
            f.close();
        }
        return false;
    }

    out_size_bytes = static_cast<uint64_t>(f.size());

    mbedtls_sha256_context sha;
    mbedtls_sha256_init(&sha);
    mbedtls_sha256_starts(&sha, 0);

    uint8_t buf[2048];
    while (f.available()) {
        size_t n = f.read(buf, sizeof(buf));
        if (n == 0) {
            break;
        }
        mbedtls_sha256_update(&sha, buf, n);
    }
    f.close();

    uint8_t digest[32] = {0};
    mbedtls_sha256_finish(&sha, digest);
    mbedtls_sha256_free(&sha);

    out_sha256_hex = NvsVault::bytesToHex(digest, sizeof(digest));
    return true;
}

bool StorageSD::readVaultFileChunkLocked(const String& canonical_path,
                                         uint64_t      offset,
                                         uint8_t*      out_buf,
                                         size_t        max_len,
                                         size_t&       out_bytes_read) {
    out_bytes_read = 0;
    if (!mounted_ || !out_buf || !canonical_path.startsWith(String(SD_DIR_VAULT) + "/") ||
        canonical_path.indexOf("..") >= 0) {
        return false;
    }

    SpiLockGuard lock;
    if (!lock.locked()) {
        return false;
    }

    File f = SD.open(canonical_path.c_str(), FILE_READ);
    if (!f || f.isDirectory()) {
        if (f) {
            f.close();
        }
        return false;
    }

    if (offset > static_cast<uint64_t>(f.size())) {
        f.close();
        return false;
    }
    if (offset > 0 && !f.seek(static_cast<uint32_t>(offset))) {
        f.close();
        return false;
    }

    size_t total_read = 0;
    while (total_read < max_len && f.available()) {
        size_t n = f.read(out_buf + total_read, max_len - total_read);
        if (n == 0) {
            break;
        }
        total_read += n;
    }
    f.close();
    out_bytes_read = total_read;
    return true;
}

bool StorageSD::hasSignatureForHandleLocked(const String& handle) {
    if (!mounted_ || handle.length() == 0) {
        return false;
    }

    SpiLockGuard lock;
    if (!lock.locked()) {
        return false;
    }

    if (!SD.exists(SD_FILE_SIGNATURES)) {
        return false;
    }

    File f = SD.open(SD_FILE_SIGNATURES, FILE_READ);
    if (!f) {
        return false;
    }

    String target = "] " + handle + " |";
    target.toLowerCase();
    bool found = false;
    while (f.available()) {
        String line = f.readStringUntil('\n');
        line.toLowerCase();
        if (line.indexOf(target) >= 0) {
            found = true;
            break;
        }
    }
    f.close();
    return found;
}

bool StorageSD::appendSignatureLineLocked(const String& line) {
    return appendLineLocked(SD_FILE_SIGNATURES, line);
}

bool StorageSD::appendLineLocked(const char* path, const String& line) {
    if (!mounted_ || !path) {
        return false;
    }
    String p(path);
    if (!p.startsWith("/r00tstash/") || p.indexOf("..") >= 0) {
        return false;
    }

    SpiLockGuard lock;
    if (!lock.locked()) {
        return false;
    }

    File f = SD.open(path, FILE_APPEND);
    if (!f) {
        return false;
    }
    f.println(line);
    f.close();
    return true;
}

void StorageSD::loadLastAuditAnchor(RuntimeStats& stats) {
    if (!SD.exists(SD_FILE_AUDIT_LOG)) {
        stats.audit_seq       = 0;
        stats.last_audit_hash = "0000000000000000000000000000000000000000000000000000000000000000";
        return;
    }

    File f = SD.open(SD_FILE_AUDIT_LOG, FILE_READ);
    if (!f) {
        return;
    }

    String last_line;
    uint32_t line_count = 0;
    while (f.available()) {
        String line = f.readStringUntil('\n');
        line.trim();
        if (line.length() > 0) {
            last_line = line;
            line_count++;
        }
    }
    f.close();

    if (last_line.length() > 0) {
        stats.audit_seq       = line_count;
        stats.last_audit_hash = NvsVault::sha256Hex(last_line);
        // Prefer exact seq field if present
        JsonDocument doc;
        if (!deserializeJson(doc, last_line) && doc["seq"].is<uint32_t>()) {
            stats.audit_seq = doc["seq"].as<uint32_t>();
        }
    }
}

bool StorageSD::appendAuditEvent(RuntimeStats& stats,
                                 const char*   evt,
                                 const char*   role,
                                 const char*   actor,
                                 const char*   mac_hash,
                                 const char*   path,
                                 uint64_t      bytes,
                                 int           status) {
    if (!mounted_) {
        return false;
    }

    SpiLockGuard lock;
    if (!lock.locked()) {
        return false;
    }

    uint32_t next_seq = stats.audit_seq + 1;
    String line;
    line.reserve(256);
    line += "{\"seq\":";
    line += String(next_seq);
    line += ",\"boot_id\":";
    line += String(stats.boot_id);
    line += ",\"uptime_ms\":";
    line += String(millis());
    line += ",\"evt\":\"";
    line += escapeJsonString(evt ? evt : "");
    line += "\",\"role\":\"";
    line += escapeJsonString(role ? role : "");
    line += "\",\"actor\":\"";
    line += escapeJsonString(actor ? actor : "");
    line += "\",\"mac_hash\":\"";
    line += escapeJsonString(mac_hash ? mac_hash : "");
    line += "\",\"path\":\"";
    line += escapeJsonString(path ? path : "");
    line += "\",\"bytes\":";
    line += String(static_cast<unsigned long long>(bytes));
    line += ",\"status\":";
    line += String(status);
    line += ",\"prev_hash\":\"";
    line += stats.last_audit_hash;
    line += "\"}";

    File f = SD.open(SD_FILE_AUDIT_LOG, FILE_APPEND);
    if (!f) {
        return false;
    }
    f.println(line);
    f.close();

    stats.audit_seq       = next_seq;
    stats.last_audit_hash = NvsVault::sha256Hex(line);
    return true;
}

bool StorageSD::readFileLocked(const char* path, String& out_content, size_t max_bytes) {
    if (!mounted_ || !path) {
        return false;
    }
    String p(path);
    if (!p.startsWith("/r00tstash/") || p.indexOf("..") >= 0) {
        return false;
    }

    SpiLockGuard lock;
    if (!lock.locked()) {
        return false;
    }

    if (!SD.exists(path)) {
        return false;
    }
    File f = SD.open(path, FILE_READ);
    if (!f) {
        return false;
    }
    size_t sz = f.size();
    if (sz > max_bytes) {
        f.close();
        return false;
    }
    out_content = "";
    out_content.reserve(sz + 1);
    while (f.available()) {
        char buf[256];
        size_t n = f.readBytes(buf, sizeof(buf));
        if (n == 0) {
            break;
        }
        out_content.concat(buf, n);
    }
    f.close();
    return true;
}

bool StorageSD::writeFileAtomicLocked(const char* path, const String& content) {
    if (!mounted_ || !path) {
        return false;
    }
    String p(path);
    if (!p.startsWith("/r00tstash/") || p.indexOf("..") >= 0) {
        return false;
    }

    SpiLockGuard lock;
    if (!lock.locked()) {
        return false;
    }

    String tmp_path = p + ".tmp";
    if (SD.exists(tmp_path.c_str())) {
        SD.remove(tmp_path.c_str());
    }
    File f = SD.open(tmp_path.c_str(), FILE_WRITE);
    if (!f) {
        return false;
    }
    size_t written = f.write(reinterpret_cast<const uint8_t*>(content.c_str()), content.length());
    f.close();
    if (written != content.length()) {
        SD.remove(tmp_path.c_str());
        return false;
    }

    if (SD.exists(path)) {
        SD.remove(path);
    }
    return SD.rename(tmp_path.c_str(), path);
}

bool StorageSD::sanitizeVaultFilename(const String& raw_input,
                                      String&       out_sanitized,
                                      String&       out_canonical_path) {
    // Reject empty or overly long inputs before decoding
    if (raw_input.length() == 0 || raw_input.length() > 192) {
        return false;
    }

    // Single-pass URL decode; reject malformed or double-encoded % sequences
    String decoded;
    decoded.reserve(raw_input.length());
    for (size_t i = 0; i < raw_input.length(); ++i) {
        char c = raw_input[i];
        if (c == '%') {
            if (i + 2 >= raw_input.length()) {
                return false;
            }
            auto hexVal = [](char h) -> int {
                if (h >= '0' && h <= '9') return h - '0';
                if (h >= 'a' && h <= 'f') return 10 + (h - 'a');
                if (h >= 'A' && h <= 'F') return 10 + (h - 'A');
                return -1;
            };
            int hi = hexVal(raw_input[i + 1]);
            int lo = hexVal(raw_input[i + 2]);
            if (hi < 0 || lo < 0) {
                return false;
            }
            char dc = static_cast<char>((hi << 4) | lo);
            if (dc == '%' || dc == '\0') {
                return false;  // Reject double-encoding or null bytes
            }
            decoded += dc;
            i += 2;
        } else {
            if (c == '\0') {
                return false;
            }
            decoded += c;
        }
    }

    if (decoded.length() == 0 || decoded.length() > 64) {
        return false;
    }

    // Reject path separators, traversal sequences, leading dot, control chars
    if (decoded.indexOf("..") >= 0 || decoded.indexOf('/') >= 0 || decoded.indexOf('\\') >= 0) {
        return false;
    }
    if (decoded[0] == '.') {
        return false;
    }

    // Strict allowlist: ^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$
    auto isAlphaNum = [](char c) {
        return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9');
    };
    if (!isAlphaNum(decoded[0])) {
        return false;
    }
    for (size_t i = 1; i < decoded.length(); ++i) {
        char c = decoded[i];
        if (!isAlphaNum(c) && c != '.' && c != '_' && c != '-') {
            return false;
        }
    }

    // Reject Windows / FAT32 reserved device names
    int dot_pos = decoded.indexOf('.');
    String base = (dot_pos >= 0) ? decoded.substring(0, dot_pos) : decoded;
    base.toUpperCase();
    if (isReservedFatName(base)) {
        return false;
    }

    String canonical = String(SD_DIR_VAULT) + "/" + decoded;
    if (!canonical.startsWith(String(SD_DIR_VAULT) + "/")) {
        return false;
    }

    out_sanitized      = decoded;
    out_canonical_path = canonical;
    return true;
}

String StorageSD::generateRandomHex(size_t num_bytes) {
    static constexpr char kHex[] = "0123456789abcdef";
    uint8_t buf[32];
    if (num_bytes > sizeof(buf)) {
        num_bytes = sizeof(buf);
    }
    esp_fill_random(buf, num_bytes);
    String out;
    out.reserve(num_bytes * 2);
    for (size_t i = 0; i < num_bytes; ++i) {
        out += kHex[(buf[i] >> 4) & 0x0F];
        out += kHex[buf[i] & 0x0F];
    }
    return out;
}

String StorageSD::escapeJsonString(const String& s) {
    String out;
    out.reserve(s.length() + 8);
    for (size_t i = 0; i < s.length(); ++i) {
        char c = s[i];
        if (c == '"' || c == '\\') {
            out += '\\';
            out += c;
        } else if (c >= 0x20 && c <= 0x7E) {
            out += c;
        }
    }
    return out;
}

}  // namespace r00t
