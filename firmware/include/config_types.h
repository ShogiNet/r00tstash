#pragma once

#include <Arduino.h>
#include <cstdint>

namespace r00t {

// Canonical SD card paths (strictly beneath /r00tstash/)
constexpr const char* SD_ROOT              = "/r00tstash";
constexpr const char* SD_DIR_VAULT         = "/r00tstash/vault";
constexpr const char* SD_DIR_VAULT_PART    = "/r00tstash/vault/.part";
constexpr const char* SD_DIR_CHAT          = "/r00tstash/chat";
constexpr const char* SD_DIR_LOGS          = "/r00tstash/logs";
constexpr const char* SD_DIR_WEB           = "/r00tstash/web";

constexpr const char* SD_FILE_CONFIG       = "/r00tstash/config.json";
constexpr const char* SD_FILE_README       = "/r00tstash/README_VAULT.txt";
constexpr const char* SD_FILE_SIGNATURES   = "/r00tstash/signatures.txt";
constexpr const char* SD_FILE_CHAT_LOG     = "/r00tstash/chat/messages.jsonl";
constexpr const char* SD_FILE_AUDIT_LOG    = "/r00tstash/logs/audit.jsonl";
constexpr const char* SD_FILE_QUOTAS       = "/r00tstash/logs/quotas.json";
constexpr const char* SD_FILE_SESSIONS     = "/r00tstash/logs/sessions.json";
constexpr const char* SD_FILE_SYNC_STATE   = "/r00tstash/logs/sync_state.json";

// Hardware & Power Defaults
constexpr const char* DEFAULT_NODE_HANDLE       = "r00tstash Node";
constexpr const char* DEFAULT_WIFI_SSID         = "R00T_ST4SH // [PWN_M3]";
constexpr const char* DEFAULT_AP_IP             = "192.168.4.1";
constexpr const char* DEFAULT_HUB_URL           = "https://r00tstash.cloud.run";
constexpr uint32_t    DEFAULT_SYNC_TIMEOUT_MS   = 20000;  // 15-20s for Cloud Run cold starts
constexpr uint8_t     DEFAULT_WIFI_CHANNEL      = 6;
constexpr uint8_t     DEFAULT_MAX_CLIENTS       = 8;
constexpr float       TX_POWER_MIN_DBM          = 2.0f;
constexpr float       TX_POWER_MAX_DBM          = 19.5f;
constexpr float       TX_POWER_NORMAL_DBM       = 19.5f;
constexpr float       TX_POWER_CONVENTION_DBM   = 10.0f;
constexpr uint16_t    DEFAULT_TFT_SLEEP_SEC     = 20;
constexpr uint32_t    DEFAULT_CPU_IDLE_MHZ      = 80;
constexpr uint32_t    DEFAULT_CPU_ACTIVE_MHZ    = 240;

// Quotas & Safety Floor Defaults
constexpr uint64_t    DEFAULT_MAX_SINGLE_BYTES  = 5ULL * 1024ULL * 1024ULL;    // 5 MiB
constexpr uint64_t    DEFAULT_MAX_PER_MAC_BYTES = 25ULL * 1024ULL * 1024ULL;   // 25 MiB
constexpr uint8_t     DEFAULT_SD_FLOOR_PERCENT  = 15;
constexpr uint64_t    DEFAULT_SD_FLOOR_MIN      = 256ULL * 1024ULL * 1024ULL;  // 256 MiB

enum class HardwareModel : uint8_t {
    UNKNOWN = 0,
    CARDPUTER_V1_1,
    CARDPUTER_ADV
};

struct WifiConfig {
    String   ssid                    = DEFAULT_WIFI_SSID;
    uint8_t  channel                 = DEFAULT_WIFI_CHANNEL;
    String   ap_ip                   = DEFAULT_AP_IP;
    uint8_t  max_clients             = DEFAULT_MAX_CLIENTS;
    float    tx_power_normal_dbm     = TX_POWER_NORMAL_DBM;
    float    tx_power_convention_dbm = TX_POWER_CONVENTION_DBM;
    bool     has_tx_power_custom     = false;
    float    tx_power_custom_dbm     = TX_POWER_CONVENTION_DBM;
};

struct PowerConfig {
    bool     convention_mode_default = true;
    uint16_t tft_sleep_sec           = DEFAULT_TFT_SLEEP_SEC;
    uint32_t cpu_idle_mhz            = DEFAULT_CPU_IDLE_MHZ;
    uint32_t cpu_active_mhz          = DEFAULT_CPU_ACTIVE_MHZ;
};

struct CtfConfig {
    bool   enabled    = true;
    String ctf_seed   = "";
    String difficulty = "standard";
};

struct QuotaConfig {
    uint64_t max_single_file_bytes = DEFAULT_MAX_SINGLE_BYTES;
    uint64_t max_per_mac_bytes     = DEFAULT_MAX_PER_MAC_BYTES;
    uint8_t  sd_floor_percent      = DEFAULT_SD_FLOOR_PERCENT;
    uint64_t sd_floor_min_bytes    = DEFAULT_SD_FLOOR_MIN;
};

struct BeaconConfig {
    String   visibility_mode = "ghost";  // Privacy default: "ghost" (never "public" unless opted in)
    uint16_t ttl_minutes     = 30;
    String   status_label    = "Roaming Node";
};

struct SyncConfig {
    String   endpoint         = DEFAULT_HUB_URL;
    uint32_t chunk_size_bytes = 65536;
    uint32_t http_timeout_ms  = DEFAULT_SYNC_TIMEOUT_MS;
};

// Strictly non-secret configuration serialized to /r00tstash/config.json
struct NodeConfig {
    uint8_t      schema_version = 1;
    String       node_id        = "";
    String       node_handle    = DEFAULT_NODE_HANDLE;
    String       ed25519_pubkey = "";
    WifiConfig   wifi;
    PowerConfig  power;
    CtfConfig    ctf;
    QuotaConfig  quotas;
    BeaconConfig beacon;
    SyncConfig   sync;
};

// Live telemetry tracked in RAM
struct RuntimeStats {
    HardwareModel hw_model            = HardwareModel::UNKNOWN;
    uint16_t      boot_id             = 0;
    uint32_t      connected_stas      = 0;
    uint32_t      unique_visitors     = 0;
    uint32_t      ctf_solves          = 0;
    uint32_t      registered_members  = 0;
    uint32_t      vault_file_count    = 0;
    bool          empty_vault_warning = true;
    bool          vault_read_only     = false;
    bool          manual_vault_lock   = false;
    uint64_t      sd_total_bytes      = 0;
    uint64_t      sd_free_bytes       = 0;
    uint64_t      sd_floor_bytes      = DEFAULT_SD_FLOOR_MIN;
    int32_t       battery_percent     = 100;
    bool          battery_charging    = false;
    float         active_tx_dbm       = TX_POWER_CONVENTION_DBM;
    bool          convention_mode     = true;
    uint32_t      current_cpu_mhz     = DEFAULT_CPU_ACTIVE_MHZ;
    uint32_t      audit_seq           = 0;
    String        last_audit_hash     = "0000000000000000000000000000000000000000000000000000000000000000";
};

}  // namespace r00t
