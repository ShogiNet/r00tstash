#pragma once

#include <Arduino.h>
#include "config_types.h"
#include "nvs_vault.h"
#include "storage_sd.h"

namespace r00t {

// Interactive on-device setup wizard rendered on the Cardputer 240x135 TFT
// and driven by the 56-key Cardputer keyboard (universal across v1.1 and ADV).
// Collects:
//   1. Node Name (e.g., "Shogi's r00tstash")
//   2. Wi-Fi SSID (default: R00T_ST4SH // [PWN_M3])
//   3. Per-user upload limit (MB)
//   4. Admin PIN (salted PBKDF2-HMAC-SHA256 stored strictly in ESP32-S3 NVS)
//   5. One-time offline recovery display of the NVS AES-256-GCM backup master key
class SetupWizard {
public:
    static bool run(NodeConfig& cfg, NvsVault& vault, StorageSD& storage, RuntimeStats& stats);

private:
    enum class PromptResult : uint8_t {
        SUBMIT = 0,
        BACK   = 1
    };

    static PromptResult promptTextField(const char*   title,
                                        const char*   hint,
                                        String&       in_out_value,
                                        size_t        min_len,
                                        size_t        max_len,
                                        bool          numeric_only,
                                        bool          masked,
                                        bool          allow_back,
                                        const char*   step_badge,
                                        const char*   enter_label  = "Next",
                                        const String& error_banner = "");

    static void runOneTimeBackupKeyScreen(NvsVault& vault);
    static void drawWizardHeader(const char* title, const char* step_badge);
};

}  // namespace r00t
