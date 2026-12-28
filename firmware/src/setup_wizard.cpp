#include "setup_wizard.h"

#include <M5Cardputer.h>
#include "ui_theme.h"

namespace r00t {

void SetupWizard::drawWizardHeader(const char* title, const char* step_badge) {
    auto& d = M5Cardputer.Display;
    d.fillScreen(theme::BG_BLACK);
    d.setTextFont(1);
    d.setTextSize(1);

    d.fillRect(0, 0, theme::SCREEN_W, 14, theme::MUTED_GREEN);
    d.setTextColor(theme::PHOSPHOR, theme::MUTED_GREEN);
    d.setCursor(4, 3);
    d.print("r00tstash // SETUP WIZARD");

    int badge_w = static_cast<int>(strlen(step_badge)) * 6;
    d.setCursor(theme::SCREEN_W - badge_w - 4, 3);
    d.print(step_badge);

    d.setTextColor(theme::PHOSPHOR, theme::BG_BLACK);
    d.setCursor(4, 20);
    d.print(title);
    d.drawFastHLine(0, 31, theme::SCREEN_W, theme::MUTED_GREEN);
}

String SetupWizard::promptTextField(const char*   title,
                                    const char*   hint,
                                    const String& initial_value,
                                    size_t        min_len,
                                    size_t        max_len,
                                    bool          numeric_only,
                                    bool          masked,
                                    const char*   step_badge,
                                    const String& error_banner) {
    auto&  d            = M5Cardputer.Display;
    String value        = initial_value;
    String local_error  = error_banner;
    bool   needs_redraw = true;
    bool   cursor_on    = true;
    uint32_t last_blink = millis();

    // Debounce any key still held from previous step
    delay(150);

    while (true) {
        M5Cardputer.update();

        uint32_t now = millis();
        if (now - last_blink >= 450) {
            cursor_on    = !cursor_on;
            last_blink   = now;
            needs_redraw = true;
        }

        if (M5Cardputer.Keyboard.isChange() && M5Cardputer.Keyboard.isPressed()) {
            auto st = M5Cardputer.Keyboard.keysState();

            // Fn + Backspace clears field rapidly
            if (st.fn && st.del) {
                value        = "";
                local_error  = "";
                needs_redraw = true;
            } else if (st.del) {
                if (value.length() > 0) {
                    value.remove(value.length() - 1);
                    local_error  = "";
                    needs_redraw = true;
                }
            } else if (st.enter) {
                if (value.length() < min_len) {
                    local_error  = "Min length: " + String(min_len) + " chars";
                    needs_redraw = true;
                } else {
                    return value;
                }
            } else if (!st.fn) {
                for (char c : st.word) {
                    if (value.length() >= max_len) {
                        break;
                    }
                    if (numeric_only) {
                        if (c >= '0' && c <= '9') {
                            value += c;
                            local_error  = "";
                            needs_redraw = true;
                        }
                    } else if (c >= 0x20 && c <= 0x7E) {
                        value += c;
                        local_error  = "";
                        needs_redraw = true;
                    }
                }
            }
        }

        if (needs_redraw) {
            drawWizardHeader(title, step_badge);

            d.setTextColor(theme::DIM_GREEN, theme::BG_BLACK);
            d.setCursor(4, 37);
            d.print(hint);

            // Input box
            d.drawRect(4, 52, theme::SCREEN_W - 8, 24, theme::PHOSPHOR);
            d.fillRect(5, 53, theme::SCREEN_W - 10, 22, theme::BG_BLACK);

            String shown;
            if (masked) {
                shown.reserve(value.length());
                for (size_t i = 0; i < value.length(); ++i) {
                    shown += '*';
                }
            } else {
                shown = value;
            }

            // Horizontal scroll window (35 chars visible inside input box)
            constexpr size_t kVisibleChars = 35;
            if (shown.length() > kVisibleChars) {
                shown = shown.substring(shown.length() - kVisibleChars);
            }

            d.setTextColor(theme::PHOSPHOR, theme::BG_BLACK);
            d.setCursor(8, 60);
            d.print(shown);
            if (cursor_on) {
                d.print("_");
            }

            if (local_error.length() > 0) {
                d.setTextColor(theme::WARN_AMBER, theme::BG_BLACK);
                d.setCursor(4, 84);
                d.print("! ");
                d.print(local_error);
            } else {
                d.setTextColor(theme::DIM_GREEN, theme::BG_BLACK);
                d.setCursor(4, 84);
                d.printf("Length: %u / %u", static_cast<unsigned>(value.length()), static_cast<unsigned>(max_len));
            }

            d.drawFastHLine(0, 114, theme::SCREEN_W, theme::MUTED_GREEN);
            d.setTextColor(theme::DIM_GREEN, theme::BG_BLACK);
            d.setCursor(4, 120);
            d.print("[Enter] Next  [Del] Edit  [Fn+Del] Clear");

            needs_redraw = false;
        }

        delay(15);
    }
}

void SetupWizard::runOneTimeBackupKeyScreen(NvsVault& vault) {
    String grouped_b32;
    String checksum;
    String qr_payload;
    if (!vault.getOneTimeRecoveryDisplay(grouped_b32, checksum, qr_payload)) {
        return;  // Already shown & latched previously
    }

    auto& d = M5Cardputer.Display;
    d.fillScreen(theme::BG_BLACK);
    d.setTextFont(1);
    d.setTextSize(1);

    // Warning banner
    d.fillRect(0, 0, theme::SCREEN_W, 13, theme::WARN_AMBER);
    d.setTextColor(theme::BG_BLACK, theme::WARN_AMBER);
    d.setCursor(6, 3);
    d.print("!! BACKUP KEY (SHOWN ONCE ONLY) !!");

    // Left-side QR code on white quiet zone (84x84 px)
    d.fillRect(4, 17, 86, 86, theme::TEXT_WHITE);
    d.qrcode(qr_payload.c_str(), 7, 20, 80, 5);

    // Right-side formatted Crockford Base32 groups (wrap ~19 chars per line)
    d.setTextColor(theme::PHOSPHOR, theme::BG_BLACK);
    int y = 18;
    size_t pos = 0;
    while (pos < grouped_b32.length() && y <= 68) {
        size_t take = 20;
        if (pos + take > grouped_b32.length()) {
            take = grouped_b32.length() - pos;
        }
        String line = grouped_b32.substring(pos, pos + take);
        if (line.startsWith("-")) {
            line = line.substring(1);
        }
        d.setCursor(96, y);
        d.print(line);
        pos += take;
        y += 10;
    }

    d.setTextColor(theme::WARN_AMBER, theme::BG_BLACK);
    d.setCursor(96, 78);
    d.print("CHK: ");
    d.print(checksum);

    d.setTextColor(theme::DIM_GREEN, theme::BG_BLACK);
    d.setCursor(96, 90);
    d.print("Save offline now!");
    d.setCursor(96, 99);
    d.print("Never shown again.");

    // Hold-Enter 2s confirmation progress bar
    d.setTextColor(theme::PHOSPHOR, theme::BG_BLACK);
    d.setCursor(4, 108);
    d.print("[HOLD ENTER 2s TO CONFIRM SAVED]");
    d.drawRect(4, 120, theme::SCREEN_W - 8, 10, theme::PHOSPHOR);

    delay(250);  // Clear any prior Enter press

    constexpr uint32_t kHoldTargetMs = 2000;
    uint32_t           hold_start    = 0;
    bool               holding       = false;
    int                last_bar_w    = -1;

    while (true) {
        M5Cardputer.update();
        bool enter_down = M5Cardputer.Keyboard.keysState().enter;

        if (enter_down) {
            if (!holding) {
                holding    = true;
                hold_start = millis();
            }
            uint32_t elapsed = millis() - hold_start;
            int bar_w = static_cast<int>((min(elapsed, kHoldTargetMs) * (theme::SCREEN_W - 12)) / kHoldTargetMs);
            if (bar_w != last_bar_w) {
                d.fillRect(6, 122, bar_w, 6, theme::PHOSPHOR);
                last_bar_w = bar_w;
            }
            if (elapsed >= kHoldTargetMs) {
                vault.markBackupKeyShown();
                break;
            }
        } else if (holding) {
            holding    = false;
            last_bar_w = 0;
            d.fillRect(6, 122, theme::SCREEN_W - 12, 6, theme::BG_BLACK);
        }

        delay(20);
    }
}

bool SetupWizard::run(NodeConfig& cfg, NvsVault& vault, StorageSD& storage, RuntimeStats& stats) {
    const char* total_steps = vault.isBackupKeyShown() ? "4" : "5";

    // Step 1: Node Name
    String badge1 = String("1/") + total_steps;
    String node_name = promptTextField(
        "Node Name",
        "e.g. Shogi's r00tstash",
        cfg.node_handle.length() > 0 ? cfg.node_handle : String(DEFAULT_NODE_HANDLE),
        2,
        28,
        false,
        false,
        badge1.c_str());
    node_name.trim();
    if (node_name.length() >= 2) {
        cfg.node_handle = node_name;
    }

    // Step 2: Wi-Fi SSID (default R00T_ST4SH // [PWN_M3])
    String badge2 = String("2/") + total_steps;
    String ssid = promptTextField(
        "Wi-Fi AP SSID",
        "Default: R00T_ST4SH // [PWN_M3]",
        cfg.wifi.ssid.length() > 0 ? cfg.wifi.ssid : String(DEFAULT_WIFI_SSID),
        1,
        32,
        false,
        false,
        badge2.c_str());
    ssid.trim();
    if (ssid.length() >= 1) {
        cfg.wifi.ssid = ssid;
    }

    // Step 3: Per-User Upload Limit (MB)
    String badge3 = String("3/") + total_steps;
    uint32_t current_mb = static_cast<uint32_t>(cfg.quotas.max_per_mac_bytes / (1024ULL * 1024ULL));
    if (current_mb < 5 || current_mb > 512) {
        current_mb = 25;
    }
    String limit_err;
    uint32_t chosen_mb = current_mb;
    while (true) {
        String raw_mb = promptTextField(
            "Per-User Upload Limit (MB)",
            "Range: 5 - 512 MB (default 25)",
            String(chosen_mb),
            1,
            3,
            true,
            false,
            badge3.c_str(),
            limit_err);
        long parsed = raw_mb.toInt();
        if (parsed >= 5 && parsed <= 512) {
            chosen_mb = static_cast<uint32_t>(parsed);
            break;
        }
        limit_err = "Enter value between 5 and 512 MB";
    }
    cfg.quotas.max_per_mac_bytes = static_cast<uint64_t>(chosen_mb) * 1024ULL * 1024ULL;
    if (cfg.quotas.max_single_file_bytes > cfg.quotas.max_per_mac_bytes) {
        cfg.quotas.max_single_file_bytes = cfg.quotas.max_per_mac_bytes;
    }

    // Step 4: Admin PIN (stored strictly as PBKDF2-HMAC-SHA256 hash in ESP32-S3 NVS)
    String badge4 = String("4/") + total_steps;
    String pin_err;
    while (true) {
        String pin1 = promptTextField(
            "Set Admin PIN (NVS Only)",
            "4-16 chars (never saved to SD)",
            "",
            4,
            16,
            false,
            true,
            badge4.c_str(),
            pin_err);
        String pin2 = promptTextField(
            "Confirm Admin PIN",
            "Re-enter Admin PIN to verify",
            "",
            4,
            16,
            false,
            true,
            badge4.c_str());

        if (pin1 == pin2) {
            if (vault.setAdminPin(pin1)) {
                break;
            }
            pin_err = "NVS write error, retry";
        } else {
            pin_err = "PINs did not match, try again";
        }
    }

    // Step 5: One-time backup master key recovery screen (first boot only)
    if (!vault.isBackupKeyShown()) {
        runOneTimeBackupKeyScreen(vault);
    }

    // Persist non-secret config.json and refresh README_VAULT.txt with new quota rules
    storage.saveConfig(cfg);
    storage.writeReadmeVault(cfg, true);
    vault.markSetupComplete();

    storage.appendAuditEvent(
        stats,
        "SETUP_WIZARD_COMPLETE",
        "Admin",
        cfg.node_handle.c_str(),
        "",
        SD_FILE_CONFIG,
        0,
        200);

    // Confirmation splash
    auto& d = M5Cardputer.Display;
    d.fillScreen(theme::BG_BLACK);
    d.setTextFont(1);
    d.setTextSize(1);
    d.setTextColor(theme::PHOSPHOR, theme::BG_BLACK);
    d.setCursor(16, 46);
    d.print("SETUP COMPLETE // BOOTING AP");
    d.setTextColor(theme::DIM_GREEN, theme::BG_BLACK);
    d.setCursor(16, 64);
    d.print("Node: ");
    d.print(cfg.node_handle);
    d.setCursor(16, 78);
    d.printf("Quota: %lu MB/user | PIN: NVS OK", static_cast<unsigned long>(chosen_mb));
    delay(1100);

    return true;
}

}  // namespace r00t
