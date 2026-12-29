#include "setup_wizard.h"

#include <M5Cardputer.h>
#include "ui_theme.h"

namespace r00t {

void SetupWizard::drawWizardHeader(const char* title, const char* step_badge) {
    auto& d = M5Cardputer.Display;
    d.fillScreen(theme::BG_BLACK);
    d.setTextWrap(false);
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

SetupWizard::PromptResult SetupWizard::promptTextField(const char*   title,
                                                       const char*   hint,
                                                       String&       in_out_value,
                                                       size_t        min_len,
                                                       size_t        max_len,
                                                       bool          numeric_only,
                                                       bool          masked,
                                                       bool          allow_back,
                                                       const char*   step_badge,
                                                       const char*   enter_label,
                                                       const String& error_banner) {
    auto&    d            = M5Cardputer.Display;
    String   value        = in_out_value;
    String   local_error  = error_banner;
    bool     needs_redraw = true;
    bool     cursor_on    = true;
    uint32_t last_blink   = millis();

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

            // Check Esc (Cardputer top-left Esc/`/~ key, both bare and Fn+Esc)
            bool esc_pressed = false;
            for (char c : st.word) {
                if (c == 0x1B || c == '`' || (st.fn && c == '~')) {
                    esc_pressed = true;
                    break;
                }
            }

            if (esc_pressed) {
                if (allow_back) {
                    in_out_value = value;
                    return PromptResult::BACK;
                }
            } else if (st.fn && st.del) {
                // Fn + Backspace clears field rapidly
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
                    in_out_value = value;
                    return PromptResult::SUBMIT;
                }
            } else if (!st.fn) {
                for (char c : st.word) {
                    if (value.length() >= max_len) {
                        break;
                    }
                    if (c == '`' || c == 0x1B) {
                        continue;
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

            // Input box (232x24 px inside 240x135)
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
            d.setCursor(4, 121);
            if (allow_back) {
                d.printf("[Enter]%s [Esc]Back [Fn+Del]Clr", enter_label);
            } else {
                d.printf("[Enter]%s [Del]Edit [Fn+Del]Clr", enter_label);
            }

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
    d.setTextWrap(false);
    d.setTextFont(1);
    d.setTextSize(1);

    // Warning banner (34 chars * 6 = 204 px, centered cleanly in 240 px)
    d.fillRect(0, 0, theme::SCREEN_W, 13, theme::WARN_AMBER);
    d.setTextColor(theme::BG_BLACK, theme::WARN_AMBER);
    d.setCursor(18, 3);
    d.print("!! BACKUP KEY (SHOWN ONCE ONLY) !!");

    // Left-side QR code on white quiet zone (84x84 px box: x=4..88, y=17..101)
    d.fillRect(4, 17, 84, 84, theme::TEXT_WHITE);
    d.qrcode(qr_payload.c_str(), 7, 20, 78, 5);

    // Right-side formatted Crockford Base32 groups (x=94..238 => 24 chars max).
    // Split on '-' boundaries with 4 groups (19 chars = 114 px) per line so groups never wrap over QR.
    d.setTextColor(theme::PHOSPHOR, theme::BG_BLACK);
    int    y            = 18;
    String current_line = "";
    int    groups_on_ln = 0;
    size_t start        = 0;
    while (start < grouped_b32.length()) {
        int dash = grouped_b32.indexOf('-', static_cast<unsigned int>(start));
        String grp = (dash < 0) ? grouped_b32.substring(start) : grouped_b32.substring(start, dash);
        if (groups_on_ln > 0) {
            current_line += "-";
        }
        current_line += grp;
        groups_on_ln++;

        bool is_last = (dash < 0);
        if (groups_on_ln == 4 || is_last) {
            if (y <= 58) {
                d.setCursor(94, y);
                d.print(current_line);
                y += 10;
            }
            current_line = "";
            groups_on_ln = 0;
        }
        if (is_last) {
            break;
        }
        start = static_cast<size_t>(dash) + 1;
    }

    d.setTextColor(theme::WARN_AMBER, theme::BG_BLACK);
    d.setCursor(94, 62);
    d.print("CHK: ");
    d.print(checksum);

    d.setTextColor(theme::DIM_GREEN, theme::BG_BLACK);
    d.setCursor(94, 76);
    d.print("Save offline now!");
    d.setCursor(94, 86);
    d.print("Never shown again.");

    // Hold-Enter 2s confirmation progress bar (32 chars * 6 = 192 px, centered at x=24)
    d.setTextColor(theme::PHOSPHOR, theme::BG_BLACK);
    d.setCursor(24, 107);
    d.print("[HOLD ENTER 2s TO CONFIRM SAVED]");
    d.drawRect(4, 119, theme::SCREEN_W - 8, 10, theme::PHOSPHOR);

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
                d.fillRect(6, 121, bar_w, 6, theme::PHOSPHOR);
                last_bar_w = bar_w;
            }
            if (elapsed >= kHoldTargetMs) {
                vault.markBackupKeyShown();
                break;
            }
        } else if (holding) {
            holding    = false;
            last_bar_w = 0;
            d.fillRect(6, 121, theme::SCREEN_W - 12, 6, theme::BG_BLACK);
        }

        delay(20);
    }
}

bool SetupWizard::run(NodeConfig& cfg, NvsVault& vault, StorageSD& storage, RuntimeStats& stats) {
    const char* total_steps = vault.isBackupKeyShown() ? "4" : "5";

    // Draft fields preserved across Esc back-navigation
    String node_name = cfg.node_handle.length() > 0 ? cfg.node_handle : String(DEFAULT_NODE_HANDLE);
    String ssid      = cfg.wifi.ssid.length() > 0 ? cfg.wifi.ssid : String(DEFAULT_WIFI_SSID);

    uint32_t initial_mb = static_cast<uint32_t>(cfg.quotas.max_per_mac_bytes / (1024ULL * 1024ULL));
    if (initial_mb < 5 || initial_mb > 512) {
        initial_mb = 25;
    }
    String   quota_str = String(initial_mb);
    uint32_t chosen_mb = initial_mb;
    String   limit_err;

    String pin1;
    String pin2;
    String pin_err;

    int step = 0;
    while (step < 5) {
        if (step == 0) {
            // Step 1: Node Name
            String badge1 = String("1/") + total_steps;
            promptTextField(
                "Node Name",
                "e.g. Shogi's r00tstash",
                node_name,
                2,
                28,
                false,
                false,
                false,
                badge1.c_str(),
                "Next");
            node_name.trim();
            if (node_name.length() >= 2) {
                step = 1;
            }
        } else if (step == 1) {
            // Step 2: Wi-Fi SSID (default R00T_ST4SH // [PWN_M3])
            String badge2 = String("2/") + total_steps;
            PromptResult res = promptTextField(
                "Wi-Fi AP SSID",
                "Default: R00T_ST4SH // [PWN_M3]",
                ssid,
                1,
                32,
                false,
                false,
                true,
                badge2.c_str(),
                "Next");
            if (res == PromptResult::BACK) {
                step = 0;
            } else {
                ssid.trim();
                if (ssid.length() >= 1) {
                    step = 2;
                }
            }
        } else if (step == 2) {
            // Step 3: Per-User Upload Limit (MB)
            String badge3 = String("3/") + total_steps;
            PromptResult res = promptTextField(
                "Per-User Upload Limit (MB)",
                "Range: 5 - 512 MB (default 25)",
                quota_str,
                1,
                3,
                true,
                false,
                true,
                badge3.c_str(),
                "Next",
                limit_err);
            if (res == PromptResult::BACK) {
                limit_err = "";
                step      = 1;
            } else {
                long parsed = quota_str.toInt();
                if (parsed >= 5 && parsed <= 512) {
                    chosen_mb = static_cast<uint32_t>(parsed);
                    quota_str = String(chosen_mb);
                    limit_err = "";
                    step      = 3;
                } else {
                    limit_err = "Enter value between 5 and 512 MB";
                }
            }
        } else if (step == 3) {
            // Step 4a: Set Admin PIN (stored strictly as PBKDF2-HMAC-SHA256 hash in ESP32-S3 NVS)
            String badge4 = String("4/") + total_steps;
            PromptResult res = promptTextField(
                "Set Admin PIN (NVS Only)",
                "4-16 chars (never saved to SD)",
                pin1,
                4,
                16,
                false,
                true,
                true,
                badge4.c_str(),
                "Next",
                pin_err);
            if (res == PromptResult::BACK) {
                pin_err = "";
                step    = 2;
            } else {
                pin_err = "";
                pin2    = "";
                step    = 4;
            }
        } else if (step == 4) {
            // Step 4b: Confirm Admin PIN
            String badge4 = String("4/") + total_steps;
            PromptResult res = promptTextField(
                "Confirm Admin PIN",
                "Re-enter Admin PIN to verify",
                pin2,
                4,
                16,
                false,
                true,
                true,
                badge4.c_str(),
                "Save");
            if (res == PromptResult::BACK) {
                pin2    = "";
                pin_err = "";
                step    = 3;
            } else if (pin1 == pin2) {
                if (vault.setAdminPin(pin1)) {
                    pin1 = "";
                    pin2 = "";
                    step = 5;
                } else {
                    pin_err = "NVS write error, retry";
                    step    = 3;
                }
            } else {
                pin2    = "";
                pin_err = "PINs did not match, try again";
                step    = 3;
            }
        }
    }

    // Commit validated settings
    cfg.node_handle              = node_name;
    cfg.wifi.ssid                = ssid;
    cfg.quotas.max_per_mac_bytes = static_cast<uint64_t>(chosen_mb) * 1024ULL * 1024ULL;
    if (cfg.quotas.max_single_file_bytes > cfg.quotas.max_per_mac_bytes) {
        cfg.quotas.max_single_file_bytes = cfg.quotas.max_per_mac_bytes;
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
    d.setTextWrap(false);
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
