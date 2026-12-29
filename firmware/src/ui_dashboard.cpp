#include "ui_dashboard.h"

#include <M5Cardputer.h>
#include "board_hal.h"

namespace r00t {

void UiDashboard::showBootSplash(const RuntimeStats& stats) {
    auto& d = M5Cardputer.Display;
    d.fillScreen(theme::BG_BLACK);
    d.setTextWrap(false);
    d.setTextFont(1);
    d.setTextSize(1);
    d.setTextColor(theme::PHOSPHOR, theme::BG_BLACK);

    d.setCursor(0, 12);
    d.print("       ___   ___  _       _           _");
    d.setCursor(0, 22);
    d.print(" _ __ / _ \\ / _ \\| |_ ___| |_ __ _ __| |");
    d.setCursor(0, 32);
    d.print("| '__| | | | | | | __/ __| __/ _` / _` |");
    d.setCursor(0, 42);
    d.print("| |  | |_| | |_| | |_\\__ \\ || (_| \\__ \\|");
    d.setCursor(0, 52);
    d.print("|_|   \\___/ \\___/ \\__|___/\\__\\__,_|___/");

    d.drawFastHLine(6, 68, theme::SCREEN_W - 12, theme::MUTED_GREEN);

    d.setTextColor(theme::DIM_GREEN, theme::BG_BLACK);
    d.setCursor(6, 76);
    d.printf("OFFLINE PIRATEBOX & MOBILE CTF  v%s", R00T_FW_VERSION);

    d.setTextColor(theme::PHOSPHOR, theme::BG_BLACK);
    d.setCursor(6, 92);
    d.printf("HW: CARDPUTER [%s]  BOOT #%u",
             BoardHAL::getModelTag(),
             static_cast<unsigned>(stats.boot_id));

    d.setTextColor(theme::DIM_GREEN, theme::BG_BLACK);
    d.setCursor(6, 108);
    d.print("Mounting MicroSD & provisioning...");
}

void UiDashboard::showFatalSdError() {
    auto& d = M5Cardputer.Display;
    d.fillScreen(theme::BG_BLACK);
    d.setTextFont(1);
    d.setTextSize(1);

    d.fillRect(0, 0, theme::SCREEN_W, 18, theme::ALERT_RED);
    d.setTextColor(theme::BG_BLACK, theme::ALERT_RED);
    d.setCursor(18, 5);
    d.print("FATAL: MICROSD CARD NOT FOUND");

    d.setTextColor(theme::PHOSPHOR, theme::BG_BLACK);
    d.setCursor(8, 30);
    d.print("r00tstash requires a FAT32 microSD");
    d.setCursor(8, 42);
    d.print("card mounted at /r00tstash/.");

    d.setTextColor(theme::WARN_AMBER, theme::BG_BLACK);
    d.setCursor(8, 64);
    d.print("1. Power off Cardputer");
    d.setCursor(8, 76);
    d.print("2. Insert FAT32 microSD card");
    d.setCursor(8, 88);
    d.print("3. Reboot (SoftAP halted safely)");

    d.setTextColor(theme::DIM_GREEN, theme::BG_BLACK);
    d.setCursor(8, 114);
    d.printf("HAL: [%s] SD CS=12 (ADV EXT CS=5 HI)", BoardHAL::getModelTag());
}

void UiDashboard::setView(UiView view) {
    if (current_view_ != view) {
        current_view_ = view;
        dirty_        = true;
    }
}

void UiDashboard::setToast(const String& msg, uint32_t duration_ms) {
    toast_msg_      = msg;
    toast_until_ms_ = millis() + duration_ms;
    dirty_          = true;
}

void UiDashboard::render(const NodeConfig& cfg, const RuntimeStats& stats, bool force) {
    uint32_t now = millis();
    if (!force && !dirty_ && (now - last_render_ms_ < 1000)) {
        return;
    }

    switch (current_view_) {
        case UiView::LIVE_STATS:
            renderLiveStats(cfg, stats);
            break;
        case UiView::WIFI_QR:
            renderWifiQr(cfg, stats);
            break;
        case UiView::SYSOP_INFO:
            renderSysopInfo(cfg, stats);
            break;
    }

    dirty_          = false;
    last_render_ms_ = now;
}

void UiDashboard::renderLiveStats(const NodeConfig& cfg, const RuntimeStats& stats) {
    auto& d = M5Cardputer.Display;
    d.startWrite();
    d.fillScreen(theme::BG_BLACK);
    d.setTextFont(1);
    d.setTextSize(1);

    // Row 0: r00tstash ASCII Header Bar + Board + Convention Mode + Battery %
    d.fillRect(0, 0, theme::SCREEN_W, 13, theme::MUTED_GREEN);
    d.setTextColor(theme::PHOSPHOR, theme::MUTED_GREEN);
    d.setCursor(3, 3);
    d.printf("> r00tstash [%s] %s",
             BoardHAL::getModelTag(),
             stats.convention_mode ? "CONV:ON" : "NORM");

    char bat_buf[12];
    snprintf(bat_buf, sizeof(bat_buf), "BAT:%ld%%%s",
             static_cast<long>(stats.battery_percent),
             stats.battery_charging ? "+" : "");
    uint16_t bat_color = (stats.battery_percent <= 20 && !stats.battery_charging)
                             ? theme::WARN_AMBER
                             : theme::PHOSPHOR;
    d.setTextColor(bat_color, theme::MUTED_GREEN);
    int bat_w = static_cast<int>(strlen(bat_buf)) * 6;
    d.setCursor(theme::SCREEN_W - bat_w - 3, 3);
    d.print(bat_buf);

    // Row 1: Node Name
    d.setTextColor(theme::PHOSPHOR, theme::BG_BLACK);
    d.setCursor(3, 17);
    d.print("NODE: ");
    d.print(truncate(cfg.node_handle, 32));

    // Row 2: SSID + Active TX Power
    d.setCursor(3, 28);
    d.print("SSID: ");
    d.print(truncate(cfg.wifi.ssid, 21));

    char tx_buf[12];
    snprintf(tx_buf, sizeof(tx_buf), "%.1fdBm%s",
             stats.active_tx_dbm,
             cfg.wifi.has_tx_power_custom ? "*" : "");
    d.setTextColor(cfg.wifi.has_tx_power_custom ? theme::WARN_AMBER : theme::DIM_GREEN, theme::BG_BLACK);
    int tx_w = static_cast<int>(strlen(tx_buf)) * 6;
    d.setCursor(theme::SCREEN_W - tx_w - 3, 28);
    d.print(tx_buf);

    // Row 3: IP + CPU MHz + Beacon visibility
    d.setTextColor(theme::DIM_GREEN, theme::BG_BLACK);
    d.setCursor(3, 39);
    d.printf("IP:%-12s CPU:%3luM BCN:%s",
             cfg.wifi.ap_ip.c_str(),
             static_cast<unsigned long>(stats.current_cpu_mhz),
             cfg.beacon.visibility_mode == "public" ? "PUBLIC" : "GHOST");

    d.drawFastHLine(0, 49, theme::SCREEN_W, theme::MUTED_GREEN);

    // Row 4: Uptime & Connected STAs
    d.setTextColor(theme::PHOSPHOR, theme::BG_BLACK);
    d.setCursor(3, 53);
    d.print("UPTIME: ");
    d.print(formatUptime(millis()));
    d.setCursor(138, 53);
    d.printf("STAs: %lu/%u",
             static_cast<unsigned long>(stats.connected_stas),
             static_cast<unsigned>(cfg.wifi.max_clients));

    // Row 5: Visitors & CTF Solves
    d.setCursor(3, 65);
    d.printf("VISITORS: %-5lu", static_cast<unsigned long>(stats.unique_visitors));
    d.setCursor(138, 65);
    d.printf("CTF SOLVES: %lu", static_cast<unsigned long>(stats.ctf_solves));

    // Row 6: Vault file count & SD free space
    d.setCursor(3, 77);
    d.printf("VAULT: %lu files", static_cast<unsigned long>(stats.vault_file_count));
    d.setCursor(138, 77);
    d.printf("STATE: %s", stats.vault_read_only ? "READ-ONLY" : "READY");

    d.setTextColor(theme::DIM_GREEN, theme::BG_BLACK);
    d.setCursor(3, 89);
    uint32_t free_pct = (stats.sd_total_bytes > 0)
                            ? static_cast<uint32_t>((stats.sd_free_bytes * 100ULL) / stats.sd_total_bytes)
                            : 0;
    d.printf("SD FREE: %s (%lu%%) [FLOOR:%s]",
             formatBytes(stats.sd_free_bytes).c_str(),
             static_cast<unsigned long>(free_pct),
             (stats.sd_free_bytes > stats.sd_floor_bytes) ? "OK" : "LOW");

    d.drawFastHLine(0, 100, theme::SCREEN_W, theme::MUTED_GREEN);

    // Row 7: Warning / Toast Ribbon (y=103..118)
    uint32_t now = millis();
    if (toast_msg_.length() > 0 && static_cast<int32_t>(toast_until_ms_ - now) > 0) {
        d.fillRect(0, 103, theme::SCREEN_W, 15, theme::PHOSPHOR);
        d.setTextColor(theme::BG_BLACK, theme::PHOSPHOR);
        d.setCursor(6, 107);
        d.print(truncate(toast_msg_, 38));
    } else if (stats.empty_vault_warning) {
        d.fillRect(0, 103, theme::SCREEN_W, 15, theme::WARN_AMBER);
        d.setTextColor(theme::BG_BLACK, theme::WARN_AMBER);
        d.setCursor(12, 107);
        d.print("[!] VAULT EMPTY - SEED BEFORE DEPLOY");
    } else if (stats.vault_read_only) {
        d.fillRect(0, 103, theme::SCREEN_W, 15, theme::ALERT_RED);
        d.setTextColor(theme::BG_BLACK, theme::ALERT_RED);
        d.setCursor(15, 107);
        d.print("[!] VAULT LOCKED / SD SAFETY FLOOR");
    } else {
        d.setTextColor(theme::PHOSPHOR, theme::BG_BLACK);
        d.setCursor(3, 107);
        d.print("[OK] VAULT SEEDED // READY FOR DEPLOY");
    }

    // Row 8: Footer Keybindings (y=123, 39 chars * 6 = 234 px inside 240 px)
    d.setTextColor(theme::DIM_GREEN, theme::BG_BLACK);
    d.setCursor(3, 123);
    d.print("[Tab]View [Fn+C]Cnv [Fn+S]Syn [Fn+G]Bcn");

    d.endWrite();
}

void UiDashboard::renderWifiQr(const NodeConfig& cfg, const RuntimeStats& stats) {
    auto& d = M5Cardputer.Display;
    d.startWrite();
    d.fillScreen(theme::BG_BLACK);
    d.setTextFont(1);
    d.setTextSize(1);

    d.fillRect(0, 0, theme::SCREEN_W, 13, theme::MUTED_GREEN);
    d.setTextColor(theme::PHOSPHOR, theme::MUTED_GREEN);
    d.setCursor(4, 3);
    d.print("JOIN WI-FI & PWN THE STASH");

    // Standard open-network Wi-Fi QR string
    String qr_wifi = "WIFI:T:nopass;S:" + cfg.wifi.ssid + ";;";
    d.fillRect(4, 18, 92, 92, theme::TEXT_WHITE);
    d.qrcode(qr_wifi.c_str(), 7, 21, 86, 4);

    d.setTextColor(theme::DIM_GREEN, theme::BG_BLACK);
    d.setCursor(102, 20);
    d.print("SSID:");
    d.setTextColor(theme::PHOSPHOR, theme::BG_BLACK);
    d.setCursor(102, 30);
    d.print(truncate(cfg.wifi.ssid, 22));

    d.setTextColor(theme::DIM_GREEN, theme::BG_BLACK);
    d.setCursor(102, 46);
    d.print("LOCAL URL:");
    d.setTextColor(theme::PHOSPHOR, theme::BG_BLACK);
    d.setCursor(102, 56);
    d.print("http://");
    d.print(cfg.wifi.ap_ip);

    d.setTextColor(theme::WARN_AMBER, theme::BG_BLACK);
    d.setCursor(102, 70);
    d.print("Open in real browser");
    d.setCursor(102, 80);
    d.print("(NO INTERNET NODE)");

    d.setTextColor(theme::DIM_GREEN, theme::BG_BLACK);
    d.setCursor(102, 96);
    d.print("r00tstash.cloud.run");

    d.drawFastHLine(0, 115, theme::SCREEN_W, theme::MUTED_GREEN);
    d.setCursor(4, 121);
    d.printf("[Tab] Stats  STAs:%lu  TX:%.1fdBm",
             static_cast<unsigned long>(stats.connected_stas),
             stats.active_tx_dbm);

    d.endWrite();
}

void UiDashboard::renderSysopInfo(const NodeConfig& cfg, const RuntimeStats& stats) {
    auto& d = M5Cardputer.Display;
    d.startWrite();
    d.fillScreen(theme::BG_BLACK);
    d.setTextFont(1);
    d.setTextSize(1);

    // Header bar
    d.fillRect(0, 0, theme::SCREEN_W, 13, theme::MUTED_GREEN);
    d.setTextColor(theme::PHOSPHOR, theme::MUTED_GREEN);
    d.setCursor(4, 3);
    d.print("SYSOP CHAT & AUDIT [LIVE]");

    char bat_buf[12];
    snprintf(bat_buf, sizeof(bat_buf), "BAT:%ld%%", static_cast<long>(stats.battery_percent));
    int bat_w = static_cast<int>(strlen(bat_buf)) * 6;
    d.setCursor(theme::SCREEN_W - bat_w - 3, 3);
    d.print(bat_buf);

    // Live chat feed (up to 6 recent lines in y=16..84)
    int y = 16;
    std::vector<ChatMessage> recent;
    if (chat_ != nullptr) {
        recent = chat_->getRecentMessages(6);
    }

    if (recent.empty()) {
        d.setTextColor(theme::DIM_GREEN, theme::BG_BLACK);
        d.setCursor(4, 18);
        d.printf("ID:%s BOOT:#%u AUDIT:%lu",
                 cfg.node_id.c_str(),
                 static_cast<unsigned>(stats.boot_id),
                 static_cast<unsigned long>(stats.audit_seq));
        d.setCursor(4, 30);
        d.printf("QUOTA:%luMB LOCK:%s BCN:%s",
                 static_cast<unsigned long>(cfg.quotas.max_per_mac_bytes / (1024ULL * 1024ULL)),
                 stats.vault_read_only ? "RO" : "OK",
                 cfg.beacon.visibility_mode == "public" ? "PUB" : "GHOST");
        d.setTextColor(theme::PHOSPHOR, theme::BG_BLACK);
        d.setCursor(4, 48);
        d.print("No chat messages yet.");
        d.setTextColor(theme::DIM_GREEN, theme::BG_BLACK);
        d.setCursor(4, 60);
        d.print("Type below + Enter to broadcast");
        d.setCursor(4, 72);
        d.print("a highlighted [SYSOP] message.");
    } else {
        for (const auto& m : recent) {
            bool is_sysop = (m.role == "Admin");
            d.setTextColor(is_sysop ? theme::PHOSPHOR : theme::DIM_GREEN, theme::BG_BLACK);
            d.setCursor(3, y);
            String prefix = is_sysop ? "[SYSOP] " : ("[" + m.handle + "] ");
            d.print(truncate(prefix + m.text, 39));
            y += 11;
            if (y > 82) {
                break;
            }
        }
    }

    // Brief toast ribbon when active
    uint32_t now = millis();
    if (toast_msg_.length() > 0 && static_cast<int32_t>(toast_until_ms_ - now) > 0) {
        d.fillRect(0, 84, theme::SCREEN_W, 11, theme::PHOSPHOR);
        d.setTextColor(theme::BG_BLACK, theme::PHOSPHOR);
        d.setCursor(4, 86);
        d.print(truncate(toast_msg_, 38));
    }

    // SysOp compose input box (y=96..115)
    d.drawFastHLine(0, 96, theme::SCREEN_W, theme::MUTED_GREEN);
    d.fillRect(2, 98, theme::SCREEN_W - 4, 17, theme::BG_BLACK);
    d.drawRect(2, 98, theme::SCREEN_W - 4, 17, theme::PHOSPHOR);

    d.setTextColor(theme::PHOSPHOR, theme::BG_BLACK);
    d.setCursor(5, 103);
    const String prompt = ">[SYSOP]: ";
    String shown = sysop_input_;
    constexpr size_t kMaxVis = 27;
    if (shown.length() > kMaxVis) {
        shown = shown.substring(shown.length() - kMaxVis);
    }
    d.print(prompt);
    d.print(shown);
    d.print("_");

    // Footer
    d.setTextColor(theme::DIM_GREEN, theme::BG_BLACK);
    d.setCursor(3, 122);
    d.print("[Enter]Send [Fn+Del]Clr [Tab]Stats");

    d.endWrite();
}

UiAction UiDashboard::handleKeyboard(NodeConfig&   cfg,
                                     RuntimeStats& stats,
                                     PowerManager& power,
                                     StorageSD&    storage) {
    if (!M5Cardputer.Keyboard.isChange() || !M5Cardputer.Keyboard.isPressed()) {
        return UiAction::NONE;
    }

    // Wake TFT safely on any keypress WITHOUT firing the underlying shortcut
    if (power.wakeIfAsleep(cfg, stats)) {
        dirty_ = true;
        return UiAction::NONE;
    }

    power.noteActivity(cfg, stats);
    auto st = M5Cardputer.Keyboard.keysState();

    // Tab cycles views
    if (st.tab) {
        uint8_t next = (static_cast<uint8_t>(current_view_) + 1) % 3;
        setView(static_cast<UiView>(next));
        return UiAction::NONE;
    }

    if (st.fn) {
        if (st.del && current_view_ == UiView::SYSOP_INFO) {
            sysop_input_ = "";
            dirty_       = true;
            return UiAction::NONE;
        }
        for (char raw_c : st.word) {
            char c = static_cast<char>(tolower(static_cast<unsigned char>(raw_c)));
            if (c == 'c') {
                // Toggle Convention Mode (clears custom TX override)
                power.setConventionMode(!stats.convention_mode, cfg, stats, true);
                storage.saveConfig(cfg);
                setToast(stats.convention_mode ? "CONVENTION MODE: ON (10.0dBm)" : "NORMAL MODE: 19.5dBm");
                return UiAction::NONE;
            } else if (c == ';') {
                // Fn + Up (;) -> +1.0 dBm custom TX power
                power.stepCustomTxPower(1.0f, cfg, stats);
                storage.saveConfig(cfg);
                char buf[36];
                snprintf(buf, sizeof(buf), "CUSTOM TX POWER: %.1f dBm", stats.active_tx_dbm);
                setToast(buf);
                return UiAction::NONE;
            } else if (c == '.') {
                // Fn + Down (.) -> -1.0 dBm custom TX power
                power.stepCustomTxPower(-1.0f, cfg, stats);
                storage.saveConfig(cfg);
                char buf[36];
                snprintf(buf, sizeof(buf), "CUSTOM TX POWER: %.1f dBm", stats.active_tx_dbm);
                setToast(buf);
                return UiAction::NONE;
            } else if (c == ',') {
                // Fn + Left (,) -> previous view
                uint8_t prev = (static_cast<uint8_t>(current_view_) + 2) % 3;
                setView(static_cast<UiView>(prev));
                return UiAction::NONE;
            } else if (c == '/') {
                // Fn + Right (/) -> next view
                uint8_t next = (static_cast<uint8_t>(current_view_) + 1) % 3;
                setView(static_cast<UiView>(next));
                return UiAction::NONE;
            } else if (c == 'q') {
                setView(UiView::WIFI_QR);
                return UiAction::NONE;
            } else if (c == 'g') {
                cfg.beacon.visibility_mode = (cfg.beacon.visibility_mode == "public") ? "ghost" : "public";
                storage.saveConfig(cfg);
                setToast(cfg.beacon.visibility_mode == "public" ? "BEACON: PUBLIC (FUZZED)" : "BEACON: GHOST MODE");
                return UiAction::NONE;
            } else if (c == 'l') {
                stats.manual_vault_lock = !stats.manual_vault_lock;
                stats.vault_read_only   = stats.manual_vault_lock || (stats.sd_free_bytes <= stats.sd_floor_bytes);
                storage.appendAuditEvent(
                    stats,
                    stats.manual_vault_lock ? "VAULT_LOCK_ON" : "VAULT_LOCK_OFF",
                    "Admin",
                    "sysop_kbd",
                    "",
                    SD_DIR_VAULT,
                    0,
                    200);
                setToast(stats.manual_vault_lock ? "VAULT LOCKED (READ-ONLY)" : "VAULT UNLOCKED");
                return UiAction::NONE;
            } else if (c == 'b') {
                power.toggleManualSleep(cfg, stats);
                dirty_ = true;
                return UiAction::NONE;
            } else if (c == 's') {
                return UiAction::TRIGGER_CLOUD_SYNC;  // Trigger Milestone 4 v2 Cloud Sync
            } else if (c == 'w') {
                return UiAction::LAUNCH_WIZARD;       // Request setup wizard re-entry
            }
        }
        return UiAction::NONE;
    }

    // View 3 (SysOp Chat): direct 56-key text entry + Enter broadcasts [SYSOP] message
    if (current_view_ == UiView::SYSOP_INFO) {
        if (st.del) {
            if (sysop_input_.length() > 0) {
                sysop_input_.remove(sysop_input_.length() - 1);
                dirty_ = true;
            }
            return UiAction::NONE;
        }
        if (st.enter) {
            String trimmed = sysop_input_;
            trimmed.trim();
            if (trimmed.length() > 0 && chat_ != nullptr) {
                ChatMessage posted;
                String      err;
                int         http_st = 201;
                if (chat_->postMessage(
                        "SYSOP",
                        "Admin",
                        trimmed,
                        "sysop_kbd",
                        false,
                        storage,
                        stats,
                        posted,
                        err,
                        http_st)) {
                    sysop_input_ = "";
                    setToast("[SYSOP] SENT (#" + String(posted.seq) + ")");
                } else {
                    setToast("SEND ERR: " + err);
                }
            }
            dirty_ = true;
            return UiAction::NONE;
        }
        for (char c : st.word) {
            if (sysop_input_.length() >= 140) {
                break;
            }
            if (static_cast<uint8_t>(c) >= 0x20 && static_cast<uint8_t>(c) <= 0x7E) {
                sysop_input_ += c;
                dirty_ = true;
            }
        }
    }

    return UiAction::NONE;
}

String UiDashboard::formatUptime(uint32_t ms) {
    uint32_t total_sec = ms / 1000UL;
    uint32_t hrs       = total_sec / 3600UL;
    uint32_t mins      = (total_sec % 3600UL) / 60UL;
    uint32_t secs      = total_sec % 60UL;
    char buf[16];
    snprintf(buf, sizeof(buf), "%02lu:%02lu:%02lu",
             static_cast<unsigned long>(hrs),
             static_cast<unsigned long>(mins),
             static_cast<unsigned long>(secs));
    return String(buf);
}

String UiDashboard::formatBytes(uint64_t bytes) {
    char buf[20];
    if (bytes >= (1024ULL * 1024ULL * 1024ULL)) {
        double gb = static_cast<double>(bytes) / (1024.0 * 1024.0 * 1024.0);
        snprintf(buf, sizeof(buf), "%.1fGB", gb);
    } else if (bytes >= (1024ULL * 1024ULL)) {
        double mb = static_cast<double>(bytes) / (1024.0 * 1024.0);
        snprintf(buf, sizeof(buf), "%.0fMB", mb);
    } else {
        snprintf(buf, sizeof(buf), "%lluKB", static_cast<unsigned long long>(bytes / 1024ULL));
    }
    return String(buf);
}

String UiDashboard::truncate(const String& s, size_t max_chars) {
    if (s.length() <= max_chars) {
        return s;
    }
    if (max_chars <= 2) {
        return s.substring(0, max_chars);
    }
    return s.substring(0, max_chars - 2) + "..";
}

}  // namespace r00t
