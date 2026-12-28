#include <Arduino.h>
#include <M5Cardputer.h>

#include "board_hal.h"
#include "chat_manager.h"
#include "config_types.h"
#include "nvs_vault.h"
#include "power_manager.h"
#include "setup_wizard.h"
#include "storage_sd.h"
#include "sync_client.h"
#include "ui_dashboard.h"
#include "web_portal.h"
#include "wifi_ap.h"

namespace {

r00t::NodeConfig    g_config;
r00t::RuntimeStats  g_stats;
r00t::NvsVault      g_vault;
r00t::StorageSD     g_storage;
r00t::PowerManager  g_power;
r00t::WifiApManager g_ap;
r00t::ChatManager   g_chat;
r00t::UiDashboard   g_ui;
r00t::WebPortal     g_web;

uint32_t g_last_fast_poll_ms = 0;
uint32_t g_last_sd_scan_ms   = 0;

}  // namespace

void setup() {
    Serial.begin(115200);

    // 1. Universal Cardputer v1.1 / ADV HAL + SPI mutex + ADV EXT CS guard
    r00t::BoardHAL::begin();
    g_stats.hw_model = r00t::BoardHAL::getModel();

    // 2. Initialize NVS secret vault & increment monotonic offline boot_id
    g_vault.begin();
    g_stats.boot_id = g_vault.incrementBootId();

    // 3. Render boot splash with r00tstash ASCII banner
    g_ui.showBootSplash(g_stats);

    // 4. Mount FAT32 microSD card (CS=12, SPI mutex guarded)
    if (!g_storage.mount()) {
        g_ui.showFatalSdError();
        while (true) {
            delay(500);
        }
    }

    // 5. Idempotent first-boot provisioning under /r00tstash/
    g_storage.provisionFirstBoot(g_config, g_vault, g_stats);
    g_chat.begin(g_storage);
    g_ui.attachChat(&g_chat);
    delay(900);

    // 6. Run on-device setup wizard on first boot (or if Admin PIN not yet set in NVS)
    if (!g_vault.isSetupComplete() || !g_vault.hasAdminPin()) {
        r00t::SetupWizard::run(g_config, g_vault, g_storage, g_stats);
        g_storage.refreshVaultAndDiskStats(g_config, g_stats);
    }

    // 7. Start local SoftAP (192.168.4.1), Wildcard DNS, HTTP Portal & Convention Mode power policy
    g_ap.start(g_config);
    g_power.begin(g_config, g_stats);
    g_web.start(g_config, g_stats, g_vault, g_storage, g_ap, g_power, g_ui, g_chat);

    g_stats.battery_percent  = r00t::BoardHAL::getBatteryPercent();
    g_stats.battery_charging = r00t::BoardHAL::isBatteryCharging();
    g_ap.updateVisitorStats(g_vault, g_stats);

    g_ui.render(g_config, g_stats, true);
}

void loop() {
    // Process Wildcard DNS and HTTP requests (Captive Lobby, 3-Stage CTF, Auth, Proof-of-Pwn)
    g_web.tick();

    M5Cardputer.update();

    // Handle keyboard controls (first keypress on sleeping TFT wakes cleanly without firing action)
    r00t::UiAction action = g_ui.handleKeyboard(g_config, g_stats, g_power, g_storage);
    if (action == r00t::UiAction::LAUNCH_WIZARD) {
        g_power.boostCpu(g_config, g_stats);
        g_web.stop();
        g_ap.stop();
        r00t::SetupWizard::run(g_config, g_vault, g_storage, g_stats);
        g_storage.refreshVaultAndDiskStats(g_config, g_stats);
        g_ap.start(g_config);
        g_power.applyWifiPowerPolicy(g_config, g_stats);
        g_web.start(g_config, g_stats, g_vault, g_storage, g_ap, g_power, g_ui, g_chat);
        g_power.noteActivity(g_config, g_stats);
        g_ui.render(g_config, g_stats, true);
        return;
    }
    if (action == r00t::UiAction::TRIGGER_CLOUD_SYNC) {
        r00t::SyncClient::runInteractive(
            g_config, g_stats, g_vault, g_storage, g_ap, g_power, g_web, g_ui, g_chat);
        g_ui.render(g_config, g_stats, true);
        return;
    }

    // Enforce 20s TFT auto-sleep and 80/240 MHz CPU clock scaling
    g_power.tick(g_config, g_stats);

    uint32_t now = millis();

    // Every 1s: poll battery & connected Wi-Fi visitors
    if (now - g_last_fast_poll_ms >= 1000) {
        g_last_fast_poll_ms      = now;
        g_stats.battery_percent  = r00t::BoardHAL::getBatteryPercent();
        g_stats.battery_charging = r00t::BoardHAL::isBatteryCharging();
        g_ap.updateVisitorStats(g_vault, g_stats);
    }

    // Every 5s: re-scan /r00tstash/vault and SD safety floor (clears empty-vault warning once seeded)
    if (now - g_last_sd_scan_ms >= 5000) {
        g_last_sd_scan_ms = now;
        g_storage.refreshVaultAndDiskStats(g_config, g_stats);
    }

    // Skip TFT redraws entirely while display is asleep in Convention Mode
    if (!g_power.isDisplayAsleep()) {
        g_ui.render(g_config, g_stats, false);
    }

    // Keep HTTP/DNS responsive when phones are connected; yield longer when idle & TFT asleep
    if (g_stats.connected_stas > 0) {
        delay(5);
    } else {
        delay(g_power.isDisplayAsleep() ? 30 : 12);
    }
}
