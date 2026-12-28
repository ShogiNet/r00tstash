#include "power_manager.h"

#include <WiFi.h>
#include <cmath>
#include <esp_pm.h>
#include <esp_wifi.h>
#include "board_hal.h"

namespace r00t {

namespace {
constexpr uint32_t CPU_BOOST_WINDOW_MS = 3000;
}  // namespace

void PowerManager::begin(const NodeConfig& cfg, RuntimeStats& stats) {
    last_activity_ms_     = millis();
    cpu_boost_until_      = last_activity_ms_ + CPU_BOOST_WINDOW_MS;
    display_asleep_       = false;
    stats.convention_mode = cfg.power.convention_mode_default;

    BoardHAL::setDisplayBrightness(active_brightness_);
    configureEspPmIfAvailable(cfg);
    applyCpuFreq(cfg.power.cpu_active_mhz, stats);
    applyWifiPowerPolicy(cfg, stats);
}

void PowerManager::configureEspPmIfAvailable(const NodeConfig& cfg) {
#if defined(CONFIG_PM_ENABLE)
    esp_pm_config_esp32s3_t pm_cfg = {};
    pm_cfg.max_freq_mhz            = static_cast<int>(cfg.power.cpu_active_mhz);
    pm_cfg.min_freq_mhz            = static_cast<int>(cfg.power.cpu_idle_mhz);
    pm_cfg.light_sleep_enable      = false;  // Keep SoftAP responsive
    esp_pm_configure(&pm_cfg);
#else
    (void)cfg;
#endif
}

void PowerManager::tick(const NodeConfig& cfg, RuntimeStats& stats) {
    uint32_t now = millis();

    // 1. TFT backlight auto-sleep after configured timeout (default 20s) in Convention Mode
    if (stats.convention_mode && !display_asleep_ && cfg.power.tft_sleep_sec > 0) {
        uint32_t sleep_ms = static_cast<uint32_t>(cfg.power.tft_sleep_sec) * 1000UL;
        if (now - last_activity_ms_ >= sleep_ms) {
            setDisplaySleep(true);
        }
    }

    // 2. CPU frequency scaling: drop to idle MHz (80 MHz) when burst window expires in Convention Mode
    uint32_t target_mhz = cfg.power.cpu_active_mhz;
    if (stats.convention_mode && static_cast<int32_t>(now - cpu_boost_until_) >= 0) {
        target_mhz = cfg.power.cpu_idle_mhz;
    }
    if (stats.current_cpu_mhz != target_mhz) {
        applyCpuFreq(target_mhz, stats);
    }
}

void PowerManager::noteActivity(const NodeConfig& cfg, RuntimeStats& stats) {
    last_activity_ms_ = millis();
    boostCpu(cfg, stats);
}

bool PowerManager::wakeIfAsleep(const NodeConfig& cfg, RuntimeStats& stats) {
    if (!display_asleep_) {
        return false;
    }
    setDisplaySleep(false);
    noteActivity(cfg, stats);
    return true;  // Caller MUST consume this waking keypress
}

void PowerManager::toggleManualSleep(const NodeConfig& cfg, RuntimeStats& stats) {
    if (display_asleep_) {
        setDisplaySleep(false);
        noteActivity(cfg, stats);
    } else {
        setDisplaySleep(true);
    }
}

void PowerManager::setConventionMode(bool enabled, NodeConfig& cfg, RuntimeStats& stats, bool clear_custom_tx) {
    stats.convention_mode = enabled;
    if (clear_custom_tx) {
        cfg.wifi.has_tx_power_custom = false;
    }
    if (!enabled && display_asleep_) {
        setDisplaySleep(false);
    }
    noteActivity(cfg, stats);
    applyWifiPowerPolicy(cfg, stats);
    if (!enabled) {
        applyCpuFreq(cfg.power.cpu_active_mhz, stats);
    }
}

float PowerManager::resolveEffectiveTxDbm(const NodeConfig& cfg, bool convention_mode) {
    float dbm = convention_mode ? cfg.wifi.tx_power_convention_dbm : cfg.wifi.tx_power_normal_dbm;
    if (cfg.wifi.has_tx_power_custom) {
        dbm = cfg.wifi.tx_power_custom_dbm;
    }
    if (dbm < TX_POWER_MIN_DBM) dbm = TX_POWER_MIN_DBM;
    if (dbm > TX_POWER_MAX_DBM) dbm = TX_POWER_MAX_DBM;
    return dbm;
}

void PowerManager::applyWifiPowerPolicy(const NodeConfig& cfg, RuntimeStats& stats) {
    float dbm = resolveEffectiveTxDbm(cfg, stats.convention_mode);
    // ESP-IDF unit is 0.25 dBm (range 8..78 => 2.0..19.5 dBm)
    int8_t quarter_dbm = static_cast<int8_t>(lroundf(dbm * 4.0f));
    if (quarter_dbm < 8) quarter_dbm = 8;
    if (quarter_dbm > 78) quarter_dbm = 78;

    esp_wifi_set_max_tx_power(quarter_dbm);
    stats.active_tx_dbm = static_cast<float>(quarter_dbm) / 4.0f;

    // Adjust SoftAP beacon interval: 200 ms in Convention Mode vs 100 ms in Normal Mode
    wifi_config_t ap_cfg = {};
    if (esp_wifi_get_config(WIFI_IF_AP, &ap_cfg) == ESP_OK) {
        uint16_t desired_beacon = stats.convention_mode ? 200 : 100;
        if (ap_cfg.ap.beacon_interval != desired_beacon) {
            ap_cfg.ap.beacon_interval = desired_beacon;
            esp_wifi_set_config(WIFI_IF_AP, &ap_cfg);
        }
    }
}

void PowerManager::stepCustomTxPower(float delta_dbm, NodeConfig& cfg, RuntimeStats& stats) {
    float current = resolveEffectiveTxDbm(cfg, stats.convention_mode);
    float next    = current + delta_dbm;
    if (next < TX_POWER_MIN_DBM) next = TX_POWER_MIN_DBM;
    if (next > TX_POWER_MAX_DBM) next = TX_POWER_MAX_DBM;
    // Snap to 0.25 dBm increments
    next = roundf(next * 4.0f) / 4.0f;

    cfg.wifi.has_tx_power_custom = true;
    cfg.wifi.tx_power_custom_dbm = next;
    applyWifiPowerPolicy(cfg, stats);
}

void PowerManager::boostCpu(const NodeConfig& cfg, RuntimeStats& stats) {
    cpu_boost_until_ = millis() + CPU_BOOST_WINDOW_MS;
    if (stats.current_cpu_mhz != cfg.power.cpu_active_mhz) {
        applyCpuFreq(cfg.power.cpu_active_mhz, stats);
    }
}

void PowerManager::setDisplaySleep(bool sleep) {
    display_asleep_ = sleep;
    BoardHAL::setDisplayBrightness(sleep ? 0 : active_brightness_);
}

void PowerManager::applyCpuFreq(uint32_t mhz, RuntimeStats& stats) {
    if (mhz != 80 && mhz != 160 && mhz != 240) {
        mhz = 240;
    }
    if (setCpuFrequencyMhz(mhz)) {
        stats.current_cpu_mhz = getCpuFrequencyMhz();
    }
}

}  // namespace r00t
