#pragma once

#include <Arduino.h>
#include "config_types.h"

namespace r00t {

// Manages 6+ hour "Convention Mode" power savings:
// 1. TFT backlight auto-sleep after 20s of inactivity (wake on any key without firing action)
// 2. ESP32-S3 CPU frequency scaling (80 MHz idle / 240 MHz active burst, plus esp_pm if enabled)
// 3. Tuned Wi-Fi TX power (10.0 dBm Convention default, 19.5 dBm Normal, custom 2.0-19.5 dBm override)
class PowerManager {
public:
    void begin(const NodeConfig& cfg, RuntimeStats& stats);

    // Call from main loop; enforces 20s TFT auto-sleep and idle CPU downclocking
    void tick(const NodeConfig& cfg, RuntimeStats& stats);

    // Activity & display sleep control
    void noteActivity(const NodeConfig& cfg, RuntimeStats& stats);
    bool isDisplayAsleep() const { return display_asleep_; }

    // Wakes TFT if asleep. Returns true if the keypress was consumed purely to wake the screen.
    bool wakeIfAsleep(const NodeConfig& cfg, RuntimeStats& stats);
    void toggleManualSleep(const NodeConfig& cfg, RuntimeStats& stats);

    // Convention Mode & TX power control
    void setConventionMode(bool enabled, NodeConfig& cfg, RuntimeStats& stats, bool clear_custom_tx = false);
    void applyWifiPowerPolicy(const NodeConfig& cfg, RuntimeStats& stats);
    void stepCustomTxPower(float delta_dbm, NodeConfig& cfg, RuntimeStats& stats);

    // Temporarily boost CPU to active MHz (e.g. during SD writes or setup wizard)
    void boostCpu(const NodeConfig& cfg, RuntimeStats& stats);

    static float resolveEffectiveTxDbm(const NodeConfig& cfg, bool convention_mode);

private:
    void setDisplaySleep(bool sleep);
    void applyCpuFreq(uint32_t mhz, RuntimeStats& stats);
    void configureEspPmIfAvailable(const NodeConfig& cfg);

    bool     display_asleep_   = false;
    uint32_t last_activity_ms_ = 0;
    uint32_t cpu_boost_until_  = 0;
    uint8_t  active_brightness_ = 160;
};

}  // namespace r00t
