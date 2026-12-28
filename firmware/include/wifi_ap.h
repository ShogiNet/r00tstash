#pragma once

#include <Arduino.h>
#include <IPAddress.h>
#include <vector>
#include "config_types.h"
#include "nvs_vault.h"

namespace r00t {

struct ConnectedStaInfo {
    String mac_hash;
    int8_t rssi = 0;
};

// Manages the local open SoftAP (192.168.4.1) and tracks live connected STAs & unique visitors.
class WifiApManager {
public:
    bool start(const NodeConfig& cfg);
    void stop();
    bool isRunning() const { return running_; }

    // Polls esp_wifi_ap_get_sta_list() to update connected_stas and unique_visitors
    void updateVisitorStats(const NvsVault& vault, RuntimeStats& stats);

    // Returns privacy-preserving hashed MAC + RSSI for currently connected STAs (Admin telemetry)
    std::vector<ConnectedStaInfo> getConnectedStas(const NvsVault& vault) const;

    // Resolves a SoftAP client IPv4 address to its link-layer MAC via lwIP ARP + STA list
    bool resolveClientMac(const IPAddress& ip, uint8_t out_mac[6]) const;

    // Resolves a client IPv4 address to its salted 16-hex MAC hash (falls back to salted IP hash)
    String resolveClientMacHash(const IPAddress& ip, const NvsVault& vault, bool* out_resolved = nullptr) const;

    String    apIpString() const { return ap_ip_str_; }
    IPAddress apIp() const { return ap_ip_; }

private:
    bool                running_   = false;
    IPAddress           ap_ip_     = IPAddress(192, 168, 4, 1);
    String              ap_ip_str_ = DEFAULT_AP_IP;
    std::vector<String> seen_mac_hashes_;
};

}  // namespace r00t
