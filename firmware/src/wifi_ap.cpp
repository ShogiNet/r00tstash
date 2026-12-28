#include "wifi_ap.h"

#include <WiFi.h>
#include <esp_wifi.h>
#include <lwip/etharp.h>
#include <lwip/ip4_addr.h>
#include <lwip/netif.h>
#include <lwip/tcpip.h>

namespace r00t {

namespace {
constexpr size_t MAX_TRACKED_VISITORS = 512;
}  // namespace

bool WifiApManager::start(const NodeConfig& cfg) {
    WiFi.persistent(false);
    WiFi.mode(WIFI_AP);

    IPAddress local_ip(192, 168, 4, 1);
    local_ip.fromString(cfg.wifi.ap_ip);
    IPAddress subnet(255, 255, 255, 0);

    if (!WiFi.softAPConfig(local_ip, local_ip, subnet)) {
        return false;
    }

    uint8_t channel = (cfg.wifi.channel >= 1 && cfg.wifi.channel <= 13) ? cfg.wifi.channel : DEFAULT_WIFI_CHANNEL;
    uint8_t max_cli = (cfg.wifi.max_clients >= 1 && cfg.wifi.max_clients <= 10) ? cfg.wifi.max_clients : DEFAULT_MAX_CLIENTS;

    // Open Wi-Fi AP (no password) for bus/convention onboarding into the Captive Briefing Lobby
    bool ok = WiFi.softAP(cfg.wifi.ssid.c_str(), nullptr, channel, 0, max_cli);
    if (!ok) {
        running_ = false;
        return false;
    }

    running_   = true;
    ap_ip_     = WiFi.softAPIP();
    ap_ip_str_ = ap_ip_.toString();
    return true;
}

void WifiApManager::stop() {
    if (running_) {
        WiFi.softAPdisconnect(true);
        running_ = false;
    }
}

void WifiApManager::updateVisitorStats(const NvsVault& vault, RuntimeStats& stats) {
    if (!running_) {
        stats.connected_stas = 0;
        return;
    }

    wifi_sta_list_t sta_list = {};
    if (esp_wifi_ap_get_sta_list(&sta_list) != ESP_OK) {
        stats.connected_stas = WiFi.softAPgetStationNum();
        return;
    }

    stats.connected_stas = sta_list.num;

    for (int i = 0; i < sta_list.num; ++i) {
        String h = vault.hashMac(sta_list.sta[i].mac);
        bool exists = false;
        for (const auto& seen : seen_mac_hashes_) {
            if (seen == h) {
                exists = true;
                break;
            }
        }
        if (!exists && seen_mac_hashes_.size() < MAX_TRACKED_VISITORS) {
            seen_mac_hashes_.push_back(h);
        }
    }

    stats.unique_visitors = static_cast<uint32_t>(seen_mac_hashes_.size());
}

std::vector<ConnectedStaInfo> WifiApManager::getConnectedStas(const NvsVault& vault) const {
    std::vector<ConnectedStaInfo> out;
    if (!running_) {
        return out;
    }
    wifi_sta_list_t sta_list = {};
    if (esp_wifi_ap_get_sta_list(&sta_list) != ESP_OK) {
        return out;
    }
    out.reserve(sta_list.num);
    for (int i = 0; i < sta_list.num; ++i) {
        ConnectedStaInfo info;
        info.mac_hash = vault.hashMac(sta_list.sta[i].mac);
        info.rssi     = sta_list.sta[i].rssi;
        out.push_back(info);
    }
    return out;
}

bool WifiApManager::resolveClientMac(const IPAddress& ip, uint8_t out_mac[6]) const {
    if (!running_ || !out_mac) {
        return false;
    }

    ip4_addr_t target;
    IP4_ADDR(&target, ip[0], ip[1], ip[2], ip[3]);

    bool found_arp = false;
    uint8_t candidate_mac[6] = {0};

    LOCK_TCPIP_CORE();
    for (struct netif* nf = netif_list; nf != nullptr; nf = nf->next) {
        struct eth_addr* eth_ret = nullptr;
        const ip4_addr_t* ip_ret = nullptr;
        if (etharp_find_addr(nf, &target, &eth_ret, &ip_ret) >= 0 && eth_ret != nullptr) {
            memcpy(candidate_mac, eth_ret->addr, 6);
            found_arp = true;
            break;
        }
    }
    UNLOCK_TCPIP_CORE();

    if (!found_arp) {
        return false;
    }

    // Cross-check against active SoftAP STA list when available
    wifi_sta_list_t sta_list = {};
    if (esp_wifi_ap_get_sta_list(&sta_list) == ESP_OK && sta_list.num > 0) {
        for (int i = 0; i < sta_list.num; ++i) {
            if (memcmp(sta_list.sta[i].mac, candidate_mac, 6) == 0) {
                memcpy(out_mac, candidate_mac, 6);
                return true;
            }
        }
    }

    memcpy(out_mac, candidate_mac, 6);
    return true;
}

String WifiApManager::resolveClientMacHash(const IPAddress& ip,
                                           const NvsVault&  vault,
                                           bool*            out_resolved) const {
    uint8_t mac[6] = {0};
    if (resolveClientMac(ip, mac)) {
        if (out_resolved) {
            *out_resolved = true;
        }
        return vault.hashMac(mac);
    }
    if (out_resolved) {
        *out_resolved = false;
    }
    // Fallback deterministic identifier derived from node_id + peer IP if ARP entry aged out
    return NvsVault::sha256Hex(vault.nodeId() + ":ip:" + ip.toString()).substring(0, 16);
}

}  // namespace r00t
