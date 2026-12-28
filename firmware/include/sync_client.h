#pragma once

#include <Arduino.h>
#include <cstdint>
#include "chat_manager.h"
#include "config_types.h"
#include "nvs_vault.h"
#include "power_manager.h"
#include "storage_sd.h"
#include "ui_dashboard.h"
#include "web_portal.h"
#include "wifi_ap.h"

namespace r00t {

struct SyncSummary {
    bool     ok                  = false;
    bool     aborted             = false;
    bool     missing_uplink      = false;
    bool     node_registered     = false;
    bool     ntp_synced          = false;
    uint32_t audit_events_synced = 0;
    uint32_t signatures_synced   = 0;
    uint32_t claims_synced       = 0;
    uint32_t blobs_uploaded      = 0;
    uint32_t blobs_skipped       = 0;
    int64_t  server_utc_ms       = 0;
    String   error;
};

// Milestone 4: v2 Cloud Sync Client triggered by Fn+S.
// - Verifies NVS uplink Wi-Fi credentials before touching SoftAP.
// - Prompts confirmation on TFT (keeping SoftAP alive until confirmed).
// - Cleanly pauses SoftAP/WebPortal, joins STA uplink, syncs NTP, and reconciles
//   offline monotonic clock tuples (boot_id, uptime_ms, monotonic_seq).
// - Uses 20,000 ms HTTP timeout (with 1 warm-up retry) for Cloud Run cold starts.
// - Signs every request with stateless Ed25519 headers (transient NVS key load).
// - Calls POST /api/v2/nodes/register, POST /api/v2/sync/telemetry, and chunked
//   /api/v2/sync/blobs/{init,chunk,complete} with client-side HKDF-SHA256 + AES-256-GCM.
// - Tracks synced state/blob SHA-256 hashes in /r00tstash/logs/sync_state.json.
// - Guarantees clean STA teardown and SoftAP + DNS/HTTP restart on completion/error/abort.
class SyncClient {
public:
    static SyncSummary runInteractive(NodeConfig&    cfg,
                                      RuntimeStats&  stats,
                                      NvsVault&      vault,
                                      StorageSD&     storage,
                                      WifiApManager& ap,
                                      PowerManager&  power,
                                      WebPortal&     web,
                                      UiDashboard&   ui,
                                      ChatManager&   chat);
};

}  // namespace r00t
