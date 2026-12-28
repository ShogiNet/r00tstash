#pragma once

#include <Arduino.h>
#include <ArduinoJson.h>
#include <DNSServer.h>
#include <FS.h>
#include <WebServer.h>
#include <mbedtls/sha256.h>
#include "auth_manager.h"
#include "chat_manager.h"
#include "config_types.h"
#include "ctf_engine.h"
#include "nvs_vault.h"
#include "power_manager.h"
#include "quota_manager.h"
#include "storage_sd.h"
#include "ui_dashboard.h"
#include "wifi_ap.h"

namespace r00t {

// Hosts Wildcard DNS (all A-records -> 192.168.4.1), Captive Portal Briefing Lobby,
// 3-Stage Mobile CTF (+ Pocket Inspector), Auth/ACL middleware, Proof-of-Pwn API,
// The Vault (safe downloads, chunked immutable uploads, quotas, guestbook),
// Short-Polled Local Chat, and the Admin Panel API.
class WebPortal {
public:
    WebPortal();

    bool start(NodeConfig&    cfg,
               RuntimeStats&  stats,
               NvsVault&      vault,
               StorageSD&     storage,
               WifiApManager& ap,
               PowerManager&  power,
               UiDashboard&   ui,
               ChatManager&   chat);

    void stop();
    void tick();
    bool isRunning() const { return running_; }

private:
    struct UploadSession {
        bool                   active           = false;
        bool                   failed           = false;
        bool                   audit_logged     = false;
        int                    error_status     = 200;
        String                 error_msg;
        AuthContext            ctx;
        String                 sanitized_name;
        String                 canonical_path;
        String                 part_path;
        File                   part_file;
        uint64_t               bytes_written    = 0;
        uint64_t               last_floor_chk_b = 0;
        uint64_t               mac_used_before  = 0;
        bool                   sha_init         = false;
        mbedtls_sha256_context sha_ctx;
        String                 sha256_hex;
    };

    // Captive portal & host hygiene
    bool isLocalHost(const String& host) const;
    bool isCaptiveProbe(const String& host, const String& uri) const;
    bool handleHostGuardOrLobby();
    void sendBriefingLobby();

    // Server-side Auth & ACL middleware
    String      clientMacHash();
    AuthContext resolveAuth();
    bool        enforceAcl(Role required, const AuthContext& ctx, const char* path);
    void        sendSecurityHeaders(bool close_conn = true);
    void        sendJson(int status, const String& json);

    // CTF session helper
    CtfSession& ensureCtfSession(const String& mac_hash);
    void        onCtfSolved(const AuthContext& ctx, const String& mac_hash, const char* path);

    // Core & CTF route handlers
    void handlePortalPage();
    void handleRobotsTxt();
    void handleCtfState();
    void handleCtfS1Signal();
    void handleCtfS1Verify();
    void handleCtfS2Gate();
    void handleCtfS2Verify();
    void handleCtfS3Exec();
    void handleCtfS3Verify();

    // Auth & Proof-of-Pwn handlers
    void handleAuthMe();
    void handleAuthRegister();
    void handleAuthLogin();
    void handleAuthLogout();
    void handleClaim();

    // Milestone 3C: Vault & Guestbook handlers
    void handleVaultList();
    void handleVaultUploadChunk();
    void handleVaultUploadComplete();
    void handleVaultDownload(const String& raw_filename);
    void handleVaultSignaturesGet();
    void handleVaultSign();
    void resetUploadSession(bool remove_part_file);
    void abortUpload(int status, const String& msg, const char* audit_evt);

    // Milestone 3C: Local Chat (short-polling) handlers
    void handleChatMessagesGet();
    void handleChatMessagesPost();

    // Milestone 3C: Admin Panel handlers
    void handleAdminStatus();
    void handleAdminAudit();
    void handleAdminVaultDelete(const String& raw_filename_from_uri);
    void handleAdminVaultLock();
    void handleAdminChatClear(uint32_t seq_from_uri = 0);
    void handleAdminConfig();

    void handleNotFound();

    // Helpers to extract fields from JSON body or form args
    bool parseBodyField(const char* key, String& out_val);
    bool parseJsonBody(JsonDocument& doc);

    DNSServer      dns_;
    WebServer      server_;
    AuthManager    auth_;
    CtfEngine      ctf_;
    QuotaManager   quota_;
    UploadSession  upload_;

    NodeConfig*    cfg_     = nullptr;
    RuntimeStats*  stats_   = nullptr;
    NvsVault*      vault_   = nullptr;
    StorageSD*     storage_ = nullptr;
    WifiApManager* ap_      = nullptr;
    PowerManager*  power_   = nullptr;
    UiDashboard*   ui_      = nullptr;
    ChatManager*   chat_    = nullptr;

    bool routes_registered_ = false;
    bool running_           = false;
};

}  // namespace r00t
