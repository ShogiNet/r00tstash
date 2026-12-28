#pragma once

#include <Arduino.h>
#include <cstdint>
#include <vector>
#include "config_types.h"
#include "nvs_vault.h"
#include "storage_sd.h"

namespace r00t {

enum class Role : uint8_t {
    GUEST  = 0,
    MEMBER = 1,
    ADMIN  = 2
};

inline const char* roleToString(Role r) {
    switch (r) {
        case Role::ADMIN:  return "Admin";
        case Role::MEMBER: return "Member";
        case Role::GUEST:
        default:           return "Guest";
    }
}

struct AuthContext {
    Role   role          = Role::GUEST;
    String handle        = "guest";
    String sid           = "";
    String mac_hash      = "";
    bool   authenticated = false;
    bool   tamper_header = false;  // True if client attempted to supply X-Role
};

struct AccountRecord {
    String   handle_lower;
    String   handle;
    String   pin_hash;
    Role     role            = Role::MEMBER;
    String   mac_hash;
    uint32_t claim_seq       = 0;
    uint16_t claim_boot_id   = 0;
    uint8_t  stage_mask      = 0x07;
    uint16_t created_boot_id = 0;
    uint32_t created_uptime  = 0;
};

struct SessionRecord {
    String   sid;
    String   handle;
    Role     role       = Role::MEMBER;
    String   mac_hash;
    uint32_t created_ms = 0;
};

struct ClaimResult {
    bool     ok         = false;
    String   error;
    String   node_id;
    String   node_handle;
    String   ed25519_pubkey;
    String   handle;
    String   role;
    uint8_t  stage_mask = 0x07;
    uint32_t claim_seq  = 0;
    uint16_t boot_id    = 0;
    String   claim_code;
    String   claim_url;
    String   qr_svg;
};

class AuthManager {
public:
    // Loads persisted accounts, sessions, and ctf_solves from /r00tstash/logs/sessions.json
    bool begin(StorageSD& storage, RuntimeStats& stats);

    // Strictly server-side session lookup from HTTP Cookie header (never trusts client role)
    AuthContext resolveSession(const String& cookie_header,
                               const String& mac_hash,
                               const String& x_role_header) const;

    // Extracts a named cookie value from a raw HTTP Cookie header
    static String extractCookie(const String& cookie_header, const char* name);

    // Validates handle ^[A-Za-z0-9_-]{3,20}$ and PIN length 4..16
    static bool isValidHandle(const String& handle);
    static bool isReservedHandle(const String& handle);
    static bool isValidPin(const String& pin);

    // Registers a new Member account (caller must have already validated & consumed ctf_pass_token)
    bool registerMember(const String& handle,
                        const String& pin,
                        const String& mac_hash,
                        uint8_t       stage_mask,
                        StorageSD&    storage,
                        RuntimeStats& stats,
                        String&       out_sid,
                        String&       out_error,
                        int&          out_http_status);

    // Authenticates a Member (SD PBKDF2) or SysOp Admin (NVS PBKDF2)
    bool login(const String&   handle,
               const String&   pin,
               const String&   mac_hash,
               const NvsVault& vault,
               StorageSD&      storage,
               RuntimeStats&   stats,
               AuthContext&    out_ctx,
               String&         out_error,
               int&            out_http_status);

    // Revokes an active server-side session
    bool logout(const String& sid, StorageSD& storage, const RuntimeStats& stats);

    // Signs and formats the Ed25519 Proof-of-Pwn claim code + offline SVG QR
    ClaimResult buildProofOfPwn(const AuthContext& ctx,
                                const NodeConfig&  cfg,
                                const NvsVault&    vault,
                                StorageSD&         storage,
                                RuntimeStats&      stats);

    // Persists updated CTF solve counter in sessions.json
    bool recordCtfSolve(StorageSD& storage, RuntimeStats& stats);

private:
    struct LoginThrottle {
        String   mac_hash;
        uint8_t  failures        = 0;
        uint32_t window_start_ms = 0;
    };

    bool persist(StorageSD& storage, const RuntimeStats& stats) const;
    bool isLoginThrottled(const String& mac_hash, uint32_t now_ms);
    void noteLoginFailure(const String& mac_hash, uint32_t now_ms);
    void clearLoginFailures(const String& mac_hash);

    String createSession(const String& handle, Role role, const String& mac_hash);

    std::vector<AccountRecord> accounts_;
    std::vector<SessionRecord> sessions_;
    std::vector<LoginThrottle> throttles_;
    uint32_t                   next_claim_seq_ = 0;
};

}  // namespace r00t
