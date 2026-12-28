#include "auth_manager.h"

#include <ArduinoJson.h>
#include "qr_svg.h"

namespace r00t {

namespace {
constexpr size_t   MAX_ACCOUNTS            = 64;
constexpr size_t   MAX_SESSIONS            = 32;
constexpr size_t   MAX_THROTTLE_ENTRIES    = 24;
constexpr uint8_t  MAX_LOGIN_FAILS_WINDOW  = 5;
constexpr uint32_t LOGIN_WINDOW_MS         = 60000;
constexpr uint32_t MEMBER_PBKDF2_ITERS     = 4096;
}  // namespace

bool AuthManager::begin(StorageSD& storage, RuntimeStats& stats) {
    accounts_.clear();
    sessions_.clear();
    next_claim_seq_ = 0;

    String raw;
    if (!storage.readFileLocked(SD_FILE_SESSIONS, raw, 32768)) {
        return false;
    }

    JsonDocument doc;
    if (deserializeJson(doc, raw)) {
        return false;
    }

    next_claim_seq_  = doc["claim_seq"] | 0u;
    stats.ctf_solves = doc["ctf_solves"] | stats.ctf_solves;

    JsonObject accts = doc["accounts"];
    if (!accts.isNull()) {
        for (JsonPair kv : accts) {
            if (accounts_.size() >= MAX_ACCOUNTS) {
                break;
            }
            JsonObject obj = kv.value().as<JsonObject>();
            if (obj.isNull()) {
                continue;
            }
            AccountRecord rec;
            rec.handle_lower    = String(kv.key().c_str());
            rec.handle_lower.toLowerCase();
            rec.handle          = obj["handle"] | rec.handle_lower;
            rec.pin_hash        = obj["pin_hash"] | "";
            String role_str     = obj["role"] | "Member";
            rec.role            = (role_str == "Admin") ? Role::ADMIN : Role::MEMBER;
            rec.mac_hash        = obj["mac_hash"] | "";
            rec.claim_seq       = obj["claim_seq"] | 0u;
            rec.claim_boot_id   = obj["claim_boot_id"] | 0u;
            rec.stage_mask      = obj["stage_mask"] | 0x07;
            rec.created_boot_id = obj["created_boot_id"] | 0u;
            rec.created_uptime  = obj["created_uptime_ms"] | 0u;
            if (rec.handle_lower.length() >= 3 && rec.pin_hash.length() > 0) {
                accounts_.push_back(rec);
                if (rec.claim_seq > next_claim_seq_) {
                    next_claim_seq_ = rec.claim_seq;
                }
            }
        }
    }

    JsonObject sess = doc["sessions"];
    if (!sess.isNull()) {
        for (JsonPair kv : sess) {
            if (sessions_.size() >= MAX_SESSIONS) {
                break;
            }
            JsonObject obj = kv.value().as<JsonObject>();
            if (obj.isNull()) {
                continue;
            }
            SessionRecord rec;
            rec.sid        = String(kv.key().c_str());
            rec.handle     = obj["handle"] | "";
            String r       = obj["role"] | "Member";
            rec.role       = (r == "Admin") ? Role::ADMIN : Role::MEMBER;
            rec.mac_hash   = obj["mac_hash"] | "";
            rec.created_ms = obj["created_ms"] | 0u;
            if (rec.sid.length() == 64 && rec.handle.length() > 0) {
                sessions_.push_back(rec);
            }
        }
    }

    stats.registered_members = static_cast<uint32_t>(accounts_.size());
    return true;
}

bool AuthManager::persist(StorageSD& storage, const RuntimeStats& stats) const {
    JsonDocument doc;
    doc["claim_seq"]  = next_claim_seq_;
    doc["ctf_solves"] = stats.ctf_solves;

    JsonObject accts = doc["accounts"].to<JsonObject>();
    for (const auto& rec : accounts_) {
        JsonObject o          = accts[rec.handle_lower].to<JsonObject>();
        o["handle"]           = rec.handle;
        o["pin_hash"]         = rec.pin_hash;
        o["role"]             = roleToString(rec.role);
        o["mac_hash"]         = rec.mac_hash;
        o["claim_seq"]        = rec.claim_seq;
        o["claim_boot_id"]    = rec.claim_boot_id;
        o["stage_mask"]       = rec.stage_mask;
        o["created_boot_id"]  = rec.created_boot_id;
        o["created_uptime_ms"] = rec.created_uptime;
    }

    JsonObject sess = doc["sessions"].to<JsonObject>();
    for (const auto& s : sessions_) {
        JsonObject o    = sess[s.sid].to<JsonObject>();
        o["handle"]     = s.handle;
        o["role"]       = roleToString(s.role);
        o["mac_hash"]   = s.mac_hash;
        o["created_ms"] = s.created_ms;
    }

    String out;
    serializeJson(doc, out);
    out += "\n";
    return storage.writeFileAtomicLocked(SD_FILE_SESSIONS, out);
}

String AuthManager::extractCookie(const String& cookie_header, const char* name) {
    if (cookie_header.length() == 0 || !name) {
        return "";
    }
    String target = String(name) + "=";
    int pos = 0;
    const int len = static_cast<int>(cookie_header.length());
    while (pos < len) {
        while (pos < len && (cookie_header[pos] == ' ' || cookie_header[pos] == ';')) {
            pos++;
        }
        int end = cookie_header.indexOf(';', pos);
        if (end < 0) {
            end = len;
        }
        String pair = cookie_header.substring(pos, end);
        pair.trim();
        if (pair.startsWith(target)) {
            String val = pair.substring(target.length());
            val.trim();
            return val;
        }
        pos = end + 1;
    }
    return "";
}

AuthContext AuthManager::resolveSession(const String& cookie_header,
                                        const String& mac_hash,
                                        const String& x_role_header) const {
    AuthContext ctx;
    ctx.role          = Role::GUEST;
    ctx.handle        = "guest";
    ctx.mac_hash      = mac_hash;
    ctx.authenticated = false;
    ctx.tamper_header = (x_role_header.length() > 0);

    String sid = extractCookie(cookie_header, "r00t_sid");
    if (sid.length() != 64) {
        return ctx;
    }

    // Strict server-side lookup ONLY; never trust client-supplied role headers or fields
    for (const auto& s : sessions_) {
        if (s.sid == sid) {
            ctx.role          = s.role;
            ctx.handle        = s.handle;
            ctx.sid           = s.sid;
            ctx.authenticated = true;
            return ctx;
        }
    }

    return ctx;
}

bool AuthManager::isValidHandle(const String& handle) {
    if (handle.length() < 3 || handle.length() > 20) {
        return false;
    }
    for (size_t i = 0; i < handle.length(); ++i) {
        char c = handle[i];
        bool ok = (c >= 'A' && c <= 'Z') ||
                  (c >= 'a' && c <= 'z') ||
                  (c >= '0' && c <= '9') ||
                  c == '_' || c == '-';
        if (!ok) {
            return false;
        }
    }
    return true;
}

bool AuthManager::isReservedHandle(const String& handle) {
    String lower = handle;
    lower.toLowerCase();
    return lower == "admin" || lower == "sysop" || lower == "root" ||
           lower == "system" || lower == "guest" || lower == "operator";
}

bool AuthManager::isValidPin(const String& pin) {
    if (pin.length() < 4 || pin.length() > 16) {
        return false;
    }
    for (size_t i = 0; i < pin.length(); ++i) {
        char c = pin[i];
        if (c < 0x21 || c > 0x7E) {
            return false;
        }
    }
    return true;
}

String AuthManager::createSession(const String& handle, Role role, const String& mac_hash) {
    if (sessions_.size() >= MAX_SESSIONS) {
        sessions_.erase(sessions_.begin());
    }
    SessionRecord rec;
    rec.sid        = NvsVault::randomHex(32);  // 64 hex chars (256-bit entropy)
    rec.handle     = handle;
    rec.role       = role;
    rec.mac_hash   = mac_hash;
    rec.created_ms = millis();
    sessions_.push_back(rec);
    return rec.sid;
}

bool AuthManager::registerMember(const String& handle,
                                 const String& pin,
                                 const String& mac_hash,
                                 uint8_t       stage_mask,
                                 StorageSD&    storage,
                                 RuntimeStats& stats,
                                 String&       out_sid,
                                 String&       out_error,
                                 int&          out_http_status) {
    if (!isValidHandle(handle)) {
        out_error       = "Handle must be 3-20 chars (A-Z, a-z, 0-9, _, -).";
        out_http_status = 400;
        return false;
    }
    if (isReservedHandle(handle)) {
        out_error       = "Handle is reserved.";
        out_http_status = 400;
        return false;
    }
    if (!isValidPin(pin)) {
        out_error       = "PIN must be 4-16 printable ASCII characters.";
        out_http_status = 400;
        return false;
    }

    String lower = handle;
    lower.toLowerCase();
    for (const auto& acct : accounts_) {
        if (acct.handle_lower == lower) {
            out_error       = "Handle already registered on this node.";
            out_http_status = 409;
            return false;
        }
    }

    if (accounts_.size() >= MAX_ACCOUNTS) {
        out_error       = "Node member registry is full.";
        out_http_status = 507;
        return false;
    }

    String pin_hash = NvsVault::hashPinPbkdf2(pin, MEMBER_PBKDF2_ITERS);
    if (pin_hash.length() == 0) {
        out_error       = "Crypto failure hashing PIN.";
        out_http_status = 500;
        return false;
    }

    next_claim_seq_++;

    AccountRecord rec;
    rec.handle_lower    = lower;
    rec.handle          = handle;
    rec.pin_hash        = pin_hash;
    rec.role            = Role::MEMBER;
    rec.mac_hash        = mac_hash;
    rec.claim_seq       = next_claim_seq_;
    rec.claim_boot_id   = stats.boot_id;
    rec.stage_mask      = (stage_mask == 0) ? 0x07 : stage_mask;
    rec.created_boot_id = stats.boot_id;
    rec.created_uptime  = millis();
    accounts_.push_back(rec);

    out_sid = createSession(rec.handle, Role::MEMBER, mac_hash);
    stats.registered_members = static_cast<uint32_t>(accounts_.size());

    persist(storage, stats);
    storage.appendAuditEvent(
        stats,
        "ACCOUNT_CREATED",
        "Member",
        rec.handle.c_str(),
        mac_hash.c_str(),
        "/api/auth/register",
        0,
        201);

    out_http_status = 201;
    return true;
}

bool AuthManager::isLoginThrottled(const String& mac_hash, uint32_t now_ms) {
    for (auto& t : throttles_) {
        if (t.mac_hash == mac_hash) {
            if (now_ms - t.window_start_ms > LOGIN_WINDOW_MS) {
                t.failures        = 0;
                t.window_start_ms = now_ms;
                return false;
            }
            return t.failures >= MAX_LOGIN_FAILS_WINDOW;
        }
    }
    return false;
}

void AuthManager::noteLoginFailure(const String& mac_hash, uint32_t now_ms) {
    for (auto& t : throttles_) {
        if (t.mac_hash == mac_hash) {
            if (now_ms - t.window_start_ms > LOGIN_WINDOW_MS) {
                t.failures        = 1;
                t.window_start_ms = now_ms;
            } else {
                t.failures++;
            }
            return;
        }
    }
    if (throttles_.size() >= MAX_THROTTLE_ENTRIES) {
        throttles_.erase(throttles_.begin());
    }
    LoginThrottle entry;
    entry.mac_hash        = mac_hash;
    entry.failures        = 1;
    entry.window_start_ms = now_ms;
    throttles_.push_back(entry);
}

void AuthManager::clearLoginFailures(const String& mac_hash) {
    for (auto it = throttles_.begin(); it != throttles_.end(); ++it) {
        if (it->mac_hash == mac_hash) {
            throttles_.erase(it);
            return;
        }
    }
}

bool AuthManager::login(const String&   handle,
                        const String&   pin,
                        const String&   mac_hash,
                        const NvsVault& vault,
                        StorageSD&      storage,
                        RuntimeStats&   stats,
                        AuthContext&    out_ctx,
                        String&         out_error,
                        int&            out_http_status) {
    uint32_t now = millis();
    if (isLoginThrottled(mac_hash, now)) {
        out_error       = "Too many failed login attempts. Wait 60s.";
        out_http_status = 429;
        storage.appendAuditEvent(
            stats, "LOGIN_FAIL", "Guest", handle.c_str(), mac_hash.c_str(), "/api/auth/login", 0, 429);
        return false;
    }

    if (handle.length() == 0 || pin.length() == 0) {
        out_error       = "Handle and PIN are required.";
        out_http_status = 400;
        return false;
    }

    String lower = handle;
    lower.toLowerCase();

    // SysOp Admin authentication against the PBKDF2-HMAC-SHA256 hash stored strictly in ESP32-S3 NVS
    if (lower == "sysop" || lower == "admin") {
        if (vault.verifyAdminPin(pin)) {
            clearLoginFailures(mac_hash);
            String sid            = createSession("sysop", Role::ADMIN, mac_hash);
            out_ctx.role          = Role::ADMIN;
            out_ctx.handle        = "sysop";
            out_ctx.sid           = sid;
            out_ctx.mac_hash      = mac_hash;
            out_ctx.authenticated = true;

            persist(storage, stats);
            storage.appendAuditEvent(
                stats, "LOGIN_OK", "Admin", "sysop", mac_hash.c_str(), "/api/auth/login", 0, 200);
            out_http_status = 200;
            return true;
        }

        noteLoginFailure(mac_hash, now);
        storage.appendAuditEvent(
            stats, "LOGIN_FAIL", "Guest", "sysop", mac_hash.c_str(), "/api/auth/login", 0, 401);
        out_error       = "Invalid credentials.";
        out_http_status = 401;
        return false;
    }

    // Member authentication against salted PBKDF2 hashes in /r00tstash/logs/sessions.json
    for (const auto& acct : accounts_) {
        if (acct.handle_lower == lower) {
            if (NvsVault::verifyPinPbkdf2(pin, acct.pin_hash)) {
                clearLoginFailures(mac_hash);
                String sid            = createSession(acct.handle, acct.role, mac_hash);
                out_ctx.role          = acct.role;
                out_ctx.handle        = acct.handle;
                out_ctx.sid           = sid;
                out_ctx.mac_hash      = mac_hash;
                out_ctx.authenticated = true;

                persist(storage, stats);
                storage.appendAuditEvent(
                    stats,
                    "LOGIN_OK",
                    roleToString(acct.role),
                    acct.handle.c_str(),
                    mac_hash.c_str(),
                    "/api/auth/login",
                    0,
                    200);
                out_http_status = 200;
                return true;
            }
            break;
        }
    }

    noteLoginFailure(mac_hash, now);
    storage.appendAuditEvent(
        stats, "LOGIN_FAIL", "Guest", handle.c_str(), mac_hash.c_str(), "/api/auth/login", 0, 401);
    out_error       = "Invalid credentials.";
    out_http_status = 401;
    return false;
}

bool AuthManager::logout(const String& sid, StorageSD& storage, const RuntimeStats& stats) {
    if (sid.length() == 0) {
        return false;
    }
    for (auto it = sessions_.begin(); it != sessions_.end(); ++it) {
        if (it->sid == sid) {
            sessions_.erase(it);
            persist(storage, stats);
            return true;
        }
    }
    return false;
}

bool AuthManager::recordCtfSolve(StorageSD& storage, RuntimeStats& stats) {
    return persist(storage, stats);
}

ClaimResult AuthManager::buildProofOfPwn(const AuthContext& ctx,
                                         const NodeConfig&  cfg,
                                         const NvsVault&    vault,
                                         StorageSD&         storage,
                                         RuntimeStats&      stats) {
    ClaimResult res;
    if (!ctx.authenticated || ctx.role == Role::GUEST) {
        res.ok    = false;
        res.error = "Authentication required.";
        return res;
    }

    uint32_t claim_seq  = 0;
    uint16_t claim_boot = stats.boot_id;
    uint8_t  stage_mask = 0x07;

    String lower = ctx.handle;
    lower.toLowerCase();

    bool found_acct = false;
    for (auto& acct : accounts_) {
        if (acct.handle_lower == lower) {
            found_acct = true;
            if (acct.claim_seq == 0) {
                next_claim_seq_++;
                acct.claim_seq     = next_claim_seq_;
                acct.claim_boot_id = stats.boot_id;
                persist(storage, stats);
            }
            claim_seq  = acct.claim_seq;
            claim_boot = acct.claim_boot_id;
            stage_mask = acct.stage_mask;
            break;
        }
    }

    // SysOp Admin can also request a signed operator claim (claim_seq = 0, stage_mask = 0x07)
    if (!found_acct && ctx.role == Role::ADMIN) {
        claim_seq  = 0;
        claim_boot = stats.boot_id;
        stage_mask = 0x07;
    }

    // Binary Proof-of-Pwn payload (exact 24-byte layout per docs/architecture.md §2.5):
    // [ 0x01 (1B) | node_id_hash (8B) | handle_hash (8B) | stage_mask (1B) | claim_seq (4B BE) | boot_id (2B BE) ]
    uint8_t node_digest[32]   = {0};
    uint8_t handle_digest[32] = {0};
    NvsVault::sha256Bytes(
        reinterpret_cast<const uint8_t*>(cfg.node_id.c_str()), cfg.node_id.length(), node_digest);
    NvsVault::sha256Bytes(
        reinterpret_cast<const uint8_t*>(lower.c_str()), lower.length(), handle_digest);

    uint8_t payload[24] = {0};
    payload[0] = 0x01;  // Protocol version 1
    memcpy(payload + 1, node_digest, 8);
    memcpy(payload + 9, handle_digest, 8);
    payload[17] = stage_mask;
    payload[18] = static_cast<uint8_t>((claim_seq >> 24) & 0xFF);
    payload[19] = static_cast<uint8_t>((claim_seq >> 16) & 0xFF);
    payload[20] = static_cast<uint8_t>((claim_seq >> 8) & 0xFF);
    payload[21] = static_cast<uint8_t>(claim_seq & 0xFF);
    payload[22] = static_cast<uint8_t>((claim_boot >> 8) & 0xFF);
    payload[23] = static_cast<uint8_t>(claim_boot & 0xFF);

    uint8_t sig[64] = {0};
    if (!vault.signEd25519(payload, sizeof(payload), sig)) {
        res.ok    = false;
        res.error = "Ed25519 signing failed.";
        return res;
    }

    String payload_b32 = NvsVault::encodeCrockfordBase32(payload, sizeof(payload));
    String sig_b32     = NvsVault::encodeCrockfordBase32(sig, sizeof(sig));
    String claim_code  = "R00T-" + payload_b32 + "-" + sig_b32;
    String claim_url   = String(DEFAULT_HUB_URL) + "/claim?c=" + claim_code;

    res.ok             = true;
    res.node_id        = cfg.node_id;
    res.node_handle    = cfg.node_handle;
    res.ed25519_pubkey = cfg.ed25519_pubkey;
    res.handle         = ctx.handle;
    res.role           = roleToString(ctx.role);
    res.stage_mask     = stage_mask;
    res.claim_seq      = claim_seq;
    res.boot_id        = claim_boot;
    res.claim_code     = claim_code;
    res.claim_url      = claim_url;
    res.qr_svg         = generateQrSvg(claim_url, 0 /* ECC_LOW */, 220);

    storage.appendAuditEvent(
        stats,
        "CLAIM_ISSUED",
        roleToString(ctx.role),
        ctx.handle.c_str(),
        ctx.mac_hash.c_str(),
        "/api/claim",
        sizeof(payload),
        200);
    return res;
}

}  // namespace r00t
