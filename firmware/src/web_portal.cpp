#include "web_portal.h"

#include <ArduinoJson.h>
#include <SD.h>
#include "board_hal.h"
#include "web_assets.h"

namespace r00t {

namespace {
constexpr uint16_t DNS_PORT        = 53;
constexpr uint16_t HTTP_PORT       = 80;
const char*        kCollectHeaders[] = {
    "Cookie",
    "Host",
    "X-Role",
    "User-Agent",
    "Content-Type",
    "Content-Length"
};
}  // namespace

WebPortal::WebPortal() : server_(HTTP_PORT) {}

bool WebPortal::start(NodeConfig&    cfg,
                      RuntimeStats&  stats,
                      NvsVault&      vault,
                      StorageSD&     storage,
                      WifiApManager& ap,
                      PowerManager&  power,
                      UiDashboard&   ui,
                      ChatManager&   chat) {
    cfg_     = &cfg;
    stats_   = &stats;
    vault_   = &vault;
    storage_ = &storage;
    ap_      = &ap;
    power_   = &power;
    ui_      = &ui;
    chat_    = &chat;

    // Load persisted accounts, sessions, ctf_solves, and quotas under SpiLockGuard
    auth_.begin(*storage_, *stats_);
    quota_.begin(*storage_);

    // 1. Wildcard DNS hijacking all A-record queries to 192.168.4.1
    dns_.setErrorReplyCode(DNSReplyCode::NoError);
    dns_.setTTL(60);
    dns_.start(DNS_PORT, "*", ap_->apIp());

    // 2. Register HTTP routes once
    if (!routes_registered_) {
        server_.collectHeaders(kCollectHeaders, sizeof(kCollectHeaders) / sizeof(kCollectHeaders[0]));

        // Captive Portal Briefing Lobby & OS probe endpoints
        auto lobby_fn = [this]() { sendBriefingLobby(); };
        server_.on("/lobby", HTTP_GET, lobby_fn);
        server_.on("/hotspot-detect.html", HTTP_GET, lobby_fn);
        server_.on("/library/test/success.html", HTTP_GET, lobby_fn);
        server_.on("/generate_204", HTTP_GET, lobby_fn);
        server_.on("/gen_204", HTTP_GET, lobby_fn);
        server_.on("/connecttest.txt", HTTP_GET, lobby_fn);
        server_.on("/ncsi.txt", HTTP_GET, lobby_fn);
        server_.on("/canonical.html", HTTP_GET, lobby_fn);
        server_.on("/success.txt", HTTP_GET, lobby_fn);
        server_.on("/redirect", HTTP_GET, lobby_fn);
        server_.on("/mobile/status.php", HTTP_GET, lobby_fn);
        server_.on("/fwlink", HTTP_GET, lobby_fn);

        // Main Mobile SPA routes (CTF, Vault, Chat, Admin shell)
        auto portal_fn = [this]() { handlePortalPage(); };
        server_.on("/", HTTP_GET, portal_fn);
        server_.on("/sh", HTTP_GET, portal_fn);
        server_.on("/vault", HTTP_GET, portal_fn);
        server_.on("/chat", HTTP_GET, portal_fn);
        server_.on("/admin", HTTP_GET, portal_fn);
        server_.on("/robots.txt", HTTP_GET, [this]() { handleRobotsTxt(); });

        // 3-Stage Mobile CTF API
        server_.on("/api/ctf/state", HTTP_GET, [this]() { handleCtfState(); });
        server_.on("/api/ctf/s1/signal", HTTP_GET, [this]() { handleCtfS1Signal(); });
        server_.on("/api/ctf/s1/verify", HTTP_POST, [this]() { handleCtfS1Verify(); });
        server_.on("/api/ctf/s2/gate", HTTP_GET, [this]() { handleCtfS2Gate(); });
        server_.on("/api/ctf/s2/verify", HTTP_POST, [this]() { handleCtfS2Verify(); });
        server_.on("/api/ctf/s3/exec", HTTP_POST, [this]() { handleCtfS3Exec(); });
        server_.on("/api/ctf/s3/verify", HTTP_POST, [this]() { handleCtfS3Verify(); });

        // Authentication & Proof-of-Pwn API
        server_.on("/api/auth/me", HTTP_GET, [this]() { handleAuthMe(); });
        server_.on("/api/auth/register", HTTP_POST, [this]() { handleAuthRegister(); });
        server_.on("/api/auth/login", HTTP_POST, [this]() { handleAuthLogin(); });
        server_.on("/api/auth/logout", HTTP_POST, [this]() { handleAuthLogout(); });
        server_.on("/api/claim", HTTP_GET, [this]() { handleClaim(); });

        // Milestone 3C: The Vault & Guestbook (Member & Admin only)
        server_.on("/api/vault/list", HTTP_GET, [this]() { handleVaultList(); });
        server_.on(
            "/api/vault/upload",
            HTTP_POST,
            [this]() { handleVaultUploadComplete(); },
            [this]() { handleVaultUploadChunk(); });
        server_.on("/api/vault/signatures", HTTP_GET, [this]() { handleVaultSignaturesGet(); });
        server_.on("/api/signatures", HTTP_GET, [this]() { handleVaultSignaturesGet(); });
        server_.on("/api/vault/sign", HTTP_POST, [this]() { handleVaultSign(); });
        server_.on("/api/signatures", HTTP_POST, [this]() { handleVaultSign(); });

        // Milestone 3C: Local Chat (short polling, Member & Admin only)
        server_.on("/api/chat/messages", HTTP_GET, [this]() { handleChatMessagesGet(); });
        server_.on("/api/chat/messages", HTTP_POST, [this]() { handleChatMessagesPost(); });

        // Milestone 3C: Admin Panel API (Admin only)
        server_.on("/api/admin/status", HTTP_GET, [this]() { handleAdminStatus(); });
        server_.on("/api/admin/audit", HTTP_GET, [this]() { handleAdminAudit(); });
        server_.on("/api/admin/vault/delete", HTTP_POST, [this]() { handleAdminVaultDelete(""); });
        server_.on("/api/admin/vault/lock", HTTP_POST, [this]() { handleAdminVaultLock(); });
        server_.on("/api/admin/chat/clear", HTTP_POST, [this]() { handleAdminChatClear(0); });
        server_.on("/api/admin/config", HTTP_POST, [this]() { handleAdminConfig(); });

        // Catch-all handles /vault/<filename> safe downloads, DELETE /api/vault/<filename>,
        // DELETE /api/admin/chat/<seq>, captive redirects, and strict ACL denials.
        server_.onNotFound([this]() { handleNotFound(); });

        routes_registered_ = true;
    }

    server_.begin();
    running_ = true;
    return true;
}

void WebPortal::stop() {
    if (!running_) {
        return;
    }
    resetUploadSession(true);
    dns_.stop();
    server_.stop();
    running_ = false;
}

void WebPortal::tick() {
    if (!running_) {
        return;
    }
    dns_.processNextRequest();
    server_.handleClient();
}

bool WebPortal::isLocalHost(const String& host) const {
    if (host.length() == 0) {
        return true;
    }
    String h = host;
    h.trim();
    h.toLowerCase();
    int colon = h.indexOf(':');
    if (colon >= 0) {
        h = h.substring(0, colon);
    }
    return h == ap_->apIpString() || h == "192.168.4.1";
}

bool WebPortal::isCaptiveProbe(const String& host, const String& uri) const {
    String h = host;
    h.toLowerCase();
    if (h.indexOf("captive.apple.com") >= 0 ||
        h.indexOf("connectivitycheck.gstatic.com") >= 0 ||
        h.indexOf("connectivitycheck.android.com") >= 0 ||
        h.indexOf("msftconnecttest.com") >= 0 ||
        h.indexOf("msftncsi.com") >= 0 ||
        h.indexOf("detectportal.firefox.com") >= 0) {
        return true;
    }

    return uri == "/lobby" ||
           uri == "/hotspot-detect.html" ||
           uri == "/library/test/success.html" ||
           uri == "/generate_204" ||
           uri == "/gen_204" ||
           uri == "/connecttest.txt" ||
           uri == "/ncsi.txt" ||
           uri == "/canonical.html" ||
           uri == "/success.txt" ||
           uri == "/redirect" ||
           uri == "/mobile/status.php" ||
           uri == "/fwlink";
}

void WebPortal::sendSecurityHeaders(bool close_conn) {
    server_.sendHeader("X-Content-Type-Options", "nosniff");
    server_.sendHeader("X-Frame-Options", "DENY");
    server_.sendHeader("Cache-Control", "no-store, no-cache, must-revalidate");
    if (close_conn) {
        server_.sendHeader("Connection", "close");
    }
}

void WebPortal::sendJson(int status, const String& json) {
    sendSecurityHeaders(true);
    server_.send(status, "application/json; charset=utf-8", json);
}

void WebPortal::sendBriefingLobby() {
    power_->boostCpu(*cfg_, *stats_);
    sendSecurityHeaders(true);
    String html = renderBriefingLobbyHtml(*cfg_, ap_->apIpString());
    server_.send(200, "text/html; charset=utf-8", html);
}

bool WebPortal::handleHostGuardOrLobby() {
    String host = server_.header("Host");
    String uri  = server_.uri();

    if (isCaptiveProbe(host, uri)) {
        sendBriefingLobby();
        return true;
    }

    if (!isLocalHost(host)) {
        sendSecurityHeaders(true);
        server_.sendHeader("Location", "http://" + ap_->apIpString() + "/lobby");
        server_.send(302, "text/plain; charset=utf-8", "Redirecting to r00tstash Briefing Lobby...\n");
        return true;
    }

    return false;
}

String WebPortal::clientMacHash() {
    IPAddress remote = server_.client().remoteIP();
    return ap_->resolveClientMacHash(remote, *vault_);
}

AuthContext WebPortal::resolveAuth() {
    String cookie = server_.header("Cookie");
    String x_role = server_.header("X-Role");
    String mac_h  = clientMacHash();
    return auth_.resolveSession(cookie, mac_h, x_role);
}

bool WebPortal::enforceAcl(Role required, const AuthContext& ctx, const char* path) {
    if (static_cast<uint8_t>(ctx.role) >= static_cast<uint8_t>(required)) {
        return true;
    }

    int status = ctx.authenticated ? 403 : 401;
    storage_->appendAuditEvent(
        *stats_,
        "ACL_DENIED",
        roleToString(ctx.role),
        ctx.handle.c_str(),
        ctx.mac_hash.c_str(),
        path ? path : server_.uri().c_str(),
        0,
        status);

    JsonDocument doc;
    doc["ok"]            = false;
    doc["error"]         = (status == 401) ? "Authentication required." : "Forbidden: insufficient privileges.";
    doc["required_role"] = roleToString(required);
    doc["your_role"]     = roleToString(ctx.role);
    String body;
    serializeJson(doc, body);
    sendJson(status, body);
    return false;
}

CtfSession& WebPortal::ensureCtfSession(const String& mac_hash) {
    String cookie_hdr = server_.header("Cookie");
    String nonce      = AuthManager::extractCookie(cookie_hdr, "r00t_ctf");
    bool   is_new     = false;
    CtfSession& s     = ctf_.getOrCreateSession(nonce, mac_hash, *cfg_, is_new);
    if (is_new) {
        server_.sendHeader("Set-Cookie", "r00t_ctf=" + s.nonce + "; SameSite=Strict; Path=/");
    }
    return s;
}

void WebPortal::onCtfSolved(const AuthContext& ctx, const String& mac_hash, const char* path) {
    stats_->ctf_solves++;
    auth_.recordCtfSolve(*storage_, *stats_);
    storage_->appendAuditEvent(
        *stats_,
        "CTF_SOLVE",
        roleToString(ctx.role),
        ctx.handle.c_str(),
        mac_hash.c_str(),
        path ? path : "/api/ctf/s3/verify",
        0,
        200);
    ui_->setToast("CTF SOLVED! Total: " + String(stats_->ctf_solves));
    ui_->markDirty();
}

bool WebPortal::parseJsonBody(JsonDocument& doc) {
    if (!server_.hasArg("plain")) {
        return false;
    }
    return deserializeJson(doc, server_.arg("plain")) == DeserializationError::Ok;
}

bool WebPortal::parseBodyField(const char* key, String& out_val) {
    if (server_.hasArg("plain")) {
        JsonDocument doc;
        if (!deserializeJson(doc, server_.arg("plain"))) {
            if (doc[key].is<const char*>()) {
                out_val = String(doc[key].as<const char*>());
                return true;
            }
        }
    }
    if (server_.hasArg(key)) {
        out_val = server_.arg(key);
        return true;
    }
    return false;
}

void WebPortal::handlePortalPage() {
    if (handleHostGuardOrLobby()) {
        return;
    }
    power_->boostCpu(*cfg_, *stats_);

    String mac_h  = clientMacHash();
    CtfSession& s = ensureCtfSession(mac_h);

    server_.sendHeader("X-R00t-Beacon", ctf_.beaconHeaderValue(s));
    sendSecurityHeaders(true);
    server_.send_P(200, "text/html; charset=utf-8", kPortalHtml);
}

void WebPortal::handleRobotsTxt() {
    if (handleHostGuardOrLobby()) {
        return;
    }
    String mac_h  = clientMacHash();
    CtfSession& s = ensureCtfSession(mac_h);

    server_.sendHeader("X-R00t-Beacon", ctf_.beaconHeaderValue(s));
    sendSecurityHeaders(true);
    server_.send(200, "text/plain; charset=utf-8", ctf_.renderRobotsTxt(s, *cfg_));
}

void WebPortal::handleCtfState() {
    if (handleHostGuardOrLobby()) {
        return;
    }
    AuthContext ctx = resolveAuth();
    CtfSession& s   = ensureCtfSession(ctx.mac_hash);

    server_.sendHeader("X-R00t-Beacon", ctf_.beaconHeaderValue(s));

    JsonDocument doc;
    doc["ok"]            = true;
    doc["node_id"]       = cfg_->node_id;
    doc["node_handle"]   = cfg_->node_handle;
    doc["stage_mask"]    = s.stage_mask;
    doc["authenticated"] = ctx.authenticated;
    doc["role"]          = roleToString(ctx.role);
    doc["handle"]        = ctx.handle;
    if ((s.stage_mask & 0x07) == 0x07 && !s.pass_token_used && s.pass_token.length() == 32) {
        doc["pass_token"] = s.pass_token;
    }

    String out;
    serializeJson(doc, out);
    sendJson(200, out);
}

void WebPortal::handleCtfS1Signal() {
    if (handleHostGuardOrLobby()) {
        return;
    }
    String mac_h  = clientMacHash();
    CtfSession& s = ensureCtfSession(mac_h);

    server_.sendHeader("X-R00t-Beacon", ctf_.beaconHeaderValue(s));
    server_.sendHeader("X-R00t-Signal", "base64+rot13");

    JsonDocument doc;
    doc["ok"]         = true;
    doc["stage"]      = 1;
    doc["beacon_tag"] = s.beacon_tag;
    doc["encoded"]    = ctf_.stage1EncodedSignal(s);
    doc["hint"]       = "Decode Base64 first, then apply ROT13 using Pocket Inspector -> Codec.";

    String out;
    serializeJson(doc, out);
    sendJson(200, out);
}

void WebPortal::handleCtfS1Verify() {
    if (handleHostGuardOrLobby()) {
        return;
    }
    String mac_h  = clientMacHash();
    CtfSession& s = ensureCtfSession(mac_h);

    String key;
    parseBodyField("key", key);

    String msg;
    bool ok = ctf_.verifyStage1(s, key, msg);
    if (ok) {
        server_.sendHeader("Set-Cookie", "ctf_clearance=guest; SameSite=Strict; Path=/");
    }

    JsonDocument doc;
    doc["ok"]         = ok;
    doc["stage_mask"] = s.stage_mask;
    if (ok) {
        doc["message"] = msg;
    } else {
        doc["error"] = msg;
    }

    String out;
    serializeJson(doc, out);
    sendJson(ok ? 200 : 400, out);
}

void WebPortal::handleCtfS2Gate() {
    if (handleHostGuardOrLobby()) {
        return;
    }
    String mac_h  = clientMacHash();
    CtfSession& s = ensureCtfSession(mac_h);

    String cookie_hdr = server_.header("Cookie");
    String clearance  = AuthManager::extractCookie(cookie_hdr, "ctf_clearance");
    bool   debug_on   = (server_.hasArg("debug") &&
                         (server_.arg("debug") == "1" || server_.arg("debug").equalsIgnoreCase("true")));

    String msg;
    String debug_leak;
    bool bypassed = ctf_.evaluateStage2Gate(s, debug_on, clearance, msg, debug_leak);

    server_.sendHeader("X-Gate-Hint", "inspect query ?debug=0 and cookie ctf_clearance");

    JsonDocument doc;
    doc["ok"]        = bypassed;
    doc["gate"]      = bypassed ? "BYPASSED" : "LOCKED";
    doc["clearance"] = clearance.length() ? clearance : String("guest");
    doc["debug"]     = debug_on ? 1 : 0;
    if ((s.stage_mask & 0x01) != 0) {
        doc["challenge"] = s.s2_challenge;
    }
    doc["message"] = msg;
    if (debug_leak.length() > 0) {
        doc["debug_leak"] = debug_leak;
    }

    String out;
    serializeJson(doc, out);
    sendJson(bypassed ? 200 : 403, out);
}

void WebPortal::handleCtfS2Verify() {
    if (handleHostGuardOrLobby()) {
        return;
    }
    String mac_h  = clientMacHash();
    CtfSession& s = ensureCtfSession(mac_h);

    String challenge;
    parseBodyField("challenge", challenge);
    String clearance = AuthManager::extractCookie(server_.header("Cookie"), "ctf_clearance");

    String msg;
    bool ok = ctf_.verifyStage2(s, challenge, clearance, msg);

    JsonDocument doc;
    doc["ok"]         = ok;
    doc["stage_mask"] = s.stage_mask;
    if (ok) {
        doc["message"]     = msg;
        doc["s2_fragment"] = s.s2_fragment;
    } else {
        doc["error"] = msg;
    }

    String out;
    serializeJson(doc, out);
    sendJson(ok ? 200 : 403, out);
}

void WebPortal::handleCtfS3Exec() {
    if (handleHostGuardOrLobby()) {
        return;
    }
    AuthContext ctx = resolveAuth();
    CtfSession& s   = ensureCtfSession(ctx.mac_hash);

    String cmd;
    parseBodyField("cmd", cmd);

    String stdout_text;
    bool   unlocked     = false;
    bool   newly_solved = false;
    bool   ok           = ctf_.execStage3Command(s, cmd, *cfg_, stdout_text, unlocked, newly_solved);

    if (newly_solved) {
        onCtfSolved(ctx, ctx.mac_hash, "/api/ctf/s3/exec");
    }

    JsonDocument doc;
    doc["ok"]         = ok;
    doc["stage_mask"] = s.stage_mask;
    doc["output"]     = stdout_text;
    doc["unlocked"]   = unlocked;
    if (unlocked) {
        doc["ctf_pass_token"] = s.pass_token;
        doc["expires_sec"]    = 900;
    }

    String out;
    serializeJson(doc, out);
    sendJson(ok ? 200 : 403, out);
}

void WebPortal::handleCtfS3Verify() {
    if (handleHostGuardOrLobby()) {
        return;
    }
    AuthContext ctx = resolveAuth();
    CtfSession& s   = ensureCtfSession(ctx.mac_hash);

    String token;
    parseBodyField("token", token);

    String msg;
    bool   newly_solved = false;
    bool   ok           = ctf_.verifyStage3Unlock(s, token, msg, newly_solved);

    if (newly_solved) {
        onCtfSolved(ctx, ctx.mac_hash, "/api/ctf/s3/verify");
    }

    JsonDocument doc;
    doc["ok"]         = ok;
    doc["stage_mask"] = s.stage_mask;
    if (ok) {
        doc["message"]        = msg;
        doc["ctf_pass_token"] = s.pass_token;
        doc["expires_sec"]    = 900;
    } else {
        doc["error"] = msg;
    }

    String out;
    serializeJson(doc, out);
    sendJson(ok ? 200 : 403, out);
}

void WebPortal::handleAuthMe() {
    if (handleHostGuardOrLobby()) {
        return;
    }
    AuthContext ctx = resolveAuth();

    JsonDocument doc;
    doc["ok"]            = true;
    doc["authenticated"] = ctx.authenticated;
    doc["role"]          = roleToString(ctx.role);
    doc["handle"]        = ctx.handle;
    doc["node_id"]       = cfg_->node_id;

    String out;
    serializeJson(doc, out);
    sendJson(200, out);
}

void WebPortal::handleAuthRegister() {
    if (handleHostGuardOrLobby()) {
        return;
    }
    power_->boostCpu(*cfg_, *stats_);

    AuthContext ctx = resolveAuth();

    if (ctx.role == Role::MEMBER) {
        storage_->appendAuditEvent(
            *stats_, "ACL_DENIED", "Member", ctx.handle.c_str(), ctx.mac_hash.c_str(), "/api/auth/register", 0, 403);
        sendJson(403, "{\"ok\":false,\"error\":\"Already registered as Member.\"}");
        return;
    }

    String requested_role;
    if (parseBodyField("role", requested_role) && requested_role.length() > 0 &&
        !requested_role.equalsIgnoreCase("Member")) {
        storage_->appendAuditEvent(
            *stats_, "ACL_DENIED", roleToString(ctx.role), ctx.handle.c_str(), ctx.mac_hash.c_str(), "/api/auth/register", 0, 403);
        sendJson(403, "{\"ok\":false,\"error\":\"Role assignment is strictly server-side.\"}");
        return;
    }

    String pass_token;
    String handle;
    String pin;
    parseBodyField("ctf_pass_token", pass_token);
    parseBodyField("handle", handle);
    parseBodyField("pin", pin);

    if (!AuthManager::isValidHandle(handle) || AuthManager::isReservedHandle(handle)) {
        sendJson(400, "{\"ok\":false,\"error\":\"Invalid or reserved handle (3-20 chars: A-Z, 0-9, _, -).\"}");
        return;
    }
    if (!AuthManager::isValidPin(pin)) {
        sendJson(400, "{\"ok\":false,\"error\":\"PIN must be 4-16 printable ASCII characters.\"}");
        return;
    }

    uint8_t stage_mask = 0x07;
    if (ctx.role != Role::ADMIN) {
        String token_err;
        if (!ctf_.consumePassToken(pass_token, ctx.mac_hash, stage_mask, token_err)) {
            storage_->appendAuditEvent(
                *stats_,
                "ACL_DENIED",
                roleToString(ctx.role),
                handle.c_str(),
                ctx.mac_hash.c_str(),
                "/api/auth/register",
                0,
                403);
            JsonDocument err_doc;
            err_doc["ok"]    = false;
            err_doc["error"] = token_err;
            String err_body;
            serializeJson(err_doc, err_body);
            sendJson(403, err_body);
            return;
        }
    }

    String new_sid;
    String reg_err;
    int    http_status = 500;
    if (!auth_.registerMember(handle, pin, ctx.mac_hash, stage_mask, *storage_, *stats_, new_sid, reg_err, http_status)) {
        JsonDocument err_doc;
        err_doc["ok"]    = false;
        err_doc["error"] = reg_err;
        String err_body;
        serializeJson(err_doc, err_body);
        sendJson(http_status, err_body);
        return;
    }

    ui_->markDirty();
    server_.sendHeader("Set-Cookie", "r00t_sid=" + new_sid + "; HttpOnly; SameSite=Strict; Path=/");

    JsonDocument doc;
    doc["ok"]     = true;
    doc["role"]   = "Member";
    doc["handle"] = handle;
    String out;
    serializeJson(doc, out);
    sendJson(201, out);
}

void WebPortal::handleAuthLogin() {
    if (handleHostGuardOrLobby()) {
        return;
    }
    power_->boostCpu(*cfg_, *stats_);

    String mac_h = clientMacHash();
    String handle;
    String pin;
    parseBodyField("handle", handle);
    parseBodyField("pin", pin);

    AuthContext logged_in;
    String      err_msg;
    int         http_status = 401;
    if (!auth_.login(handle, pin, mac_h, *vault_, *storage_, *stats_, logged_in, err_msg, http_status)) {
        JsonDocument err_doc;
        err_doc["ok"]    = false;
        err_doc["error"] = err_msg;
        String err_body;
        serializeJson(err_doc, err_body);
        sendJson(http_status, err_body);
        return;
    }

    server_.sendHeader("Set-Cookie", "r00t_sid=" + logged_in.sid + "; HttpOnly; SameSite=Strict; Path=/");

    JsonDocument doc;
    doc["ok"]     = true;
    doc["role"]   = roleToString(logged_in.role);
    doc["handle"] = logged_in.handle;
    String out;
    serializeJson(doc, out);
    sendJson(200, out);
}

void WebPortal::handleAuthLogout() {
    if (handleHostGuardOrLobby()) {
        return;
    }
    AuthContext ctx = resolveAuth();
    if (ctx.authenticated && ctx.sid.length() > 0) {
        auth_.logout(ctx.sid, *storage_, *stats_);
    }
    server_.sendHeader("Set-Cookie", "r00t_sid=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0");
    sendJson(200, "{\"ok\":true}");
}

void WebPortal::handleClaim() {
    if (handleHostGuardOrLobby()) {
        return;
    }
    power_->boostCpu(*cfg_, *stats_);

    AuthContext ctx = resolveAuth();
    if (!enforceAcl(Role::MEMBER, ctx, "/api/claim")) {
        return;
    }

    ClaimResult res = auth_.buildProofOfPwn(ctx, *cfg_, *vault_, *storage_, *stats_);
    if (!res.ok) {
        JsonDocument err_doc;
        err_doc["ok"]    = false;
        err_doc["error"] = res.error;
        String err_body;
        serializeJson(err_doc, err_body);
        sendJson(500, err_body);
        return;
    }

    JsonDocument doc;
    doc["ok"]             = true;
    doc["node_id"]        = res.node_id;
    doc["node_handle"]    = res.node_handle;
    doc["ed25519_pubkey"] = res.ed25519_pubkey;
    doc["handle"]         = res.handle;
    doc["role"]           = res.role;
    doc["stage_mask"]     = res.stage_mask;
    doc["claim_seq"]      = res.claim_seq;
    doc["boot_id"]        = res.boot_id;
    doc["claim_code"]     = res.claim_code;
    doc["claim_url"]      = res.claim_url;
    doc["qr_svg"]         = res.qr_svg;

    String out;
    serializeJson(doc, out);
    sendJson(200, out);
}

// ============================================================================
// Milestone 3C: The Vault (/api/vault/*, /vault/<filename>, Guestbook)
// ============================================================================

void WebPortal::handleVaultList() {
    if (handleHostGuardOrLobby()) {
        return;
    }
    power_->boostCpu(*cfg_, *stats_);

    AuthContext ctx = resolveAuth();
    if (!enforceAcl(Role::MEMBER, ctx, "/api/vault/list")) {
        return;
    }

    std::vector<VaultFileEntry> files;
    storage_->listVaultFilesLocked(files);
    storage_->refreshVaultAndDiskStats(*cfg_, *stats_);

    uint64_t used_b  = quota_.effectiveUsedBytes(ctx.mac_hash, ctx.handle);
    uint64_t limit_b = cfg_->quotas.max_per_mac_bytes;
    uint64_t rem_b   = (limit_b > used_b) ? (limit_b - used_b) : 0;

    JsonDocument doc;
    doc["ok"]                  = true;
    doc["node_handle"]         = cfg_->node_handle;
    doc["vault_read_only"]     = stats_->vault_read_only;
    doc["manual_vault_lock"]   = stats_->manual_vault_lock;
    doc["empty_vault_warning"] = stats_->empty_vault_warning;
    doc["sd_free_bytes"]       = stats_->sd_free_bytes;
    doc["sd_floor_bytes"]      = stats_->sd_floor_bytes;
    doc["sd_total_bytes"]      = stats_->sd_total_bytes;
    doc["house_rules"] =
        "Don't leech - drop a tool, guide, or sign signatures.txt. "
        "Member uploads are strictly immutable (no deletes or overwrites).";

    JsonObject q                 = doc["quota"].to<JsonObject>();
    q["used_bytes"]              = used_b;
    q["limit_bytes"]             = limit_b;
    q["remaining_bytes"]         = rem_b;
    q["max_single_file_bytes"]   = cfg_->quotas.max_single_file_bytes;

    JsonArray arr = doc["files"].to<JsonArray>();
    for (const auto& f : files) {
        JsonObject o = arr.add<JsonObject>();
        o["name"]    = f.name;
        o["size"]    = f.size_bytes;
        VaultFileMeta meta;
        if (quota_.getFileMeta(f.name, meta)) {
            o["uploader"] = meta.uploader;
            o["boot_id"]  = meta.boot_id;
            o["seq"]      = meta.seq;
        } else {
            o["uploader"] = "seed";
            o["boot_id"]  = 0;
            o["seq"]      = 0;
        }
    }

    String out;
    serializeJson(doc, out);
    sendJson(200, out);
}

void WebPortal::resetUploadSession(bool remove_part_file) {
    if (upload_.part_file) {
        SpiLockGuard lock;
        if (lock.locked()) {
            upload_.part_file.close();
        }
    }
    if (remove_part_file && upload_.part_path.length() > 0) {
        SpiLockGuard lock;
        if (lock.locked() && SD.exists(upload_.part_path.c_str())) {
            SD.remove(upload_.part_path.c_str());
        }
    }
    if (upload_.sha_init) {
        mbedtls_sha256_free(&upload_.sha_ctx);
        upload_.sha_init = false;
    }
    upload_.active           = false;
    upload_.failed           = false;
    upload_.audit_logged     = false;
    upload_.error_status     = 200;
    upload_.error_msg        = "";
    upload_.sanitized_name   = "";
    upload_.canonical_path   = "";
    upload_.part_path        = "";
    upload_.bytes_written    = 0;
    upload_.last_floor_chk_b = 0;
    upload_.mac_used_before  = 0;
    upload_.sha256_hex       = "";
}

void WebPortal::abortUpload(int status, const String& msg, const char* audit_evt) {
    if (upload_.part_file) {
        SpiLockGuard lock;
        if (lock.locked()) {
            upload_.part_file.close();
        }
    }
    if (upload_.part_path.length() > 0) {
        SpiLockGuard lock;
        if (lock.locked() && SD.exists(upload_.part_path.c_str())) {
            SD.remove(upload_.part_path.c_str());
        }
        upload_.part_path = "";
    }
    if (upload_.sha_init) {
        mbedtls_sha256_free(&upload_.sha_ctx);
        upload_.sha_init = false;
    }

    upload_.failed       = true;
    upload_.error_status = status;
    upload_.error_msg    = msg;

    if (!upload_.audit_logged && audit_evt) {
        upload_.audit_logged = true;
        storage_->appendAuditEvent(
            *stats_,
            audit_evt,
            roleToString(upload_.ctx.role),
            upload_.ctx.handle.c_str(),
            upload_.ctx.mac_hash.c_str(),
            upload_.sanitized_name.length() ? upload_.sanitized_name.c_str() : "/api/vault/upload",
            upload_.bytes_written,
            status);
    }
}

void WebPortal::handleVaultUploadChunk() {
    HTTPUpload& up = server_.upload();

    if (up.status == UPLOAD_FILE_START) {
        resetUploadSession(true);
        power_->boostCpu(*cfg_, *stats_);

        upload_.active = true;
        upload_.ctx    = resolveAuth();

        if (!isLocalHost(server_.header("Host"))) {
            abortUpload(403, "Invalid host.", "ACL_DENIED");
            return;
        }

        // Strict server-side RBAC: Member or Admin required
        if (static_cast<uint8_t>(upload_.ctx.role) < static_cast<uint8_t>(Role::MEMBER)) {
            int st = upload_.ctx.authenticated ? 403 : 401;
            abortUpload(st, "Authentication required to upload to The Vault.", "ACL_DENIED");
            return;
        }

        // Reject uploads when Vault is locked or SD floor already reached
        if (stats_->vault_read_only) {
            abortUpload(
                507,
                stats_->manual_vault_lock
                    ? "Vault is currently READ-ONLY (locked by SysOp)."
                    : "SD safety floor reached; Vault is READ-ONLY.",
                "QUOTA_EXCEEDED");
            return;
        }

        // Per-MAC upload rate limiting (1 upload / 10s for Members; Admin exempt)
        if (upload_.ctx.role != Role::ADMIN) {
            uint32_t retry_sec = 0;
            if (quota_.isUploadRateLimited(upload_.ctx.mac_hash, millis(), retry_sec)) {
                abortUpload(
                    429,
                    "Upload rate limit: wait " + String(retry_sec) + "s before uploading again.",
                    "QUOTA_EXCEEDED");
                return;
            }
        }

        // Strict filename sanitization & canonicalization
        String raw_name = up.filename;
        // Strip any client-supplied directory prefix (browsers sometimes send C:\fakepath\foo.txt)
        int slash = raw_name.lastIndexOf('/');
        int bslsh = raw_name.lastIndexOf('\\');
        int cut   = (slash > bslsh) ? slash : bslsh;
        if (cut >= 0) {
            raw_name = raw_name.substring(cut + 1);
        }

        if (!StorageSD::sanitizeVaultFilename(raw_name, upload_.sanitized_name, upload_.canonical_path)) {
            abortUpload(
                400,
                "Invalid filename. Use 1-64 chars: A-Z, a-z, 0-9, '.', '_', '-' (no spaces, '..' or leading '.').",
                "PATH_TRAVERSAL");
            return;
        }

        // Pre-flight immutability check: Members can NEVER overwrite existing files (409 Conflict)
        {
            SpiLockGuard lock;
            if (!lock.locked()) {
                abortUpload(500, "SD bus lock unavailable.", "QUOTA_EXCEEDED");
                return;
            }
            if (SD.exists(upload_.canonical_path.c_str())) {
                abortUpload(
                    409,
                    "Filename '" + upload_.sanitized_name + "' already exists. Vault uploads are immutable (no overwrites).",
                    "ACL_DENIED");
                return;
            }
        }

        // Pre-flight per-MAC & per-account quota check
        upload_.mac_used_before = quota_.effectiveUsedBytes(upload_.ctx.mac_hash, upload_.ctx.handle);
        if (upload_.ctx.role != Role::ADMIN &&
            upload_.mac_used_before >= cfg_->quotas.max_per_mac_bytes) {
            abortUpload(413, "Per-user upload quota reached.", "QUOTA_EXCEEDED");
            return;
        }

        // Pre-flight Content-Length & SD safety floor check
        uint64_t declared_len = 0;
        String cl_hdr = server_.header("Content-Length");
        if (cl_hdr.length() > 0) {
            declared_len = static_cast<uint64_t>(strtoull(cl_hdr.c_str(), nullptr, 10));
            if (declared_len > cfg_->quotas.max_single_file_bytes + 8192ULL) {
                abortUpload(413, "File exceeds single-file upload limit.", "QUOTA_EXCEEDED");
                return;
            }
        }
        if (!storage_->checkDiskFloorLocked(*cfg_, *stats_, declared_len)) {
            stats_->vault_read_only = true;
            ui_->markDirty();
            abortUpload(507, "Global SD safety floor breached. Vault switched to READ-ONLY.", "QUOTA_EXCEEDED");
            return;
        }

        // Stage upload into /r00tstash/vault/.part/<rand>.tmp
        upload_.part_path = String(SD_DIR_VAULT_PART) + "/" + StorageSD::generateRandomHex(8) + ".tmp";
        {
            SpiLockGuard lock;
            if (!lock.locked()) {
                abortUpload(500, "SD lock failed opening staging file.", "QUOTA_EXCEEDED");
                return;
            }
            upload_.part_file = SD.open(upload_.part_path.c_str(), FILE_WRITE);
            if (!upload_.part_file) {
                abortUpload(507, "Failed to open staging file on SD card.", "QUOTA_EXCEEDED");
                return;
            }
        }

        mbedtls_sha256_init(&upload_.sha_ctx);
        mbedtls_sha256_starts(&upload_.sha_ctx, 0);
        upload_.sha_init = true;
        return;
    }

    if (up.status == UPLOAD_FILE_WRITE) {
        if (!upload_.active || upload_.failed) {
            return;
        }

        size_t chunk_len = up.currentSize;
        if (chunk_len == 0) {
            return;
        }

        // Mid-stream single-file cap check
        if (upload_.bytes_written + chunk_len > cfg_->quotas.max_single_file_bytes) {
            abortUpload(413, "File exceeds single-file upload limit (5 MB).", "QUOTA_EXCEEDED");
            return;
        }

        // Mid-stream per-MAC / per-account cumulative quota check
        if (upload_.ctx.role != Role::ADMIN &&
            (upload_.mac_used_before + upload_.bytes_written + chunk_len) > cfg_->quotas.max_per_mac_bytes) {
            abortUpload(413, "Upload exceeds your remaining per-user quota.", "QUOTA_EXCEEDED");
            return;
        }

        // Mid-stream global SD safety floor guard every 64 KiB
        if (upload_.bytes_written - upload_.last_floor_chk_b >= 65536ULL) {
            upload_.last_floor_chk_b = upload_.bytes_written;
            if (!storage_->checkDiskFloorLocked(*cfg_, *stats_, chunk_len)) {
                stats_->vault_read_only = true;
                ui_->markDirty();
                abortUpload(507, "SD safety floor breached mid-upload. Staging file unlinked; Vault is READ-ONLY.", "QUOTA_EXCEEDED");
                return;
            }
        }

        size_t written = 0;
        {
            SpiLockGuard lock;
            if (lock.locked() && upload_.part_file) {
                written = upload_.part_file.write(up.buf, chunk_len);
            }
        }
        if (written != chunk_len) {
            stats_->vault_read_only = true;
            ui_->markDirty();
            abortUpload(507, "SD write failed (storage full). Staging file unlinked.", "QUOTA_EXCEEDED");
            return;
        }

        if (upload_.sha_init) {
            mbedtls_sha256_update(&upload_.sha_ctx, up.buf, chunk_len);
        }
        upload_.bytes_written += chunk_len;
        return;
    }

    if (up.status == UPLOAD_FILE_END) {
        if (!upload_.active || upload_.failed) {
            return;
        }

        uint8_t digest[32] = {0};
        if (upload_.sha_init) {
            mbedtls_sha256_finish(&upload_.sha_ctx, digest);
            mbedtls_sha256_free(&upload_.sha_ctx);
            upload_.sha_init   = false;
            upload_.sha256_hex = NvsVault::bytesToHex(digest, sizeof(digest));
        }

        {
            SpiLockGuard lock;
            if (lock.locked() && upload_.part_file) {
                upload_.part_file.flush();
                upload_.part_file.close();
            }
        }

        if (upload_.bytes_written == 0) {
            abortUpload(400, "Empty file rejected.", "ACL_DENIED");
            return;
        }

        // Final SD safety floor check before atomic commit
        if (!storage_->checkDiskFloorLocked(*cfg_, *stats_, 0)) {
            stats_->vault_read_only = true;
            ui_->markDirty();
            abortUpload(507, "SD safety floor breached on commit. Staging file unlinked; Vault is READ-ONLY.", "QUOTA_EXCEEDED");
            return;
        }

        // Atomic immutability check + rename (.part -> /r00tstash/vault/<sanitized>)
        bool renamed = false;
        bool existed = false;
        {
            SpiLockGuard lock;
            if (lock.locked()) {
                if (SD.exists(upload_.canonical_path.c_str())) {
                    existed = true;
                } else {
                    renamed = SD.rename(upload_.part_path.c_str(), upload_.canonical_path.c_str());
                }
            }
        }

        if (existed) {
            abortUpload(409, "Filename collision detected. Member uploads are strictly immutable.", "ACL_DENIED");
            return;
        }
        if (!renamed) {
            abortUpload(500, "Failed to commit uploaded file into /vault.", "QUOTA_EXCEEDED");
            return;
        }

        upload_.part_path = "";  // Successfully moved out of .part

        quota_.recordUpload(
            upload_.sanitized_name,
            upload_.ctx.handle,
            upload_.ctx.mac_hash,
            upload_.sha256_hex,
            upload_.bytes_written,
            stats_->boot_id,
            *storage_);
        quota_.noteUploadCompleted(upload_.ctx.mac_hash, millis());

        storage_->refreshVaultAndDiskStats(*cfg_, *stats_);
        storage_->appendAuditEvent(
            *stats_,
            "FILE_UPLOAD",
            roleToString(upload_.ctx.role),
            upload_.ctx.handle.c_str(),
            upload_.ctx.mac_hash.c_str(),
            upload_.sanitized_name.c_str(),
            upload_.bytes_written,
            201);

        ui_->setToast("+VAULT: " + upload_.sanitized_name);
        ui_->markDirty();
        return;
    }

    if (up.status == UPLOAD_FILE_ABORTED) {
        abortUpload(499, "Upload aborted by client.", "QUOTA_EXCEEDED");
    }
}

void WebPortal::handleVaultUploadComplete() {
    if (handleHostGuardOrLobby()) {
        resetUploadSession(true);
        return;
    }

    if (!upload_.active && !upload_.failed) {
        AuthContext ctx = resolveAuth();
        if (!enforceAcl(Role::MEMBER, ctx, "/api/vault/upload")) {
            return;
        }
        sendJson(400, "{\"ok\":false,\"error\":\"No file payload received. Use multipart/form-data.\"}");
        return;
    }

    if (upload_.failed) {
        int    st  = upload_.error_status;
        String msg = upload_.error_msg;
        resetUploadSession(true);

        JsonDocument doc;
        doc["ok"]              = false;
        doc["error"]           = msg;
        doc["vault_read_only"] = stats_->vault_read_only;
        String out;
        serializeJson(doc, out);
        sendJson(st, out);
        return;
    }

    uint64_t used_b  = quota_.effectiveUsedBytes(upload_.ctx.mac_hash, upload_.ctx.handle);
    uint64_t limit_b = cfg_->quotas.max_per_mac_bytes;
    uint64_t rem_b   = (limit_b > used_b) ? (limit_b - used_b) : 0;

    JsonDocument doc;
    doc["ok"]                  = true;
    doc["filename"]            = upload_.sanitized_name;
    doc["bytes"]               = upload_.bytes_written;
    doc["sha256"]              = upload_.sha256_hex;
    doc["vault_read_only"]     = stats_->vault_read_only;
    doc["empty_vault_warning"] = stats_->empty_vault_warning;
    JsonObject q               = doc["quota"].to<JsonObject>();
    q["used_bytes"]            = used_b;
    q["limit_bytes"]           = limit_b;
    q["remaining_bytes"]       = rem_b;

    resetUploadSession(false);

    String out;
    serializeJson(doc, out);
    sendJson(201, out);
}

void WebPortal::handleVaultDownload(const String& raw_filename) {
    power_->boostCpu(*cfg_, *stats_);

    AuthContext ctx = resolveAuth();
    String full_uri = "/vault/" + raw_filename;
    if (!enforceAcl(Role::MEMBER, ctx, full_uri.c_str())) {
        return;
    }

    String sanitized;
    String canonical;
    if (!StorageSD::sanitizeVaultFilename(raw_filename, sanitized, canonical)) {
        storage_->appendAuditEvent(
            *stats_,
            "PATH_TRAVERSAL",
            roleToString(ctx.role),
            ctx.handle.c_str(),
            ctx.mac_hash.c_str(),
            raw_filename.c_str(),
            0,
            400);
        sendJson(400, "{\"ok\":false,\"error\":\"Invalid filename or path traversal rejected.\"}");
        return;
    }

    File   f;
    size_t file_size = 0;
    {
        SpiLockGuard lock;
        if (!lock.locked()) {
            sendJson(500, "{\"ok\":false,\"error\":\"SD bus busy.\"}");
            return;
        }
        if (!SD.exists(canonical.c_str())) {
            sendJson(404, "{\"ok\":false,\"error\":\"File not found in Vault.\"}");
            return;
        }
        f = SD.open(canonical.c_str(), FILE_READ);
        if (!f || f.isDirectory()) {
            if (f) {
                f.close();
            }
            sendJson(404, "{\"ok\":false,\"error\":\"File not found in Vault.\"}");
            return;
        }
        file_size = f.size();
    }

    // Mandatory safe download headers (AGENTS.md & architecture.md §3.2)
    server_.sendHeader("Content-Disposition", "attachment; filename=\"" + sanitized + "\"");
    server_.sendHeader("X-Content-Type-Options", "nosniff");
    server_.sendHeader("Content-Security-Policy", "default-src 'none'");
    server_.sendHeader("X-Frame-Options", "DENY");
    server_.sendHeader("Cache-Control", "no-store");
    server_.sendHeader("Connection", "close");
    server_.setContentLength(file_size);
    server_.send(200, "application/octet-stream", "");

    WiFiClient client = server_.client();
    uint8_t    buf[2048];
    uint64_t   sent_total = 0;

    while (sent_total < file_size && client.connected()) {
        size_t n = 0;
        {
            SpiLockGuard lock;
            if (lock.locked()) {
                n = f.read(buf, sizeof(buf));
            }
        }
        if (n == 0) {
            break;
        }
        size_t w = client.write(buf, n);
        sent_total += w;
        if (w == 0) {
            break;
        }
        yield();
    }

    {
        SpiLockGuard lock;
        if (lock.locked()) {
            f.close();
        }
    }

    storage_->appendAuditEvent(
        *stats_,
        "FILE_DOWNLOAD",
        roleToString(ctx.role),
        ctx.handle.c_str(),
        ctx.mac_hash.c_str(),
        sanitized.c_str(),
        sent_total,
        200);
}

void WebPortal::handleVaultSignaturesGet() {
    if (handleHostGuardOrLobby()) {
        return;
    }
    AuthContext ctx = resolveAuth();
    if (!enforceAcl(Role::MEMBER, ctx, "/api/vault/signatures")) {
        return;
    }

    std::vector<String> lines;
    storage_->readSignaturesLocked(lines, 100);
    bool already_signed = storage_->hasSignatureForHandleLocked(ctx.handle);

    JsonDocument doc;
    doc["ok"]             = true;
    doc["already_signed"] = already_signed;
    JsonArray arr         = doc["entries"].to<JsonArray>();
    for (const auto& l : lines) {
        arr.add(l);
    }

    String out;
    serializeJson(doc, out);
    sendJson(200, out);
}

void WebPortal::handleVaultSign() {
    if (handleHostGuardOrLobby()) {
        return;
    }
    AuthContext ctx = resolveAuth();
    if (!enforceAcl(Role::MEMBER, ctx, "/api/vault/sign")) {
        return;
    }

    // Per ACL Matrix §3.1: Members get 1 signature entry per account (Admin may sign freely)
    if (ctx.role != Role::ADMIN && storage_->hasSignatureForHandleLocked(ctx.handle)) {
        sendJson(409, "{\"ok\":false,\"error\":\"You have already signed signatures.txt on this node.\"}");
        return;
    }

    String raw_note;
    if (!parseBodyField("note", raw_note)) {
        parseBodyField("message", raw_note);
    }
    String note = ChatManager::sanitizeMessageText(raw_note, 160);
    if (note.length() == 0) {
        sendJson(400, "{\"ok\":false,\"error\":\"Signature note cannot be empty (1-160 printable ASCII chars).\"}");
        return;
    }

    // Format: [boot_id:seq] <handle> | <role> | <one-line message>
    String display_handle = (ctx.role == Role::ADMIN) ? String("SYSOP") : ctx.handle;
    String entry = "[" + String(stats_->boot_id) + ":" + String(stats_->audit_seq + 1) + "] " +
                   display_handle + " | " + roleToString(ctx.role) + " | " + note;

    if (!storage_->appendSignatureLineLocked(entry)) {
        sendJson(500, "{\"ok\":false,\"error\":\"Failed to append to signatures.txt.\"}");
        return;
    }

    storage_->appendAuditEvent(
        *stats_,
        "SIGNATURE_ADDED",
        roleToString(ctx.role),
        ctx.handle.c_str(),
        ctx.mac_hash.c_str(),
        SD_FILE_SIGNATURES,
        entry.length(),
        201);

    ui_->setToast("SIGNED: @" + display_handle);
    ui_->markDirty();

    JsonDocument doc;
    doc["ok"]    = true;
    doc["entry"] = entry;
    String out;
    serializeJson(doc, out);
    sendJson(201, out);
}

// ============================================================================
// Milestone 3C: Local Chat (Strict Lightweight Short Polling — No SSE/WS)
// ============================================================================

void WebPortal::handleChatMessagesGet() {
    if (handleHostGuardOrLobby()) {
        return;
    }
    AuthContext ctx = resolveAuth();
    if (!enforceAcl(Role::MEMBER, ctx, "/api/chat/messages")) {
        return;
    }

    bool     has_after = server_.hasArg("after_seq");
    uint32_t after_seq = has_after ? static_cast<uint32_t>(server_.arg("after_seq").toInt()) : 0;
    uint32_t req_epoch = server_.hasArg("epoch") ? static_cast<uint32_t>(server_.arg("epoch").toInt()) : 0;
    size_t   limit     = server_.hasArg("limit") ? static_cast<size_t>(server_.arg("limit").toInt()) : 25;
    if (limit == 0 || limit > 50) {
        limit = 25;
    }

    uint32_t cur_seq   = chat_->latestSeq();
    uint32_t cur_epoch = chat_->epoch();
    bool     epoch_ok  = (req_epoch == 0 || req_epoch == cur_epoch);

    server_.sendHeader("X-Chat-Seq", String(cur_seq));
    server_.sendHeader("X-Chat-Epoch", String(cur_epoch));

    // Bandwidth/CPU optimization: return 204 No Content when client already has latest state
    if (has_after && epoch_ok && after_seq >= cur_seq) {
        sendSecurityHeaders(true);
        server_.send(204, "text/plain", "");
        return;
    }

    // If Admin cleared/deleted messages (epoch changed), return full recent window
    uint32_t effective_after = epoch_ok ? after_seq : 0;
    auto msgs = chat_->getMessagesSince(effective_after, limit);

    JsonDocument doc;
    doc["ok"]         = true;
    doc["latest_seq"] = cur_seq;
    doc["epoch"]      = cur_epoch;
    doc["reset"]      = !epoch_ok;

    JsonArray arr = doc["messages"].to<JsonArray>();
    for (const auto& m : msgs) {
        JsonObject o   = arr.add<JsonObject>();
        o["seq"]       = m.seq;
        o["boot_id"]   = m.boot_id;
        o["uptime_ms"] = m.uptime_ms;
        o["handle"]    = m.handle;
        o["role"]      = m.role;
        o["msg"]       = m.text;
    }

    String out;
    serializeJson(doc, out);
    sendJson(200, out);
}

void WebPortal::handleChatMessagesPost() {
    if (handleHostGuardOrLobby()) {
        return;
    }
    AuthContext ctx = resolveAuth();
    if (!enforceAcl(Role::MEMBER, ctx, "/api/chat/messages")) {
        return;
    }

    String raw_text;
    if (!parseBodyField("msg", raw_text)) {
        parseBodyField("message", raw_text);
    }

    String sender_handle = (ctx.role == Role::ADMIN) ? String("SYSOP") : ctx.handle;
    bool   rate_limit    = (ctx.role != Role::ADMIN);

    ChatMessage posted;
    String      err_msg;
    int         http_status = 500;
    if (!chat_->postMessage(
            sender_handle,
            roleToString(ctx.role),
            raw_text,
            ctx.mac_hash,
            rate_limit,
            *storage_,
            *stats_,
            posted,
            err_msg,
            http_status)) {
        JsonDocument err_doc;
        err_doc["ok"]    = false;
        err_doc["error"] = err_msg;
        String err_body;
        serializeJson(err_doc, err_body);
        sendJson(http_status, err_body);
        return;
    }

    ui_->markDirty();

    JsonDocument doc;
    doc["ok"]         = true;
    doc["latest_seq"] = chat_->latestSeq();
    doc["epoch"]      = chat_->epoch();
    JsonObject m      = doc["message"].to<JsonObject>();
    m["seq"]          = posted.seq;
    m["boot_id"]      = posted.boot_id;
    m["uptime_ms"]    = posted.uptime_ms;
    m["handle"]       = posted.handle;
    m["role"]         = posted.role;
    m["msg"]          = posted.text;

    String out;
    serializeJson(doc, out);
    sendJson(201, out);
}

// ============================================================================
// Milestone 3C: Admin Panel API (/api/admin/* — Strictly Admin Only)
// ============================================================================

void WebPortal::handleAdminStatus() {
    if (handleHostGuardOrLobby()) {
        return;
    }
    AuthContext ctx = resolveAuth();
    if (!enforceAcl(Role::ADMIN, ctx, "/api/admin/status")) {
        return;
    }

    storage_->refreshVaultAndDiskStats(*cfg_, *stats_);
    auto stas = ap_->getConnectedStas(*vault_);

    uint32_t free_pct = (stats_->sd_total_bytes > 0)
                            ? static_cast<uint32_t>((stats_->sd_free_bytes * 100ULL) / stats_->sd_total_bytes)
                            : 0;

    JsonDocument doc;
    doc["ok"]                  = true;
    doc["node_id"]             = cfg_->node_id;
    doc["node_handle"]         = cfg_->node_handle;
    doc["boot_id"]             = stats_->boot_id;
    doc["uptime_ms"]           = millis();
    doc["connected_stas"]      = stats_->connected_stas;
    doc["unique_visitors"]     = stats_->unique_visitors;
    doc["ctf_solves"]          = stats_->ctf_solves;
    doc["registered_members"]  = stats_->registered_members;
    doc["vault_file_count"]    = stats_->vault_file_count;
    doc["empty_vault_warning"] = stats_->empty_vault_warning;
    doc["vault_read_only"]     = stats_->vault_read_only;
    doc["manual_vault_lock"]   = stats_->manual_vault_lock;
    doc["audit_seq"]           = stats_->audit_seq;
    doc["battery_percent"]     = stats_->battery_percent;
    doc["battery_charging"]    = stats_->battery_charging;
    doc["convention_mode"]     = stats_->convention_mode;
    doc["active_tx_dbm"]       = stats_->active_tx_dbm;
    doc["current_cpu_mhz"]     = stats_->current_cpu_mhz;

    JsonObject sd        = doc["sd"].to<JsonObject>();
    sd["total_bytes"]    = stats_->sd_total_bytes;
    sd["free_bytes"]     = stats_->sd_free_bytes;
    sd["floor_bytes"]    = stats_->sd_floor_bytes;
    sd["free_percent"]   = free_pct;

    JsonObject cfg_obj             = doc["config"].to<JsonObject>();
    cfg_obj["max_single_file_mb"]  = static_cast<uint32_t>(cfg_->quotas.max_single_file_bytes / (1024ULL * 1024ULL));
    cfg_obj["max_per_mac_mb"]      = static_cast<uint32_t>(cfg_->quotas.max_per_mac_bytes / (1024ULL * 1024ULL));
    cfg_obj["ctf_seed"]            = cfg_->ctf.ctf_seed;
    cfg_obj["visibility_mode"]     = cfg_->beacon.visibility_mode;
    cfg_obj["sync_endpoint"]       = cfg_->sync.endpoint;
    // NVS uplink status only (NEVER expose plaintext uplink_pass)
    cfg_obj["uplink_ssid"]         = vault_->getUplinkSsid();
    cfg_obj["uplink_pass_set"]     = vault_->hasUplinkPassword();

    JsonArray sta_arr = doc["stas"].to<JsonArray>();
    for (const auto& s : stas) {
        JsonObject o  = sta_arr.add<JsonObject>();
        o["mac_hash"] = s.mac_hash;
        o["rssi"]     = s.rssi;
    }

    String out;
    serializeJson(doc, out);
    sendJson(200, out);
}

void WebPortal::handleAdminAudit() {
    if (handleHostGuardOrLobby()) {
        return;
    }
    AuthContext ctx = resolveAuth();
    if (!enforceAcl(Role::ADMIN, ctx, "/api/admin/audit")) {
        return;
    }

    size_t limit = server_.hasArg("limit") ? static_cast<size_t>(server_.arg("limit").toInt()) : 30;
    if (limit == 0 || limit > 50) {
        limit = 30;
    }

    std::vector<String> lines;
    storage_->readAuditTailLocked(lines, limit);

    JsonDocument doc;
    doc["ok"]              = true;
    doc["audit_seq"]       = stats_->audit_seq;
    doc["last_audit_hash"] = stats_->last_audit_hash;
    JsonArray arr          = doc["entries"].to<JsonArray>();
    for (const auto& l : lines) {
        arr.add(l);
    }

    String out;
    serializeJson(doc, out);
    sendJson(200, out);
}

void WebPortal::handleAdminVaultDelete(const String& raw_filename_from_uri) {
    if (handleHostGuardOrLobby()) {
        return;
    }
    AuthContext ctx = resolveAuth();
    if (!enforceAcl(Role::ADMIN, ctx, server_.uri().c_str())) {
        return;
    }

    String raw_name = raw_filename_from_uri;
    if (raw_name.length() == 0) {
        parseBodyField("filename", raw_name);
    }

    String   sanitized;
    uint64_t deleted_bytes = 0;
    if (!storage_->deleteVaultFileLocked(raw_name, sanitized, deleted_bytes)) {
        sendJson(404, "{\"ok\":false,\"error\":\"File not found or invalid filename.\"}");
        return;
    }

    quota_.removeFileMeta(sanitized, *storage_);
    storage_->refreshVaultAndDiskStats(*cfg_, *stats_);
    storage_->appendAuditEvent(
        *stats_,
        "ADMIN_ACTION",
        "Admin",
        ctx.handle.c_str(),
        ctx.mac_hash.c_str(),
        ("delete_vault:" + sanitized).c_str(),
        deleted_bytes,
        200);

    ui_->setToast("DEL VAULT: " + sanitized);
    ui_->markDirty();

    JsonDocument doc;
    doc["ok"]                  = true;
    doc["deleted"]             = sanitized;
    doc["bytes"]               = deleted_bytes;
    doc["vault_file_count"]    = stats_->vault_file_count;
    doc["empty_vault_warning"] = stats_->empty_vault_warning;
    String out;
    serializeJson(doc, out);
    sendJson(200, out);
}

void WebPortal::handleAdminVaultLock() {
    if (handleHostGuardOrLobby()) {
        return;
    }
    AuthContext ctx = resolveAuth();
    if (!enforceAcl(Role::ADMIN, ctx, "/api/admin/vault/lock")) {
        return;
    }

    JsonDocument req;
    bool new_lock = !stats_->manual_vault_lock;
    if (parseJsonBody(req) && req["locked"].is<bool>()) {
        new_lock = req["locked"].as<bool>();
    }

    stats_->manual_vault_lock = new_lock;
    storage_->refreshVaultAndDiskStats(*cfg_, *stats_);

    storage_->appendAuditEvent(
        *stats_,
        "ADMIN_ACTION",
        "Admin",
        ctx.handle.c_str(),
        ctx.mac_hash.c_str(),
        new_lock ? "vault_lock:on" : "vault_lock:off",
        0,
        200);

    ui_->setToast(new_lock ? "VAULT LOCKED (ADMIN)" : "VAULT UNLOCKED (ADMIN)");
    ui_->markDirty();

    JsonDocument doc;
    doc["ok"]                = true;
    doc["manual_vault_lock"] = stats_->manual_vault_lock;
    doc["vault_read_only"]   = stats_->vault_read_only;
    String out;
    serializeJson(doc, out);
    sendJson(200, out);
}

void WebPortal::handleAdminChatClear(uint32_t seq_from_uri) {
    if (handleHostGuardOrLobby()) {
        return;
    }
    AuthContext ctx = resolveAuth();
    if (!enforceAcl(Role::ADMIN, ctx, server_.uri().c_str())) {
        return;
    }

    uint32_t target_seq = seq_from_uri;
    if (target_seq == 0) {
        JsonDocument req;
        if (parseJsonBody(req) && req["seq"].is<uint32_t>()) {
            target_seq = req["seq"].as<uint32_t>();
        }
    }

    if (target_seq > 0) {
        if (!chat_->deleteMessageBySeq(target_seq, *storage_)) {
            sendJson(404, "{\"ok\":false,\"error\":\"Chat message seq not found.\"}");
            return;
        }
        storage_->appendAuditEvent(
            *stats_,
            "ADMIN_ACTION",
            "Admin",
            ctx.handle.c_str(),
            ctx.mac_hash.c_str(),
            ("delete_chat_seq:" + String(target_seq)).c_str(),
            0,
            200);
        ui_->setToast("DEL CHAT #" + String(target_seq));
    } else {
        chat_->clearAll(*storage_);
        storage_->appendAuditEvent(
            *stats_,
            "ADMIN_ACTION",
            "Admin",
            ctx.handle.c_str(),
            ctx.mac_hash.c_str(),
            "clear_chat_all",
            0,
            200);
        ui_->setToast("CHAT CLEARED (ADMIN)");
    }

    ui_->markDirty();

    JsonDocument doc;
    doc["ok"]    = true;
    doc["epoch"] = chat_->epoch();
    String out;
    serializeJson(doc, out);
    sendJson(200, out);
}

void WebPortal::handleAdminConfig() {
    if (handleHostGuardOrLobby()) {
        return;
    }
    AuthContext ctx = resolveAuth();
    if (!enforceAcl(Role::ADMIN, ctx, "/api/admin/config")) {
        return;
    }

    JsonDocument req;
    if (!parseJsonBody(req)) {
        sendJson(400, "{\"ok\":false,\"error\":\"JSON request body required.\"}");
        return;
    }

    String changes;
    bool   sd_cfg_dirty = false;

    if (req["max_per_mac_mb"].is<int>()) {
        int mb = req["max_per_mac_mb"].as<int>();
        if (mb < 5 || mb > 512) {
            sendJson(400, "{\"ok\":false,\"error\":\"max_per_mac_mb must be 5..512\"}");
            return;
        }
        cfg_->quotas.max_per_mac_bytes = static_cast<uint64_t>(mb) * 1024ULL * 1024ULL;
        if (cfg_->quotas.max_single_file_bytes > cfg_->quotas.max_per_mac_bytes) {
            cfg_->quotas.max_single_file_bytes = cfg_->quotas.max_per_mac_bytes;
        }
        sd_cfg_dirty = true;
        changes += "quota=" + String(mb) + "MB;";
    }

    if (req["max_single_file_mb"].is<int>()) {
        int smb = req["max_single_file_mb"].as<int>();
        if (smb < 1 || smb > 50) {
            sendJson(400, "{\"ok\":false,\"error\":\"max_single_file_mb must be 1..50\"}");
            return;
        }
        uint64_t sbytes = static_cast<uint64_t>(smb) * 1024ULL * 1024ULL;
        if (sbytes > cfg_->quotas.max_per_mac_bytes) {
            sbytes = cfg_->quotas.max_per_mac_bytes;
        }
        cfg_->quotas.max_single_file_bytes = sbytes;
        sd_cfg_dirty = true;
        changes += "maxfile=" + String(smb) + "MB;";
    }

    if (req["visibility_mode"].is<const char*>()) {
        String mode = String(req["visibility_mode"].as<const char*>());
        mode.toLowerCase();
        if (mode != "public" && mode != "ghost") {
            sendJson(400, "{\"ok\":false,\"error\":\"visibility_mode must be 'public' or 'ghost'\"}");
            return;
        }
        cfg_->beacon.visibility_mode = mode;
        sd_cfg_dirty = true;
        changes += "beacon=" + mode + ";";
    }

    if (req["rotate_ctf_seed"].is<bool>() && req["rotate_ctf_seed"].as<bool>()) {
        cfg_->ctf.ctf_seed = StorageSD::generateRandomHex(6);
        ctf_.clearSessions();
        sd_cfg_dirty = true;
        changes += "rotate_ctf_seed;";
    }

    // Uplink Wi-Fi credentials stored strictly in ESP32-S3 NVS (NEVER config.json)
    if (req["uplink_ssid"].is<const char*>()) {
        String ussid = String(req["uplink_ssid"].as<const char*>());
        ussid.trim();
        String upass = req["uplink_pass"].is<const char*>() ? String(req["uplink_pass"].as<const char*>()) : String("");
        if (ussid.length() > 32 || upass.length() > 64) {
            sendJson(400, "{\"ok\":false,\"error\":\"Invalid uplink SSID (<=32) or password (<=64).\"}");
            return;
        }
        if (!vault_->setUplinkCredentials(ussid, upass)) {
            sendJson(500, "{\"ok\":false,\"error\":\"Failed to persist uplink credentials in NVS.\"}");
            return;
        }
        changes += "uplink_nvs;";
    }

    if (sd_cfg_dirty) {
        storage_->saveConfig(*cfg_);
        storage_->writeReadmeVault(*cfg_, true);
    }

    if (changes.length() > 0) {
        storage_->appendAuditEvent(
            *stats_,
            "ADMIN_ACTION",
            "Admin",
            ctx.handle.c_str(),
            ctx.mac_hash.c_str(),
            ("config:" + changes).c_str(),
            0,
            200);
        ui_->setToast("ADMIN CONFIG UPDATED");
        ui_->markDirty();
    }

    JsonDocument doc;
    doc["ok"]                 = true;
    doc["changes"]            = changes;
    doc["ctf_seed"]           = cfg_->ctf.ctf_seed;
    doc["visibility_mode"]    = cfg_->beacon.visibility_mode;
    doc["max_per_mac_mb"]     = static_cast<uint32_t>(cfg_->quotas.max_per_mac_bytes / (1024ULL * 1024ULL));
    doc["max_single_file_mb"] = static_cast<uint32_t>(cfg_->quotas.max_single_file_bytes / (1024ULL * 1024ULL));
    doc["uplink_ssid"]        = vault_->getUplinkSsid();
    doc["uplink_pass_set"]    = vault_->hasUplinkPassword();

    String out;
    serializeJson(doc, out);
    sendJson(200, out);
}

// ============================================================================
// Catch-all Router: /vault/<filename>, DELETE /api/vault/<filename>,
// DELETE /api/admin/chat/<seq>, and strict ACL guard for unknown methods
// ============================================================================

void WebPortal::handleNotFound() {
    if (handleHostGuardOrLobby()) {
        return;
    }

    String     uri    = server_.uri();
    HTTPMethod method = server_.method();

    // 1. Safe Vault file download: GET /vault/<filename>
    if (method == HTTP_GET && uri.startsWith("/vault/") && uri.length() > 7) {
        String raw_name = uri.substring(7);
        handleVaultDownload(raw_name);
        return;
    }

    // 2. Admin-only Vault file delete: DELETE /api/vault/<filename>
    if (method == HTTP_DELETE && uri.startsWith("/api/vault/") && uri.length() > 11) {
        String raw_name = uri.substring(11);
        handleAdminVaultDelete(raw_name);
        return;
    }

    // 3. Admin-only Chat single message delete: DELETE /api/admin/chat/<seq>
    if (method == HTTP_DELETE && uri.startsWith("/api/admin/chat/") && uri.length() > 16) {
        uint32_t seq = static_cast<uint32_t>(uri.substring(16).toInt());
        handleAdminChatClear(seq);
        return;
    }

    // 4. Reject PUT/DELETE on /vault or /api/vault for Members/Guests strictly with ACL_DENIED
    AuthContext ctx = resolveAuth();
    if ((method == HTTP_DELETE || method == HTTP_PUT) &&
        (uri.startsWith("/api/vault") || uri.startsWith("/vault"))) {
        if (!enforceAcl(Role::ADMIN, ctx, uri.c_str())) {
            return;
        }
        sendJson(405, "{\"ok\":false,\"error\":\"Method not allowed.\"}");
        return;
    }

    if (uri.startsWith("/api/admin")) {
        if (!enforceAcl(Role::ADMIN, ctx, uri.c_str())) {
            return;
        }
        sendJson(404, "{\"ok\":false,\"error\":\"Admin endpoint not found.\"}");
        return;
    }

    if (uri.startsWith("/api/vault") || uri.startsWith("/api/chat") || uri.startsWith("/api/signatures")) {
        if (!enforceAcl(Role::MEMBER, ctx, uri.c_str())) {
            return;
        }
        sendJson(404, "{\"ok\":false,\"error\":\"Endpoint not found.\"}");
        return;
    }

    sendJson(404, "{\"ok\":false,\"error\":\"Not found\"}");
}

}  // namespace r00t
