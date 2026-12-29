#include <Arduino.h>
#include <ArduinoJson.h>
#include <Ed25519.h>
#include <Preferences.h>
#include <SD.h>
#include <esp_random.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

#include "auth_manager.h"
#include "config_types.h"
#include "ctf_engine.h"
#include "nvs_vault.h"
#include "storage_sd.h"
#include "vault_crypto.h"

namespace {

int g_passed = 0;
int g_failed = 0;

void check(bool cond, const char* expr, int line) {
    if (cond) {
        g_passed++;
    } else {
        g_failed++;
        std::cerr << "  [FAIL] line " << line << ": " << expr << "\n";
    }
}

#define CHECK(expr) check((expr), #expr, __LINE__)

// Crockford Base32 decoder matching NvsVault::encodeCrockfordBase32
bool decodeCrockfordBase32(const std::string& input, std::vector<uint8_t>& out) {
    out.clear();
    uint32_t buffer = 0;
    int      bits   = 0;

    for (char raw : input) {
        if (raw == '-' || raw == ' ' || raw == '\t' || raw == '\r' || raw == '\n') {
            continue;
        }
        char c = static_cast<char>(std::toupper(static_cast<unsigned char>(raw)));
        if (c == 'O') c = '0';
        if (c == 'I' || c == 'L') c = '1';

        int val = -1;
        if (c >= '0' && c <= '9') {
            val = c - '0';
        } else if (c >= 'A' && c <= 'H') {
            val = 10 + (c - 'A');
        } else if (c >= 'J' && c <= 'K') {
            val = 18 + (c - 'J');
        } else if (c >= 'M' && c <= 'N') {
            val = 20 + (c - 'M');
        } else if (c >= 'P' && c <= 'T') {
            val = 22 + (c - 'P');
        } else if (c >= 'V' && c <= 'Z') {
            val = 27 + (c - 'V');
        } else {
            return false;
        }

        buffer = (buffer << 5) | static_cast<uint32_t>(val);
        bits += 5;
        while (bits >= 8) {
            bits -= 8;
            out.push_back(static_cast<uint8_t>((buffer >> bits) & 0xFF));
        }
    }

    if (bits > 0) {
        uint32_t mask = (1U << bits) - 1U;
        if ((buffer & mask) != 0) {
            return false;  // Non-zero trailing padding bits
        }
    }
    return true;
}

// Standard Base64 decoder for verifying Stage 1 CTF signal
bool decodeBase64(const std::string& input, std::string& out) {
    static const std::string kAlpha =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    out.clear();
    uint32_t val  = 0;
    int      valb = -8;
    for (char c : input) {
        if (c == '=') break;
        size_t pos = kAlpha.find(c);
        if (pos == std::string::npos) return false;
        val = (val << 6) | static_cast<uint32_t>(pos);
        valb += 6;
        if (valb >= 0) {
            out.push_back(static_cast<char>((val >> valb) & 0xFF));
            valb -= 8;
        }
    }
    return true;
}

struct AuditChainCheckResult {
    bool     valid       = true;
    uint32_t event_count = 0;
    uint32_t broken_line = 0;
};

AuditChainCheckResult verifyAuditJsonlChain(const std::string& raw_jsonl) {
    AuditChainCheckResult res;
    std::string expected_prev(64, '0');
    uint32_t    expected_seq = 1;

    std::istringstream iss(raw_jsonl);
    std::string        line;
    while (std::getline(iss, line)) {
        while (!line.empty() && (line.back() == '\r' || line.back() == '\n')) {
            line.pop_back();
        }
        if (line.empty()) continue;

        JsonDocument doc;
        if (deserializeJson(doc, line)) {
            res.valid       = false;
            res.broken_line = expected_seq;
            return res;
        }

        uint32_t    seq       = doc["seq"] | 0U;
        std::string prev_hash = doc["prev_hash"] | "";
        if (seq != expected_seq || prev_hash != expected_prev) {
            res.valid       = false;
            res.broken_line = expected_seq;
            return res;
        }

        expected_prev = r00t::NvsVault::sha256Hex(
                            reinterpret_cast<const uint8_t*>(line.data()), line.size())
                            .std_str();
        res.event_count++;
        expected_seq++;
    }
    return res;
}

// =============================================================================
// 1. sanitizeVaultFilename() tests
// =============================================================================
void testSanitizeVaultFilename() {
    std::cout << "[1/5] Testing StorageSD::sanitizeVaultFilename()...\n";
    String sanitized;
    String canonical;

    // Valid filenames
    CHECK(r00t::StorageSD::sanitizeVaultFilename("bus_zine.pdf", sanitized, canonical));
    CHECK(sanitized == "bus_zine.pdf");
    CHECK(canonical == "/r00tstash/vault/bus_zine.pdf");

    CHECK(r00t::StorageSD::sanitizeVaultFilename("A", sanitized, canonical));
    CHECK(sanitized == "A");

    CHECK(r00t::StorageSD::sanitizeVaultFilename("tool-v1.2_final.tar.gz", sanitized, canonical));
    CHECK(sanitized == "tool-v1.2_final.tar.gz");

    // Exact 64-character boundary
    String max64(std::string(60, 'a') + ".bin");
    CHECK(max64.length() == 64);
    CHECK(r00t::StorageSD::sanitizeVaultFilename(max64, sanitized, canonical));
    CHECK(sanitized == max64);

    // 65-character overflow must be rejected
    String over65(std::string(61, 'a') + ".bin");
    CHECK(over65.length() == 65);
    CHECK(!r00t::StorageSD::sanitizeVaultFilename(over65, sanitized, canonical));

    // >192-character raw input rejected
    String over192(std::string(193, 'a'));
    CHECK(!r00t::StorageSD::sanitizeVaultFilename(over192, sanitized, canonical));

    // Single-pass URL decoding of safe characters works
    CHECK(r00t::StorageSD::sanitizeVaultFilename("hello%2Dworld%2Etxt", sanitized, canonical));
    CHECK(sanitized == "hello-world.txt");
    CHECK(canonical == "/r00tstash/vault/hello-world.txt");

    // Path traversal & encoded slashes
    CHECK(!r00t::StorageSD::sanitizeVaultFilename("../etc/passwd", sanitized, canonical));
    CHECK(!r00t::StorageSD::sanitizeVaultFilename("..%2Fetc%2Fpasswd", sanitized, canonical));
    CHECK(!r00t::StorageSD::sanitizeVaultFilename("..%2fsecret.txt", sanitized, canonical));
    CHECK(!r00t::StorageSD::sanitizeVaultFilename("%2e%2e%2fsecret.txt", sanitized, canonical));
    CHECK(!r00t::StorageSD::sanitizeVaultFilename("%2E%2E%5Cconfig.json", sanitized, canonical));
    CHECK(!r00t::StorageSD::sanitizeVaultFilename("sub/file.txt", sanitized, canonical));
    CHECK(!r00t::StorageSD::sanitizeVaultFilename("sub\\file.txt", sanitized, canonical));
    CHECK(!r00t::StorageSD::sanitizeVaultFilename("file%2Fsub.txt", sanitized, canonical));
    CHECK(!r00t::StorageSD::sanitizeVaultFilename("file%5Csub.txt", sanitized, canonical));
    CHECK(!r00t::StorageSD::sanitizeVaultFilename("a..b.txt", sanitized, canonical));
    CHECK(!r00t::StorageSD::sanitizeVaultFilename("..", sanitized, canonical));

    // Double-encoding & malformed percent escapes
    CHECK(!r00t::StorageSD::sanitizeVaultFilename("%252e%252e%252f", sanitized, canonical));
    CHECK(!r00t::StorageSD::sanitizeVaultFilename("file%25.txt", sanitized, canonical));
    CHECK(!r00t::StorageSD::sanitizeVaultFilename("file%", sanitized, canonical));
    CHECK(!r00t::StorageSD::sanitizeVaultFilename("file%2", sanitized, canonical));
    CHECK(!r00t::StorageSD::sanitizeVaultFilename("file%GG.txt", sanitized, canonical));

    // Null bytes (encoded and literal)
    CHECK(!r00t::StorageSD::sanitizeVaultFilename("shell.txt%00.pdf", sanitized, canonical));
    String with_nul(std::string("shell\0.pdf", 10));
    CHECK(!r00t::StorageSD::sanitizeVaultFilename(with_nul, sanitized, canonical));

    // Empty, leading dot, leading punctuation, spaces, shell metachars, control chars
    CHECK(!r00t::StorageSD::sanitizeVaultFilename("", sanitized, canonical));
    CHECK(!r00t::StorageSD::sanitizeVaultFilename(".htaccess", sanitized, canonical));
    CHECK(!r00t::StorageSD::sanitizeVaultFilename(".part", sanitized, canonical));
    CHECK(!r00t::StorageSD::sanitizeVaultFilename("-flag.txt", sanitized, canonical));
    CHECK(!r00t::StorageSD::sanitizeVaultFilename("_priv.txt", sanitized, canonical));
    CHECK(!r00t::StorageSD::sanitizeVaultFilename("my file.txt", sanitized, canonical));
    CHECK(!r00t::StorageSD::sanitizeVaultFilename("bad;cmd.txt", sanitized, canonical));
    CHECK(!r00t::StorageSD::sanitizeVaultFilename("line\nbreak.txt", sanitized, canonical));

    // Windows / FAT32 reserved device names (case-insensitive, bare & with extensions)
    const char* reserved[] = {
        "CON", "con", "Con.txt", "PRN", "prn.pdf", "AUX", "aux.bin", "NUL", "nul.tar.gz",
        "COM1", "com2.txt", "COM9", "LPT1", "lpt5.log", "LPT9.bin"
    };
    for (const char* name : reserved) {
        CHECK(!r00t::StorageSD::sanitizeVaultFilename(name, sanitized, canonical));
    }

    // Non-reserved lookalikes MUST be permitted
    CHECK(r00t::StorageSD::sanitizeVaultFilename("COM0.txt", sanitized, canonical));
    CHECK(r00t::StorageSD::sanitizeVaultFilename("CONSOLE.txt", sanitized, canonical));
    CHECK(r00t::StorageSD::sanitizeVaultFilename("AUXILIARY.pdf", sanitized, canonical));
    CHECK(r00t::StorageSD::sanitizeVaultFilename("LPT0.log", sanitized, canonical));
}

// =============================================================================
// 2. Deterministic CTF Stage 1/2/3 token derivation & verification
// =============================================================================
void testCtfEngine() {
    std::cout << "[2/5] Testing CtfEngine Stage 1/2/3 derivation & verification...\n";
    r00t_mock::seedRandom(0x1122334455667788ULL);
    r00t_mock::g_millis = 5000;

    r00t::NodeConfig cfg;
    cfg.node_id         = "r00t-deadbeef";
    cfg.node_handle     = "BUS_42_STASH";
    cfg.ctf.ctf_seed    = "a1b2c3d4e5f6";
    cfg.ctf.enabled     = true;

    const String mac_a = "1122334455667788";
    const String mac_b = "99aabbccddeeff00";

    // Create two independent engines with the same RNG seed -> must produce identical deterministic secrets
    r00t::CtfEngine eng1;
    bool            is_new1 = false;
    r00t::CtfSession& s1    = eng1.getOrCreateSession("", mac_a, cfg, is_new1);
    CHECK(is_new1);
    CHECK(s1.nonce.length() == 16);
    CHECK(s1.beacon_tag.length() == 8);
    CHECK(s1.s1_key.length() == 6);
    CHECK(s1.s2_challenge.length() == 8);
    CHECK(s1.s2_fragment.length() == 8);
    CHECK(s1.s3_salt.length() == 8);
    CHECK(s1.s3_xor_hex.length() == 8);
    CHECK(s1.s3_expected_token == (s1.s1_key + "-" + s1.s3_xor_hex));

    // Re-seed RNG to identical state -> deterministic derivation check
    r00t_mock::seedRandom(0x1122334455667788ULL);
    r00t::CtfEngine   eng_dup;
    bool              is_new_dup = false;
    r00t::CtfSession& s_dup      = eng_dup.getOrCreateSession("", mac_a, cfg, is_new_dup);
    CHECK(s_dup.nonce == s1.nonce);
    CHECK(s_dup.beacon_tag == s1.beacon_tag);
    CHECK(s_dup.s1_key == s1.s1_key);
    CHECK(s_dup.s2_challenge == s1.s2_challenge);
    CHECK(s_dup.s2_fragment == s1.s2_fragment);
    CHECK(s_dup.s3_salt == s1.s3_salt);
    CHECK(s_dup.s3_expected_token == s1.s3_expected_token);

    // Changing ctf_seed with same nonce changes all derived tokens
    r00t::NodeConfig cfg_rotated = cfg;
    cfg_rotated.ctf.ctf_seed     = "ffeeddccbbaa";
    r00t_mock::seedRandom(0x1122334455667788ULL);
    r00t::CtfEngine   eng_rot;
    bool              is_new_rot = false;
    r00t::CtfSession& s_rot      = eng_rot.getOrCreateSession("", mac_a, cfg_rotated, is_new_rot);
    CHECK(s_rot.nonce == s1.nonce);
    CHECK(s_rot.s1_key != s1.s1_key);
    CHECK(s_rot.s2_challenge != s1.s2_challenge);
    CHECK(s_rot.s3_expected_token != s1.s3_expected_token);

    // Stage 1: Beacon header, robots.txt, Base64 -> ROT13 signal decode
    CHECK(eng1.beaconHeaderValue(s1) == ("/robots.txt?tag=" + s1.beacon_tag));
    String robots = eng1.renderRobotsTxt(s1, cfg);
    CHECK(robots.indexOf(s1.beacon_tag) >= 0);
    CHECK(robots.indexOf("/api/ctf/s1/signal") >= 0);

    String encoded_sig = eng1.stage1EncodedSignal(s1);
    std::string b64_decoded;
    CHECK(decodeBase64(encoded_sig.std_str(), b64_decoded));
    String plain_sig = r00t::CtfEngine::rot13(String(b64_decoded));
    CHECK(plain_sig == ("KEY:" + s1.s1_key));

    // Stage 2 & 3 blocked prior to Stage 1
    String msg, debug_leak;
    CHECK(!eng1.evaluateStage2Gate(s1, true, "operator", msg, debug_leak));
    CHECK(!eng1.verifyStage2(s1, s1.s2_challenge, "operator", msg));

    // Stage 1 verify rejects wrong key, accepts KEY:<lowercase>
    CHECK(!eng1.verifyStage1(s1, "WRONG1", msg));
    CHECK(s1.stage_mask == 0x00);
    String lower_key = "key:" + s1.s1_key;
    lower_key.toLowerCase();
    CHECK(eng1.verifyStage1(s1, lower_key, msg));
    CHECK(s1.stage_mask == 0x01);

    // Stage 2: guest gate enforcement (requires BOTH debug=1 AND ctf_clearance=operator)
    CHECK(!eng1.evaluateStage2Gate(s1, false, "guest", msg, debug_leak));
    CHECK(debug_leak.isEmpty());
    CHECK(!eng1.evaluateStage2Gate(s1, true, "guest", msg, debug_leak));
    CHECK(debug_leak.indexOf(s1.s2_challenge) >= 0);
    CHECK(!eng1.evaluateStage2Gate(s1, false, "operator", msg, debug_leak));
    CHECK(!eng1.verifyStage2(s1, s1.s2_challenge, "operator", msg));  // Not bypassed yet!

    CHECK(eng1.evaluateStage2Gate(s1, true, "operator", msg, debug_leak));
    CHECK(!eng1.verifyStage2(s1, "DEADBEEF", "operator", msg));       // Wrong challenge
    CHECK(!eng1.verifyStage2(s1, s1.s2_challenge, "guest", msg));     // Wrong cookie
    CHECK(eng1.verifyStage2(s1, s1.s2_challenge, "operator", msg));
    CHECK(s1.stage_mask == 0x03);

    // Stage 3: /sh virtual terminal commands
    String stdout_str;
    bool   unlocked     = false;
    bool   newly_solved = false;

    CHECK(eng1.execStage3Command(s1, "cat /etc/stash.conf", cfg, stdout_str, unlocked, newly_solved));
    CHECK(stdout_str.indexOf("SESSION_SALT=" + s1.s3_salt) >= 0);
    CHECK(!unlocked);

    CHECK(eng1.execStage3Command(s1, "env", cfg, stdout_str, unlocked, newly_solved));
    CHECK(stdout_str.indexOf("S1_KEY=" + s1.s1_key) >= 0);
    CHECK(stdout_str.indexOf("S2_FRAG=" + s1.s2_fragment) >= 0);

    CHECK(eng1.execStage3Command(
        s1, "xor " + s1.s2_fragment + " " + s1.s3_salt, cfg, stdout_str, unlocked, newly_solved));
    CHECK(stdout_str.indexOf("XOR_RESULT=" + s1.s3_xor_hex) >= 0);

    // Wrong unlock rejected
    CHECK(eng1.execStage3Command(s1, "unlock " + s1.s1_key + "-00000000", cfg, stdout_str, unlocked, newly_solved));
    CHECK(!unlocked);
    CHECK(!newly_solved);

    // Correct unlock mints 32-hex MAC-bound pass token
    CHECK(eng1.execStage3Command(
        s1, "unlock " + s1.s3_expected_token, cfg, stdout_str, unlocked, newly_solved));
    CHECK(unlocked);
    CHECK(newly_solved);
    CHECK(s1.stage_mask == 0x07);
    CHECK(s1.pass_token.length() == 32);

    // Second unlock does not double-count solve
    bool unlocked2 = false, newly_solved2 = true;
    CHECK(eng1.execStage3Command(
        s1, "unlock " + s1.s3_expected_token, cfg, stdout_str, unlocked2, newly_solved2));
    CHECK(unlocked2);
    CHECK(!newly_solved2);

    // Pass token MAC binding, single-use, and TTL checks
    uint8_t consumed_mask = 0;
    String  err;
    CHECK(!eng1.consumePassToken(s1.pass_token, mac_b, consumed_mask, err));  // Wrong MAC
    CHECK(eng1.consumePassToken(s1.pass_token, mac_a, consumed_mask, err));   // Valid MAC
    CHECK(consumed_mask == 0x07);
    CHECK(!eng1.consumePassToken(s1.pass_token, mac_a, consumed_mask, err));  // Replay rejected

    // TTL expiration test (>15 minutes)
    r00t_mock::g_millis += 16UL * 60UL * 1000UL;
    CHECK(eng1.verifyStage3Unlock(s1, s1.s3_expected_token, msg, newly_solved));  // Re-mints fresh token
    String fresh_token = s1.pass_token;
    r00t_mock::g_millis += 15UL * 60UL * 1000UL + 1UL;  // Expire it
    CHECK(!eng1.consumePassToken(fresh_token, mac_a, consumed_mask, err));
}

// =============================================================================
// 3. Ed25519 Proof-of-Pwn 24-byte packing, Crockford Base32 & verification
// =============================================================================
void testProofOfPwn() {
    std::cout << "[3/5] Testing Ed25519 Proof-of-Pwn 24B payload, Base32 & signature...\n";
    r00t_mock::clearPreferences();
    r00t_mock::resetMockSd();
    r00t_mock::seedRandom(0xCAFEBABE12345678ULL);
    r00t_mock::g_millis = 42000;

    // Seed deterministic 32-byte Ed25519 private key in NVS
    uint8_t priv[32];
    uint8_t pub[32];
    for (int i = 0; i < 32; ++i) {
        priv[i] = static_cast<uint8_t>(0xA0 + i);
    }
    Ed25519::derivePublicKey(pub, priv);
    r00t_mock::putPrefBytes("r00t_sec", "ed25519_priv", priv, sizeof(priv));
    r00t_mock::putPrefBytes("r00t_sec", "ed25519_pub", pub, sizeof(pub));

    r00t::NvsVault vault;
    CHECK(vault.begin());
    uint16_t boot_id = vault.incrementBootId();
    CHECK(boot_id == 1);

    // Verify deterministic node_id = "r00t-" + sha256(pub)[0..7]
    String expected_node_id = "r00t-" + r00t::NvsVault::sha256Hex(pub, sizeof(pub)).substring(0, 8);
    CHECK(vault.nodeId() == expected_node_id);

    r00t::NodeConfig   cfg;
    r00t::RuntimeStats stats;
    stats.boot_id = boot_id;
    r00t::StorageSD storage;
    CHECK(storage.mount());
    CHECK(storage.provisionFirstBoot(cfg, vault, stats));

    r00t::AuthManager auth;
    CHECK(auth.begin(storage, stats));

    String sid, err;
    int    http_status = 0;
    const String handle   = "N0mad_42";
    const String mac_hash = "0123456789abcdef";
    CHECK(auth.registerMember(handle, "9876", mac_hash, 0x07, storage, stats, sid, err, http_status));
    CHECK(http_status == 201);
    CHECK(sid.length() == 64);

    // Resolve server-side session (ignoring spoofed X-Role: Admin)
    r00t::AuthContext ctx = auth.resolveSession("r00t_sid=" + sid, mac_hash, "Admin");
    CHECK(ctx.authenticated);
    CHECK(ctx.role == r00t::Role::MEMBER);
    CHECK(ctx.tamper_header);

    r00t::ClaimResult claim = auth.buildProofOfPwn(ctx, cfg, vault, storage, stats);
    CHECK(claim.ok);
    CHECK(claim.claim_seq == 1);
    CHECK(claim.boot_id == 1);
    CHECK(claim.stage_mask == 0x07);
    CHECK(claim.claim_code.startsWith("R00T-"));
    CHECK(claim.claim_url == (String(r00t::DEFAULT_HUB_URL) + "/claim?c=" + claim.claim_code));

    // Parse R00T-<payload_b32>-<sig_b32>
    std::string code = claim.claim_code.std_str();
    size_t      d1   = code.find('-');
    size_t      d2   = code.find('-', d1 + 1);
    CHECK(d1 == 4);
    CHECK(d2 != std::string::npos);
    CHECK(code.find('-', d2 + 1) == std::string::npos);

    std::string payload_b32 = code.substr(d1 + 1, d2 - d1 - 1);
    std::string sig_b32     = code.substr(d2 + 1);
    CHECK(payload_b32.size() == 39);  // ceil(24 * 8 / 5) = 39 Crockford Base32 chars
    CHECK(sig_b32.size() == 103);     // ceil(64 * 8 / 5) = 103 Crockford Base32 chars

    std::vector<uint8_t> payload_bytes;
    std::vector<uint8_t> sig_bytes;
    CHECK(decodeCrockfordBase32(payload_b32, payload_bytes));
    CHECK(decodeCrockfordBase32(sig_b32, sig_bytes));
    CHECK(payload_bytes.size() == 24);
    CHECK(sig_bytes.size() == 64);

    // Validate exact 24-byte binary layout:
    // [ 0x01 (1B) | node_id_hash (8B) | handle_hash (8B) | stage_mask (1B) | claim_seq (4B BE) | boot_id (2B BE) ]
    uint8_t expected_node_digest[32]   = {0};
    uint8_t expected_handle_digest[32] = {0};
    String  lower_handle               = handle;
    lower_handle.toLowerCase();
    r00t::NvsVault::sha256Bytes(
        reinterpret_cast<const uint8_t*>(cfg.node_id.c_str()), cfg.node_id.length(), expected_node_digest);
    r00t::NvsVault::sha256Bytes(
        reinterpret_cast<const uint8_t*>(lower_handle.c_str()), lower_handle.length(), expected_handle_digest);

    CHECK(payload_bytes[0] == 0x01);
    CHECK(std::memcmp(payload_bytes.data() + 1, expected_node_digest, 8) == 0);
    CHECK(std::memcmp(payload_bytes.data() + 9, expected_handle_digest, 8) == 0);
    CHECK(payload_bytes[17] == 0x07);
    uint32_t unpacked_seq = (static_cast<uint32_t>(payload_bytes[18]) << 24) |
                            (static_cast<uint32_t>(payload_bytes[19]) << 16) |
                            (static_cast<uint32_t>(payload_bytes[20]) << 8) |
                            static_cast<uint32_t>(payload_bytes[21]);
    uint16_t unpacked_boot = static_cast<uint16_t>((payload_bytes[22] << 8) | payload_bytes[23]);
    CHECK(unpacked_seq == 1);
    CHECK(unpacked_boot == 1);

    // Cryptographic Ed25519 verification
    CHECK(Ed25519::verify(sig_bytes.data(), pub, payload_bytes.data(), payload_bytes.size()));

    // Tampered payload fails verification
    std::vector<uint8_t> bad_payload = payload_bytes;
    bad_payload[21] ^= 0x01;
    CHECK(!Ed25519::verify(sig_bytes.data(), pub, bad_payload.data(), bad_payload.size()));

    // Tampered signature fails verification
    std::vector<uint8_t> bad_sig = sig_bytes;
    bad_sig[0] ^= 0x80;
    CHECK(!Ed25519::verify(bad_sig.data(), pub, payload_bytes.data(), payload_bytes.size()));

    // Wrong public key fails verification
    uint8_t wrong_priv[32] = {0x42};
    uint8_t wrong_pub[32]  = {0};
    Ed25519::derivePublicKey(wrong_pub, wrong_priv);
    CHECK(!Ed25519::verify(sig_bytes.data(), wrong_pub, payload_bytes.data(), payload_bytes.size()));
}

// =============================================================================
// 4. SHA-256 hash-chained audit.jsonl integrity verification
// =============================================================================
void testAuditHashChain() {
    std::cout << "[4/5] Testing SHA-256 hash-chained audit.jsonl integrity...\n";
    r00t_mock::clearPreferences();
    r00t_mock::resetMockSd();
    r00t_mock::seedRandom(0x9988776655443322ULL);
    r00t_mock::g_millis = 1000;

    r00t::NvsVault vault;
    CHECK(vault.begin());
    r00t::NodeConfig   cfg;
    r00t::RuntimeStats stats;
    stats.boot_id = vault.incrementBootId();

    r00t::StorageSD storage;
    CHECK(storage.mount());
    CHECK(storage.provisionFirstBoot(cfg, vault, stats));
    CHECK(stats.audit_seq == 1);  // NODE_PROVISIONED genesis event

    r00t_mock::g_millis += 1500;
    CHECK(storage.appendAuditEvent(stats, "CTF_SOLVE", "Guest", "guest", "aa11bb22cc33dd44", "/api/ctf/s3/verify", 0, 200));
    r00t_mock::g_millis += 2200;
    CHECK(storage.appendAuditEvent(stats, "FILE_UPLOAD", "Member", "n0mad", "aa11bb22cc33dd44", "bus_zine.pdf", 123456, 201));
    r00t_mock::g_millis += 900;
    CHECK(storage.appendAuditEvent(stats, "ACL_DENIED", "Member", "n0mad", "aa11bb22cc33dd44", "/api/admin/\"quoted\"\\path", 0, 403));
    CHECK(stats.audit_seq == 4);

    // Simulate reboot: fresh RuntimeStats + StorageSD must resume chain seamlessly from SD
    r00t::RuntimeStats stats_boot2;
    stats_boot2.boot_id = vault.incrementBootId();
    CHECK(stats_boot2.boot_id == 2);
    r00t_mock::g_millis = 500;  // Uptime resets on reboot
    r00t::StorageSD storage2;
    CHECK(storage2.mount());
    CHECK(storage2.provisionFirstBoot(cfg, vault, stats_boot2));
    CHECK(stats_boot2.audit_seq == 5);  // NODE_BOOT linked onto seq 4!

    CHECK(storage2.appendAuditEvent(stats_boot2, "ADMIN_ACTION", "Admin", "sysop", "ff00ff00ff00ff00", "/api/admin/config", 0, 200));
    CHECK(stats_boot2.audit_seq == 6);

    // Read raw audit.jsonl and verify complete cryptographic hash chain
    std::string raw_audit;
    CHECK(r00t_mock::readMockSdFile(r00t::SD_FILE_AUDIT_LOG, raw_audit));
    AuditChainCheckResult chain_ok = verifyAuditJsonlChain(raw_audit);
    CHECK(chain_ok.valid);
    CHECK(chain_ok.event_count == 6);

    // Verify paginated delta reader (after_seq = 2, max = 2 -> seqs 3,4 + has_more=true)
    std::vector<String> delta;
    uint32_t            max_seq  = 0;
    bool                has_more = false;
    CHECK(storage2.readAuditDeltaLocked(2, delta, max_seq, has_more, 2));
    CHECK(delta.size() == 2);
    CHECK(max_seq == 4);
    CHECK(has_more);

    // Tamper with a single byte in line 3 (change bytes 123456 -> 123457) -> must break at line 4
    std::string tampered = raw_audit;
    size_t      pos      = tampered.find("123456");
    CHECK(pos != std::string::npos);
    tampered[pos + 5] = '7';
    AuditChainCheckResult chain_bad = verifyAuditJsonlChain(tampered);
    CHECK(!chain_bad.valid);
    CHECK(chain_bad.broken_line == 4);
}

// =============================================================================
// 5. HKDF-SHA256 + 48B R00T v2 header + chunked AES-256-GCM round-trip
// =============================================================================
std::vector<uint8_t> encryptBufferToR00tEnc(const uint8_t              master_key[32],
                                            const std::string&         node_id,
                                            const uint8_t              salt[16],
                                            const uint8_t              iv_prefix[8],
                                            uint32_t                   chunk_size,
                                            const std::vector<uint8_t>& plaintext) {
    uint8_t dek[32] = {0};
    CHECK(r00t::deriveBlobDekFromMasterKey(master_key, salt, node_id.c_str(), dek));

    uint8_t header[r00t::VAULT_AEAD_HEADER_BYTES] = {0};
    r00t::buildVaultV2Header(salt, iv_prefix, chunk_size, plaintext.size(), header);

    uint32_t num_chunks = r00t::computeVaultChunkCount(plaintext.size(), chunk_size);
    std::vector<uint8_t> out;
    out.reserve(r00t::VAULT_AEAD_HEADER_BYTES + plaintext.size() + num_chunks * r00t::VAULT_AEAD_TAG_BYTES);
    out.insert(out.end(), header, header + r00t::VAULT_AEAD_HEADER_BYTES);

    for (uint32_t i = 0; i < num_chunks; ++i) {
        size_t offset = static_cast<size_t>(i) * chunk_size;
        size_t len    = (plaintext.size() > offset)
                            ? std::min<size_t>(chunk_size, plaintext.size() - offset)
                            : 0;
        std::vector<uint8_t> ct(len);
        uint8_t              tag[r00t::VAULT_AEAD_TAG_BYTES] = {0};
        CHECK(r00t::encryptVaultV2Chunk(
            dek,
            header,
            iv_prefix,
            i,
            len > 0 ? plaintext.data() + offset : nullptr,
            len,
            len > 0 ? ct.data() : nullptr,
            tag));
        out.insert(out.end(), ct.begin(), ct.end());
        out.insert(out.end(), tag, tag + r00t::VAULT_AEAD_TAG_BYTES);
    }
    return out;
}

bool decryptR00tEncToBuffer(const uint8_t               master_key[32],
                            const std::string&          node_id,
                            const std::vector<uint8_t>& blob,
                            std::vector<uint8_t>&       out_plaintext) {
    out_plaintext.clear();
    if (blob.size() < r00t::VAULT_AEAD_HEADER_BYTES) {
        return false;
    }
    r00t::VaultBlobHeader hdr;
    if (!r00t::parseVaultV2Header(blob.data(), hdr)) {
        return false;
    }

    uint32_t num_chunks = r00t::computeVaultChunkCount(hdr.orig_size, hdr.chunk_size);
    uint64_t expected_size =
        r00t::VAULT_AEAD_HEADER_BYTES + hdr.orig_size +
        static_cast<uint64_t>(num_chunks) * r00t::VAULT_AEAD_TAG_BYTES;
    if (blob.size() != expected_size) {
        return false;
    }

    uint8_t dek[32] = {0};
    if (!r00t::deriveBlobDekFromMasterKey(master_key, hdr.salt, node_id.c_str(), dek)) {
        return false;
    }

    out_plaintext.reserve(static_cast<size_t>(hdr.orig_size));
    size_t cursor = r00t::VAULT_AEAD_HEADER_BYTES;
    for (uint32_t i = 0; i < num_chunks; ++i) {
        uint64_t pt_offset = static_cast<uint64_t>(i) * hdr.chunk_size;
        size_t   pt_len    = (hdr.orig_size > pt_offset)
                                 ? static_cast<size_t>(std::min<uint64_t>(hdr.chunk_size, hdr.orig_size - pt_offset))
                                 : 0;
        const uint8_t* ct  = blob.data() + cursor;
        const uint8_t* tag = ct + pt_len;
        cursor += pt_len + r00t::VAULT_AEAD_TAG_BYTES;

        std::vector<uint8_t> pt(pt_len);
        if (!r00t::decryptVaultV2Chunk(
                dek,
                blob.data(),
                hdr.iv_prefix,
                i,
                pt_len > 0 ? ct : nullptr,
                pt_len,
                tag,
                pt_len > 0 ? pt.data() : nullptr)) {
            out_plaintext.clear();
            return false;
        }
        out_plaintext.insert(out_plaintext.end(), pt.begin(), pt.end());
    }
    return true;
}

void testVaultAeadRoundTrip() {
    std::cout << "[5/5] Testing HKDF-SHA256 + 48B R00T v2 header + chunked AES-256-GCM...\n";
    r00t_mock::clearPreferences();
    r00t_mock::seedRandom(0x13572468ACE0BDF1ULL);

    // Provision NvsVault with known master key and verify one-time recovery display + latch
    uint8_t master_key[32];
    for (int i = 0; i < 32; ++i) {
        master_key[i] = static_cast<uint8_t>(0x30 + i * 3);
    }
    r00t_mock::putPrefBytes("r00t_sec", "bk_master", master_key, sizeof(master_key));

    r00t::NvsVault vault;
    CHECK(vault.begin());
    std::string node_id = vault.nodeId().std_str();

    String grouped_b32, checksum, qr_payload;
    CHECK(vault.getOneTimeRecoveryDisplay(grouped_b32, checksum, qr_payload));
    CHECK(checksum.length() == 4);
    CHECK(qr_payload.startsWith("R00TBK1:" + vault.nodeId() + ":"));

    // Decode Crockford Base32 recovery key back to exact 32-byte master key
    std::vector<uint8_t> recovered_key;
    CHECK(decodeCrockfordBase32(grouped_b32.std_str(), recovered_key));
    CHECK(recovered_key.size() == 32);
    CHECK(std::memcmp(recovered_key.data(), master_key, 32) == 0);

    // One-time latch must refuse subsequent recovery display
    CHECK(vault.markBackupKeyShown());
    CHECK(!vault.getOneTimeRecoveryDisplay(grouped_b32, checksum, qr_payload));

    // Verify NvsVault::deriveBlobDek matches deriveBlobDekFromMasterKey identically
    uint8_t salt[16]      = {0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF,
                             0x10, 0x32, 0x54, 0x76, 0x98, 0xBA, 0xDC, 0xFE};
    uint8_t iv_prefix[8]  = {0xAA, 0xBB, 0xCC, 0xDD, 0x11, 0x22, 0x33, 0x44};
    uint8_t dek_nvs[32]   = {0};
    uint8_t dek_direct[32] = {0};
    CHECK(vault.deriveBlobDek(salt, dek_nvs));
    CHECK(r00t::deriveBlobDekFromMasterKey(master_key, salt, node_id.c_str(), dek_direct));
    CHECK(std::memcmp(dek_nvs, dek_direct, 32) == 0);

    // Domain separation: different node_id produces different DEK
    uint8_t dek_other_node[32] = {0};
    CHECK(r00t::deriveBlobDekFromMasterKey(master_key, salt, "r00t-00000000", dek_other_node));
    CHECK(std::memcmp(dek_direct, dek_other_node, 32) != 0);

    // Round-trip 1: Multi-chunk binary (150,000 bytes with 65,536 B chunks -> 3 chunks)
    std::vector<uint8_t> pt_multi(150000);
    for (size_t i = 0; i < pt_multi.size(); ++i) {
        pt_multi[i] = static_cast<uint8_t>((i * 131 + 17) & 0xFF);
    }
    auto blob_multi = encryptBufferToR00tEnc(master_key, node_id, salt, iv_prefix, 65536, pt_multi);
    CHECK(blob_multi.size() == 48 + 150000 + 3 * 16);

    // Verify 48-byte header parsing
    r00t::VaultBlobHeader parsed;
    CHECK(r00t::parseVaultV2Header(blob_multi.data(), parsed));
    CHECK(std::memcmp(parsed.salt, salt, 16) == 0);
    CHECK(std::memcmp(parsed.iv_prefix, iv_prefix, 8) == 0);
    CHECK(parsed.chunk_size == 65536);
    CHECK(parsed.orig_size == 150000);

    std::vector<uint8_t> dec_multi;
    CHECK(decryptR00tEncToBuffer(master_key, node_id, blob_multi, dec_multi));
    CHECK(dec_multi == pt_multi);

    // Round-trip 2: Exact chunk boundary (65,536 bytes -> 1 chunk)
    std::vector<uint8_t> pt_exact(65536, 0x5A);
    auto blob_exact = encryptBufferToR00tEnc(master_key, node_id, salt, iv_prefix, 65536, pt_exact);
    CHECK(blob_exact.size() == 48 + 65536 + 16);
    std::vector<uint8_t> dec_exact;
    CHECK(decryptR00tEncToBuffer(master_key, node_id, blob_exact, dec_exact));
    CHECK(dec_exact == pt_exact);

    // Round-trip 3: Empty 0-byte file (1 chunk = 16-byte tag authenticating 48B header)
    std::vector<uint8_t> pt_empty;
    auto blob_empty = encryptBufferToR00tEnc(master_key, node_id, salt, iv_prefix, 65536, pt_empty);
    CHECK(blob_empty.size() == 48 + 16);
    std::vector<uint8_t> dec_empty;
    CHECK(decryptR00tEncToBuffer(master_key, node_id, blob_empty, dec_empty));
    CHECK(dec_empty.empty());

    // Tamper tests:
    // (a) Flip 1 bit in ciphertext
    auto bad_ct = blob_multi;
    bad_ct[48 + 100] ^= 0x01;
    CHECK(!decryptR00tEncToBuffer(master_key, node_id, bad_ct, dec_multi));

    // (b) Flip 1 bit in GCM tag of chunk 0
    auto bad_tag = blob_multi;
    bad_tag[48 + 65536 + 5] ^= 0x80;
    CHECK(!decryptR00tEncToBuffer(master_key, node_id, bad_tag, dec_multi));

    // (c) Flip 1 bit in header reserved flags (52-byte AAD must catch header tampering!)
    auto bad_hdr = blob_multi;
    bad_hdr[47] ^= 0x01;
    CHECK(!decryptR00tEncToBuffer(master_key, node_id, bad_hdr, dec_multi));

    // (d) Swap chunk 0 and chunk 1 (both 65536+16 B) -> chunk index in nonce & AAD must reject!
    auto swapped = blob_multi;
    const size_t full_chunk = 65536 + 16;
    for (size_t i = 0; i < full_chunk; ++i) {
        std::swap(swapped[48 + i], swapped[48 + full_chunk + i]);
    }
    CHECK(!decryptR00tEncToBuffer(master_key, node_id, swapped, dec_multi));

    // (e) Wrong node_id or wrong master_key must fail decryption
    CHECK(!decryptR00tEncToBuffer(master_key, "r00t-wrong000", blob_multi, dec_multi));
    uint8_t wrong_key[32];
    std::memcpy(wrong_key, master_key, 32);
    wrong_key[0] ^= 0xFF;
    CHECK(!decryptR00tEncToBuffer(wrong_key, node_id, blob_multi, dec_multi));
}

bool writeBinaryFile(const std::string& path, const std::vector<uint8_t>& data) {
    std::ofstream ofs(path, std::ios::binary | std::ios::trunc);
    if (!ofs) return false;
    if (!data.empty()) {
        ofs.write(reinterpret_cast<const char*>(data.data()), static_cast<std::streamsize>(data.size()));
    }
    return ofs.good();
}

// Emits real C++ firmware-encrypted .r00tenc files + manifest for cross-language CLI testing
int emitCrossLanguageVectors(const std::string& out_dir) {
    r00t_mock::clearPreferences();
    r00t_mock::seedRandom(0xF00DBABE55AA1234ULL);

    uint8_t master_key[32];
    for (int i = 0; i < 32; ++i) {
        master_key[i] = static_cast<uint8_t>((i * 19 + 7) & 0xFF);
    }
    r00t_mock::putPrefBytes("r00t_sec", "bk_master", master_key, sizeof(master_key));

    r00t::NvsVault vault;
    if (!vault.begin()) return 2;

    String grouped_b32, checksum, qr_payload;
    if (!vault.getOneTimeRecoveryDisplay(grouped_b32, checksum, qr_payload)) return 3;

    const std::string node_id = vault.nodeId().std_str();
    uint8_t salt_a[16] = {0x10, 0x21, 0x32, 0x43, 0x54, 0x65, 0x76, 0x87,
                          0x98, 0xA9, 0xBA, 0xCB, 0xDC, 0xED, 0xFE, 0x0F};
    uint8_t iv_a[8]    = {0xDE, 0xAD, 0xBE, 0xEF, 0xCA, 0xFE, 0xBA, 0xBE};

    // Case 1: Small UTF-8 text
    std::string text_s = "r00tstash dead drop // hello from ESP32-S3 Cardputer!\n";
    std::vector<uint8_t> pt_text(text_s.begin(), text_s.end());
    auto enc_text = encryptBufferToR00tEnc(master_key, node_id, salt_a, iv_a, 65536, pt_text);

    // Case 2: Multi-chunk binary (150,000 bytes, 64 KiB chunks -> 3 chunks)
    std::vector<uint8_t> pt_multi(150000);
    for (size_t i = 0; i < pt_multi.size(); ++i) {
        pt_multi[i] = static_cast<uint8_t>((i * 73 + 29) & 0xFF);
    }
    salt_a[0] ^= 0x55;
    iv_a[0] ^= 0x33;
    auto enc_multi = encryptBufferToR00tEnc(master_key, node_id, salt_a, iv_a, 65536, pt_multi);

    // Case 3: Exact 64 KiB chunk boundary (65,536 bytes)
    std::vector<uint8_t> pt_exact(65536);
    for (size_t i = 0; i < pt_exact.size(); ++i) {
        pt_exact[i] = static_cast<uint8_t>((i * 11 + 3) & 0xFF);
    }
    salt_a[1] ^= 0xAA;
    auto enc_exact = encryptBufferToR00tEnc(master_key, node_id, salt_a, iv_a, 65536, pt_exact);

    // Case 4: Empty 0-byte file
    std::vector<uint8_t> pt_empty;
    salt_a[2] ^= 0x77;
    auto enc_empty = encryptBufferToR00tEnc(master_key, node_id, salt_a, iv_a, 65536, pt_empty);

    if (!writeBinaryFile(out_dir + "/small.txt", pt_text) ||
        !writeBinaryFile(out_dir + "/small.txt.r00tenc", enc_text) ||
        !writeBinaryFile(out_dir + "/multi.bin", pt_multi) ||
        !writeBinaryFile(out_dir + "/multi.bin.r00tenc", enc_multi) ||
        !writeBinaryFile(out_dir + "/exact64k.bin", pt_exact) ||
        !writeBinaryFile(out_dir + "/exact64k.bin.r00tenc", enc_exact) ||
        !writeBinaryFile(out_dir + "/empty.bin", pt_empty) ||
        !writeBinaryFile(out_dir + "/empty.bin.r00tenc", enc_empty)) {
        std::cerr << "Failed to write vector files into " << out_dir << "\n";
        return 4;
    }

    JsonDocument manifest;
    manifest["node_id"]              = node_id;
    manifest["recovery_grouped_b32"] = grouped_b32.std_str();
    manifest["recovery_checksum"]    = checksum.std_str();
    manifest["recovery_qr"]          = qr_payload.std_str();
    manifest["small_sha256"]         = r00t::NvsVault::sha256Hex(pt_text.data(), pt_text.size()).std_str();
    manifest["multi_sha256"]         = r00t::NvsVault::sha256Hex(pt_multi.data(), pt_multi.size()).std_str();
    manifest["exact64k_sha256"]      = r00t::NvsVault::sha256Hex(pt_exact.data(), pt_exact.size()).std_str();
    manifest["empty_sha256"]         = r00t::NvsVault::sha256Hex(nullptr, 0).std_str();

    std::string manifest_str;
    serializeJsonPretty(manifest, manifest_str);
    manifest_str += "\n";
    std::vector<uint8_t> m_bytes(manifest_str.begin(), manifest_str.end());
    if (!writeBinaryFile(out_dir + "/manifest.json", m_bytes)) {
        return 5;
    }
    return 0;
}

}  // namespace

int main(int argc, char** argv) {
    if (argc == 3 && std::string(argv[1]) == "--emit-vectors") {
        return emitCrossLanguageVectors(argv[2]);
    }

    std::cout << "=== r00tstash Firmware Host Test Suite ===\n";
    testSanitizeVaultFilename();
    testCtfEngine();
    testProofOfPwn();
    testAuditHashChain();
    testVaultAeadRoundTrip();

    std::cout << "------------------------------------------\n";
    std::cout << "Assertions passed: " << g_passed << ", failed: " << g_failed << "\n";
    if (g_failed > 0) {
        std::cerr << "HOST TESTS FAILED\n";
        return 1;
    }
    std::cout << "ALL HOST TESTS PASSED\n";
    return 0;
}
