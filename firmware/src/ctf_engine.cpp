#include "ctf_engine.h"

namespace r00t {

namespace {
constexpr size_t   MAX_CTF_SESSIONS   = 24;
constexpr uint32_t PASS_TOKEN_TTL_MS  = 15UL * 60UL * 1000UL;  // 15 minutes

bool isValidHexNonce(const String& s) {
    if (s.length() != 16) {
        return false;
    }
    for (size_t i = 0; i < s.length(); ++i) {
        char c = s[i];
        bool ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
        if (!ok) {
            return false;
        }
    }
    return true;
}

}  // namespace

String CtfEngine::rot13(const String& input) {
    String out;
    out.reserve(input.length());
    for (size_t i = 0; i < input.length(); ++i) {
        char c = input[i];
        if (c >= 'A' && c <= 'Z') {
            out += static_cast<char>('A' + ((c - 'A' + 13) % 26));
        } else if (c >= 'a' && c <= 'z') {
            out += static_cast<char>('a' + ((c - 'a' + 13) % 26));
        } else {
            out += c;
        }
    }
    return out;
}

String CtfEngine::base64Encode(const String& input) {
    static constexpr char kB64[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    const uint8_t* data = reinterpret_cast<const uint8_t*>(input.c_str());
    size_t         len  = input.length();
    String         out;
    out.reserve(((len + 2) / 3) * 4);

    for (size_t i = 0; i < len; i += 3) {
        uint32_t v    = static_cast<uint32_t>(data[i]) << 16;
        bool     has1 = (i + 1 < len);
        bool     has2 = (i + 2 < len);
        if (has1) v |= static_cast<uint32_t>(data[i + 1]) << 8;
        if (has2) v |= static_cast<uint32_t>(data[i + 2]);

        out += kB64[(v >> 18) & 0x3F];
        out += kB64[(v >> 12) & 0x3F];
        out += has1 ? kB64[(v >> 6) & 0x3F] : '=';
        out += has2 ? kB64[v & 0x3F] : '=';
    }
    return out;
}

bool CtfEngine::xorHex4(const String& hex_a, const String& hex_b, String& out_hex_upper) {
    uint8_t a[4] = {0};
    uint8_t b[4] = {0};
    uint8_t x[4] = {0};
    if (!NvsVault::hexToBytes(hex_a, a, 4) || !NvsVault::hexToBytes(hex_b, b, 4)) {
        return false;
    }
    for (int i = 0; i < 4; ++i) {
        x[i] = static_cast<uint8_t>(a[i] ^ b[i]);
    }
    out_hex_upper = NvsVault::bytesToHex(x, 4);
    out_hex_upper.toUpperCase();
    return true;
}

void CtfEngine::deriveSecrets(CtfSession& s, const NodeConfig& cfg) const {
    const String base = cfg.ctf.ctf_seed + ":" + s.nonce;

    // Beacon tag for X-R00t-Beacon & /robots.txt
    s.beacon_tag = NvsVault::sha256Hex(base + ":beacon").substring(0, 8);
    s.beacon_tag.toUpperCase();

    // Stage 1: 6-character Crockford Base32 passkey (unambiguous on mobile screens)
    uint8_t s1_digest[32] = {0};
    String  s1_in         = base + ":s1";
    NvsVault::sha256Bytes(reinterpret_cast<const uint8_t*>(s1_in.c_str()), s1_in.length(), s1_digest);
    s.s1_key = NvsVault::encodeCrockfordBase32(s1_digest, 5).substring(0, 6);

    // Stage 2: server-validated challenge token + 4-byte hex key fragment
    s.s2_challenge = NvsVault::sha256Hex(base + ":s2_chal").substring(0, 8);
    s.s2_challenge.toUpperCase();

    s.s2_fragment = NvsVault::sha256Hex(base + ":s2_frag").substring(0, 8);
    s.s2_fragment.toUpperCase();

    // Stage 3: 4-byte session salt in virtual /etc/stash.conf + combined unlock token
    s.s3_salt = NvsVault::sha256Hex(base + ":s3_salt").substring(0, 8);
    s.s3_salt.toUpperCase();

    xorHex4(s.s2_fragment, s.s3_salt, s.s3_xor_hex);
    s.s3_expected_token = s.s1_key + "-" + s.s3_xor_hex;
}

CtfSession& CtfEngine::getOrCreateSession(const String&     nonce_cookie,
                                          const String&     mac_hash,
                                          const NodeConfig& cfg,
                                          bool&             out_is_new) {
    uint32_t now = millis();
    if (isValidHexNonce(nonce_cookie)) {
        for (auto& s : sessions_) {
            if (s.nonce == nonce_cookie && s.mac_hash == mac_hash) {
                s.last_seen_ms = now;
                out_is_new     = false;
                return s;
            }
        }
    }

    // Evict oldest session if at capacity
    if (sessions_.size() >= MAX_CTF_SESSIONS) {
        size_t oldest_idx = 0;
        for (size_t i = 1; i < sessions_.size(); ++i) {
            if (sessions_[i].last_seen_ms < sessions_[oldest_idx].last_seen_ms) {
                oldest_idx = i;
            }
        }
        sessions_.erase(sessions_.begin() + static_cast<ptrdiff_t>(oldest_idx));
    }

    CtfSession s;
    s.nonce        = NvsVault::randomHex(8);  // 16 hex chars
    s.mac_hash     = mac_hash;
    s.last_seen_ms = now;
    deriveSecrets(s, cfg);
    sessions_.push_back(s);

    out_is_new = true;
    return sessions_.back();
}

String CtfEngine::beaconHeaderValue(const CtfSession& s) const {
    return "/robots.txt?tag=" + s.beacon_tag;
}

String CtfEngine::renderRobotsTxt(const CtfSession& s, const NodeConfig& cfg) const {
    String body;
    body.reserve(320);
    body += "# r00tstash // Stage 1 Recon Beacon\n";
    body += "# Node: " + cfg.node_id + " | Beacon-Tag: " + s.beacon_tag + "\n";
    body += "User-agent: *\n";
    body += "Disallow: /api/ctf/s1/signal\n";
    body += "# Next step: Fetch /api/ctf/s1/signal in Pocket Inspector.\n";
    body += "# Decode payload with Base64 -> ROT13 to recover the 6-char passkey.\n";
    return body;
}

String CtfEngine::stage1EncodedSignal(const CtfSession& s) const {
    String plain = "KEY:" + s.s1_key;
    return base64Encode(rot13(plain));
}

bool CtfEngine::verifyStage1(CtfSession& s, const String& key_input, String& out_msg) {
    String cleaned = key_input;
    cleaned.trim();
    cleaned.toUpperCase();
    if (cleaned.startsWith("KEY:")) {
        cleaned = cleaned.substring(4);
        cleaned.trim();
    }

    if (cleaned == s.s1_key) {
        s.stage_mask |= 0x01;
        out_msg = "Stage 1 complete! Cookie ctf_clearance=guest issued. Proceed to Stage 2 Gate.";
        return true;
    }

    out_msg = "Invalid Stage 1 passkey. Check X-R00t-Beacon header -> /robots.txt -> /api/ctf/s1/signal (Base64 then ROT13).";
    return false;
}

bool CtfEngine::evaluateStage2Gate(CtfSession&   s,
                                   bool          debug_enabled,
                                   const String& clearance_cookie,
                                   String&       out_msg,
                                   String&       out_debug_leak) {
    if ((s.stage_mask & 0x01) == 0) {
        out_msg        = "Stage 1 must be completed first.";
        out_debug_leak = "";
        return false;
    }

    String clr = clearance_cookie;
    clr.trim();
    clr.toLowerCase();

    if (debug_enabled) {
        out_debug_leak =
            "SANDBOX LEAK: Gate trusts client cookie ctf_clearance=operator. "
            "Use Pocket Inspector -> Cookies to set ctf_clearance=operator, then Replay & Verify with challenge=" +
            s.s2_challenge;
    } else {
        out_debug_leak = "";
    }

    if (clr == "operator" && debug_enabled) {
        s.s2_gate_bypassed = true;
        out_msg            = "Simulated guest gate bypassed! Submit challenge " + s.s2_challenge + " to claim Stage 2 fragment.";
        return true;
    }

    if (clr == "operator" && !debug_enabled) {
        out_msg = "Operator cookie detected, but debug telemetry is off (set ?debug=1 in Pocket Inspector Query Editor).";
        return false;
    }

    out_msg = debug_enabled
                  ? "Gate locked for clearance='" + (clr.length() ? clr : String("guest")) + "'. Read debug_leak."
                  : "Gate locked. Open Pocket Inspector -> Query Editor to inspect ?debug=0.";
    return false;
}

bool CtfEngine::verifyStage2(CtfSession&   s,
                             const String& challenge_input,
                             const String& clearance_cookie,
                             String&       out_msg) {
    if ((s.stage_mask & 0x01) == 0) {
        out_msg = "Complete Stage 1 first.";
        return false;
    }

    String clr = clearance_cookie;
    clr.trim();
    clr.toLowerCase();
    if (clr != "operator" || !s.s2_gate_bypassed) {
        out_msg = "Gate not bypassed yet. Use Pocket Inspector to set ?debug=1 and cookie ctf_clearance=operator, then Replay /api/ctf/s2/gate.";
        return false;
    }

    String chal = challenge_input;
    chal.trim();
    chal.toUpperCase();
    if (chal != s.s2_challenge) {
        out_msg = "Invalid server challenge token. Replay /api/ctf/s2/gate?debug=1 to read the active challenge.";
        return false;
    }

    s.stage_mask |= 0x02;
    out_msg = "Stage 2 complete! Key fragment: " + s.s2_fragment + " — /sh terminal unlocked.";
    return true;
}

void CtfEngine::mintPassToken(CtfSession& s, bool& out_newly_solved) {
    s.stage_mask |= 0x04;
    if (s.pass_token.length() == 0 || s.pass_token_used ||
        (millis() - s.pass_token_minted_ms) > PASS_TOKEN_TTL_MS) {
        s.pass_token           = NvsVault::randomHex(16);  // 32 hex chars
        s.pass_token_minted_ms = millis();
        s.pass_token_used      = false;
    }
    if (!s.solve_counted) {
        s.solve_counted  = true;
        out_newly_solved = true;
    } else {
        out_newly_solved = false;
    }
}

bool CtfEngine::verifyStage3Unlock(CtfSession&   s,
                                   const String& token_input,
                                   String&       out_msg,
                                   bool&         out_newly_solved) {
    out_newly_solved = false;
    if ((s.stage_mask & 0x03) != 0x03) {
        out_msg = "Complete Stages 1 and 2 before unlocking Stage 3.";
        return false;
    }

    String cleaned = token_input;
    cleaned.trim();
    cleaned.toUpperCase();

    if (cleaned == s.s3_expected_token) {
        mintPassToken(s, out_newly_solved);
        out_msg = "ACCESS GRANTED! Single-use MAC-bound ctf_pass_token minted (valid 15 min). Register your Member account now.";
        return true;
    }

    out_msg = "Unlock rejected. Inspect /etc/stash.conf, run: xor <S2_FRAG> <SESSION_SALT>, then: unlock <S1_KEY>-<XOR_HEX>.";
    return false;
}

bool CtfEngine::execStage3Command(CtfSession&       s,
                                  const String&     raw_cmd,
                                  const NodeConfig& cfg,
                                  String&           out_stdout,
                                  bool&             out_unlocked,
                                  bool&             out_newly_solved) {
    out_unlocked     = false;
    out_newly_solved = false;

    if ((s.stage_mask & 0x03) != 0x03) {
        out_stdout = "sh: permission denied (complete Stage 1 & Stage 2 first)";
        return false;
    }

    String cmd = raw_cmd;
    cmd.trim();
    if (cmd.length() == 0) {
        out_stdout = "";
        return true;
    }

    // Tokenize up to 3 whitespace-separated args
    String parts[3];
    int    argc = 0;
    size_t i    = 0;
    while (i < cmd.length() && argc < 3) {
        while (i < cmd.length() && (cmd[i] == ' ' || cmd[i] == '\t')) i++;
        if (i >= cmd.length()) break;
        size_t start = i;
        while (i < cmd.length() && cmd[i] != ' ' && cmd[i] != '\t') i++;
        parts[argc++] = cmd.substring(start, i);
    }

    String op = parts[0];
    op.toLowerCase();

    if (op == "help" || op == "?") {
        out_stdout =
            "Available /sh commands:\n"
            "  ls [path]             list virtual files\n"
            "  cat <file>            read file (try /etc/stash.conf)\n"
            "  env                   show recovered Stage 1 & Stage 2 keys\n"
            "  xor <hex8> <hex8>     bitwise XOR two 4-byte hex values\n"
            "  unlock <token>        submit combined escalation token\n"
            "  clear                 clear terminal screen";
        return true;
    }

    if (op == "ls") {
        if (argc == 1 || parts[1] == "/" || parts[1] == ".") {
            out_stdout = "README.txt   etc/";
        } else if (parts[1] == "/etc" || parts[1] == "etc" || parts[1] == "/etc/") {
            out_stdout = "stash.conf";
        } else {
            out_stdout = "ls: cannot access '" + parts[1] + "': No such file or directory";
        }
        return true;
    }

    if (op == "cat") {
        if (argc < 2) {
            out_stdout = "usage: cat <file>  (try: cat /etc/stash.conf)";
            return true;
        }
        String target = parts[1];
        if (target == "/etc/stash.conf" || target == "etc/stash.conf") {
            out_stdout =
                "# r00tstash virtual node configuration\n"
                "NODE_ID=" + cfg.node_id + "\n"
                "NODE_HANDLE=" + cfg.node_handle + "\n"
                "SESSION_SALT=" + s.s3_salt + "\n"
                "FORMULA=XOR(S2_FRAG, SESSION_SALT)\n"
                "UNLOCK_FORMAT=<S1_KEY>-<XOR_HEX>\n"
                "# Hint: run 'env' to view S1_KEY & S2_FRAG, then 'xor <S2_FRAG> <SESSION_SALT>'";
        } else if (target == "README.txt" || target == "/README.txt") {
            out_stdout =
                "Welcome to the r00tstash pocket shell.\n"
                "1. Inspect /etc/stash.conf to obtain SESSION_SALT.\n"
                "2. Run 'env' to view your S1_KEY and S2_FRAG.\n"
                "3. Run 'xor <S2_FRAG> <SESSION_SALT>' and then 'unlock <S1_KEY>-<XOR_HEX>'.";
        } else {
            out_stdout = "cat: " + target + ": No such file or directory";
        }
        return true;
    }

    if (op == "env") {
        out_stdout =
            "USER=guest\n"
            "NODE=" + cfg.node_id + "\n"
            "STAGE_MASK=0x0" + String(s.stage_mask, HEX) + "\n"
            "S1_KEY=" + s.s1_key + "\n"
            "S2_FRAG=" + s.s2_fragment;
        return true;
    }

    if (op == "xor") {
        if (argc < 3) {
            out_stdout = "usage: xor <8-char-hex-A> <8-char-hex-B>";
            return true;
        }
        String res;
        if (!xorHex4(parts[1], parts[2], res)) {
            out_stdout = "xor: both arguments must be 8 hex characters (e.g. xor A1B2C3D4 11223344)";
            return true;
        }
        out_stdout = "XOR_RESULT=" + res + "\nNext: unlock " + s.s1_key + "-" + res;
        return true;
    }

    if (op == "unlock") {
        if (argc < 2) {
            out_stdout = "usage: unlock <S1_KEY>-<XOR_HEX>";
            return true;
        }
        String msg;
        if (verifyStage3Unlock(s, parts[1], msg, out_newly_solved)) {
            out_unlocked = true;
            out_stdout   = "[+] " + msg + "\nCTF_PASS_TOKEN=" + s.pass_token;
        } else {
            out_stdout = "[-] " + msg;
        }
        return true;
    }

    out_stdout = "sh: " + parts[0] + ": command not found (type 'help')";
    return true;
}

bool CtfEngine::consumePassToken(const String& token,
                                 const String& mac_hash,
                                 uint8_t&      out_stage_mask,
                                 String&       out_error) {
    String cleaned = token;
    cleaned.trim();
    if (cleaned.length() != 32) {
        out_error = "Invalid or missing ctf_pass_token. Complete all 3 CTF stages first.";
        return false;
    }

    uint32_t now = millis();
    for (auto& s : sessions_) {
        if (s.pass_token.length() == 32 && s.pass_token == cleaned) {
            if (s.pass_token_used) {
                out_error = "ctf_pass_token has already been used.";
                return false;
            }
            if ((now - s.pass_token_minted_ms) > PASS_TOKEN_TTL_MS) {
                out_error = "ctf_pass_token expired (15 min TTL). Re-run unlock in /sh.";
                return false;
            }
            if (s.mac_hash != mac_hash) {
                out_error = "ctf_pass_token is MAC-bound to another device.";
                return false;
            }
            if ((s.stage_mask & 0x07) != 0x07) {
                out_error = "Incomplete CTF stage mask.";
                return false;
            }
            s.pass_token_used = true;
            out_stage_mask    = s.stage_mask;
            return true;
        }
    }

    out_error = "Unknown ctf_pass_token. Complete Stage 3 in /sh to mint a token.";
    return false;
}

}  // namespace r00t
