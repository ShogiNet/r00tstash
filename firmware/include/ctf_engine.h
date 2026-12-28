#pragma once

#include <Arduino.h>
#include <cstdint>
#include <vector>
#include "config_types.h"
#include "nvs_vault.h"

namespace r00t {

struct CtfSession {
    String   nonce;
    String   mac_hash;
    uint8_t  stage_mask            = 0x00;  // 0x01=S1, 0x02=S2, 0x04=S3 (0x07=complete)
    bool     s2_gate_bypassed      = false;
    bool     solve_counted         = false;
    bool     pass_token_used       = false;
    String   beacon_tag;
    String   s1_key;
    String   s2_challenge;
    String   s2_fragment;
    String   s3_salt;
    String   s3_xor_hex;
    String   s3_expected_token;
    String   pass_token;
    uint32_t pass_token_minted_ms  = 0;
    uint32_t last_seen_ms          = 0;
};

class CtfEngine {
public:
    // Looks up or creates a deterministic, MAC-bound CTF session keyed by r00t_ctf nonce + config ctf_seed
    CtfSession& getOrCreateSession(const String&     nonce_cookie,
                                   const String&     mac_hash,
                                   const NodeConfig& cfg,
                                   bool&             out_is_new);

    // Stage 1: Recon & Signal Decode
    String beaconHeaderValue(const CtfSession& s) const;
    String renderRobotsTxt(const CtfSession& s, const NodeConfig& cfg) const;
    String stage1EncodedSignal(const CtfSession& s) const;
    bool   verifyStage1(CtfSession& s, const String& key_input, String& out_msg);

    // Stage 2: Client-State Manipulation (isolated CTF sandbox)
    bool evaluateStage2Gate(CtfSession&   s,
                            bool          debug_enabled,
                            const String& clearance_cookie,
                            String&       out_msg,
                            String&       out_debug_leak);
    bool verifyStage2(CtfSession&   s,
                      const String& challenge_input,
                      const String& clearance_cookie,
                      String&       out_msg);

    // Stage 3: Mobile /sh Virtual Terminal Escalation
    bool execStage3Command(CtfSession&       s,
                           const String&     raw_cmd,
                           const NodeConfig& cfg,
                           String&           out_stdout,
                           bool&             out_unlocked,
                           bool&             out_newly_solved);
    bool verifyStage3Unlock(CtfSession&   s,
                            const String& token_input,
                            String&       out_msg,
                            bool&         out_newly_solved);

    // Single-use, MAC-bound ctf_pass_token consumption for /api/auth/register
    bool consumePassToken(const String& token,
                          const String& mac_hash,
                          uint8_t&      out_stage_mask,
                          String&       out_error);

    // Clears active RAM CTF sessions (called when Admin rotates ctf_seed)
    void clearSessions() { sessions_.clear(); }

    static String rot13(const String& input);
    static String base64Encode(const String& input);
    static bool   xorHex4(const String& hex_a, const String& hex_b, String& out_hex_upper);

private:
    void deriveSecrets(CtfSession& s, const NodeConfig& cfg) const;
    void mintPassToken(CtfSession& s, bool& out_newly_solved);

    std::vector<CtfSession> sessions_;
};

}  // namespace r00t
