#pragma once

#include <Arduino.h>
#include <cstdint>

namespace r00t {

// Stores all cryptographic secrets and monotonic boot counters strictly in ESP32-S3 NVS.
// Secrets are NEVER written to /r00tstash/config.json on the removable MicroSD card.
class NvsVault {
public:
    bool begin();

    // Persistent 16-bit monotonic boot counter (offline monotonic clock anchor)
    uint16_t incrementBootId();
    uint16_t bootId() const { return boot_id_; }

    // Node cryptographic identity (public fields safe for config.json)
    String nodeId() const { return node_id_; }
    String ed25519PubkeyB64Url() const { return pubkey_b64url_; }

    // Setup wizard & one-time backup master key recovery latches
    bool isSetupComplete() const;
    bool markSetupComplete();
    bool isBackupKeyShown() const;
    bool markBackupKeyShown();

    // Returns Crockford Base32 backup key + 4-char checksum ONLY if !isBackupKeyShown().
    // Once markBackupKeyShown() is latched, this returns false and refuses export.
    bool getOneTimeRecoveryDisplay(String& out_grouped_b32, String& out_checksum, String& out_qr_payload) const;

    // Salted PBKDF2-HMAC-SHA256 Admin/SysOp PIN stored strictly in NVS
    bool hasAdminPin() const;
    bool setAdminPin(const String& pin);
    bool verifyAdminPin(const String& pin) const;

    // Temporary STA-mode uplink Wi-Fi credentials for Fn+S sync (stored strictly in NVS, never SD)
    bool   setUplinkCredentials(const String& ssid, const String& password);
    String getUplinkSsid() const;
    bool   hasUplinkPassword() const;
    bool   getUplinkCredentials(String& out_ssid, String& out_password) const;

    // Privacy-preserving per-node MAC hashing for quotas & audit logs
    String hashMac(const uint8_t mac[6]) const;

    // Signs an arbitrary message with the NVS-resident Ed25519 private key.
    // The private key is read transiently from NVS and scrubbed immediately after signing.
    bool signEd25519(const uint8_t* msg, size_t msg_len, uint8_t out_sig[64]) const;

    // Derives a per-blob 256-bit DEK via RFC 5869 HKDF-SHA256 from the NVS-resident backup_master_key:
    //   DEK = HKDF-SHA256(IKM=backup_master_key, salt=salt[16], info="r00tstash-v2-blob" || node_id)
    // The master key and intermediate PRK are read transiently and scrubbed immediately.
    bool deriveBlobDek(const uint8_t salt[16], uint8_t out_dek[32]) const;

    // Reusable PBKDF2-HMAC-SHA256 PIN hashing & constant-time verification
    static String hashPinPbkdf2(const String& pin, uint32_t iterations = 4096);
    static bool   verifyPinPbkdf2(const String& pin, const String& stored);

    // Cryptographic & encoding utilities
    static void   sha256Bytes(const uint8_t* data, size_t len, uint8_t out_digest[32]);
    static String sha256Hex(const uint8_t* data, size_t len);
    static String sha256Hex(const String& input);
    static String encodeBase64(const uint8_t* data, size_t len);
    static String encodeBase64Url(const uint8_t* data, size_t len);
    static String encodeCrockfordBase32(const uint8_t* data, size_t len);
    static String bytesToHex(const uint8_t* data, size_t len);
    static bool   hexToBytes(const String& hex, uint8_t* out, size_t out_len);
    static String randomHex(size_t num_bytes);

private:
    bool ensureKeysProvisioned();

    uint16_t boot_id_ = 0;
    String   node_id_;
    String   pubkey_b64url_;
    uint8_t  mac_salt_[16] = {0};
};

}  // namespace r00t
