#include "nvs_vault.h"

#include <Ed25519.h>
#include <Preferences.h>
#include <esp_random.h>
#include <mbedtls/md.h>
#include <mbedtls/pkcs5.h>
#include <mbedtls/sha256.h>

namespace r00t {

namespace {
constexpr const char* NS_SEC            = "r00t_sec";
constexpr const char* NS_SYS            = "r00t_sys";
constexpr const char* KEY_ED_PRIV       = "ed25519_priv";
constexpr const char* KEY_ED_PUB        = "ed25519_pub";
constexpr const char* KEY_BACKUP_MASTER = "bk_master";
constexpr const char* KEY_MAC_SALT      = "mac_salt";
constexpr const char* KEY_SYSOP_PIN     = "sysop_pin";
constexpr const char* KEY_UPLINK_SSID   = "uplink_ssid";
constexpr const char* KEY_UPLINK_PASS   = "uplink_pass";
constexpr const char* KEY_BOOT_ID       = "boot_id";
constexpr const char* KEY_SETUP_DONE    = "setup_done";
constexpr const char* KEY_BK_SHOWN      = "bk_shown";
constexpr uint32_t    PBKDF2_ITERS      = 10000;
}  // namespace

bool NvsVault::begin() {
    if (!ensureKeysProvisioned()) {
        return false;
    }
    return true;
}

bool NvsVault::ensureKeysProvisioned() {
    Preferences sec;
    if (!sec.begin(NS_SEC, false)) {
        return false;
    }

    uint8_t priv[32] = {0};
    uint8_t pub[32]  = {0};

    if (sec.getBytesLength(KEY_ED_PRIV) == sizeof(priv) &&
        sec.getBytesLength(KEY_ED_PUB) == sizeof(pub)) {
        sec.getBytes(KEY_ED_PRIV, priv, sizeof(priv));
        sec.getBytes(KEY_ED_PUB, pub, sizeof(pub));
    } else {
        esp_fill_random(priv, sizeof(priv));
        Ed25519::derivePublicKey(pub, priv);
        sec.putBytes(KEY_ED_PRIV, priv, sizeof(priv));
        sec.putBytes(KEY_ED_PUB, pub, sizeof(pub));
    }

    if (sec.getBytesLength(KEY_BACKUP_MASTER) != 32) {
        uint8_t bk[32] = {0};
        esp_fill_random(bk, sizeof(bk));
        sec.putBytes(KEY_BACKUP_MASTER, bk, sizeof(bk));
        memset(bk, 0, sizeof(bk));
    }

    if (sec.getBytesLength(KEY_MAC_SALT) == sizeof(mac_salt_)) {
        sec.getBytes(KEY_MAC_SALT, mac_salt_, sizeof(mac_salt_));
    } else {
        esp_fill_random(mac_salt_, sizeof(mac_salt_));
        sec.putBytes(KEY_MAC_SALT, mac_salt_, sizeof(mac_salt_));
    }

    sec.end();

    // Scrub private key copy from stack
    memset(priv, 0, sizeof(priv));

    // Derive deterministic public node_id from Ed25519 public key
    String pub_hash = sha256Hex(pub, sizeof(pub));
    node_id_        = "r00t-" + pub_hash.substring(0, 8);
    pubkey_b64url_  = encodeBase64Url(pub, sizeof(pub));
    return true;
}

uint16_t NvsVault::incrementBootId() {
    Preferences sys;
    if (!sys.begin(NS_SYS, false)) {
        return boot_id_;
    }
    uint16_t current = sys.getUShort(KEY_BOOT_ID, 0);
    current++;
    if (current == 0) {
        current = 1;  // Never wrap to 0
    }
    sys.putUShort(KEY_BOOT_ID, current);
    sys.end();
    boot_id_ = current;
    return boot_id_;
}

bool NvsVault::isSetupComplete() const {
    Preferences sys;
    if (!sys.begin(NS_SYS, true)) {
        return false;
    }
    bool done = sys.getBool(KEY_SETUP_DONE, false);
    sys.end();
    return done;
}

bool NvsVault::markSetupComplete() {
    Preferences sys;
    if (!sys.begin(NS_SYS, false)) {
        return false;
    }
    sys.putBool(KEY_SETUP_DONE, true);
    sys.end();
    return true;
}

bool NvsVault::isBackupKeyShown() const {
    Preferences sys;
    if (!sys.begin(NS_SYS, true)) {
        return false;
    }
    bool shown = sys.getBool(KEY_BK_SHOWN, false);
    sys.end();
    return shown;
}

bool NvsVault::markBackupKeyShown() {
    Preferences sys;
    if (!sys.begin(NS_SYS, false)) {
        return false;
    }
    sys.putBool(KEY_BK_SHOWN, true);
    sys.end();
    return true;
}

bool NvsVault::getOneTimeRecoveryDisplay(String& out_grouped_b32, String& out_checksum, String& out_qr_payload) const {
    if (isBackupKeyShown()) {
        return false;
    }

    Preferences sec;
    if (!sec.begin(NS_SEC, true)) {
        return false;
    }
    uint8_t bk[32] = {0};
    size_t  n      = sec.getBytes(KEY_BACKUP_MASTER, bk, sizeof(bk));
    sec.end();
    if (n != sizeof(bk)) {
        memset(bk, 0, sizeof(bk));
        return false;
    }

    String raw_b32 = encodeCrockfordBase32(bk, sizeof(bk));  // 52 chars for 256 bits
    String chk     = sha256Hex(bk, sizeof(bk)).substring(0, 4);
    chk.toUpperCase();
    memset(bk, 0, sizeof(bk));

    // Group in blocks of 4 for human readability
    out_grouped_b32 = "";
    for (size_t i = 0; i < raw_b32.length(); ++i) {
        if (i > 0 && (i % 4 == 0)) {
            out_grouped_b32 += '-';
        }
        out_grouped_b32 += raw_b32[i];
    }
    out_checksum   = chk;
    out_qr_payload = "R00TBK1:" + node_id_ + ":" + raw_b32 + ":" + chk;
    return true;
}

bool NvsVault::hasAdminPin() const {
    Preferences sec;
    if (!sec.begin(NS_SEC, true)) {
        return false;
    }
    bool exists = sec.isKey(KEY_SYSOP_PIN);
    sec.end();
    return exists;
}

bool NvsVault::setAdminPin(const String& pin) {
    if (pin.length() < 4 || pin.length() > 32) {
        return false;
    }

    String encoded = hashPinPbkdf2(pin, PBKDF2_ITERS);
    if (encoded.length() == 0) {
        return false;
    }

    Preferences sec;
    if (!sec.begin(NS_SEC, false)) {
        return false;
    }
    sec.putString(KEY_SYSOP_PIN, encoded);
    sec.end();
    return true;
}

bool NvsVault::verifyAdminPin(const String& pin) const {
    Preferences sec;
    if (!sec.begin(NS_SEC, true)) {
        return false;
    }
    String stored = sec.getString(KEY_SYSOP_PIN, "");
    sec.end();

    return verifyPinPbkdf2(pin, stored);
}

bool NvsVault::setUplinkCredentials(const String& ssid, const String& password) {
    if (ssid.length() > 32 || password.length() > 64) {
        return false;
    }
    Preferences sec;
    if (!sec.begin(NS_SEC, false)) {
        return false;
    }
    sec.putString(KEY_UPLINK_SSID, ssid);
    if (password.length() > 0 || ssid.length() == 0) {
        sec.putString(KEY_UPLINK_PASS, password);
    }
    sec.end();
    return true;
}

String NvsVault::getUplinkSsid() const {
    Preferences sec;
    if (!sec.begin(NS_SEC, true)) {
        return "";
    }
    String ssid = sec.getString(KEY_UPLINK_SSID, "");
    sec.end();
    return ssid;
}

bool NvsVault::hasUplinkPassword() const {
    Preferences sec;
    if (!sec.begin(NS_SEC, true)) {
        return false;
    }
    String pass = sec.getString(KEY_UPLINK_PASS, "");
    sec.end();
    return pass.length() > 0;
}

bool NvsVault::getUplinkCredentials(String& out_ssid, String& out_password) const {
    Preferences sec;
    if (!sec.begin(NS_SEC, true)) {
        return false;
    }
    out_ssid     = sec.getString(KEY_UPLINK_SSID, "");
    out_password = sec.getString(KEY_UPLINK_PASS, "");
    sec.end();
    return out_ssid.length() > 0;
}

String NvsVault::hashPinPbkdf2(const String& pin, uint32_t iterations) {
    if (pin.length() < 4 || pin.length() > 32 || iterations < 1000) {
        return "";
    }

    uint8_t salt[16] = {0};
    uint8_t dk[32]   = {0};
    esp_fill_random(salt, sizeof(salt));

    mbedtls_md_context_t ctx;
    mbedtls_md_init(&ctx);
    const mbedtls_md_info_t* md_info = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
    int rc = mbedtls_md_setup(&ctx, md_info, 1);
    if (rc == 0) {
        rc = mbedtls_pkcs5_pbkdf2_hmac(
            &ctx,
            reinterpret_cast<const unsigned char*>(pin.c_str()),
            pin.length(),
            salt,
            sizeof(salt),
            iterations,
            sizeof(dk),
            dk);
    }
    mbedtls_md_free(&ctx);

    if (rc != 0) {
        memset(dk, 0, sizeof(dk));
        return "";
    }

    String encoded = "pbkdf2$" + String(iterations) + "$" + bytesToHex(salt, sizeof(salt)) + "$" +
                     bytesToHex(dk, sizeof(dk));
    memset(dk, 0, sizeof(dk));
    return encoded;
}

bool NvsVault::verifyPinPbkdf2(const String& pin, const String& stored) {
    if (!stored.startsWith("pbkdf2$")) {
        return false;
    }
    int second_dollar = stored.indexOf('$', 7);
    if (second_dollar < 0) {
        return false;
    }
    int third_dollar = stored.indexOf('$', second_dollar + 1);
    if (third_dollar < 0) {
        return false;
    }

    uint32_t iterations = static_cast<uint32_t>(stored.substring(7, second_dollar).toInt());
    if (iterations < 1000 || iterations > 100000) {
        return false;
    }
    String salt_hex = stored.substring(second_dollar + 1, third_dollar);
    String dk_hex   = stored.substring(third_dollar + 1);

    uint8_t salt[16]     = {0};
    uint8_t expected[32] = {0};
    uint8_t actual[32]   = {0};
    if (!hexToBytes(salt_hex, salt, sizeof(salt)) ||
        !hexToBytes(dk_hex, expected, sizeof(expected))) {
        return false;
    }

    mbedtls_md_context_t ctx;
    mbedtls_md_init(&ctx);
    const mbedtls_md_info_t* md_info = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
    int rc = mbedtls_md_setup(&ctx, md_info, 1);
    if (rc == 0) {
        rc = mbedtls_pkcs5_pbkdf2_hmac(
            &ctx,
            reinterpret_cast<const unsigned char*>(pin.c_str()),
            pin.length(),
            salt,
            sizeof(salt),
            iterations,
            sizeof(actual),
            actual);
    }
    mbedtls_md_free(&ctx);

    if (rc != 0) {
        memset(actual, 0, sizeof(actual));
        memset(expected, 0, sizeof(expected));
        return false;
    }

    uint8_t diff = 0;
    for (size_t i = 0; i < sizeof(actual); ++i) {
        diff |= (actual[i] ^ expected[i]);
    }
    memset(actual, 0, sizeof(actual));
    memset(expected, 0, sizeof(expected));
    return diff == 0;
}

bool NvsVault::signEd25519(const uint8_t* msg, size_t msg_len, uint8_t out_sig[64]) const {
    if (!msg || !out_sig) {
        return false;
    }

    Preferences sec;
    if (!sec.begin(NS_SEC, true)) {
        return false;
    }
    uint8_t priv[32] = {0};
    uint8_t pub[32]  = {0};
    size_t  n_priv   = sec.getBytes(KEY_ED_PRIV, priv, sizeof(priv));
    size_t  n_pub    = sec.getBytes(KEY_ED_PUB, pub, sizeof(pub));
    sec.end();

    if (n_priv != sizeof(priv) || n_pub != sizeof(pub)) {
        memset(priv, 0, sizeof(priv));
        return false;
    }

    Ed25519::sign(out_sig, priv, pub, msg, msg_len);
    memset(priv, 0, sizeof(priv));
    return true;
}

bool NvsVault::deriveBlobDek(const uint8_t salt[16], uint8_t out_dek[32]) const {
    if (!salt || !out_dek || node_id_.length() == 0) {
        return false;
    }

    Preferences sec;
    if (!sec.begin(NS_SEC, true)) {
        return false;
    }
    uint8_t ikm[32] = {0};
    size_t  n_ikm   = sec.getBytes(KEY_BACKUP_MASTER, ikm, sizeof(ikm));
    sec.end();

    if (n_ikm != sizeof(ikm)) {
        memset(ikm, 0, sizeof(ikm));
        return false;
    }

    const mbedtls_md_info_t* md_info = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
    if (!md_info) {
        memset(ikm, 0, sizeof(ikm));
        return false;
    }

    // RFC 5869 HKDF-Extract: PRK = HMAC-SHA256(salt, IKM)
    uint8_t prk[32] = {0};
    int rc = mbedtls_md_hmac(md_info, salt, 16, ikm, sizeof(ikm), prk);
    memset(ikm, 0, sizeof(ikm));
    if (rc != 0) {
        memset(prk, 0, sizeof(prk));
        return false;
    }

    // RFC 5869 HKDF-Expand (L = 32 -> single block T(1) = HMAC-SHA256(PRK, info || 0x01))
    String info = String("r00tstash-v2-blob") + node_id_;
    const size_t info_len = info.length();
    if (info_len > 96) {
        memset(prk, 0, sizeof(prk));
        return false;
    }
    uint8_t expand_in[97] = {0};
    memcpy(expand_in, info.c_str(), info_len);
    expand_in[info_len] = 0x01;

    rc = mbedtls_md_hmac(md_info, prk, sizeof(prk), expand_in, info_len + 1, out_dek);
    memset(prk, 0, sizeof(prk));
    memset(expand_in, 0, sizeof(expand_in));
    if (rc != 0) {
        memset(out_dek, 0, 32);
        return false;
    }
    return true;
}

String NvsVault::hashMac(const uint8_t mac[6]) const {
    uint8_t buf[22];
    memcpy(buf, mac_salt_, 16);
    memcpy(buf + 16, mac, 6);
    return sha256Hex(buf, sizeof(buf)).substring(0, 16);
}

void NvsVault::sha256Bytes(const uint8_t* data, size_t len, uint8_t out_digest[32]) {
    mbedtls_sha256_context ctx;
    mbedtls_sha256_init(&ctx);
    mbedtls_sha256_starts(&ctx, 0);
    mbedtls_sha256_update(&ctx, data, len);
    mbedtls_sha256_finish(&ctx, out_digest);
    mbedtls_sha256_free(&ctx);
}

String NvsVault::sha256Hex(const uint8_t* data, size_t len) {
    uint8_t digest[32] = {0};
    sha256Bytes(data, len, digest);
    return bytesToHex(digest, sizeof(digest));
}

String NvsVault::sha256Hex(const String& input) {
    return sha256Hex(reinterpret_cast<const uint8_t*>(input.c_str()), input.length());
}

String NvsVault::randomHex(size_t num_bytes) {
    if (num_bytes == 0 || num_bytes > 64) {
        return "";
    }
    uint8_t buf[64] = {0};
    esp_fill_random(buf, num_bytes);
    String out = bytesToHex(buf, num_bytes);
    memset(buf, 0, sizeof(buf));
    return out;
}

String NvsVault::encodeBase64(const uint8_t* data, size_t len) {
    static constexpr char kAlphabet[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    String out;
    out.reserve(((len + 2) / 3) * 4);
    for (size_t i = 0; i < len; i += 3) {
        uint32_t v = static_cast<uint32_t>(data[i]) << 16;
        bool has1  = (i + 1 < len);
        bool has2  = (i + 2 < len);
        if (has1) v |= static_cast<uint32_t>(data[i + 1]) << 8;
        if (has2) v |= static_cast<uint32_t>(data[i + 2]);

        out += kAlphabet[(v >> 18) & 0x3F];
        out += kAlphabet[(v >> 12) & 0x3F];
        out += has1 ? kAlphabet[(v >> 6) & 0x3F] : '=';
        out += has2 ? kAlphabet[v & 0x3F] : '=';
    }
    return out;
}

String NvsVault::encodeBase64Url(const uint8_t* data, size_t len) {
    static constexpr char kAlphabet[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    String out;
    out.reserve(((len + 2) / 3) * 4);
    for (size_t i = 0; i < len; i += 3) {
        uint32_t v = static_cast<uint32_t>(data[i]) << 16;
        bool has1  = (i + 1 < len);
        bool has2  = (i + 2 < len);
        if (has1) v |= static_cast<uint32_t>(data[i + 1]) << 8;
        if (has2) v |= static_cast<uint32_t>(data[i + 2]);

        out += kAlphabet[(v >> 18) & 0x3F];
        out += kAlphabet[(v >> 12) & 0x3F];
        if (has1) out += kAlphabet[(v >> 6) & 0x3F];
        if (has2) out += kAlphabet[v & 0x3F];
    }
    return out;
}

String NvsVault::encodeCrockfordBase32(const uint8_t* data, size_t len) {
    static constexpr char kAlphabet[] = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
    String out;
    out.reserve((len * 8 + 4) / 5);
    uint32_t buffer = 0;
    int      bits   = 0;
    for (size_t i = 0; i < len; ++i) {
        buffer = (buffer << 8) | data[i];
        bits += 8;
        while (bits >= 5) {
            bits -= 5;
            out += kAlphabet[(buffer >> bits) & 0x1F];
        }
    }
    if (bits > 0) {
        out += kAlphabet[(buffer << (5 - bits)) & 0x1F];
    }
    return out;
}

String NvsVault::bytesToHex(const uint8_t* data, size_t len) {
    static constexpr char kHex[] = "0123456789abcdef";
    String out;
    out.reserve(len * 2);
    for (size_t i = 0; i < len; ++i) {
        out += kHex[(data[i] >> 4) & 0x0F];
        out += kHex[data[i] & 0x0F];
    }
    return out;
}

bool NvsVault::hexToBytes(const String& hex, uint8_t* out, size_t out_len) {
    if (hex.length() != out_len * 2) {
        return false;
    }
    auto nibble = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
        if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
        return -1;
    };
    for (size_t i = 0; i < out_len; ++i) {
        int hi = nibble(hex[i * 2]);
        int lo = nibble(hex[i * 2 + 1]);
        if (hi < 0 || lo < 0) return false;
        out[i] = static_cast<uint8_t>((hi << 4) | lo);
    }
    return true;
}

}  // namespace r00t
