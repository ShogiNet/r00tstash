#include <Arduino.h>
#include <Preferences.h>
#include <SD.h>
#include <esp_random.h>
#include <mbedtls/gcm.h>
#include <mbedtls/md.h>
#include <mbedtls/pkcs5.h>
#include <mbedtls/sha256.h>

#include <AES.h>
#include <GCM.h>
#include <RNG.h>
#include <SHA256.h>

#include <cstring>
#include <map>
#include <random>
#include <set>
#include <string>
#include <vector>

#include "board_hal.h"
#include "qr_svg.h"

// -----------------------------------------------------------------------------
// Fake Clock & Seedable PRNG
// -----------------------------------------------------------------------------
namespace r00t_mock {
uint32_t g_millis = 1000;
static std::mt19937_64 g_rng(0x5230305453544153ULL);

void seedRandom(uint64_t seed) {
    g_rng.seed(seed);
}
}  // namespace r00t_mock

void esp_fill_random(void* buf, size_t len) {
    auto* p = static_cast<uint8_t*>(buf);
    for (size_t i = 0; i < len; ++i) {
        p[i] = static_cast<uint8_t>(r00t_mock::g_rng() & 0xFF);
    }
}

// Satisfy rweather/Crypto's global RNG instance (referenced by Ed25519::generatePrivateKey)
RNGClass RNG;

RNGClass::RNGClass() {}

RNGClass::~RNGClass() {}

void RNGClass::rand(uint8_t* data, size_t len) {
    esp_fill_random(data, len);
}

// -----------------------------------------------------------------------------
// Mock BoardHAL & QR stub
// -----------------------------------------------------------------------------
namespace r00t {

HardwareModel     BoardHAL::s_model       = HardwareModel::CARDPUTER_ADV;
SemaphoreHandle_t BoardHAL::s_spi_mutex   = nullptr;
SPIClass          BoardHAL::s_sd_spi;
bool              BoardHAL::s_initialized = true;

bool BoardHAL::begin() { return true; }
HardwareModel BoardHAL::getModel() { return s_model; }
const char* BoardHAL::getModelTag() { return "ADV"; }
const char* BoardHAL::getModelApiName() { return "cardputer_adv"; }
SPIClass& BoardHAL::sdSpi() { return s_sd_spi; }
SemaphoreHandle_t BoardHAL::spiMutex() { return s_spi_mutex; }
bool BoardHAL::lockSpi(TickType_t) { return true; }
void BoardHAL::unlockSpi() {}
int32_t BoardHAL::getBatteryPercent() { return 100; }
bool BoardHAL::isBatteryCharging() { return false; }
void BoardHAL::setDisplayBrightness(uint8_t) {}

String generateQrSvg(const String& text, uint8_t, uint16_t) {
    return "<svg data-qr=\"" + text + "\"></svg>";
}

}  // namespace r00t

// -----------------------------------------------------------------------------
// In-Memory Preferences (NVS Mock)
// -----------------------------------------------------------------------------
namespace {

struct PrefStore {
    std::map<std::string, std::map<std::string, std::vector<uint8_t>>> blobs;
    std::map<std::string, std::map<std::string, std::string>>          strings;
    std::map<std::string, std::map<std::string, uint16_t>>             ushorts;
    std::map<std::string, std::map<std::string, bool>>                 bools;
};

PrefStore g_prefs;

}  // namespace

namespace r00t_mock {

void clearPreferences() {
    g_prefs = PrefStore{};
}

void putPrefBytes(const char* ns, const char* key, const uint8_t* data, size_t len) {
    g_prefs.blobs[ns][key].assign(data, data + len);
}

bool getPrefBytes(const char* ns, const char* key, std::vector<uint8_t>& out) {
    auto ns_it = g_prefs.blobs.find(ns);
    if (ns_it == g_prefs.blobs.end()) return false;
    auto it = ns_it->second.find(key);
    if (it == ns_it->second.end()) return false;
    out = it->second;
    return true;
}

}  // namespace r00t_mock

bool Preferences::begin(const char* ns, bool read_only) {
    if (!ns) return false;
    ns_        = ns;
    open_      = true;
    read_only_ = read_only;
    return true;
}

void Preferences::end() {
    open_ = false;
}

bool Preferences::isKey(const char* key) const {
    if (!open_ || !key) return false;
    std::string k(key);
    if (g_prefs.blobs[ns_].count(k)) return true;
    if (g_prefs.strings[ns_].count(k)) return true;
    if (g_prefs.ushorts[ns_].count(k)) return true;
    if (g_prefs.bools[ns_].count(k)) return true;
    return false;
}

size_t Preferences::getBytesLength(const char* key) const {
    if (!open_ || !key) return 0;
    auto& m  = g_prefs.blobs[ns_];
    auto  it = m.find(key);
    return (it == m.end()) ? 0 : it->second.size();
}

size_t Preferences::getBytes(const char* key, void* buf, size_t max_len) const {
    if (!open_ || !key || !buf) return 0;
    auto& m  = g_prefs.blobs[ns_];
    auto  it = m.find(key);
    if (it == m.end()) return 0;
    size_t n = std::min(max_len, it->second.size());
    std::memcpy(buf, it->second.data(), n);
    return n;
}

size_t Preferences::putBytes(const char* key, const void* value, size_t len) {
    if (!open_ || read_only_ || !key || !value) return 0;
    const auto* b = static_cast<const uint8_t*>(value);
    g_prefs.blobs[ns_][key].assign(b, b + len);
    return len;
}

String Preferences::getString(const char* key, const String& default_val) const {
    if (!open_ || !key) return default_val;
    auto& m  = g_prefs.strings[ns_];
    auto  it = m.find(key);
    return (it == m.end()) ? default_val : String(it->second);
}

size_t Preferences::putString(const char* key, const String& value) {
    if (!open_ || read_only_ || !key) return 0;
    g_prefs.strings[ns_][key] = value.std_str();
    return value.length();
}

uint16_t Preferences::getUShort(const char* key, uint16_t default_val) const {
    if (!open_ || !key) return default_val;
    auto& m  = g_prefs.ushorts[ns_];
    auto  it = m.find(key);
    return (it == m.end()) ? default_val : it->second;
}

size_t Preferences::putUShort(const char* key, uint16_t value) {
    if (!open_ || read_only_ || !key) return 0;
    g_prefs.ushorts[ns_][key] = value;
    return sizeof(uint16_t);
}

bool Preferences::getBool(const char* key, bool default_val) const {
    if (!open_ || !key) return default_val;
    auto& m  = g_prefs.bools[ns_];
    auto  it = m.find(key);
    return (it == m.end()) ? default_val : it->second;
}

size_t Preferences::putBool(const char* key, bool value) {
    if (!open_ || read_only_ || !key) return 0;
    g_prefs.bools[ns_][key] = value;
    return sizeof(bool);
}

// -----------------------------------------------------------------------------
// In-Memory Virtual MicroSD Filesystem (SD Mock)
// -----------------------------------------------------------------------------
namespace {

struct MockSdState {
    std::map<std::string, std::string> files;
    std::set<std::string>              dirs;
    uint64_t                           total_bytes     = 32ULL * 1024ULL * 1024ULL * 1024ULL;
    uint64_t                           base_used_bytes = 0;
};

MockSdState g_sd;

std::string normalizePath(const char* p) {
    if (!p) return "";
    std::string s(p);
    while (s.size() > 1 && s.back() == '/') {
        s.pop_back();
    }
    return s;
}

}  // namespace

SDFS SD;

namespace r00t_mock {

void resetMockSd(uint64_t total_bytes, uint64_t base_used_bytes) {
    g_sd                 = MockSdState{};
    g_sd.total_bytes     = total_bytes;
    g_sd.base_used_bytes = base_used_bytes;
    g_sd.dirs.insert("/");
}

bool readMockSdFile(const std::string& path, std::string& out) {
    auto it = g_sd.files.find(path);
    if (it == g_sd.files.end()) return false;
    out = it->second;
    return true;
}

void writeMockSdFile(const std::string& path, const std::string& data) {
    g_sd.files[path] = data;
}

}  // namespace r00t_mock

File::File(std::string path, bool is_dir, bool writable, bool append)
    : valid_(true), is_dir_(is_dir), writable_(writable), path_(std::move(path)) {
    if (is_dir_) {
        std::string prefix = (path_ == "/") ? "/" : (path_ + "/");
        for (const auto& kv : g_sd.files) {
            if (kv.first.rfind(prefix, 0) == 0) {
                std::string rest = kv.first.substr(prefix.size());
                if (rest.find('/') == std::string::npos) {
                    dir_items_.push_back(kv.first);
                }
            }
        }
    } else if (writable_) {
        if (append) {
            pos_ = g_sd.files[path_].size();
        } else {
            g_sd.files[path_] = "";
            pos_              = 0;
        }
    }
}

size_t File::size() const {
    if (!valid_ || is_dir_) return 0;
    auto it = g_sd.files.find(path_);
    return (it == g_sd.files.end()) ? 0 : it->second.size();
}

bool File::seek(uint32_t pos) {
    if (!valid_ || is_dir_) return false;
    pos_ = pos;
    return true;
}

void File::close() {
    valid_ = false;
}

int File::available() {
    if (!valid_ || is_dir_) return 0;
    size_t sz = size();
    return (pos_ < sz) ? static_cast<int>(sz - pos_) : 0;
}

int File::read() {
    if (!valid_ || is_dir_) return -1;
    auto it = g_sd.files.find(path_);
    if (it == g_sd.files.end() || pos_ >= it->second.size()) return -1;
    return static_cast<unsigned char>(it->second[pos_++]);
}

size_t File::read(uint8_t* buf, size_t len) {
    if (!valid_ || is_dir_ || !buf) return 0;
    auto it = g_sd.files.find(path_);
    if (it == g_sd.files.end() || pos_ >= it->second.size()) return 0;
    size_t n = std::min(len, it->second.size() - pos_);
    std::memcpy(buf, it->second.data() + pos_, n);
    pos_ += n;
    return n;
}

String File::readStringUntil(char terminator) {
    String out;
    while (available() > 0) {
        int c = read();
        if (c < 0 || static_cast<char>(c) == terminator) break;
        out += static_cast<char>(c);
    }
    return out;
}

size_t File::write(uint8_t b) {
    return write(&b, 1);
}

size_t File::write(const uint8_t* buf, size_t len) {
    if (!valid_ || is_dir_ || !writable_ || !buf) return 0;
    auto& data = g_sd.files[path_];
    if (pos_ > data.size()) {
        data.resize(pos_, '\0');
    }
    if (pos_ == data.size()) {
        data.append(reinterpret_cast<const char*>(buf), len);
    } else {
        if (pos_ + len > data.size()) {
            data.resize(pos_ + len);
        }
        std::memcpy(&data[pos_], buf, len);
    }
    pos_ += len;
    return len;
}

File File::openNextFile() {
    if (!valid_ || !is_dir_ || dir_index_ >= dir_items_.size()) {
        return File();
    }
    return File(dir_items_[dir_index_++], false, false, false);
}

bool SDFS::begin(int, SPIClass&, uint32_t) {
    mounted_ = true;
    return true;
}

bool SDFS::exists(const char* path) const {
    std::string p = normalizePath(path);
    return g_sd.files.count(p) > 0 || g_sd.dirs.count(p) > 0;
}

bool SDFS::mkdir(const char* path) {
    std::string p = normalizePath(path);
    g_sd.dirs.insert(p);
    return true;
}

File SDFS::open(const char* path, const char* mode) {
    std::string p = normalizePath(path);
    std::string m = mode ? mode : FILE_READ;
    if (m == FILE_READ) {
        if (g_sd.dirs.count(p) > 0) {
            return File(p, true, false, false);
        }
        if (g_sd.files.count(p) > 0) {
            return File(p, false, false, false);
        }
        return File();
    }
    if (m == FILE_WRITE) {
        return File(p, false, true, false);
    }
    if (m == FILE_APPEND) {
        return File(p, false, true, true);
    }
    return File();
}

bool SDFS::remove(const char* path) {
    std::string p = normalizePath(path);
    return g_sd.files.erase(p) > 0;
}

bool SDFS::rename(const char* from, const char* to) {
    std::string src = normalizePath(from);
    std::string dst = normalizePath(to);
    auto        it  = g_sd.files.find(src);
    if (it == g_sd.files.end()) return false;
    g_sd.files[dst] = it->second;
    g_sd.files.erase(it);
    return true;
}

uint64_t SDFS::totalBytes() const {
    return g_sd.total_bytes;
}

uint64_t SDFS::usedBytes() const {
    uint64_t sum = g_sd.base_used_bytes;
    for (const auto& kv : g_sd.files) {
        sum += kv.second.size();
    }
    return sum;
}

// -----------------------------------------------------------------------------
// mbedTLS Host Shims backed by rweather/Crypto (SHA256, HMAC, PBKDF2, AES-256-GCM)
// -----------------------------------------------------------------------------
void mbedtls_sha256_init(mbedtls_sha256_context* ctx) {
    ctx->impl = new SHA256();
}

void mbedtls_sha256_free(mbedtls_sha256_context* ctx) {
    delete static_cast<SHA256*>(ctx->impl);
    ctx->impl = nullptr;
}

int mbedtls_sha256_starts(mbedtls_sha256_context* ctx, int is224) {
    if (!ctx || !ctx->impl || is224 != 0) return -1;
    static_cast<SHA256*>(ctx->impl)->reset();
    return 0;
}

int mbedtls_sha256_update(mbedtls_sha256_context* ctx, const unsigned char* input, size_t ilen) {
    if (!ctx || !ctx->impl) return -1;
    if (ilen > 0) {
        static_cast<SHA256*>(ctx->impl)->update(input, ilen);
    }
    return 0;
}

int mbedtls_sha256_finish(mbedtls_sha256_context* ctx, unsigned char output[32]) {
    if (!ctx || !ctx->impl || !output) return -1;
    static_cast<SHA256*>(ctx->impl)->finalize(output, 32);
    return 0;
}

static const mbedtls_md_info_t kSha256MdInfo = {MBEDTLS_MD_SHA256};

const mbedtls_md_info_t* mbedtls_md_info_from_type(mbedtls_md_type_t md_type) {
    return (md_type == MBEDTLS_MD_SHA256) ? &kSha256MdInfo : nullptr;
}

void mbedtls_md_init(mbedtls_md_context_t* ctx) {
    ctx->md_info = nullptr;
    ctx->hmac    = 0;
}

void mbedtls_md_free(mbedtls_md_context_t* ctx) {
    ctx->md_info = nullptr;
    ctx->hmac    = 0;
}

int mbedtls_md_setup(mbedtls_md_context_t* ctx, const mbedtls_md_info_t* md_info, int hmac) {
    if (!ctx || !md_info || md_info->type != MBEDTLS_MD_SHA256) return -1;
    ctx->md_info = md_info;
    ctx->hmac    = hmac;
    return 0;
}

int mbedtls_md_hmac(const mbedtls_md_info_t* md_info,
                    const unsigned char*     key,
                    size_t                   keylen,
                    const unsigned char*     input,
                    size_t                   ilen,
                    unsigned char*           output) {
    if (!md_info || md_info->type != MBEDTLS_MD_SHA256 || !output) return -1;
    SHA256 sha;
    sha.resetHMAC(key, keylen);
    if (ilen > 0) {
        sha.update(input, ilen);
    }
    sha.finalizeHMAC(key, keylen, output, 32);
    return 0;
}

int mbedtls_pkcs5_pbkdf2_hmac(mbedtls_md_context_t* ctx,
                              const unsigned char*  password,
                              size_t                plen,
                              const unsigned char*  salt,
                              size_t                slen,
                              unsigned int          iteration_count,
                              uint32_t              key_length,
                              unsigned char*        output) {
    if (!ctx || !ctx->md_info || ctx->md_info->type != MBEDTLS_MD_SHA256 ||
        iteration_count == 0 || !output) {
        return -1;
    }

    uint32_t block_index = 1;
    size_t   produced    = 0;
    while (produced < key_length) {
        std::vector<uint8_t> salt_be(slen + 4);
        if (slen > 0) {
            std::memcpy(salt_be.data(), salt, slen);
        }
        salt_be[slen + 0] = static_cast<uint8_t>((block_index >> 24) & 0xFF);
        salt_be[slen + 1] = static_cast<uint8_t>((block_index >> 16) & 0xFF);
        salt_be[slen + 2] = static_cast<uint8_t>((block_index >> 8) & 0xFF);
        salt_be[slen + 3] = static_cast<uint8_t>(block_index & 0xFF);

        uint8_t u[32] = {0};
        uint8_t t[32] = {0};
        mbedtls_md_hmac(ctx->md_info, password, plen, salt_be.data(), salt_be.size(), u);
        std::memcpy(t, u, 32);

        for (unsigned int iter = 1; iter < iteration_count; ++iter) {
            mbedtls_md_hmac(ctx->md_info, password, plen, u, 32, u);
            for (int j = 0; j < 32; ++j) {
                t[j] ^= u[j];
            }
        }

        size_t take = std::min<size_t>(32, key_length - produced);
        std::memcpy(output + produced, t, take);
        produced += take;
        block_index++;
    }
    return 0;
}

void mbedtls_gcm_init(mbedtls_gcm_context* ctx) {
    std::memset(ctx->key, 0, sizeof(ctx->key));
    ctx->has_key = false;
}

void mbedtls_gcm_free(mbedtls_gcm_context* ctx) {
    std::memset(ctx->key, 0, sizeof(ctx->key));
    ctx->has_key = false;
}

int mbedtls_gcm_setkey(mbedtls_gcm_context* ctx,
                       int                  cipher,
                       const unsigned char* key,
                       unsigned int         keybits) {
    if (!ctx || cipher != MBEDTLS_CIPHER_ID_AES || keybits != 256 || !key) return -1;
    std::memcpy(ctx->key, key, 32);
    ctx->has_key = true;
    return 0;
}

int mbedtls_gcm_crypt_and_tag(mbedtls_gcm_context* ctx,
                              int                  mode,
                              size_t               length,
                              const unsigned char* iv,
                              size_t               iv_len,
                              const unsigned char* add,
                              size_t               add_len,
                              const unsigned char* input,
                              unsigned char*       output,
                              size_t               tag_len,
                              unsigned char*       tag) {
    if (!ctx || !ctx->has_key || !iv || !tag || tag_len != 16) return -1;
    GCM<AES256> gcm;
    if (!gcm.setKey(ctx->key, 32)) return -1;
    if (!gcm.setIV(iv, iv_len)) return -1;
    if (add_len > 0 && add) {
        gcm.addAuthData(add, add_len);
    }
    if (length > 0) {
        if (!input || !output) return -1;
        if (mode == MBEDTLS_GCM_ENCRYPT) {
            gcm.encrypt(output, input, length);
        } else {
            gcm.decrypt(output, input, length);
        }
    }
    gcm.computeTag(tag, tag_len);
    gcm.clear();
    return 0;
}

int mbedtls_gcm_auth_decrypt(mbedtls_gcm_context* ctx,
                             size_t               length,
                             const unsigned char* iv,
                             size_t               iv_len,
                             const unsigned char* add,
                             size_t               add_len,
                             const unsigned char* tag,
                             size_t               tag_len,
                             const unsigned char* input,
                             unsigned char*       output) {
    if (!ctx || !ctx->has_key || !iv || !tag || tag_len != 16) return -1;
    GCM<AES256> gcm;
    if (!gcm.setKey(ctx->key, 32)) return -1;
    if (!gcm.setIV(iv, iv_len)) return -1;
    if (add_len > 0 && add) {
        gcm.addAuthData(add, add_len);
    }
    std::vector<uint8_t> tmp(length);
    if (length > 0) {
        if (!input || !output) return -1;
        gcm.decrypt(tmp.data(), input, length);
    }
    bool valid = gcm.checkTag(tag, tag_len);
    gcm.clear();
    if (!valid) {
        if (length > 0 && output) {
            std::memset(output, 0, length);
        }
        return -1;
    }
    if (length > 0) {
        std::memcpy(output, tmp.data(), length);
    }
    return 0;
}
