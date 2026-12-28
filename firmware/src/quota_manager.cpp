#include "quota_manager.h"

#include <ArduinoJson.h>

namespace r00t {

namespace {
constexpr size_t   MAX_QUOTA_ENTRIES      = 128;
constexpr size_t   MAX_FILE_META_ENTRIES  = 160;
constexpr size_t   MAX_RATE_ENTRIES       = 32;
constexpr uint32_t UPLOAD_COOLDOWN_MS     = 10000;  // 1 upload / 10s / MAC
}  // namespace

bool QuotaManager::begin(StorageSD& storage) {
    mac_usage_.clear();
    acct_usage_.clear();
    files_.clear();
    next_upload_seq_ = 0;

    String raw;
    if (!storage.readFileLocked(SD_FILE_QUOTAS, raw, 32768)) {
        return false;
    }

    JsonDocument doc;
    if (deserializeJson(doc, raw)) {
        return false;
    }

    next_upload_seq_ = doc["upload_seq"] | 0u;

    JsonObject macs = doc["macs"];
    if (!macs.isNull()) {
        for (JsonPair kv : macs) {
            if (mac_usage_.size() >= MAX_QUOTA_ENTRIES) {
                break;
            }
            ByteCounter c;
            c.key   = String(kv.key().c_str());
            c.bytes = kv.value().as<uint64_t>();
            if (c.key.length() > 0) {
                mac_usage_.push_back(c);
            }
        }
    }

    JsonObject accts = doc["accounts"];
    if (!accts.isNull()) {
        for (JsonPair kv : accts) {
            if (acct_usage_.size() >= MAX_QUOTA_ENTRIES) {
                break;
            }
            ByteCounter c;
            c.key   = String(kv.key().c_str());
            c.key.toLowerCase();
            c.bytes = kv.value().as<uint64_t>();
            if (c.key.length() > 0) {
                acct_usage_.push_back(c);
            }
        }
    }

    JsonObject files = doc["files"];
    if (!files.isNull()) {
        for (JsonPair kv : files) {
            if (files_.size() >= MAX_FILE_META_ENTRIES) {
                break;
            }
            JsonObject o = kv.value().as<JsonObject>();
            if (o.isNull()) {
                continue;
            }
            VaultFileMeta m;
            m.filename = String(kv.key().c_str());
            m.uploader = o["uploader"] | "seed";
            m.mac_hash = o["mac_hash"] | "";
            m.sha256   = o["sha256"] | "";
            m.bytes    = o["bytes"] | 0ULL;
            m.boot_id  = o["boot_id"] | 0u;
            m.seq      = o["seq"] | 0u;
            if (m.filename.length() > 0) {
                files_.push_back(m);
                if (m.seq > next_upload_seq_) {
                    next_upload_seq_ = m.seq;
                }
            }
        }
    }

    return true;
}

bool QuotaManager::persist(StorageSD& storage) const {
    JsonDocument doc;
    doc["upload_seq"] = next_upload_seq_;

    JsonObject macs = doc["macs"].to<JsonObject>();
    for (const auto& c : mac_usage_) {
        macs[c.key] = c.bytes;
    }

    JsonObject accts = doc["accounts"].to<JsonObject>();
    for (const auto& c : acct_usage_) {
        accts[c.key] = c.bytes;
    }

    JsonObject files = doc["files"].to<JsonObject>();
    for (const auto& f : files_) {
        JsonObject o  = files[f.filename].to<JsonObject>();
        o["uploader"] = f.uploader;
        o["mac_hash"] = f.mac_hash;
        o["sha256"]   = f.sha256;
        o["bytes"]    = f.bytes;
        o["boot_id"]  = f.boot_id;
        o["seq"]      = f.seq;
    }

    String out;
    serializeJson(doc, out);
    out += "\n";
    return storage.writeFileAtomicLocked(SD_FILE_QUOTAS, out);
}

uint64_t QuotaManager::macUsedBytes(const String& mac_hash) const {
    for (const auto& c : mac_usage_) {
        if (c.key == mac_hash) {
            return c.bytes;
        }
    }
    return 0;
}

uint64_t QuotaManager::accountUsedBytes(const String& handle) const {
    String lower = handle;
    lower.toLowerCase();
    for (const auto& c : acct_usage_) {
        if (c.key == lower) {
            return c.bytes;
        }
    }
    return 0;
}

uint64_t QuotaManager::effectiveUsedBytes(const String& mac_hash, const String& handle) const {
    uint64_t m = macUsedBytes(mac_hash);
    uint64_t a = accountUsedBytes(handle);
    return (m > a) ? m : a;
}

bool QuotaManager::isUploadRateLimited(const String& mac_hash,
                                       uint32_t      now_ms,
                                       uint32_t&     out_retry_sec) const {
    out_retry_sec = 0;
    for (const auto& r : rate_entries_) {
        if (r.mac_hash == mac_hash) {
            uint32_t elapsed = now_ms - r.last_upload_ms;
            if (elapsed < UPLOAD_COOLDOWN_MS) {
                out_retry_sec = ((UPLOAD_COOLDOWN_MS - elapsed) + 999) / 1000;
                return true;
            }
            return false;
        }
    }
    return false;
}

void QuotaManager::noteUploadCompleted(const String& mac_hash, uint32_t now_ms) {
    for (auto& r : rate_entries_) {
        if (r.mac_hash == mac_hash) {
            r.last_upload_ms = now_ms;
            return;
        }
    }
    if (rate_entries_.size() >= MAX_RATE_ENTRIES) {
        rate_entries_.erase(rate_entries_.begin());
    }
    RateEntry e;
    e.mac_hash       = mac_hash;
    e.last_upload_ms = now_ms;
    rate_entries_.push_back(e);
}

void QuotaManager::addBytes(std::vector<ByteCounter>& vec,
                            const String&             key,
                            uint64_t                  delta,
                            size_t                    max_entries) {
    if (key.length() == 0) {
        return;
    }
    for (auto& c : vec) {
        if (c.key == key) {
            c.bytes += delta;
            return;
        }
    }
    if (vec.size() >= max_entries) {
        vec.erase(vec.begin());
    }
    ByteCounter c;
    c.key   = key;
    c.bytes = delta;
    vec.push_back(c);
}

bool QuotaManager::recordUpload(const String& filename,
                                const String& uploader,
                                const String& mac_hash,
                                const String& sha256,
                                uint64_t      bytes,
                                uint16_t      boot_id,
                                StorageSD&    storage) {
    addBytes(mac_usage_, mac_hash, bytes, MAX_QUOTA_ENTRIES);

    String lower_user = uploader;
    lower_user.toLowerCase();
    addBytes(acct_usage_, lower_user, bytes, MAX_QUOTA_ENTRIES);

    next_upload_seq_++;
    VaultFileMeta m;
    m.filename = filename;
    m.uploader = uploader;
    m.mac_hash = mac_hash;
    m.sha256   = sha256;
    m.bytes    = bytes;
    m.boot_id  = boot_id;
    m.seq      = next_upload_seq_;

    bool updated = false;
    for (auto& existing : files_) {
        if (existing.filename == filename) {
            existing = m;
            updated  = true;
            break;
        }
    }
    if (!updated) {
        if (files_.size() >= MAX_FILE_META_ENTRIES) {
            files_.erase(files_.begin());
        }
        files_.push_back(m);
    }

    return persist(storage);
}

bool QuotaManager::removeFileMeta(const String& filename, StorageSD& storage) {
    bool removed = false;
    for (auto it = files_.begin(); it != files_.end(); ++it) {
        if (it->filename == filename) {
            files_.erase(it);
            removed = true;
            break;
        }
    }
    if (removed) {
        return persist(storage);
    }
    return true;
}

bool QuotaManager::getFileMeta(const String& filename, VaultFileMeta& out_meta) const {
    for (const auto& f : files_) {
        if (f.filename == filename) {
            out_meta = f;
            return true;
        }
    }
    return false;
}

}  // namespace r00t
