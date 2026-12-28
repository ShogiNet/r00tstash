#pragma once

#include <Arduino.h>
#include <cstdint>
#include <vector>
#include "config_types.h"
#include "storage_sd.h"

namespace r00t {

struct VaultFileMeta {
    String   filename;
    String   uploader;
    String   mac_hash;
    String   sha256;
    uint64_t bytes   = 0;
    uint16_t boot_id = 0;
    uint32_t seq     = 0;
};

// Persists per-MAC and per-account byte quotas + file uploader metadata in /r00tstash/logs/quotas.json.
class QuotaManager {
public:
    bool begin(StorageSD& storage);

    uint64_t macUsedBytes(const String& mac_hash) const;
    uint64_t accountUsedBytes(const String& handle) const;

    // Effective used bytes = max(per-MAC used, per-account used) to prevent MAC cycling bypass
    uint64_t effectiveUsedBytes(const String& mac_hash, const String& handle) const;

    // Per-MAC upload rate limiter (max 1 upload / 10s for Members)
    bool isUploadRateLimited(const String& mac_hash, uint32_t now_ms, uint32_t& out_retry_sec) const;
    void noteUploadCompleted(const String& mac_hash, uint32_t now_ms);

    // Records a newly committed Vault file and persists quotas.json atomically
    bool recordUpload(const String& filename,
                      const String& uploader,
                      const String& mac_hash,
                      const String& sha256,
                      uint64_t      bytes,
                      uint16_t      boot_id,
                      StorageSD&    storage);

    // Removes file metadata when Admin deletes a Vault file (preserves cumulative MAC quota accounting)
    bool removeFileMeta(const String& filename, StorageSD& storage);

    // Lookup uploader metadata for /api/vault/list
    bool getFileMeta(const String& filename, VaultFileMeta& out_meta) const;

private:
    struct ByteCounter {
        String   key;
        uint64_t bytes = 0;
    };

    struct RateEntry {
        String   mac_hash;
        uint32_t last_upload_ms = 0;
    };

    bool persist(StorageSD& storage) const;
    void addBytes(std::vector<ByteCounter>& vec, const String& key, uint64_t delta, size_t max_entries);

    std::vector<ByteCounter>   mac_usage_;
    std::vector<ByteCounter>   acct_usage_;
    std::vector<VaultFileMeta> files_;
    std::vector<RateEntry>     rate_entries_;
    uint32_t                   next_upload_seq_ = 0;
};

}  // namespace r00t
