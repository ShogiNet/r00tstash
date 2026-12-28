#pragma once

#include <Arduino.h>
#include <vector>
#include "config_types.h"
#include "nvs_vault.h"

namespace r00t {

struct VaultFileEntry {
    String   name;
    uint64_t size_bytes = 0;
};

struct SignatureEntry {
    uint32_t seq = 0;
    String   handle;
    String   claim_prefix;
    String   message;
};

class StorageSD {
public:
    bool mount();
    bool isMounted() const { return mounted_; }

    // Idempotent first-boot provisioning under /r00tstash/
    bool provisionFirstBoot(NodeConfig& cfg, const NvsVault& vault, RuntimeStats& stats);

    // Non-secret config.json persistence
    bool loadConfig(NodeConfig& cfg);
    bool saveConfig(const NodeConfig& cfg);

    // Default files under /r00tstash/
    bool writeReadmeVault(const NodeConfig& cfg, bool overwrite = false);
    bool ensureSignaturesFile();

    // Scans /r00tstash/vault (ignoring dotfiles, .part, README_VAULT.txt) + SD free-space safety floor
    bool refreshVaultAndDiskStats(const NodeConfig& cfg, RuntimeStats& stats);

    // Lists user-visible files in /r00tstash/vault (excluding dotfiles, .part, README_VAULT.txt)
    bool listVaultFilesLocked(std::vector<VaultFileEntry>& out_files);

    // Admin-only safe file removal inside /r00tstash/vault/
    bool deleteVaultFileLocked(const String& raw_filename,
                               String&       out_sanitized,
                               uint64_t&     out_deleted_bytes);

    // Live SD free-space safety floor check (acquires SpiLockGuard)
    bool checkDiskFloorLocked(const NodeConfig& cfg,
                              RuntimeStats&     stats,
                              uint64_t          additional_bytes = 0);

    // Removes stale temporary files from /r00tstash/vault/.part/
    bool cleanupPartDirLocked();

    // Append-only SHA-256 hash-chained audit trail (/r00tstash/logs/audit.jsonl)
    bool appendAuditEvent(RuntimeStats& stats,
                          const char*   evt,
                          const char*   role,
                          const char*   actor,
                          const char*   mac_hash,
                          const char*   path,
                          uint64_t      bytes,
                          int           status);

    // Reads the most recent lines from /r00tstash/logs/audit.jsonl (fast tail seek)
    bool readAuditTailLocked(std::vector<String>& out_lines, size_t max_lines = 30);

    // Reads hash-chained audit events with seq > after_seq for v2 Cloud Sync deltas
    bool readAuditDeltaLocked(uint32_t             after_seq,
                              std::vector<String>& out_lines,
                              uint32_t&            out_max_seq,
                              bool&                out_has_more,
                              size_t               max_entries = 24);

    // Guestbook (/r00tstash/signatures.txt) helpers
    bool readSignaturesLocked(std::vector<String>& out_lines, size_t max_lines = 100);
    bool readSignaturesDeltaLocked(uint32_t                     after_sig_seq,
                                   std::vector<SignatureEntry>& out_entries,
                                   uint32_t&                    out_max_seq,
                                   bool&                        out_has_more,
                                   size_t                       max_entries = 24);
    bool hasSignatureForHandleLocked(const String& handle);
    bool appendSignatureLineLocked(const String& line);

    // Vault file streaming helpers for client-side encrypted cloud backups (SpiLockGuard-protected)
    bool computeVaultFileSha256Locked(const String& canonical_path,
                                      String&       out_sha256_hex,
                                      uint64_t&     out_size_bytes);
    bool readVaultFileChunkLocked(const String& canonical_path,
                                  uint64_t      offset,
                                  uint8_t*      out_buf,
                                  size_t        max_len,
                                  size_t&       out_bytes_read);

    // Safe SpiLockGuard-protected text file helpers restricted strictly beneath /r00tstash/
    bool readFileLocked(const char* path, String& out_content, size_t max_bytes = 32768);
    bool writeFileAtomicLocked(const char* path, const String& content);
    bool appendLineLocked(const char* path, const String& line);

    // Strict path traversal protection & canonicalization for /r00tstash/vault/<filename>
    static bool sanitizeVaultFilename(const String& raw_input,
                                      String&       out_sanitized,
                                      String&       out_canonical_path);

    static uint64_t computeSafetyFloor(uint64_t total_bytes, const QuotaConfig& quotas);
    static String   escapeJsonString(const String& s);
    static String   generateRandomHex(size_t num_bytes);

private:
    bool ensureDir(const char* path);
    bool ensureFileWithContent(const char* path, const char* content);
    void loadLastAuditAnchor(RuntimeStats& stats);

    bool mounted_ = false;
};

}  // namespace r00t
