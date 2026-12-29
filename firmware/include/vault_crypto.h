#pragma once

#include <cstddef>
#include <cstdint>
#include <mbedtls/gcm.h>

namespace r00t {

constexpr size_t   VAULT_AEAD_HEADER_BYTES = 48;
constexpr size_t   VAULT_AEAD_TAG_BYTES    = 16;
constexpr size_t   VAULT_AEAD_NONCE_BYTES  = 12;
constexpr size_t   VAULT_AEAD_AAD_BYTES    = VAULT_AEAD_HEADER_BYTES + 4;  // 52 bytes
constexpr uint8_t  VAULT_AEAD_VERSION      = 0x02;
constexpr char     VAULT_HKDF_INFO_PREFIX[] = "r00tstash-v2-blob";

struct VaultBlobHeader {
    uint8_t  salt[16]      = {0};
    uint8_t  iv_prefix[8]  = {0};
    uint32_t chunk_size    = 0;
    uint64_t orig_size     = 0;
    uint8_t  flags[7]      = {0};
};

// RFC 5869 HKDF-SHA256 per-blob DEK derivation:
//   DEK = HKDF-SHA256(IKM=master_key[32], salt=salt[16], info="r00tstash-v2-blob" || node_id)
bool deriveBlobDekFromMasterKey(const uint8_t master_key[32],
                                const uint8_t salt[16],
                                const char*   node_id,
                                uint8_t       out_dek[32]);

// Serializes the exact 48-byte R00T v2 envelope header:
//   magic("R00T")[4] | ver(0x02)[1] | salt[16] | iv_prefix[8] | chunk_size_be32[4] | orig_size_be64[8] | flags(0x00)[7]
void buildVaultV2Header(const uint8_t salt[16],
                        const uint8_t iv_prefix[8],
                        uint32_t      chunk_size,
                        uint64_t      orig_size,
                        uint8_t       out_header[VAULT_AEAD_HEADER_BYTES]);

// Parses and validates a 48-byte R00T v2 envelope header.
bool parseVaultV2Header(const uint8_t    header[VAULT_AEAD_HEADER_BYTES],
                        VaultBlobHeader& out_parsed);

// Computes chunk count (0-byte files still produce 1 chunk authenticating the header).
uint32_t computeVaultChunkCount(uint64_t orig_size, uint32_t chunk_size);

// Per-chunk 96-bit GCM nonce: iv_prefix[8] || uint32_be(chunk_index)
void buildVaultChunkNonce(const uint8_t iv_prefix[8],
                          uint32_t      chunk_index,
                          uint8_t       out_nonce[VAULT_AEAD_NONCE_BYTES]);

// Per-chunk 52-byte AAD: header[48] || uint32_be(chunk_index)
void buildVaultChunkAad(const uint8_t header[VAULT_AEAD_HEADER_BYTES],
                        uint32_t      chunk_index,
                        uint8_t       out_aad[VAULT_AEAD_AAD_BYTES]);

// Encrypts a single chunk using an initialized AES-256-GCM context (supports in-place plaintext == out_ciphertext).
bool encryptVaultV2ChunkWithCtx(mbedtls_gcm_context& gcm,
                                const uint8_t        header[VAULT_AEAD_HEADER_BYTES],
                                const uint8_t        iv_prefix[8],
                                uint32_t             chunk_index,
                                const uint8_t*       plaintext,
                                size_t               plaintext_len,
                                uint8_t*             out_ciphertext,
                                uint8_t              out_tag[VAULT_AEAD_TAG_BYTES]);

// Convenience one-shot AES-256-GCM chunk encrypt/decrypt helpers (also used by host tests).
bool encryptVaultV2Chunk(const uint8_t  dek[32],
                         const uint8_t  header[VAULT_AEAD_HEADER_BYTES],
                         const uint8_t  iv_prefix[8],
                         uint32_t       chunk_index,
                         const uint8_t* plaintext,
                         size_t         plaintext_len,
                         uint8_t*       out_ciphertext,
                         uint8_t        out_tag[VAULT_AEAD_TAG_BYTES]);

bool decryptVaultV2Chunk(const uint8_t  dek[32],
                         const uint8_t  header[VAULT_AEAD_HEADER_BYTES],
                         const uint8_t  iv_prefix[8],
                         uint32_t       chunk_index,
                         const uint8_t* ciphertext,
                         size_t         ciphertext_len,
                         const uint8_t  tag[VAULT_AEAD_TAG_BYTES],
                         uint8_t*       out_plaintext);

}  // namespace r00t
