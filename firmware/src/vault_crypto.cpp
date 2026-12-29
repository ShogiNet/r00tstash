#include "vault_crypto.h"

#include <cstring>
#include <mbedtls/md.h>

namespace r00t {

namespace {

void writeBe32(uint8_t* dst, uint32_t v) {
    dst[0] = static_cast<uint8_t>((v >> 24) & 0xFF);
    dst[1] = static_cast<uint8_t>((v >> 16) & 0xFF);
    dst[2] = static_cast<uint8_t>((v >> 8) & 0xFF);
    dst[3] = static_cast<uint8_t>(v & 0xFF);
}

void writeBe64(uint8_t* dst, uint64_t v) {
    dst[0] = static_cast<uint8_t>((v >> 56) & 0xFF);
    dst[1] = static_cast<uint8_t>((v >> 48) & 0xFF);
    dst[2] = static_cast<uint8_t>((v >> 40) & 0xFF);
    dst[3] = static_cast<uint8_t>((v >> 32) & 0xFF);
    dst[4] = static_cast<uint8_t>((v >> 24) & 0xFF);
    dst[5] = static_cast<uint8_t>((v >> 16) & 0xFF);
    dst[6] = static_cast<uint8_t>((v >> 8) & 0xFF);
    dst[7] = static_cast<uint8_t>(v & 0xFF);
}

uint32_t readBe32(const uint8_t* src) {
    return (static_cast<uint32_t>(src[0]) << 24) |
           (static_cast<uint32_t>(src[1]) << 16) |
           (static_cast<uint32_t>(src[2]) << 8) |
           static_cast<uint32_t>(src[3]);
}

uint64_t readBe64(const uint8_t* src) {
    return (static_cast<uint64_t>(src[0]) << 56) |
           (static_cast<uint64_t>(src[1]) << 48) |
           (static_cast<uint64_t>(src[2]) << 40) |
           (static_cast<uint64_t>(src[3]) << 32) |
           (static_cast<uint64_t>(src[4]) << 24) |
           (static_cast<uint64_t>(src[5]) << 16) |
           (static_cast<uint64_t>(src[6]) << 8) |
           static_cast<uint64_t>(src[7]);
}

}  // namespace

bool deriveBlobDekFromMasterKey(const uint8_t master_key[32],
                                const uint8_t salt[16],
                                const char*   node_id,
                                uint8_t       out_dek[32]) {
    if (!master_key || !salt || !node_id || !out_dek) {
        return false;
    }

    const size_t prefix_len = sizeof(VAULT_HKDF_INFO_PREFIX) - 1;
    const size_t node_len   = std::strlen(node_id);
    if (node_len == 0 || (prefix_len + node_len) > 96) {
        return false;
    }

    const mbedtls_md_info_t* md_info = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
    if (!md_info) {
        return false;
    }

    // RFC 5869 HKDF-Extract: PRK = HMAC-SHA256(salt, IKM)
    uint8_t prk[32] = {0};
    int rc = mbedtls_md_hmac(md_info, salt, 16, master_key, 32, prk);
    if (rc != 0) {
        std::memset(prk, 0, sizeof(prk));
        return false;
    }

    // RFC 5869 HKDF-Expand (L = 32 -> single block T(1) = HMAC-SHA256(PRK, info || 0x01))
    uint8_t expand_in[97] = {0};
    std::memcpy(expand_in, VAULT_HKDF_INFO_PREFIX, prefix_len);
    std::memcpy(expand_in + prefix_len, node_id, node_len);
    const size_t info_len = prefix_len + node_len;
    expand_in[info_len]   = 0x01;

    rc = mbedtls_md_hmac(md_info, prk, sizeof(prk), expand_in, info_len + 1, out_dek);
    std::memset(prk, 0, sizeof(prk));
    std::memset(expand_in, 0, sizeof(expand_in));
    if (rc != 0) {
        std::memset(out_dek, 0, 32);
        return false;
    }
    return true;
}

void buildVaultV2Header(const uint8_t salt[16],
                        const uint8_t iv_prefix[8],
                        uint32_t      chunk_size,
                        uint64_t      orig_size,
                        uint8_t       out_header[VAULT_AEAD_HEADER_BYTES]) {
    std::memset(out_header, 0, VAULT_AEAD_HEADER_BYTES);
    out_header[0] = 'R';
    out_header[1] = '0';
    out_header[2] = '0';
    out_header[3] = 'T';
    out_header[4] = VAULT_AEAD_VERSION;
    std::memcpy(out_header + 5, salt, 16);
    std::memcpy(out_header + 21, iv_prefix, 8);
    writeBe32(out_header + 29, chunk_size);
    writeBe64(out_header + 33, orig_size);
    // bytes 41..47 reserved flags = 0x00
}

bool parseVaultV2Header(const uint8_t    header[VAULT_AEAD_HEADER_BYTES],
                        VaultBlobHeader& out_parsed) {
    if (!header) {
        return false;
    }
    if (header[0] != 'R' || header[1] != '0' || header[2] != '0' || header[3] != 'T') {
        return false;
    }
    if (header[4] != VAULT_AEAD_VERSION) {
        return false;
    }

    uint32_t chunk_size = readBe32(header + 29);
    if (chunk_size == 0) {
        return false;
    }

    std::memcpy(out_parsed.salt, header + 5, 16);
    std::memcpy(out_parsed.iv_prefix, header + 21, 8);
    out_parsed.chunk_size = chunk_size;
    out_parsed.orig_size  = readBe64(header + 33);
    std::memcpy(out_parsed.flags, header + 41, 7);
    return true;
}

uint32_t computeVaultChunkCount(uint64_t orig_size, uint32_t chunk_size) {
    if (chunk_size == 0) {
        return 0;
    }
    if (orig_size == 0) {
        return 1U;
    }
    return static_cast<uint32_t>((orig_size + chunk_size - 1ULL) / chunk_size);
}

void buildVaultChunkNonce(const uint8_t iv_prefix[8],
                          uint32_t      chunk_index,
                          uint8_t       out_nonce[VAULT_AEAD_NONCE_BYTES]) {
    std::memcpy(out_nonce, iv_prefix, 8);
    writeBe32(out_nonce + 8, chunk_index);
}

void buildVaultChunkAad(const uint8_t header[VAULT_AEAD_HEADER_BYTES],
                        uint32_t      chunk_index,
                        uint8_t       out_aad[VAULT_AEAD_AAD_BYTES]) {
    std::memcpy(out_aad, header, VAULT_AEAD_HEADER_BYTES);
    writeBe32(out_aad + VAULT_AEAD_HEADER_BYTES, chunk_index);
}

bool encryptVaultV2ChunkWithCtx(mbedtls_gcm_context& gcm,
                                const uint8_t        header[VAULT_AEAD_HEADER_BYTES],
                                const uint8_t        iv_prefix[8],
                                uint32_t             chunk_index,
                                const uint8_t*       plaintext,
                                size_t               plaintext_len,
                                uint8_t*             out_ciphertext,
                                uint8_t              out_tag[VAULT_AEAD_TAG_BYTES]) {
    if (!header || !iv_prefix || !out_tag) {
        return false;
    }
    if (plaintext_len > 0 && (!plaintext || !out_ciphertext)) {
        return false;
    }

    uint8_t nonce[VAULT_AEAD_NONCE_BYTES];
    uint8_t aad[VAULT_AEAD_AAD_BYTES];
    buildVaultChunkNonce(iv_prefix, chunk_index, nonce);
    buildVaultChunkAad(header, chunk_index, aad);

    uint8_t        dummy = 0;
    const uint8_t* in_p  = (plaintext_len > 0) ? plaintext : &dummy;
    uint8_t*       out_p = (plaintext_len > 0) ? out_ciphertext : &dummy;

    int rc = mbedtls_gcm_crypt_and_tag(
        &gcm,
        MBEDTLS_GCM_ENCRYPT,
        plaintext_len,
        nonce,
        sizeof(nonce),
        aad,
        sizeof(aad),
        in_p,
        out_p,
        VAULT_AEAD_TAG_BYTES,
        out_tag);
    return (rc == 0);
}

bool encryptVaultV2Chunk(const uint8_t  dek[32],
                         const uint8_t  header[VAULT_AEAD_HEADER_BYTES],
                         const uint8_t  iv_prefix[8],
                         uint32_t       chunk_index,
                         const uint8_t* plaintext,
                         size_t         plaintext_len,
                         uint8_t*       out_ciphertext,
                         uint8_t        out_tag[VAULT_AEAD_TAG_BYTES]) {
    if (!dek) {
        return false;
    }
    mbedtls_gcm_context gcm;
    mbedtls_gcm_init(&gcm);
    int rc = mbedtls_gcm_setkey(&gcm, MBEDTLS_CIPHER_ID_AES, dek, 256);
    bool ok = false;
    if (rc == 0) {
        ok = encryptVaultV2ChunkWithCtx(
            gcm, header, iv_prefix, chunk_index, plaintext, plaintext_len, out_ciphertext, out_tag);
    }
    mbedtls_gcm_free(&gcm);
    return ok;
}

bool decryptVaultV2Chunk(const uint8_t  dek[32],
                         const uint8_t  header[VAULT_AEAD_HEADER_BYTES],
                         const uint8_t  iv_prefix[8],
                         uint32_t       chunk_index,
                         const uint8_t* ciphertext,
                         size_t         ciphertext_len,
                         const uint8_t  tag[VAULT_AEAD_TAG_BYTES],
                         uint8_t*       out_plaintext) {
    if (!dek || !header || !iv_prefix || !tag) {
        return false;
    }
    if (ciphertext_len > 0 && (!ciphertext || !out_plaintext)) {
        return false;
    }

    uint8_t nonce[VAULT_AEAD_NONCE_BYTES];
    uint8_t aad[VAULT_AEAD_AAD_BYTES];
    buildVaultChunkNonce(iv_prefix, chunk_index, nonce);
    buildVaultChunkAad(header, chunk_index, aad);

    uint8_t        dummy = 0;
    const uint8_t* in_p  = (ciphertext_len > 0) ? ciphertext : &dummy;
    uint8_t*       out_p = (ciphertext_len > 0) ? out_plaintext : &dummy;

    mbedtls_gcm_context gcm;
    mbedtls_gcm_init(&gcm);
    int rc = mbedtls_gcm_setkey(&gcm, MBEDTLS_CIPHER_ID_AES, dek, 256);
    if (rc == 0) {
        rc = mbedtls_gcm_auth_decrypt(
            &gcm,
            ciphertext_len,
            nonce,
            sizeof(nonce),
            aad,
            sizeof(aad),
            tag,
            VAULT_AEAD_TAG_BYTES,
            in_p,
            out_p);
    }
    mbedtls_gcm_free(&gcm);
    return (rc == 0);
}

}  // namespace r00t
