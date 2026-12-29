#pragma once

#include <cstddef>
#include <cstdint>

enum mbedtls_md_type_t {
    MBEDTLS_MD_NONE   = 0,
    MBEDTLS_MD_SHA256 = 4
};

struct mbedtls_md_info_t {
    mbedtls_md_type_t type;
};

struct mbedtls_md_context_t {
    const mbedtls_md_info_t* md_info;
    int                      hmac;
};

const mbedtls_md_info_t* mbedtls_md_info_from_type(mbedtls_md_type_t md_type);
void mbedtls_md_init(mbedtls_md_context_t* ctx);
void mbedtls_md_free(mbedtls_md_context_t* ctx);
int  mbedtls_md_setup(mbedtls_md_context_t* ctx, const mbedtls_md_info_t* md_info, int hmac);
int  mbedtls_md_hmac(const mbedtls_md_info_t* md_info,
                     const unsigned char*     key,
                     size_t                   keylen,
                     const unsigned char*     input,
                     size_t                   ilen,
                     unsigned char*           output);
