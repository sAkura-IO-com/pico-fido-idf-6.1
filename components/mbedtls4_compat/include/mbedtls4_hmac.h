/*
 * mbedtls4_compat: HMAC helpers for Mbed TLS 4.x / TF-PSA-Crypto.
 *
 * In 4.x the legacy `mbedtls_md` module no longer implements HMAC at all: the
 * documented replacement is the PSA MAC API. Pico Keys relies on both the
 * one-shot `mbedtls_md_hmac()` helper and the streaming
 * `mbedtls_md_setup()/mbedtls_md_hmac_{starts,update,finish}()` sequence, so
 * both are re-created here on top of PSA (HMAC is the only MAC used).
 */
#pragma once

#include <stddef.h>
#include <stdint.h>

#include "mbedtls/md.h"

#ifdef __cplusplus
extern "C" {
#endif

/* One-shot HMAC: out must hold mbedtls_md_get_size(info) bytes. */
int mbedtls4_md_hmac(const mbedtls_md_info_t *md_info,
                     const unsigned char *key, size_t keylen,
                     const unsigned char *input, size_t ilen,
                     unsigned char *output);

/* Streaming HMAC (PSA-backed). The state is stored in a side table keyed by
 * ctx. `hmac` mirrors the 3.x flag and is accepted for call-site compatibility
 * (Pico Keys only ever uses HMAC). */
int mbedtls4_md_hmac_setup(mbedtls_md_context_t *ctx,
                           const mbedtls_md_info_t *md_info, int hmac);
int mbedtls4_md_hmac_starts(mbedtls_md_context_t *ctx,
                            const unsigned char *key, size_t keylen);
int mbedtls4_md_hmac_update(mbedtls_md_context_t *ctx,
                            const unsigned char *input, size_t ilen);
int mbedtls4_md_hmac_finish(mbedtls_md_context_t *ctx, unsigned char *output);

#ifdef __cplusplus
}
#endif
