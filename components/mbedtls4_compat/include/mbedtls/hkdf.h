/*
 * mbedtls4_compat: HKDF for Mbed TLS 4.x / TF-PSA-Crypto.
 *
 * Mbed TLS 4.x removed the ad-hoc `mbedtls_hkdf()` helper from the legacy
 * crypto modules; the supported replacement is PSA Crypto key derivation.
 * This header keeps the familiar 3.x signature so existing call sites compile
 * unchanged while the implementation is routed through PSA.
 */
#pragma once

#include <stddef.h>
#include <stdint.h>

#include "mbedtls/md.h"

#ifdef __cplusplus
extern "C" {
#endif

#define MBEDTLS_ERR_HKDF_BAD_INPUT_DATA (-0x5F80)

/*
 * Exactly the 3.x contract: derive `okm_len` bytes of output keying material
 * from `ikm` using HKDF with the hash selected by `md`. `salt` is optional
 * (pass NULL/0 to use a zero-length salt). Returns 0 on success.
 */
int mbedtls_hkdf(const mbedtls_md_info_t *md,
                 const unsigned char *salt, size_t salt_len,
                 const unsigned char *ikm, size_t ikm_len,
                 const unsigned char *info, size_t info_len,
                 unsigned char *okm, size_t okm_len);

#ifdef __cplusplus
}
#endif
