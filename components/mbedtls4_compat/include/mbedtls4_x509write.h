/*
 * mbedtls4_compat: minimal X.509 / PKCS#10 DER writers replacing the module
 * removed in Mbed TLS 4.x / TF-PSA-Crypto. Output is appended forward into the
 * caller's buffer; the return value is the DER length (or <0 on error).
 */
#pragma once

#include <stddef.h>
#include <stdint.h>

#include "mbedtls/ecdsa.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Self-signed v3 certificate for the EC P-256 key in `key`.
 * Writes DER starting at `out`; returns the number of bytes written.
 */
int mbedtls4_x509write_selfsigned_cert(mbedtls_ecdsa_context *key,
                                       const uint8_t *serial, size_t serial_len,
                                       const char *not_before, const char *not_after,
                                       uint8_t *out, size_t cap,
                                       int (*f_rng)(void *, unsigned char *, size_t),
                                       void *p_rng);

/*
 * PKCS#10 CSR for the EC P-256 key in `key`, carrying the FIDO AAGUID
 * extension. Writes DER starting at `out`; returns the number of bytes written.
 */
int mbedtls4_x509write_csr(mbedtls_ecdsa_context *key,
                           const uint8_t *aaguid, size_t aaguid_len,
                           uint8_t *out, size_t cap,
                           int (*f_rng)(void *, unsigned char *, size_t),
                           void *p_rng);

#ifdef __cplusplus
}
#endif
