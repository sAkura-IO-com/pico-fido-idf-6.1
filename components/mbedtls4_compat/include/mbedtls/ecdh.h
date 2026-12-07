/*
 * mbedtls4_compat: ECDH for Mbed TLS 4.x / TF-PSA-Crypto.
 *
 * TF-PSA-Crypto 1.x removed the standalone ECDH module (`ecdh.c`) while the
 * underlying ECP primitives (`mbedtls_ecp_mul`, group/point/key helpers) are
 * still present. This header re-creates the minimal 3.x ECDH surface on top of
 * those primitives.
 *
 * The layout mirrors Mbed TLS 3.x with the *non-legacy* context (the default
 * when MBEDTLS_ECP_RESTARTABLE is off), because that is what the Pico Keys /
 * FIDO sources index directly, e.g. `key->ctx.mbed_ecdh.grp`.
 */
#pragma once

#include <stddef.h>
#include <stdint.h>

#ifndef MBEDTLS_DECLARE_PRIVATE_IDENTIFIERS
#define MBEDTLS_DECLARE_PRIVATE_IDENTIFIERS
#endif
#include "mbedtls/private/ecp.h"
#include "mbedtls/private/bignum.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    MBEDTLS_ECDH_OURS,   /*!< Our key. */
    MBEDTLS_ECDH_THEIRS, /*!< The key of the peer. */
} mbedtls_ecdh_side;

typedef struct mbedtls_ecdh_context_mbed {
    mbedtls_ecp_group grp;
    mbedtls_mpi d;
    mbedtls_ecp_point Q;
    mbedtls_ecp_point Qp;
    mbedtls_mpi z;
} mbedtls_ecdh_context_mbed;

typedef struct mbedtls_ecdh_context {
    uint8_t point_format;
    mbedtls_ecp_group_id grp_id;
    union {
        mbedtls_ecdh_context_mbed mbed_ecdh;
    } ctx;
    int grp_loaded;
} mbedtls_ecdh_context;

void mbedtls_ecdh_init(mbedtls_ecdh_context *ctx);
void mbedtls_ecdh_free(mbedtls_ecdh_context *ctx);
int mbedtls_ecdh_setup(mbedtls_ecdh_context *ctx, mbedtls_ecp_group_id grp_id);
int mbedtls_ecdh_get_params(mbedtls_ecdh_context *ctx,
                            const mbedtls_ecp_keypair *key,
                            mbedtls_ecdh_side side);
int mbedtls_ecdh_calc_secret(mbedtls_ecdh_context *ctx,
                             size_t *olen, unsigned char *buf, size_t blen,
                             int (*f_rng)(void *, unsigned char *, size_t),
                             void *p_rng);

/* Standalone EC helpers removed together with the ECDH module; re-exposed here
 * on top of the ECP primitives (used by CTAP2 pin/credential key exchange). */
int mbedtls_ecdh_gen_public(mbedtls_ecp_group *grp, mbedtls_mpi *d, mbedtls_ecp_point *Q,
                            int (*f_rng)(void *, unsigned char *, size_t), void *p_rng);
int mbedtls_ecdh_compute_shared(mbedtls_ecp_group *grp, mbedtls_mpi *z,
                                const mbedtls_ecp_point *Q, const mbedtls_mpi *d,
                                int (*f_rng)(void *, unsigned char *, size_t), void *p_rng);

#ifdef __cplusplus
}
#endif
