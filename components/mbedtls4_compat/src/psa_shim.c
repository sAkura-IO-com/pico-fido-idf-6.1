/*
 * mbedtls4_compat: PSA-backed implementations of the Mbed TLS 3.x helpers that
 * were removed in Mbed TLS 4.x / TF-PSA-Crypto, plus the small ECDH layer that
 * is rebuilt on the still-present ECP primitives.
 *
 * Everything here is a drop-in replacement so the Pico Keys / FIDO sources keep
 * their 3.x call sites untouched.
 */

#include <stdlib.h>
#include <string.h>

/*
 * Enable the legacy (3.x) identifiers in the private headers *before* anything
 * pulls them in. psa/crypto.h transitively includes mbedtls/private/ecp.h with
 * the include guard, so the macro must be set up front or the ECP declarations
 * needed by the ECDH rebuild never become visible.
 */
#ifndef MBEDTLS_DECLARE_PRIVATE_IDENTIFIERS
#define MBEDTLS_DECLARE_PRIVATE_IDENTIFIERS
#endif

#include "psa/crypto.h"

#include "mbedtls/hkdf.h"
#include "mbedtls/chachapoly.h"
#include "mbedtls/ecdh.h"
#include "mbedtls/platform_util.h"

/* ------------------------------------------------------------------ */
/* PSA helpers                                                         */
/* ------------------------------------------------------------------ */

static int md_type_to_psa_hash(mbedtls_md_type_t md)
{
    switch (md) {
    case MBEDTLS_MD_SHA1:
        return PSA_ALG_SHA_1;
    case MBEDTLS_MD_SHA224:
        return PSA_ALG_SHA_224;
    case MBEDTLS_MD_SHA256:
        return PSA_ALG_SHA_256;
    case MBEDTLS_MD_SHA384:
        return PSA_ALG_SHA_384;
    case MBEDTLS_MD_SHA512:
        return PSA_ALG_SHA_512;
    default:
        return 0;
    }
}

/*
 * HKDF is implemented with PSA's key-derivation interface. The secret is
 * imported as a volatile, non-exportable key each time, so callers never have
 * to manage PSA key ids.
 */

/* PSA must be initialized once before any operation. Callers that embed the
 * stack (tests, host tools) may never hit picokeys_start(), so lazily init
 * here as well. psa_crypto_init() is idempotent. */
static void psa_ensure_init(void)
{
    static int done = 0;
    if (!done) {
        psa_crypto_init();
        done = 1;
    }
}

int mbedtls_hkdf(const mbedtls_md_info_t *md,
                 const unsigned char *salt, size_t salt_len,
                 const unsigned char *ikm, size_t ikm_len,
                 const unsigned char *info, size_t info_len,
                 unsigned char *okm, size_t okm_len)
{
    psa_ensure_init();
    if (md == NULL || okm == NULL || (ikm == NULL && ikm_len > 0) ||
        (salt == NULL && salt_len > 0) || (info == NULL && info_len > 0)) {
        return MBEDTLS_ERR_HKDF_BAD_INPUT_DATA;
    }

    int hash_alg = md_type_to_psa_hash(mbedtls_md_get_type(md));
    if (hash_alg == 0) {
        return MBEDTLS_ERR_HKDF_BAD_INPUT_DATA;
    }

    psa_status_t status;
    psa_key_attributes_t attrs = PSA_KEY_ATTRIBUTES_INIT;
    psa_key_id_t key_id = 0;
    psa_key_derivation_operation_t op = PSA_KEY_DERIVATION_OPERATION_INIT;
    int ret = MBEDTLS_ERR_HKDF_BAD_INPUT_DATA;

    psa_set_key_usage_flags(&attrs, PSA_KEY_USAGE_DERIVE);
    psa_set_key_algorithm(&attrs, PSA_ALG_HKDF(hash_alg));
    psa_set_key_type(&attrs, PSA_KEY_TYPE_DERIVE);

    status = psa_import_key(&attrs, ikm, ikm_len, &key_id);
    if (status != PSA_SUCCESS) {
        return MBEDTLS_ERR_HKDF_BAD_INPUT_DATA;
    }

    status = psa_key_derivation_setup(&op, PSA_ALG_HKDF(hash_alg));
    if (status == PSA_SUCCESS && salt_len > 0) {
        status = psa_key_derivation_input_bytes(&op, PSA_KEY_DERIVATION_INPUT_SALT,
                                                salt, salt_len);
    }
    if (status == PSA_SUCCESS) {
        status = psa_key_derivation_input_key(&op, PSA_KEY_DERIVATION_INPUT_SECRET,
                                              key_id);
    }
    if (status == PSA_SUCCESS && info_len > 0) {
        status = psa_key_derivation_input_bytes(&op, PSA_KEY_DERIVATION_INPUT_INFO,
                                                info, info_len);
    }
    if (status == PSA_SUCCESS) {
        status = psa_key_derivation_output_bytes(&op, okm, okm_len);
    }
    if (status == PSA_SUCCESS) {
        ret = 0;
    }

    psa_key_derivation_abort(&op);
    psa_destroy_key(key_id);
    psa_reset_key_attributes(&attrs);
    return ret;
}

/* ------------------------------------------------------------------ */
/* ChaCha20-Poly1305 via PSA AEAD                                      */
/* ------------------------------------------------------------------ */


/*
 * ChaCha20-Poly1305: upstream Mbed TLS 4.1 *does* still ship the implementation
 * in tf-psa-crypto; ESP-IDF only disables it. Mark our versions weak so the
 * upstream implementation wins wherever it exists, and only these fallbacks are
 * used on builds that dropped it (ESP-IDF).
 */
__attribute__((weak)) void mbedtls_chachapoly_init(mbedtls_chachapoly_context *ctx)
{
    if (ctx != NULL) {
        memset(ctx, 0, sizeof(*ctx));
    }
}

__attribute__((weak)) void mbedtls_chachapoly_free(mbedtls_chachapoly_context *ctx)
{
    if (ctx != NULL) {
        mbedtls_platform_zeroize(ctx, sizeof(*ctx));
    }
}

/* The 3.x chacha20 context has no dedicated key field, so stash the key in the
 * unused `state[]` words between setkey() and the one-shot crypt call. This
 * state is internal to our re-implementation and never touches disk. */
__attribute__((weak)) int mbedtls_chachapoly_setkey(mbedtls_chachapoly_context *ctx,
                              const unsigned char key[MBEDTLS_CHACHAPOLY_KEY_LEN])
{
    if (ctx == NULL || key == NULL) {
        return MBEDTLS_ERR_CHACHAPOLY_BAD_STATE;
    }
    memcpy(ctx->MBEDTLS_PRIVATE(chacha20_ctx).MBEDTLS_PRIVATE(state), key,
           MBEDTLS_CHACHAPOLY_KEY_LEN);
    ctx->MBEDTLS_PRIVATE(state) = 1;
    return 0;
}

static int chachapoly_aead(const mbedtls_chachapoly_context *ctx,
                           int encrypt,
                           const uint8_t nonce[MBEDTLS_CHACHAPOLY_NONCE_LEN],
                           const uint8_t *aad, size_t aad_len,
                           const uint8_t *input, size_t input_len,
                           uint8_t *output,
                           uint8_t tag[MBEDTLS_CHACHAPOLY_TAG_LEN])
{
    psa_ensure_init();
    psa_status_t status;
    psa_key_attributes_t attrs = PSA_KEY_ATTRIBUTES_INIT;
    psa_key_id_t key_id = 0;
    int ret = MBEDTLS_ERR_CHACHAPOLY_BAD_STATE;
    const uint8_t *key = (const uint8_t *)ctx->MBEDTLS_PRIVATE(chacha20_ctx).MBEDTLS_PRIVATE(state);

    psa_set_key_usage_flags(&attrs, encrypt ? PSA_KEY_USAGE_ENCRYPT : PSA_KEY_USAGE_DECRYPT);
    psa_set_key_algorithm(&attrs, PSA_ALG_CHACHA20_POLY1305);
    psa_set_key_type(&attrs, PSA_KEY_TYPE_CHACHA20);

    status = psa_import_key(&attrs, key, MBEDTLS_CHACHAPOLY_KEY_LEN, &key_id);
    if (status != PSA_SUCCESS) {
        psa_reset_key_attributes(&attrs);
        return MBEDTLS_ERR_CHACHAPOLY_BAD_STATE;
    }

    if (encrypt) {
        size_t olen = 0;
        status = psa_aead_encrypt(key_id, PSA_ALG_CHACHA20_POLY1305,
                                  nonce, MBEDTLS_CHACHAPOLY_NONCE_LEN,
                                  aad, aad_len,
                                  input, input_len,
                                  output, input_len + MBEDTLS_CHACHAPOLY_TAG_LEN,
                                  &olen);
        if (status == PSA_SUCCESS && olen == input_len + MBEDTLS_CHACHAPOLY_TAG_LEN) {
            /* PSA appends the tag to the ciphertext; split it back out so the
             * 3.x callers keep receiving (ciphertext, tag) separately. */
            memcpy(tag, output + input_len, MBEDTLS_CHACHAPOLY_TAG_LEN);
            ret = 0;
        }
    } else {
        /* 3.x callers pass ciphertext and tag separately; PSA wants them
         * contiguous, so stage them in a scratch buffer. */
        size_t sealed_len = input_len + MBEDTLS_CHACHAPOLY_TAG_LEN;
        uint8_t *sealed = malloc(sealed_len == 0 ? 1 : sealed_len);
        if (sealed == NULL) {
            psa_destroy_key(key_id);
            psa_reset_key_attributes(&attrs);
            return MBEDTLS_ERR_CHACHAPOLY_BAD_STATE;
        }
        if (input_len > 0) {
            memcpy(sealed, input, input_len);
        }
        memcpy(sealed + input_len, tag, MBEDTLS_CHACHAPOLY_TAG_LEN);

        size_t olen = 0;
        status = psa_aead_decrypt(key_id, PSA_ALG_CHACHA20_POLY1305,
                                  nonce, MBEDTLS_CHACHAPOLY_NONCE_LEN,
                                  aad, aad_len,
                                  sealed, sealed_len,
                                  output, input_len, &olen);
        if (status == PSA_SUCCESS && olen == input_len) {
            ret = 0;
        } else {
            ret = MBEDTLS_ERR_CHACHAPOLY_AUTH_FAILED;
        }
        free(sealed);
    }

    psa_destroy_key(key_id);
    psa_reset_key_attributes(&attrs);
    return ret;
}

__attribute__((weak)) int mbedtls_chachapoly_encrypt_and_tag(mbedtls_chachapoly_context *ctx,
                                       size_t length,
                                       const unsigned char nonce[MBEDTLS_CHACHAPOLY_NONCE_LEN],
                                       const unsigned char *aad, size_t aad_len,
                                       const unsigned char *input,
                                       unsigned char *output,
                                       unsigned char tag[MBEDTLS_CHACHAPOLY_TAG_LEN])
{
    if (ctx == NULL || ctx->MBEDTLS_PRIVATE(state) != 1 || nonce == NULL || tag == NULL ||
        (length > 0 && (input == NULL || output == NULL))) {
        return MBEDTLS_ERR_CHACHAPOLY_BAD_STATE;
    }
    return chachapoly_aead(ctx, 1, nonce, aad, aad_len, input, length, output, tag);
}

__attribute__((weak)) int mbedtls_chachapoly_auth_decrypt(mbedtls_chachapoly_context *ctx,
                                    size_t length,
                                    const unsigned char nonce[MBEDTLS_CHACHAPOLY_NONCE_LEN],
                                    const unsigned char *aad, size_t aad_len,
                                    const unsigned char tag[MBEDTLS_CHACHAPOLY_TAG_LEN],
                                    const unsigned char *input,
                                    unsigned char *output)
{
    if (ctx == NULL || ctx->MBEDTLS_PRIVATE(state) != 1 || nonce == NULL || tag == NULL ||
        (length > 0 && (input == NULL || output == NULL))) {
        return MBEDTLS_ERR_CHACHAPOLY_BAD_STATE;
    }
    return chachapoly_aead(ctx, 0, nonce, aad, aad_len, input, length, output,
                           (uint8_t *)tag);
}

/* ------------------------------------------------------------------ */
/* ECDH rebuilt on ECP primitives                                      */
/* ------------------------------------------------------------------ */

static mbedtls_ecdh_context_mbed *ecdh_mbed(mbedtls_ecdh_context *ctx)
{
    return &ctx->ctx.mbed_ecdh;
}

void mbedtls_ecdh_init(mbedtls_ecdh_context *ctx)
{
    if (ctx == NULL) {
        return;
    }
    mbedtls_ecdh_context_mbed *e = ecdh_mbed(ctx);
    mbedtls_ecp_group_init(&e->grp);
    mbedtls_mpi_init(&e->d);
    mbedtls_ecp_point_init(&e->Q);
    mbedtls_ecp_point_init(&e->Qp);
    mbedtls_mpi_init(&e->z);
    ctx->grp_id = MBEDTLS_ECP_DP_NONE;
    ctx->grp_loaded = 0;
}

void mbedtls_ecdh_free(mbedtls_ecdh_context *ctx)
{
    if (ctx == NULL) {
        return;
    }
    mbedtls_ecdh_context_mbed *e = ecdh_mbed(ctx);
    mbedtls_ecp_group_free(&e->grp);
    mbedtls_mpi_free(&e->d);
    mbedtls_ecp_point_free(&e->Q);
    mbedtls_ecp_point_free(&e->Qp);
    mbedtls_mpi_free(&e->z);
    ctx->grp_loaded = 0;
}

int mbedtls_ecdh_setup(mbedtls_ecdh_context *ctx, mbedtls_ecp_group_id grp_id)
{
    if (ctx == NULL) {
        return MBEDTLS_ERR_ECP_BAD_INPUT_DATA;
    }
    mbedtls_ecdh_context_mbed *e = ecdh_mbed(ctx);
    int ret = mbedtls_ecp_group_load(&e->grp, grp_id);
    if (ret == 0) {
        ctx->grp_id = grp_id;
        ctx->grp_loaded = 1;
    }
    return ret;
}

int mbedtls_ecdh_get_params(mbedtls_ecdh_context *ctx,
                            const mbedtls_ecp_keypair *key,
                            mbedtls_ecdh_side side)
{
    if (ctx == NULL || key == NULL) {
        return MBEDTLS_ERR_ECP_BAD_INPUT_DATA;
    }
    mbedtls_ecdh_context_mbed *e = ecdh_mbed(ctx);
    if (side == MBEDTLS_ECDH_THEIRS) {
        return mbedtls_ecp_copy(&e->Qp, &key->MBEDTLS_PRIVATE(Q));
    }
    if (side == MBEDTLS_ECDH_OURS) {
        int ret = mbedtls_mpi_copy(&e->d, &key->MBEDTLS_PRIVATE(d));
        if (ret == 0) {
            ret = mbedtls_ecp_copy(&e->Q, &key->MBEDTLS_PRIVATE(Q));
        }
        return ret;
    }
    return MBEDTLS_ERR_ECP_BAD_INPUT_DATA;
}

int mbedtls_ecdh_gen_public(mbedtls_ecp_group *grp, mbedtls_mpi *d, mbedtls_ecp_point *Q,
                            int (*f_rng)(void *, unsigned char *, size_t), void *p_rng)
{
    return mbedtls_ecp_gen_keypair(grp, d, Q, f_rng, p_rng);
}

int mbedtls_ecdh_compute_shared(mbedtls_ecp_group *grp, mbedtls_mpi *z,
                                const mbedtls_ecp_point *Q, const mbedtls_mpi *d,
                                int (*f_rng)(void *, unsigned char *, size_t), void *p_rng)
{
    if (grp == NULL || z == NULL || Q == NULL || d == NULL) {
        return MBEDTLS_ERR_ECP_BAD_INPUT_DATA;
    }
    mbedtls_ecp_point P;
    int ret;
    mbedtls_ecp_point_init(&P);
    ret = mbedtls_ecp_mul(grp, &P, d, Q, f_rng, p_rng);
    if (ret == 0) {
        ret = mbedtls_mpi_copy(z, &P.MBEDTLS_PRIVATE(X));
    }
    mbedtls_ecp_point_free(&P);
    return ret;
}

int mbedtls_ecdh_calc_secret(mbedtls_ecdh_context *ctx,
                             size_t *olen, unsigned char *buf, size_t blen,
                             int (*f_rng)(void *, unsigned char *, size_t),
                             void *p_rng)
{
    if (ctx == NULL || olen == NULL || (buf == NULL && blen > 0) || !ctx->grp_loaded) {
        return MBEDTLS_ERR_ECP_BAD_INPUT_DATA;
    }

    mbedtls_ecdh_context_mbed *e = ecdh_mbed(ctx);
    mbedtls_ecp_point R;
    int ret;

    mbedtls_ecp_point_init(&R);
    ret = mbedtls_ecp_mul(&e->grp, &R, &e->d, &e->Qp, f_rng, p_rng);
    if (ret == 0) {
        ret = mbedtls_mpi_write_binary(&R.MBEDTLS_PRIVATE(X), buf, blen);
        if (ret == 0) {
            *olen = blen;
        }
    }
    mbedtls_ecp_point_free(&R);
    return ret;
}
