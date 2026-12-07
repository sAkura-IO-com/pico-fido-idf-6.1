/*
 * mbedtls4_compat: HMAC helpers implemented with PSA MAC.
 *
 * The legacy mbedtls_md HMAC API was removed from Mbed TLS 4.x; these functions
 * provide equivalent behaviour (SHA-1/SHA-256/SHA-512 HMAC) via PSA. Both the
 * one-shot and streaming use patterns are supported.
 *
 * Streaming state is kept in a small side table keyed by the md context pointer
 * rather than inside the context, because Mbed TLS 4.x's mbedtls_md_free()
 * assumes md_ctx holds a hash context of md_info->type and would mis-handle our
 * PSA operation if it lived there.
 */

#include <stdlib.h>
#include <string.h>

#include "psa/crypto.h"

#include "mbedtls4_hmac.h"

#define HMAC_MAX_STREAMS 8

static void psa_hmac_init_once(void)
{
    static int done = 0;
    if (!done) {
        psa_crypto_init();
        done = 1;
    }
}

static psa_algorithm_t md_to_psa_hmac(mbedtls_md_type_t md)
{
    switch (md) {
    case MBEDTLS_MD_SHA1:
        return PSA_ALG_HMAC(PSA_ALG_SHA_1);
    case MBEDTLS_MD_SHA224:
        return PSA_ALG_HMAC(PSA_ALG_SHA_224);
    case MBEDTLS_MD_SHA256:
        return PSA_ALG_HMAC(PSA_ALG_SHA_256);
    case MBEDTLS_MD_SHA384:
        return PSA_ALG_HMAC(PSA_ALG_SHA_384);
    case MBEDTLS_MD_SHA512:
        return PSA_ALG_HMAC(PSA_ALG_SHA_512);
    default:
        return 0;
    }
}

typedef struct {
    const mbedtls_md_context_t *ctx;
    psa_mac_operation_t op;
    psa_key_id_t key_id;
    int active;
} hmac_stream_t;

static hmac_stream_t g_streams[HMAC_MAX_STREAMS];

static hmac_stream_t *stream_get(const mbedtls_md_context_t *ctx, int create)
{
    hmac_stream_t *free_slot = NULL;
    for (size_t i = 0; i < HMAC_MAX_STREAMS; i++) {
        if (g_streams[i].active && g_streams[i].ctx == ctx) {
            return &g_streams[i];
        }
        if (!g_streams[i].active && free_slot == NULL) {
            free_slot = &g_streams[i];
        }
    }
    if (create && free_slot != NULL) {
        memset(free_slot, 0, sizeof(*free_slot));
        free_slot->ctx = ctx;
        return free_slot;
    }
    return NULL;
}

int mbedtls4_md_hmac(const mbedtls_md_info_t *md_info,
                     const unsigned char *key, size_t keylen,
                     const unsigned char *input, size_t ilen,
                     unsigned char *output)
{
    psa_hmac_init_once();
    if (md_info == NULL || output == NULL || (key == NULL && keylen > 0)) {
        return MBEDTLS_ERR_MD_BAD_INPUT_DATA;
    }
    psa_algorithm_t alg = md_to_psa_hmac(mbedtls_md_get_type(md_info));
    if (alg == 0) {
        return MBEDTLS_ERR_MD_FEATURE_UNAVAILABLE;
    }

    size_t mac_len = (size_t)mbedtls_md_get_size(md_info);
    psa_key_attributes_t attrs = PSA_KEY_ATTRIBUTES_INIT;
    psa_key_id_t kid = 0;
    int ret = MBEDTLS_ERR_MD_FEATURE_UNAVAILABLE;

    psa_set_key_usage_flags(&attrs, PSA_KEY_USAGE_SIGN_MESSAGE);
    psa_set_key_algorithm(&attrs, alg);
    psa_set_key_type(&attrs, PSA_KEY_TYPE_HMAC);
    if (psa_import_key(&attrs, key, keylen, &kid) == PSA_SUCCESS) {
        size_t olen = 0;
        if (psa_mac_compute(kid, alg, input, ilen, output, mac_len, &olen) == PSA_SUCCESS &&
            olen == mac_len) {
            ret = 0;
        }
        psa_destroy_key(kid);
    }
    psa_reset_key_attributes(&attrs);
    return ret;
}

int mbedtls4_md_hmac_setup(mbedtls_md_context_t *ctx, const mbedtls_md_info_t *md_info, int hmac)
{
    (void)hmac;
    if (ctx == NULL || md_info == NULL) {
        return MBEDTLS_ERR_MD_BAD_INPUT_DATA;
    }
    /* Record the digest type on the context only (md_ctx stays NULL so the
     * upstream mbedtls_md_free() is a no-op for it). */
    ctx->MBEDTLS_PRIVATE(md_info) = md_info;
    return 0;
}

int mbedtls4_md_hmac_starts(mbedtls_md_context_t *ctx,
                            const unsigned char *key, size_t keylen)
{
    psa_hmac_init_once();
    if (ctx == NULL || ctx->MBEDTLS_PRIVATE(md_info) == NULL) {
        return MBEDTLS_ERR_MD_BAD_INPUT_DATA;
    }
    psa_algorithm_t alg = md_to_psa_hmac(mbedtls_md_get_type(ctx->MBEDTLS_PRIVATE(md_info)));
    if (alg == 0) {
        return MBEDTLS_ERR_MD_FEATURE_UNAVAILABLE;
    }

    hmac_stream_t *st = stream_get(ctx, 1);
    if (st == NULL) {
        return MBEDTLS_ERR_MD_ALLOC_FAILED;
    }
    if (st->active) {
        psa_mac_abort(&st->op);
        psa_destroy_key(st->key_id);
        st->active = 0;
    }

    psa_key_attributes_t attrs = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_usage_flags(&attrs, PSA_KEY_USAGE_SIGN_MESSAGE);
    psa_set_key_algorithm(&attrs, alg);
    psa_set_key_type(&attrs, PSA_KEY_TYPE_HMAC);
    if (psa_import_key(&attrs, key, keylen, &st->key_id) != PSA_SUCCESS) {
        psa_reset_key_attributes(&attrs);
        return MBEDTLS_ERR_MD_FEATURE_UNAVAILABLE;
    }
    psa_reset_key_attributes(&attrs);
    st->op = psa_mac_operation_init();
    if (psa_mac_sign_setup(&st->op, st->key_id, alg) != PSA_SUCCESS) {
        psa_destroy_key(st->key_id);
        st->key_id = 0;
        return MBEDTLS_ERR_MD_FEATURE_UNAVAILABLE;
    }
    st->active = 1;
    return 0;
}

int mbedtls4_md_hmac_update(mbedtls_md_context_t *ctx,
                            const unsigned char *input, size_t ilen)
{
    hmac_stream_t *st = stream_get(ctx, 0);
    if (st == NULL || !st->active) {
        return MBEDTLS_ERR_MD_BAD_INPUT_DATA;
    }
    if (psa_mac_update(&st->op, input, ilen) != PSA_SUCCESS) {
        return MBEDTLS_ERR_MD_BAD_INPUT_DATA;
    }
    return 0;
}

int mbedtls4_md_hmac_finish(mbedtls_md_context_t *ctx, unsigned char *output)
{
    if (ctx == NULL || output == NULL || ctx->MBEDTLS_PRIVATE(md_info) == NULL) {
        return MBEDTLS_ERR_MD_BAD_INPUT_DATA;
    }
    hmac_stream_t *st = stream_get(ctx, 0);
    if (st == NULL || !st->active) {
        return MBEDTLS_ERR_MD_BAD_INPUT_DATA;
    }
    size_t olen = 0;
    size_t mac_len = (size_t)mbedtls_md_get_size(ctx->MBEDTLS_PRIVATE(md_info));
    psa_status_t s = psa_mac_sign_finish(&st->op, output, mac_len, &olen);
    psa_destroy_key(st->key_id);
    st->key_id = 0;
    st->active = 0;
    return (s == PSA_SUCCESS && olen == mac_len) ? 0 : MBEDTLS_ERR_MD_BAD_INPUT_DATA;
}
