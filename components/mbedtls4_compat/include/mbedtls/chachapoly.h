/* mbedtls4_compat: expose the legacy `mbedtls/chachapoly.h` name by forwarding
 * to the private header shipped with Mbed TLS 4.x / TF-PSA-Crypto (IDF 6.x).
 * The type and declarations still exist there; only the implementation was
 * removed, and is provided by src/psa_shim.c on top of PSA AEAD. The legacy
 * size macros lived at call sites that the private header no longer provides,
 * so they are restored here. */
#pragma once

#ifndef MBEDTLS_DECLARE_PRIVATE_IDENTIFIERS
#define MBEDTLS_DECLARE_PRIVATE_IDENTIFIERS
#endif
#include "mbedtls/private/chachapoly.h"

#ifndef MBEDTLS_CHACHAPOLY_KEY_LEN
#define MBEDTLS_CHACHAPOLY_KEY_LEN      32
#endif
#ifndef MBEDTLS_CHACHAPOLY_NONCE_LEN
#define MBEDTLS_CHACHAPOLY_NONCE_LEN    12
#endif
#ifndef MBEDTLS_CHACHAPOLY_TAG_LEN
#define MBEDTLS_CHACHAPOLY_TAG_LEN      16
#endif
