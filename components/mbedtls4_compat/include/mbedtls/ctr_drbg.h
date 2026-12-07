/* mbedtls4_compat: expose the legacy `mbedtls/ctr_drbg.h` name by forwarding to the
 * private header shipped with Mbed TLS 4.x / TF-PSA-Crypto (IDF 6.x). */
#pragma once
#ifndef MBEDTLS_DECLARE_PRIVATE_IDENTIFIERS
#define MBEDTLS_DECLARE_PRIVATE_IDENTIFIERS
#endif
#include "mbedtls/private/ctr_drbg.h"
