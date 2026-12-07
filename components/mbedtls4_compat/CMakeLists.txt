# mbedtls4_compat: compatibility layer that lets the Pico Keys / FIDO sources
# keep their Mbed TLS 3.x call sites while building against the Mbed TLS 4.x
# (TF-PSA-Crypto) shipped with ESP-IDF 6.x.
#
# - include/mbedtls/*.h  : forwarding headers for legacy names that now live
#                          under mbedtls/private/* (sha256, aes, gcm, ecp, ...)
# - include/mbedtls/{hkdf,chachapoly,ecdh}.h : 3.x API surface for modules
#                          that TF-PSA-Crypto removed outright
# - src/psa_shim.c       : those removed helpers re-implemented on top of PSA
#                          Crypto / the surviving ECP primitives
# - src/x509write_compat.c : minimal cert/CSR DER writers replacing the removed
#                          x509write module (attestation + vendor CSR)
idf_component_register(
    SRCS "src/psa_shim.c"
         "src/x509write_compat.c"
         "src/hmac_compat.c"
    INCLUDE_DIRS "include"
    REQUIRES mbedtls
)
# Expose the 3.x lib.mbedtls sources/targets needed by the shim.
target_link_libraries(${COMPONENT_LIB} INTERFACE mbedtls)
