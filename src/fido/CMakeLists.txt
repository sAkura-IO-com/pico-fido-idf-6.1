if(NOT DEFINED PICO_FIDO_DIR)
    # Resolve the pico-fido root from this component's location:
    #   <root>/src/fido  ->  <root>
    get_filename_component(PICO_FIDO_DIR "${CMAKE_CURRENT_LIST_DIR}/../.." ABSOLUTE)
endif()

set(SOURCES
    ${PICO_FIDO_DIR}/src/fido/fido.c
    ${PICO_FIDO_DIR}/src/fido/object_authorization.c
    ${PICO_FIDO_DIR}/src/fido/object_provider.c
    ${PICO_FIDO_DIR}/src/fido/resident_container.c
    ${PICO_FIDO_DIR}/src/fido/files.c
    ${PICO_FIDO_DIR}/src/fido/cmd_register.c
    ${PICO_FIDO_DIR}/src/fido/cmd_authenticate.c
    ${PICO_FIDO_DIR}/src/fido/cmd_version.c
    ${PICO_FIDO_DIR}/src/fido/cbor.c
    ${PICO_FIDO_DIR}/src/fido/cbor_reset.c
    ${PICO_FIDO_DIR}/src/fido/cbor_get_info.c
    ${PICO_FIDO_DIR}/src/fido/cbor_make_credential.c
    ${PICO_FIDO_DIR}/src/fido/event.c
    ${PICO_FIDO_DIR}/src/fido/known_apps.c
    ${PICO_FIDO_DIR}/src/fido/cbor_client_pin.c
    ${PICO_FIDO_DIR}/src/fido/credential.c
    ${PICO_FIDO_DIR}/src/fido/cbor_get_assertion.c
    ${PICO_FIDO_DIR}/src/fido/cbor_selection.c
    ${PICO_FIDO_DIR}/src/fido/cbor_cred_mgmt.c
    ${PICO_FIDO_DIR}/src/fido/cbor_config.c
    ${PICO_FIDO_DIR}/src/fido/cbor_vendor.c
    ${PICO_FIDO_DIR}/src/fido/fido_vault.c
    ${PICO_FIDO_DIR}/src/fido/cbor_large_blobs.c
    ${PICO_FIDO_DIR}/src/fido/management.c
    ${PICO_FIDO_DIR}/src/fido/defs.c
)
if(ENABLE_OATH_APP OR NOT DEFINED ENABLE_OATH_APP)
    list(APPEND SOURCES
        ${PICO_FIDO_DIR}/src/fido/oath_container.c
        ${PICO_FIDO_DIR}/src/fido/oath.c
    )
endif()
if(ENABLE_OTP_APP OR NOT DEFINED ENABLE_OTP_APP)
    list(APPEND SOURCES
        ${PICO_FIDO_DIR}/src/fido/otp_container.c
        ${PICO_FIDO_DIR}/src/fido/otp.c
    )
endif()

idf_component_register(
    SRCS ${SOURCES}
    INCLUDE_DIRS ${PICO_FIDO_DIR}/src/fido
    REQUIRES esp_tinyusb mbedtls mbedtls4_compat efuse pico-keys-sdk tinycbor
)
idf_component_set_property(${COMPONENT_NAME} WHOLE_ARCHIVE ON)
