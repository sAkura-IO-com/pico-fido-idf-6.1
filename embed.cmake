# ---------------------------------------------------------------------------
# Embed the Pico Keys / FIDO stack into an existing ESP-IDF project (SakuraPod).
#
# Include this from the host project's top-level CMakeLists BEFORE
# `project(...)` runs, i.e. right after setting EXTRA_COMPONENT_DIRS.
#
#   include(${PICO_FIDO_DIR}/embed.cmake)
#
# It appends the pico-keys-sdk / fido / mbedtls4_compat / tinycbor component
# directories and makes the pico sources available to the component build.
# The standalone pico-fido build keeps using its own CMakeLists; only the
# embedded path goes through here.
#
# The host firmware is responsible for calling picokeys_start() and provides
# the UI glue (this file does not define app_main).
# ---------------------------------------------------------------------------

if(NOT DEFINED PICO_FIDO_DIR)
    set(PICO_FIDO_DIR "${CMAKE_CURRENT_LIST_DIR}")
endif()

set(PICOKEYS_COMPONENTS fido)
set(PICOKEYS_EMBEDDED 1)

# Safety: the embedded build must not pull in the standalone mbedtls 3.6
# overlay nor the emulator. The platform mbedtls (Mbed TLS 4.x) is used.
set(ENABLE_EMULATION 0)
set(USB_ITF_HID 1)
set(ENABLE_OATH_APP 1)
set(ENABLE_OTP_APP 1)
set(ENABLE_POWER_ON_RESET 0)
set(USB_ITF_CCID 1)
set(USB_ITF_WCID 1)

# USB identity. Overridable by the host project.
if(NOT DEFINED USB_VID)
    set(USB_VID 0x2E8A)
endif()
if(NOT DEFINED USB_PID)
    set(USB_PID 0x10FE)
endif()

# The pico component sources are computed by picokeys_sdk_import.cmake; include
# it so PICOKEYS_SOURCES / INCLUDES / ENABLE_* are populated exactly as in the
# standalone ESP build. It only sets variables when ESP_PLATFORM is defined and
# does not call project() in that case.
include(${PICO_FIDO_DIR}/pico-keys-sdk/picokeys_sdk_import.cmake)

# Build number defines are normally set by pico-fido's own CMakeLists; do it
# here too so the embedded component build has PICO_BUILD_NUMBER.
if(COMMAND SET_BUILD_NUMBER)
    SET_BUILD_NUMBER("${PICO_FIDO_DIR}")
endif()

# fido component sources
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
if(ENABLE_OATH_APP)
    list(APPEND SOURCES
        ${PICO_FIDO_DIR}/src/fido/oath_container.c
        ${PICO_FIDO_DIR}/src/fido/oath.c
    )
endif()
if(ENABLE_OTP_APP)
    list(APPEND SOURCES
        ${PICO_FIDO_DIR}/src/fido/otp_container.c
        ${PICO_FIDO_DIR}/src/fido/otp.c
    )
endif()

# Expose everything to the host project's component search path.
list(APPEND EXTRA_COMPONENT_DIRS
    ${PICO_FIDO_DIR}/src/fido
    ${PICO_FIDO_DIR}/pico-keys-sdk/config/esp32/components/pico-keys-sdk
    ${PICO_FIDO_DIR}/pico-keys-sdk/config/esp32/components/tinycbor
    ${PICO_FIDO_DIR}/components/mbedtls4_compat
)

message(STATUS "[pico-fido] embedding as components under ${PICO_FIDO_DIR}")
