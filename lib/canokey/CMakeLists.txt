# canokey-core build integration (migration plan Task 4).
#
# Mirrors upstream canokey-core/CMakeLists.txt's source list and definitions,
# with two deliberate deviations:
#   1. The ST-style USB device core is NOT built (interfaces/USB/device/*.c,
#      interfaces/USB/core, usbd_ctaphid.c, usbd_ccid.c). KeyNex reimplements
#      those shims on Zephyr USBD_NEXT under src/port/ — the shim headers in
#      src/port/ shadow the upstream <usbd_def.h> family via include order.
#   2. canokey-crypto is built WITHOUT USE_MBEDCRYPTO. Its asymmetric weak
#      hooks (K__*, rsa_*) are overridden with PSA/CC310 + NCS mbedtls in
#      src/port/ck_crypto.c — see BUILD_NOTES.md.
set(CK_DIR   ${CMAKE_CURRENT_SOURCE_DIR}/../canokey-core)
set(PORT_DIR ${CMAKE_CURRENT_SOURCE_DIR}/../../src/port)
set(CK_GEN   ${CMAKE_CURRENT_BINARY_DIR}/ck_generated)

# ── Generated headers (configure time) ───────────────────────────────────────
file(MAKE_DIRECTORY ${CK_GEN}/tinycbor)

# tinycbor 7.0's cbor.h expects these two generated headers
file(WRITE ${CK_GEN}/tinycbor/tinycbor-export.h
    "#ifndef CBOR_API\n#define CBOR_API\n#endif\n")
file(WRITE ${CK_GEN}/tinycbor/tinycbor-version.h
    "#define TINYCBOR_VERSION_MAJOR 7\n#define TINYCBOR_VERSION_MINOR 0\n#define TINYCBOR_VERSION_PATCH 0\n")

# Pre-encoded CBOR for ctap GetInfo (upstream script, same arguments)
find_program(PYTHON_EXE NAMES python3 python REQUIRED)
execute_process(
    COMMAND ${PYTHON_EXE} ${CK_DIR}/scripts/gen_ctap_get_info.py
        --headers ${CK_DIR}/applets/ctap/ctap-internal.h
                  ${CK_DIR}/applets/ctap/cose-key.h
        --credential-id-size 70
        --output ${CK_GEN}/ctap_get_info_cbor.inc
    RESULT_VARIABLE _ck_geninfo_rc
)
if(NOT _ck_geninfo_rc EQUAL 0)
    message(FATAL_ERROR "[KeyNex] gen_ctap_get_info.py failed: ${_ck_geninfo_rc}")
endif()

# Firmware revision reported by the admin applet (VERSION command)
execute_process(
    COMMAND git describe --always --tags --long --abbrev=8 --dirty
    WORKING_DIRECTORY ${CK_DIR}
    OUTPUT_VARIABLE _ck_git_rev
    OUTPUT_STRIP_TRAILING_WHITESPACE
)
file(WRITE ${CK_GEN}/canokey-core-git-rev.h
    "#define CANOKEY_CORE_GIT_REV \"${_ck_git_rev}\"\n")

# ── Sources ──────────────────────────────────────────────────────────────────
file(GLOB CK_SRC        ${CK_DIR}/src/*.c)
file(GLOB CK_APPLETS    ${CK_DIR}/applets/*/*.c)
file(GLOB CK_CRYPTO     ${CK_DIR}/canokey-crypto/src/*.c)

# NDEF requires NFC (both disabled)
list(FILTER CK_APPLETS EXCLUDE REGEX "applets/ndef/")

add_library(canokey_core STATIC
    ${CK_SRC}
    ${CK_APPLETS}
    ${CK_CRYPTO}
    ${CK_DIR}/littlefs/lfs.c
    ${CK_DIR}/littlefs/lfs_util.c
    ${CK_DIR}/tinycbor/src/cborencoder.c
    ${CK_DIR}/tinycbor/src/cborparser.c
    # Portable USB protocol layers only — the usbd_* ST shims are replaced by
    # src/port/ck_ctaphid_usb.c and src/port/ck_ccid_usb.c
    ${CK_DIR}/interfaces/USB/class/ctaphid/ctaphid.c
    ${CK_DIR}/interfaces/USB/class/ccid/ccid.c
    # KeyNex port layer.
    # NOTE: ck_crypto.c deliberately lives in the app target (top-level
    # CMakeLists.txt), NOT here. Its strong overrides of canokey-crypto's
    # weak K__*/rsa_* symbols are only guaranteed to win when compiled as an
    # always-linked object: inside this archive the linker would never pull
    # ck_crypto.o (no symbol references it) and the weak no-op stubs in
    # ecc.c/rsa.c would silently win — producing all-zero keys.
    ${PORT_DIR}/ck_fs.c
    ${PORT_DIR}/ck_device.c
    ${PORT_DIR}/ck_ctaphid_usb.c
    ${PORT_DIR}/ck_ccid_usb.c
)

target_link_libraries(canokey_core PRIVATE zephyr_interface)

target_include_directories(canokey_core PUBLIC
    ${PORT_DIR}                              # shim usbd_def.h family FIRST
    ${CK_GEN}
    ${CK_GEN}/tinycbor
    ${CK_DIR}/include
    ${CK_DIR}/canokey-crypto/include
    ${CK_DIR}/littlefs
    ${CK_DIR}/tinycbor/src
    ${CK_DIR}/interfaces/USB/device          # usb_device.h
    ${CK_DIR}/interfaces/USB/class/ctaphid
    ${CK_DIR}/interfaces/USB/class/ccid
    ${CK_DIR}/interfaces/USB/class/kbdhid    # headers only (iface disabled)
    ${CK_DIR}/interfaces/USB/class/webusb    # headers only (iface disabled)
)

target_include_directories(canokey_core PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/../../src/platform
)

# Matches upstream canokey_core_public_defs/private_defs for the v2 feature
# set (verified against host compile_commands.json — see BUILD_NOTES.md)
target_compile_definitions(canokey_core PUBLIC
    ENABLE_NFC=0
    ENABLE_APPLET_NDEF=0
    ENABLE_PASS=0
    ENABLE_IFACE_CTAPHID=1
    ENABLE_IFACE_WEBUSB=0
    ENABLE_IFACE_CCID=1
    ENABLE_IFACE_KBDHID=0
)
target_compile_definitions(canokey_core PRIVATE
    CBOR_NO_FLOATING_POINT
    CBOR_STATIC_DEFINE
    USBD_PRODUCT_STRING="KeyNex Security Key"
    # ctap.c/secret.c use C11's static_assert (from <assert.h>), but Zephyr
    # builds this target at -std=c99, so __STDC_VERSION__ never reaches
    # 201112L and the macro is never defined — the identifier falls through
    # to an implicit (and here, undefined) function call at link time.
    # _Static_assert is the underlying GCC keyword Zephyr's own BUILD_ASSERT
    # relies on, and it works under any -std=.
    static_assert=_Static_assert
)

if(KEY_NEX_DEV)
    target_compile_definitions(canokey_core PRIVATE DEBUG_OUTPUT)
endif()
