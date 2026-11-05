cmake_minimum_required(VERSION 3.20.0)

# ── canokey-core patches ──────────────────────────────────────────────────────
# canokey-core is a read-only upstream submodule; we cannot push to its remote.
# Local fixes (e.g. the KeyNex AAGUID) are stored as patch files under
# patches/ and applied here at configure time. git apply --reverse --check
# detects whether each patch is already applied so re-configuring is
# idempotent.
set(_CK_DIR "${CMAKE_CURRENT_LIST_DIR}/lib/canokey-core")
file(GLOB _CK_PATCHES "${CMAKE_CURRENT_LIST_DIR}/patches/canokey-core_*.patch")
foreach(_patch IN LISTS _CK_PATCHES)
    execute_process(
        COMMAND git apply --reverse --check "${_patch}"
        WORKING_DIRECTORY "${_CK_DIR}"
        RESULT_VARIABLE _already_applied
        OUTPUT_QUIET ERROR_QUIET
    )
    if(NOT _already_applied EQUAL 0)
        message(STATUS "[KeyNex] Applying patch: ${_patch}")
        execute_process(
            COMMAND git apply "${_patch}"
            WORKING_DIRECTORY "${_CK_DIR}"
            RESULT_VARIABLE _apply_result
        )
        if(NOT _apply_result EQUAL 0)
            message(FATAL_ERROR "[KeyNex] Failed to apply patch: ${_patch}")
        endif()
    else()
        message(STATUS "[KeyNex] Patch already applied: ${_patch}")
    endif()
endforeach()

# ── KEY_NEX_DEV: developer / debug mode ───────────────────────────────────────
# The debug Kconfig overlay must be appended to EXTRA_CONF_FILE before
# find_package(Zephyr) so Zephyr's Kconfig pass sees the merged configuration.
option(KEY_NEX_DEV "Developer mode (RTT logging, J-Link boot)" OFF)

if(NOT KEY_NEX_DEV AND DEFINED ENV{KEY_NEX_DEV})
    string(TOLOWER "$ENV{KEY_NEX_DEV}" _knd)
    if(_knd MATCHES "^(1|on|true|yes|y)$")
        set(KEY_NEX_DEV ON CACHE BOOL "" FORCE)
    endif()
endif()

if(KEY_NEX_DEV)
    message(STATUS "[KeyNex] KEY_NEX_DEV=ON — developer build (RTT, J-Link)")
    list(APPEND EXTRA_CONF_FILE
         "${CMAKE_CURRENT_LIST_DIR}/boards/nrf52840dongle_nrf52840_debug.conf")
else()
    message(STATUS "[KeyNex] KEY_NEX_DEV=OFF — production build")
endif()

find_package(Zephyr REQUIRED HINTS $ENV{ZEPHYR_BASE} ${ZEPHYR_BASE})
project(keynex VERSION 1.0.0)

add_subdirectory(lib)

target_sources(app PRIVATE
    src/main.c
    src/platform/watchdog.c
    src/platform/led.c
    # In the app target (not the canokey_core archive) so its strong
    # overrides of canokey-crypto's weak K__*/rsa_* stubs always link —
    # see the note in lib/canokey/CMakeLists.txt.
    src/port/ck_crypto.c
    # Zephyr-header-free wrapper for canokey's device_init()
    src/port/ck_core_init.c
    # Strong override of canokey-core's weak admin_vendor_version() stub —
    # must be in the app target (not the archive) so the override links.
    src/port/ck_admin_vendor.c
)
target_include_directories(app PRIVATE src/platform src/port)
target_link_libraries(app PRIVATE canokey_core)
