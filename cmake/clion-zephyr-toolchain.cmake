# Cross-compilation toolchain for Zephyr / nRF52840
#
# CMAKE_SYSTEM_NAME=Generic prevents CMake from injecting host-OS flags
# (-arch arm64, -isysroot) into the ARM compiler.
# CMAKE_TRY_COMPILE_TARGET_TYPE=STATIC_LIBRARY skips the link step in the
# compiler sanity check — Zephyr startup files are not present at configure time.

set(CMAKE_SYSTEM_NAME      Generic)
set(CMAKE_SYSTEM_PROCESSOR arm)

if(DEFINED ENV{ZEPHYR_SDK_INSTALL_DIR})
  set(_SDK "$ENV{ZEPHYR_SDK_INSTALL_DIR}")
elseif(DEFINED ZEPHYR_SDK_INSTALL_DIR)
  set(_SDK "${ZEPHYR_SDK_INSTALL_DIR}")
else()
  set(_SDK /opt/zephyr-sdk-0.17.0)
endif()

set(CMAKE_C_COMPILER   ${_SDK}/arm-zephyr-eabi/bin/arm-zephyr-eabi-gcc CACHE STRING "" FORCE)
set(CMAKE_CXX_COMPILER ${_SDK}/arm-zephyr-eabi/bin/arm-zephyr-eabi-g++ CACHE STRING "" FORCE)
set(CMAKE_ASM_COMPILER ${_SDK}/arm-zephyr-eabi/bin/arm-zephyr-eabi-gcc CACHE STRING "" FORCE)

set(CMAKE_TRY_COMPILE_TARGET_TYPE STATIC_LIBRARY)
