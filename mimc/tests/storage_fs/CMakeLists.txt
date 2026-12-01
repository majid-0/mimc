# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later

cmake_minimum_required(VERSION 3.20.0)

list(APPEND ZEPHYR_EXTRA_MODULES ${CMAKE_CURRENT_SOURCE_DIR}/../../..)

# nfc-radio0 as zephyr-nfc-stack's emulated ST25R3916B (boards/overlays), beside this suite's own
# board overlay, with the emulator and stack options of the service suites (common/boards).
list(APPEND EXTRA_DTC_OVERLAY_FILE
     ${CMAKE_CURRENT_SOURCE_DIR}/../../../boards/overlays/nfcs_emul_st25r.overlay)
list(APPEND EXTRA_CONF_FILE ${CMAKE_CURRENT_SOURCE_DIR}/../common/boards/nfcs_services.conf)

find_package(Zephyr REQUIRED HINTS $ENV{ZEPHYR_BASE})
project(nfc_storage_fs_test)

target_sources(app PRIVATE src/main.c)
# LittleFS calls are deeper than the RAM backend's memcpy: the shared
# suite's concurrency and stack threads get 3 KB (half of it must stay free).
target_compile_definitions(app PRIVATE STORAGE_API_THREAD_STACK=3072U)
include(${CMAKE_CURRENT_SOURCE_DIR}/../common/storage_api/CMakeLists.txt)
