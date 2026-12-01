# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later

cmake_minimum_required(VERSION 3.20.0)

list(APPEND ZEPHYR_EXTRA_MODULES ${CMAKE_CURRENT_SOURCE_DIR}/../../..)

find_package(Zephyr REQUIRED HINTS $ENV{ZEPHYR_BASE})
project(nfc_util_kv)

# Embed a real Flipper fixture as a byte array (include path: generated/).
include(${ZEPHYR_MIMC_MODULE_DIR}/mimc/tests/fixtures/fixtures.cmake)
nfc_fixture(fx_ntag215 flipper_ours/Ntag215.nfc)
generate_inc_file_for_target(app ${fx_ntag215}
  ${ZEPHYR_BINARY_DIR}/include/generated/Ntag215_nfc.inc)

target_sources(app PRIVATE src/main.c)
