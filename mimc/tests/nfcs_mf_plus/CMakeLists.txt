# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later

cmake_minimum_required(VERSION 3.20.0)

list(APPEND ZEPHYR_EXTRA_MODULES ${CMAKE_CURRENT_SOURCE_DIR}/../../..)

# zephyr-nfc-stack's emulated readers (one copy for every suite: common/boards).
set(DTC_OVERLAY_FILE ${CMAKE_CURRENT_SOURCE_DIR}/../common/boards/nfcs_emul.overlay)
list(APPEND EXTRA_CONF_FILE ${CMAKE_CURRENT_SOURCE_DIR}/../common/boards/nfcs_emul.conf)

find_package(Zephyr REQUIRED HINTS $ENV{ZEPHYR_BASE})
project(mimc_nfcs_mf_plus_test)

target_sources(app PRIVATE src/main.c src/test_model.c src/test_file.c src/test_cmd.c src/test_listen.c)
include(${CMAKE_CURRENT_SOURCE_DIR}/../common/nfcs_card/CMakeLists.txt)
# The reader the card is on: the ST25R3916B, or the PN7160 with -DTEST_READER=PN7160.
if("${TEST_READER}" STREQUAL "PN7160")
  target_compile_definitions(app PRIVATE TEST_READER_PN7160)
endif()
include(${CMAKE_CURRENT_SOURCE_DIR}/../common/mf_plus_card/CMakeLists.txt)
