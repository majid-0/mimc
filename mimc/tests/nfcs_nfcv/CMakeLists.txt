# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later

cmake_minimum_required(VERSION 3.20.0)

list(APPEND ZEPHYR_EXTRA_MODULES ${CMAKE_CURRENT_SOURCE_DIR}/../../..)

# zephyr-nfc-stack's emulated readers (one copy for every suite: common/boards).
set(DTC_OVERLAY_FILE ${CMAKE_CURRENT_SOURCE_DIR}/../common/boards/nfcs_emul.overlay)
list(APPEND EXTRA_CONF_FILE ${CMAKE_CURRENT_SOURCE_DIR}/../common/boards/nfcs_emul.conf)

find_package(Zephyr REQUIRED HINTS $ENV{ZEPHYR_BASE})
project(mimc_nfcs_nfcv_test)

target_sources(app PRIVATE src/main.c src/vcard.c src/vframe.c src/test_listen.c
  src/test_listen_slix.c src/test_model.c src/test_file_v.c src/test_file_slix.c)
target_include_directories(app PRIVATE src)
# The reader the card is on: the ST25R3916B, or the PN7160 with -DTEST_READER=PN7160.
if("${TEST_READER}" STREQUAL "PN7160")
  target_compile_definitions(app PRIVATE TEST_READER_PN7160)
endif()

# The ".nfc" fixtures the model, file and card cases load (one copy: tests/fixtures).
include(${CMAKE_CURRENT_SOURCE_DIR}/../common/file_drv/CMakeLists.txt)
set(FIXTURE_LIST)
include(${ZEPHYR_MIMC_MODULE_DIR}/mimc/tests/fixtures/fixtures.cmake)
nfc_fixture(fx_path iso15693_3/Iso15693_sample.nfc)
list(APPEND FIXTURE_LIST iso15693_sample:${fx_path})
nfc_fixture(fx_path iso15693_3/Iso15693_64x8.nfc)
list(APPEND FIXTURE_LIST iso15693_64x8:${fx_path})
nfc_fixture(fx_path flipper_ours/Slix_cap_default.nfc)
list(APPEND FIXTURE_LIST slix_cap_default:${fx_path})
nfc_fixture(fx_path flipper_ours/Slix_cap_accept_all_pass.nfc)
list(APPEND FIXTURE_LIST slix_cap_accept_all:${fx_path})
nfc_fixture(fx_path flipper_ours/Slix_cap_missed.nfc)
list(APPEND FIXTURE_LIST slix_cap_missed:${fx_path})
nfc_fixture(fx_path slix/Slix2_privacy.nfc)
list(APPEND FIXTURE_LIST slix2_privacy:${fx_path})
nfc_fixture(fx_path slix/Slix_protected.nfc)
list(APPEND FIXTURE_LIST slix_protected:${fx_path})
include(${CMAKE_CURRENT_SOURCE_DIR}/../common/proto_fixtures/CMakeLists.txt)
