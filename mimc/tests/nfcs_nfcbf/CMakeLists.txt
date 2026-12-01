# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later

cmake_minimum_required(VERSION 3.20.0)

list(APPEND ZEPHYR_EXTRA_MODULES ${CMAKE_CURRENT_SOURCE_DIR}/../../..)

# zephyr-nfc-stack's emulated readers (one copy for every suite: common/boards).
set(DTC_OVERLAY_FILE ${CMAKE_CURRENT_SOURCE_DIR}/../common/boards/nfcs_emul.overlay)
list(APPEND EXTRA_CONF_FILE ${CMAKE_CURRENT_SOURCE_DIR}/../common/boards/nfcs_emul.conf)

find_package(Zephyr REQUIRED HINTS $ENV{ZEPHYR_BASE})
project(mimc_nfcs_nfcbf_test)

if(CONFIG_MIMC_FELICA_MAX_SERVICES LESS 8)
  # Scenario small (ceilings of 1): the truncation cases of main.c only.
  target_sources(app PRIVATE src/main.c src/fcard.c src/loader.c)
else()
  target_sources(app PRIVATE
    src/main.c
    src/fcard.c
    src/loader.c
    src/test_listen.c
    src/model_3b.c
    src/model_4b.c
    src/model_felica.c
    src/file_3b.c
    src/file_felica.c
    # the wire between a reader and the APDU handler of a profile (the 4B card on a controller)
    ${CMAKE_CURRENT_SOURCE_DIR}/../common/nfcs_card/nfcs_listen_air.c
  )
endif()
target_include_directories(app PRIVATE src ${CMAKE_CURRENT_SOURCE_DIR}/../common/nfcs_card)
# The reader the cards are on: the ST25R3916B, or the PN7160 with -DTEST_READER=PN7160.
if("${TEST_READER}" STREQUAL "PN7160")
  target_compile_definitions(app PRIVATE TEST_READER_PN7160)
endif()

set(FIXTURE_LIST)
include(${ZEPHYR_MIMC_MODULE_DIR}/mimc/tests/fixtures/fixtures.cmake)
nfc_fixture(fx_path iso14443_3b/Iso14443_3b_sample.nfc)
list(APPEND FIXTURE_LIST sample3b:${fx_path})
nfc_fixture(fx_path iso14443_3b/Iso14443_3b_nodep.nfc)
list(APPEND FIXTURE_LIST nodep:${fx_path})
nfc_fixture(fx_path iso14443_4b/Iso14443_4b_sample.nfc)
list(APPEND FIXTURE_LIST sample4b:${fx_path})
nfc_fixture(fx_path flipper_ours/Felica.nfc)
list(APPEND FIXTURE_LIST felica_v1:${fx_path})
nfc_fixture(fx_path felica/Felica_lite_v4.nfc)
list(APPEND FIXTURE_LIST felica_lite_v4:${fx_path})
nfc_fixture(fx_path felica/Felica_standard.nfc)
list(APPEND FIXTURE_LIST felica_standard:${fx_path})
nfc_fixture(fx_path felica/Felica_standard_tree.nfc)
list(APPEND FIXTURE_LIST felica_standard_tree:${fx_path})
include(${CMAKE_CURRENT_SOURCE_DIR}/../common/proto_fixtures/CMakeLists.txt)
