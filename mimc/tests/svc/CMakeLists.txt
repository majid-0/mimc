# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later

cmake_minimum_required(VERSION 3.20.0)

list(APPEND ZEPHYR_EXTRA_MODULES ${CMAKE_CURRENT_SOURCE_DIR}/../../..)

# The emulated readers of boards/mps2_an385.overlay (nfc-radio0: ST25R3916B, nfc-radio1: PN7160)
# with the emulator and stack options of common/boards/nfcs_emul.conf.
list(APPEND EXTRA_CONF_FILE ${CMAKE_CURRENT_SOURCE_DIR}/../common/boards/nfcs_emul.conf)

find_package(Zephyr REQUIRED HINTS $ENV{ZEPHYR_BASE})
project(mimc_svc_test)

target_sources(app PRIVATE src/main.c)
# The suite's cards: a struct mimc_card as a card model on the antenna (nfcs_card_dev.h).
target_sources(app PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/../common/nfcs_card/nfcs_card_dev.c)
target_include_directories(app PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/../common/nfcs_card)
include(${ZEPHYR_MIMC_MODULE_DIR}/mimc/tests/fixtures/fixtures.cmake)
# The 15693 card (uid_len 8).
set(FIXTURE_LIST)
nfc_fixture(fx_path iso15693_3/Iso15693_sample.nfc)
list(APPEND FIXTURE_LIST v_sample:${fx_path})
# The Flipper Classic 1K card (every key FF FF FF FF FF FF): the factory-key reads.
nfc_fixture(fx_path classic/MfClassic_1K_4b.nfc)
list(APPEND FIXTURE_LIST mfc_1k_4b:${fx_path})
include(${CMAKE_CURRENT_SOURCE_DIR}/../common/proto_fixtures/CMakeLists.txt)
# The six Flipper MIFARE Ultralight fixtures, embedded as text
# (generate_inc_file_for_target in common/ul_fixtures).
include(${CMAKE_CURRENT_SOURCE_DIR}/../common/ul_fixtures/CMakeLists.txt)
