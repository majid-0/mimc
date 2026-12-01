# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later

cmake_minimum_required(VERSION 3.20.0)

# The mimc module (repo root).
list(APPEND ZEPHYR_EXTRA_MODULES ${CMAKE_CURRENT_SOURCE_DIR}/../../..)

find_package(Zephyr REQUIRED HINTS $ENV{ZEPHYR_BASE})
project(clone_replay_test)

# The sample's steps under test (not its main.c: ztest owns main), on a zephyr-nfc-stack radio,
# the card a card model of its test support.
target_include_directories(app PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/../src)
target_sources(app PRIVATE src/test_nfcs.c ${CMAKE_CURRENT_SOURCE_DIR}/../src/sample.c)

if(CONFIG_NFC_STACK_NFCT)
  # The bench (scenario samples.clone_replay.nfcs_bench): the keyed-card case puts a Classic Mini
  # in the field of the emulated ST25R3916B (common/classic_card).
  include(${ZEPHYR_MIMC_MODULE_DIR}/mimc/tests/fixtures/fixtures.cmake)
  set(FIXTURE_LIST)
  nfc_fixture(fx_path classic/MfClassic_Mini_4b.nfc)
  list(APPEND FIXTURE_LIST mfc_mini:${fx_path})
  include(${ZEPHYR_MIMC_MODULE_DIR}/mimc/tests/common/proto_fixtures/CMakeLists.txt)
  include(${ZEPHYR_MIMC_MODULE_DIR}/mimc/tests/common/classic_card/CMakeLists.txt)
endif()
