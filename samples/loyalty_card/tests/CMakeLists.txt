# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later

cmake_minimum_required(VERSION 3.20.0)

list(APPEND ZEPHYR_EXTRA_MODULES ${CMAKE_CURRENT_SOURCE_DIR}/../../..)

find_package(Zephyr REQUIRED HINTS $ENV{ZEPHYR_BASE})
project(loyalty_card_test)

# On a zephyr-nfc-stack radio, the tag mimc's listener hosted by a card model.
target_sources(app PRIVATE src/test_nfcs.c ${CMAKE_CURRENT_SOURCE_DIR}/../src/sample.c)
include(${ZEPHYR_MIMC_MODULE_DIR}/mimc/tests/common/nfcs_card/host.cmake)
target_include_directories(app PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/../src)

include(${ZEPHYR_MIMC_MODULE_DIR}/mimc/tests/common/ul_fixtures/CMakeLists.txt)
