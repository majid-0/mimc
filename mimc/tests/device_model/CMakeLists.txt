# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later

cmake_minimum_required(VERSION 3.20.0)

list(APPEND ZEPHYR_EXTRA_MODULES ${CMAKE_CURRENT_SOURCE_DIR}/../../..)

find_package(Zephyr REQUIRED HINTS $ENV{ZEPHYR_BASE})
project(nfc_card_model_test)

# Empty FIXTURE_LIST: keeps the isodep_fixtures skeleton compiling in CI
# until the protocol tasks list real fixtures.
include(${CMAKE_CURRENT_SOURCE_DIR}/../common/isodep_fixtures/CMakeLists.txt)
# The same for the Classic, 15693, SLIX, FeliCa and 3B/4B fixture library.
include(${CMAKE_CURRENT_SOURCE_DIR}/../common/proto_fixtures/CMakeLists.txt)

# public_only.c includes nothing but <mimc/mimc_device.h> (public-header test).
target_sources(app PRIVATE src/test_device.c src/test_protocols.c src/test_isodep.c
  src/test_more_protocols.c src/public_only.c)
target_sources(app PRIVATE src/test_protocol_table.c src/test_protocol_table_listen.c
               src/test_model_rows.c)
