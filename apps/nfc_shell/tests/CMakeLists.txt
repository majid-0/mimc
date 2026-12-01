# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later

cmake_minimum_required(VERSION 3.20.0)

# The mimc module (repo root).
list(APPEND ZEPHYR_EXTRA_MODULES ${CMAKE_CURRENT_SOURCE_DIR}/../../..)

find_package(Zephyr REQUIRED HINTS $ENV{ZEPHYR_BASE})
project(nfc_shell_test)

# Scenario apps.nfc_shell.nfcs (testcase.yaml): the bench's emulated chips. A mimc card goes on
# the antenna of a reader (common/bench_card), a Classic card on the emulated ST25R3916B
# (common/classic_card).
include(${ZEPHYR_MIMC_MODULE_DIR}/mimc/tests/common/bench_card/CMakeLists.txt)
include(${ZEPHYR_MIMC_MODULE_DIR}/mimc/tests/common/classic_card/CMakeLists.txt)

# The app's shell commands under test (not its main.c: ztest owns main).
target_sources(app PRIVATE src/main.c ${CMAKE_CURRENT_SOURCE_DIR}/../src/shell_nfc.c)

target_include_directories(app PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/../src)

# The build id of `nfc version`: the first 12 hex digits of the source identity
# (scripts/hw_bench.sh passes it); twister and manual builds print "unknown".
if(NOT DEFINED MIMC_STACK_ID)
  set(MIMC_STACK_ID unknown)
endif()
target_compile_definitions(app PRIVATE MIMC_STACK_ID="${MIMC_STACK_ID}")
include(${ZEPHYR_MIMC_MODULE_DIR}/mimc/tests/fixtures/fixtures.cmake)

nfc_fixture(fx_path flipper_ours/Ntag215.nfc)
generate_inc_file_for_target(app ${fx_path}
  ${ZEPHYR_BINARY_DIR}/include/generated/Ntag215_nfc.inc)
# A Type 4 and a MIFARE DESFire card for the protocol names.
nfc_fixture(fx_path type4/Type4_uri.nfc)
generate_inc_file_for_target(app ${fx_path}
  ${ZEPHYR_BINARY_DIR}/include/generated/Type4_uri_nfc.inc)
nfc_fixture(fx_path desfire/MfDesfire_2app.nfc)
generate_inc_file_for_target(app ${fx_path}
  ${ZEPHYR_BINARY_DIR}/include/generated/MfDesfire_2app_nfc.inc)
# A 15693 card for the block counts of `nfc read`.
nfc_fixture(fx_path iso15693_3/Iso15693_sample.nfc)
generate_inc_file_for_target(app ${fx_path}
  ${ZEPHYR_BINARY_DIR}/include/generated/Iso15693_sample_nfc.inc)
# 64 blocks of 8 B = 512 B: over the test build's data ceiling (320 B), so its read is partial.
nfc_fixture(fx_path iso15693_3/Iso15693_64x8.nfc)
generate_inc_file_for_target(app ${fx_path}
  ${ZEPHYR_BINARY_DIR}/include/generated/Iso15693_64x8_nfc.inc)
# An EMV and an Aliro card for the `nfc emulate` text.
nfc_fixture(fx_path emv/Emv_visa.nfc)
generate_inc_file_for_target(app ${fx_path}
  ${ZEPHYR_BINARY_DIR}/include/generated/Emv_visa_nfc.inc)
nfc_fixture(fx_path aliro/Aliro_sample.nfc)
generate_inc_file_for_target(app ${fx_path}
  ${ZEPHYR_BINARY_DIR}/include/generated/Aliro_sample_nfc.inc)
# One card per protocol for the scan labels, the Classic read and the keys
# listing.
foreach(fx
    "classic/MfClassic_1K_4b:MfClassic_1K_4b"
    "classic/MfClassic_1K_partial:MfClassic_1K_partial"
    "iso14443_4b/Iso14443_4b_sample:Iso14443_4b_sample"
    "slix/Slix_protected:Slix_protected")
  string(REPLACE ":" ";" fx_parts "${fx}")
  list(GET fx_parts 0 fx_path)
  list(GET fx_parts 1 fx_name)
  nfc_fixture(fx_abs ${fx_path}.nfc)
  generate_inc_file_for_target(app
    ${fx_abs}
    ${ZEPHYR_BINARY_DIR}/include/generated/${fx_name}_nfc.inc)
endforeach()

# The README card table: for each radio the fenced block after its
# `<!-- nfc-info:<radio> -->` marker holds the exact protocol rows of `nfc info`.
# test_info_matches_readme_card_table compares them with the shell's output, so a
# missing marker is a configure error.
set(README_FILE ${CMAKE_CURRENT_SOURCE_DIR}/../../../README.md)
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS ${README_FILE})
file(READ ${README_FILE} readme_text)
set(readme_header "/* Generated from README.md by apps/nfc_shell/tests/CMakeLists.txt. */\n")
foreach(radio st25r nfct pn7160)
  string(REGEX MATCH "<!-- nfc-info:${radio} -->\n```\n([^`]*)```" readme_block "${readme_text}")
  if(NOT readme_block)
    message(FATAL_ERROR "README.md has no fenced block after <!-- nfc-info:${radio} -->")
  endif()
  set(rows "${CMAKE_MATCH_1}")
  string(REPLACE "\\" "\\\\" rows "${rows}")
  string(REPLACE "\"" "\\\"" rows "${rows}")
  string(REPLACE "\n" "\\n" rows "${rows}")
  string(TOUPPER ${radio} radio_up)
  string(APPEND readme_header "#define README_CARDS_${radio_up} \"${rows}\"\n")
endforeach()
file(WRITE ${ZEPHYR_BINARY_DIR}/include/generated/readme_cards.h "${readme_header}")
