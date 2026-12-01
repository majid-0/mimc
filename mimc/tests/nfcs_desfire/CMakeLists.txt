# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later

cmake_minimum_required(VERSION 3.20.0)

list(APPEND ZEPHYR_EXTRA_MODULES ${CMAKE_CURRENT_SOURCE_DIR}/../../..)

# zephyr-nfc-stack's emulated readers (one copy for every suite: common/boards).
set(DTC_OVERLAY_FILE ${CMAKE_CURRENT_SOURCE_DIR}/../common/boards/nfcs_emul.overlay)
list(APPEND EXTRA_CONF_FILE ${CMAKE_CURRENT_SOURCE_DIR}/../common/boards/nfcs_emul.conf)

find_package(Zephyr REQUIRED HINTS $ENV{ZEPHYR_BASE})
project(mimc_nfcs_desfire_test)

target_sources(app PRIVATE
  src/main.c
  src/session.c
  src/text.c
  src/test_model.c
  src/test_file.c
)
# The session scenario (mimc.nfcs_desfire.session) makes the emulated ST25R3916B nfc-radio0,
# which the session runner drives: the card host alone, not a second stack on that chip.
if(MIMC_NFCS_DESFIRE_SESSION)
  include(${CMAKE_CURRENT_SOURCE_DIR}/../common/nfcs_card/host.cmake)
else()
  include(${CMAKE_CURRENT_SOURCE_DIR}/../common/nfcs_card/CMakeLists.txt)
endif()
# A failing random source for the authentication cases (main.c: csrand_fails).
zephyr_ld_options(-Wl,--wrap=z_impl_sys_csrand_get)
include(${ZEPHYR_MIMC_MODULE_DIR}/mimc/tests/fixtures/fixtures.cmake)
nfc_fixture(fx_path flipper_ours/MfDesfire_EV1_sample.nfc)
list(APPEND FIXTURE_LIST desfire_ev1_sample:${fx_path})
nfc_fixture(fx_path desfire/MfDesfire_EV1_legacy_ats.nfc)
list(APPEND FIXTURE_LIST desfire_ev1_legacy_ats:${fx_path})
nfc_fixture(fx_path desfire/MfDesfire_2app.nfc)
list(APPEND FIXTURE_LIST desfire_2app:${fx_path})
include(${CMAKE_CURRENT_SOURCE_DIR}/../common/isodep_fixtures/CMakeLists.txt)
