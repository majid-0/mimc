# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later

cmake_minimum_required(VERSION 3.20.0)

list(APPEND ZEPHYR_EXTRA_MODULES ${CMAKE_CURRENT_SOURCE_DIR}/../../..)

# The runner scenario (mimc.nfcs_families.runner) passes -DMIMC_NFCS_RUNNER=ON and its own
# overlay and conf: there nfc-radio0 is the emulated ST25R3916B that the session runner
# drives, so the emulated chips of the card scenario (and their NFCS_STACK_DT_DEFINE in
# common/nfcs_card) must not be present.
# The listen scenario (mimc.nfcs_families.listen) passes -DMIMC_NFCS_LISTEN=ON and the NFCT
# model as nfc-radio0: no emulated chips of the card scenario either.
#
# The sessions scenario (mimc.nfcs_families.sessions) passes -DMIMC_NFCS_SESSIONS=ON and its own
# overlay (two emulated ST25R3916B and the NFCT model, boards/sessions.overlay): the public
# session API as an application calls it, on mimc's cards hosted by card models.
if(NOT MIMC_NFCS_RUNNER AND NOT MIMC_NFCS_LISTEN AND NOT MIMC_NFCS_SESSIONS)
  # zephyr-nfc-stack's emulated readers (one copy for every suite: common/boards).
  set(DTC_OVERLAY_FILE ${CMAKE_CURRENT_SOURCE_DIR}/../common/boards/nfcs_emul.overlay)
  list(APPEND EXTRA_CONF_FILE ${CMAKE_CURRENT_SOURCE_DIR}/../common/boards/nfcs_emul.conf)
endif()

find_package(Zephyr REQUIRED HINTS $ENV{ZEPHYR_BASE})
project(mimc_nfcs_families_test)

if(CONFIG_TEST_NFCS_RUNNER_CLASSIC)
  # The detect session with the Classic family built, on the RF link.
  target_sources(app PRIVATE src/test_scan_classic.c)
elseif(CONFIG_TEST_NFCS_SCAN_CLASSIC_NCI)
  # The same on a radio with no RF link (the emulated PN7160, no chip-run Classic interface).
  target_sources(app PRIVATE src/test_scan_classic_nci.c)
elseif(CONFIG_TEST_NFCS_RUNNER)
  # The session runner's private header (l3/mimc_run.h).
  target_include_directories(app PRIVATE ${ZEPHYR_MIMC_MODULE_DIR}/mimc/src)
  target_sources(app PRIVATE src/test_runner.c src/test_supported.c src/test_budget.c
                 src/test_write_refusals.c src/test_poll_cards.c
                 ${CMAKE_CURRENT_SOURCE_DIR}/../nfcs_nfcv/src/vcard.c
                 ${CMAKE_CURRENT_SOURCE_DIR}/../nfcs_nfcbf/src/fcard.c)
  # The small NFC-V card of suite nfcs_nfcv (vcard.h), as the runner's NFC-V card model, and the
  # FeliCa cards of suite nfcs_nfcbf (fcard.h), as its NFC-F card models.
  target_include_directories(app PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/../nfcs_nfcv/src
                             ${CMAKE_CURRENT_SOURCE_DIR}/../nfcs_nfcbf/src)
elseif(CONFIG_TEST_NFCS_SESSIONS)
  # The session runner's private header (l3/mimc_run.h), the family headers of the cards the
  # cases host (protocols/...), the card host and the fixtures.
  target_include_directories(app PRIVATE ${ZEPHYR_MIMC_MODULE_DIR}/mimc/src)
  # The reader model of the emulated ST25R3916B's listen side (src/sess_listen_kinds.c): the chip
  # layer's test interface, which is not a public nfc-stack header (as the NFCT model's below).
  target_include_directories(app PRIVATE ${ZEPHYR_NFC_STACK_MODULE_DIR}/drivers/nfc/st25r3916)
  file(GLOB sess_sources ${CMAKE_CURRENT_SOURCE_DIR}/src/sess_*.c)
  list(REMOVE_ITEM sess_sources ${CMAKE_CURRENT_SOURCE_DIR}/src/sess_noul.c)
  if(CONFIG_MIMC_MF_ULTRALIGHT)
    target_sources(app PRIVATE ${sess_sources})
    include(${CMAKE_CURRENT_SOURCE_DIR}/../common/ul_fixtures/CMakeLists.txt)
  else()
    # The build without MIFARE Ultralight (mimc.nfcs_families.sessions.noul): the cases that do not
    # name the family, on a bare type A card.
    target_sources(app PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src/sess_common.c
                   ${CMAKE_CURRENT_SOURCE_DIR}/src/sess_noul.c)
  endif()
  include(${CMAKE_CURRENT_SOURCE_DIR}/../common/nfcs_card/host.cmake)
  # The Type 4 and MIFARE DESFire cards the ISO-DEP session cases host (isodep_fixture_get()).
  include(${ZEPHYR_MIMC_MODULE_DIR}/mimc/tests/fixtures/fixtures.cmake)
  nfc_fixture(fx_path type4/Type4_uri.nfc)
  list(APPEND FIXTURE_LIST type4_uri:${fx_path})
  nfc_fixture(fx_path desfire/MfDesfire_2app.nfc)
  list(APPEND FIXTURE_LIST desfire_2app:${fx_path})
  include(${CMAKE_CURRENT_SOURCE_DIR}/../common/isodep_fixtures/CMakeLists.txt)
  include(${CMAKE_CURRENT_SOURCE_DIR}/../common/card_io/CMakeLists.txt)
elseif(CONFIG_TEST_NFCS_FAMILIES_LISTEN)
  # The NFCT model's test interface (nfct_model.h), which is not a public nfc-stack header.
  target_include_directories(app PRIVATE ${ZEPHYR_NFC_STACK_MODULE_DIR}/drivers/nfc/nfct)
  # The session's test hook of the Plus rows (l3/mimc_nfcs.h), built with CONFIG_MIMC_MF_PLUS_EMULATION.
  target_include_directories(app PRIVATE ${ZEPHYR_MIMC_MODULE_DIR}/mimc/src)
  target_sources(app PRIVATE src/test_listen_session.c src/test_poll_refused.c)
elseif(CONFIG_TEST_NFCS_NCI)
  # The emulated PN7160 is nfc-radio0: only what the public API says of it, and the cards of NFC-B,
  # NFC-F and NFC-V it presents, read in a session (src/test_poll_cards.c: the proof of its poll caps).
  target_sources(app PRIVATE src/test_supported.c src/test_budget.c src/test_poll_cards.c
                 ${CMAKE_CURRENT_SOURCE_DIR}/../nfcs_nfcv/src/vcard.c
                 ${CMAKE_CURRENT_SOURCE_DIR}/../nfcs_nfcbf/src/fcard.c)
  target_include_directories(app PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/../nfcs_nfcv/src
                             ${CMAKE_CURRENT_SOURCE_DIR}/../nfcs_nfcbf/src)
elseif(CONFIG_TEST_NFCS_LARGE)
  # The large configuration (32 KB Type 4 message, 8 KB MIFARE DESFire file, 128 KB RAM slots): the
  # cases that need no radio, only the card text and the storage (mps2/an385's 4 MB).
  target_sources(app PRIVATE src/test_large.c src/test_type4_file.c)
  # The save's storage writes are measured (test_desfire_8k_*: parts <= 255 B on the write side).
  zephyr_ld_options(-Wl,--wrap=mimc_storage_write)
  # The Type 4 file cases hold the 1200-byte message here (NDEF_MAX over 1200); the private
  # headers of the file parser (util/mimc_kv.h, protocols/type4/type4_file.h) and the fixtures.
  target_include_directories(app PRIVATE ${ZEPHYR_MIMC_MODULE_DIR}/mimc/src)
  include(${ZEPHYR_MIMC_MODULE_DIR}/mimc/tests/fixtures/fixtures.cmake)
  nfc_fixture(fx_path type4/Type4_uri.nfc)
  list(APPEND FIXTURE_LIST type4_uri:${fx_path})
  nfc_fixture(fx_path type4/Type4_empty.nfc)
  list(APPEND FIXTURE_LIST type4_empty:${fx_path})
  nfc_fixture(fx_path type4/Type4_1200.nfc)
  list(APPEND FIXTURE_LIST type4_1200:${fx_path})
  include(${CMAKE_CURRENT_SOURCE_DIR}/../common/isodep_fixtures/CMakeLists.txt)
else()
  FILE(GLOB app_sources src/*.c)
  list(FILTER app_sources EXCLUDE REGEX "/sess_[a-z0-9_]*\\.c$")
  list(REMOVE_ITEM app_sources ${CMAKE_CURRENT_SOURCE_DIR}/src/test_runner.c
       ${CMAKE_CURRENT_SOURCE_DIR}/src/test_scan_classic.c
       ${CMAKE_CURRENT_SOURCE_DIR}/src/test_scan_classic_nci.c
       ${CMAKE_CURRENT_SOURCE_DIR}/src/test_supported.c
       ${CMAKE_CURRENT_SOURCE_DIR}/src/test_budget.c
       ${CMAKE_CURRENT_SOURCE_DIR}/src/test_poll_cards.c
       ${CMAKE_CURRENT_SOURCE_DIR}/src/test_write_refusals.c
       ${CMAKE_CURRENT_SOURCE_DIR}/src/test_listen_session.c
       ${CMAKE_CURRENT_SOURCE_DIR}/src/test_poll_refused.c
       ${CMAKE_CURRENT_SOURCE_DIR}/src/test_large.c)
  target_sources(app PRIVATE ${app_sources})
  # A failing random source for the NTAG 424 authentication cases (test_ntag424.c).
  zephyr_ld_options(-Wl,--wrap=z_impl_sys_csrand_get)
  # The 3A model's private headers (protocols/iso14443_3a/iso14443_3a_file.h, util/mimc_kv.h).
  target_include_directories(app PRIVATE ${ZEPHYR_MIMC_MODULE_DIR}/mimc/src)
  include(${CMAKE_CURRENT_SOURCE_DIR}/../common/nfcs_card/CMakeLists.txt)
  # The ".nfc" fixtures of test_isodep_file.c, looked up by name (isodep_fixture_get()).
  include(${ZEPHYR_MIMC_MODULE_DIR}/mimc/tests/fixtures/fixtures.cmake)
  nfc_fixture(fx_path isodep/Iso14443_4a_sample.nfc)
  list(APPEND FIXTURE_LIST iso14443_4a_sample:${fx_path})
  nfc_fixture(fx_path isodep/Iso14443_4a_legacy_ats.nfc)
  list(APPEND FIXTURE_LIST iso14443_4a_legacy_ats:${fx_path})
  nfc_fixture(fx_path type4/Type4_uri.nfc)
  list(APPEND FIXTURE_LIST type4_uri:${fx_path})
  nfc_fixture(fx_path type4/Type4_empty.nfc)
  list(APPEND FIXTURE_LIST type4_empty:${fx_path})
  nfc_fixture(fx_path type4/Type4_1200.nfc)
  list(APPEND FIXTURE_LIST type4_1200:${fx_path})
  include(${CMAKE_CURRENT_SOURCE_DIR}/../common/isodep_fixtures/CMakeLists.txt)
endif()
