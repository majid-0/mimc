# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later

cmake_minimum_required(VERSION 3.20.0)

list(APPEND ZEPHYR_EXTRA_MODULES ${CMAKE_CURRENT_SOURCE_DIR}/../../..)

# zephyr-nfc-stack's emulated readers (one copy for every suite: common/boards).
set(DTC_OVERLAY_FILE ${CMAKE_CURRENT_SOURCE_DIR}/../common/boards/nfcs_emul.overlay)
list(APPEND EXTRA_CONF_FILE ${CMAKE_CURRENT_SOURCE_DIR}/../common/boards/nfcs_emul.conf)

find_package(Zephyr REQUIRED HINTS $ENV{ZEPHYR_BASE})
project(mimc_nfcs_ultralight_test)

if(CONFIG_MIMC_MF_ULTRALIGHT_MAX_PAGES LESS 48)
  # Scenario small_model: the fixtures do not fit; only the fail-closed tests.
  target_sources(app PRIVATE src/test_small_model.c)
else()
  target_sources(app PRIVATE
    src/main.c
    src/test_listen.c
    src/test_card.c
    src/test_write.c
    src/test_model.c
    src/test_file.c
    src/test_aes.c
  )
  # Fixed MIFARE Ultralight AES RndA, known MIFARE Ultralight C nonces and a failing random source, for the
  # authentication tests (a Zephyr API, never a stack symbol: TEST_RULES T10).
  zephyr_ld_options(-Wl,--wrap=z_impl_sys_csrand_get)
  include(${CMAKE_CURRENT_SOURCE_DIR}/../common/nfcs_card/CMakeLists.txt)
  include(${CMAKE_CURRENT_SOURCE_DIR}/../common/ul_fixtures/CMakeLists.txt)
endif()
