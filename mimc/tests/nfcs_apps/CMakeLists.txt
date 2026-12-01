# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later

cmake_minimum_required(VERSION 3.20.0)

list(APPEND ZEPHYR_EXTRA_MODULES ${CMAKE_CURRENT_SOURCE_DIR}/../../..)

# zephyr-nfc-stack's emulated readers (one copy for every suite: common/boards).
set(DTC_OVERLAY_FILE ${CMAKE_CURRENT_SOURCE_DIR}/../common/boards/nfcs_emul.overlay)
list(APPEND EXTRA_CONF_FILE ${CMAKE_CURRENT_SOURCE_DIR}/../common/boards/nfcs_emul.conf)

find_package(Zephyr REQUIRED HINTS $ENV{ZEPHYR_BASE})
project(mimc_nfcs_apps_test)

# No cryptographic code in the Aliro module. The check is a grep: a crypto library name anywhere, or a
# primitive name at the start of a word ("_" does not end the match, so
# ecdh_compute( and aes_gcm_encrypt hit). Runs at configure time and re-runs
# whenever a module source changes (CMAKE_CONFIGURE_DEPENDS); a hit fails the
# build of this suite. Mirrored in mimc/src/protocols/aliro/API.md.
set(ALIRO_SRC_DIR ${CMAKE_CURRENT_SOURCE_DIR}/../../src/protocols/aliro)
file(GLOB ALIRO_MODULE_SOURCES ${ALIRO_SRC_DIR}/*.c ${ALIRO_SRC_DIR}/*.h
     ${CMAKE_CURRENT_SOURCE_DIR}/../../include/nfc/protocols/aliro.h)
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS ${ALIRO_MODULE_SOURCES})
set(ALIRO_CRYPTO_REGEX
  "crypto|ocrypto|cc3xx|cc31[0-9]|cipher_|psa_[a-z]|mbedtls|tinycrypt|mimc_des|sha[0-9]|25519|secp|(^|[^a-z0-9])(ecdsa|ecdh|hkdf|aes|hmac|cmac|gcm|ccm|uecc|p256|ecc|kdf|chacha|poly1305)")
foreach(f IN LISTS ALIRO_MODULE_SOURCES)
  file(READ ${f} _txt)
  string(TOLOWER "${_txt}" _txt)
  string(REGEX MATCH "${ALIRO_CRYPTO_REGEX}" _hit "${_txt}")
  if(_hit)
    message(FATAL_ERROR "P4-19: crypto reference '${_hit}' in ${f}")
  endif()
endforeach()

target_sources(app PRIVATE
  src/main.c
  src/emv_text.c
  src/aliro_text.c
  src/test_emv_model.c
  src/test_emv_file.c
  src/test_emv_store.c
  src/test_emv_listener.c
  src/test_aliro_model.c
  src/test_aliro_file.c
  src/test_aliro_listener.c
)
include(${CMAKE_CURRENT_SOURCE_DIR}/../common/nfcs_card/CMakeLists.txt)
include(${ZEPHYR_MIMC_MODULE_DIR}/mimc/tests/fixtures/fixtures.cmake)
nfc_fixture(fx_path emv/Emv_visa.nfc)
list(APPEND FIXTURE_LIST emv_visa:${fx_path})
nfc_fixture(fx_path aliro/Aliro_sample.nfc)
list(APPEND FIXTURE_LIST aliro_sample:${fx_path})
include(${CMAKE_CURRENT_SOURCE_DIR}/../common/isodep_fixtures/CMakeLists.txt)

# Link check: the EMV library neither defines nor references any
# cryptographic code (PSA, mbedTLS, TinyCrypt, mimc_des, AES/SHA/ECDSA/ECDH/
# HKDF). The build fails if its symbol table names one.
if(TARGET mimc_emv)
  add_custom_target(emv_no_crypto_check ALL
    COMMAND ${CMAKE_COMMAND} -DNM=${CMAKE_NM} -DLIB=$<TARGET_FILE:mimc_emv>
            -P ${CMAKE_CURRENT_SOURCE_DIR}/no_crypto_check.cmake
    DEPENDS mimc_emv
    VERBATIM)
  add_dependencies(emv_no_crypto_check mimc_emv)
  add_dependencies(app emv_no_crypto_check)
else()
  message(FATAL_ERROR "nfcs_apps test: the mimc_emv library is not built")
endif()
