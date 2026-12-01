# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later

# The six files below load from mimc/tests/fixtures/flipper_ours/ (one copy of each).
# The six Flipper MIFARE Ultralight fixtures (mimc/tests/fixtures/ultralight/*.nfc),
# embedded as byte arrays (include path: generated/), and the test-only
# loader fixtures.c. A test app pulls it in with
#   include(${CMAKE_CURRENT_SOURCE_DIR}/../common/ul_fixtures/CMakeLists.txt)
# after find_package(Zephyr).

include(${ZEPHYR_MIMC_MODULE_DIR}/mimc/tests/fixtures/fixtures.cmake)
foreach(fx Ntag213_locked Ntag215 Ntag216 Ultralight_11 Ultralight_21 Ultralight_C)
  nfc_fixture(ul_fx_path flipper_ours/${fx}.nfc)
  generate_inc_file_for_target(app ${ul_fx_path}
    ${ZEPHYR_BINARY_DIR}/include/generated/${fx}_nfc.inc)
endforeach()
# Generated type-table fixtures (these types have no upstream Flipper file).
foreach(fx MfUltralight_AES MfUltralight_NTAG_I2C_1K MfUltralight_NTAG210
           MfUltralight_NTAG212 MfUltralight_Nano)
  nfc_fixture(ul_fx_path flipper_ours/${fx}.nfc)
  generate_inc_file_for_target(app ${ul_fx_path}
    ${ZEPHYR_BINARY_DIR}/include/generated/${fx}_nfc.inc)
endforeach()
# The 492-page Plus 2K card only exists in a 2K-enabled build.
if(CONFIG_MIMC_MF_ULTRALIGHT_I2C_2K)
  nfc_fixture(ul_fx_path flipper_ours/MfUltralight_NTAG_I2C_Plus_2K.nfc)
  generate_inc_file_for_target(app ${ul_fx_path}
    ${ZEPHYR_BINARY_DIR}/include/generated/MfUltralight_NTAG_I2C_Plus_2K_nfc.inc)
endif()

target_sources(app PRIVATE ${CMAKE_CURRENT_LIST_DIR}/fixtures.c)
target_include_directories(app PRIVATE ${CMAKE_CURRENT_LIST_DIR})
