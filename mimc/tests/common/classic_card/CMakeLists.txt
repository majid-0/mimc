# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later

# A MIFARE Classic card in the field of zephyr-nfc-stack's emulated ST25R3916B (classic_card.h):
# mimc's own Classic card engine behind a front end at frame level, put on the antenna with the
# emulator's own listener interface. Test equipment, as rule T5 of docs/contracts/TEST_RULES.md
# names it (mimc/tests/nfcs_classic, the bench's apps and samples). A test app pulls it in with
#   include(${ZEPHYR_MIMC_MODULE_DIR}/mimc/tests/common/classic_card/CMakeLists.txt)
# after find_package(Zephyr), on an image whose chip is the emulated ST25R3916B.

target_include_directories(app PRIVATE
  ${CMAKE_CURRENT_LIST_DIR}
  ${ZEPHYR_MIMC_MODULE_DIR}/mimc/src
  ${ZEPHYR_NFC_STACK_MODULE_DIR}/drivers/nfc/st25r3916)
target_sources(app PRIVATE
  ${CMAKE_CURRENT_LIST_DIR}/front.c
  ${CMAKE_CURRENT_LIST_DIR}/st_card.c
  ${CMAKE_CURRENT_LIST_DIR}/classic_card.c)
