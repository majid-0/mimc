# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later

# A struct mimc_card as a card on the antenna of an emulated reader of the bench (bench_card.h):
# nfc-stack's public card model (<nfc_stack/test/card_model.h>) with the card's own mimc listener
# as the logic. A test app pulls it in with
#   include(${ZEPHYR_MIMC_MODULE_DIR}/mimc/tests/common/bench_card/CMakeLists.txt)
# after find_package(Zephyr), on an image with boards/overlays/nfcs_bench.overlay.

target_include_directories(app PRIVATE
  ${CMAKE_CURRENT_LIST_DIR}
  ${CMAKE_CURRENT_LIST_DIR}/../nfcs_card
  ${ZEPHYR_MIMC_MODULE_DIR}/mimc/src)
target_sources(app PRIVATE
  ${CMAKE_CURRENT_LIST_DIR}/bench_card.c
  ${CMAKE_CURRENT_LIST_DIR}/../nfcs_card/nfcs_card_dev.c)
