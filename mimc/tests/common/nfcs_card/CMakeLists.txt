# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later

# Card families against modelled cards on zephyr-nfc-stack's emulated chips (nfcs_card.h):
# nfc-stack's public card model (<nfc_stack/test/card_model.h>, its test support) with mimc's
# own listeners as the card logic (nfcs_card_host.h). A test app pulls it in with
#   include(${CMAKE_CURRENT_SOURCE_DIR}/../common/nfcs_card/CMakeLists.txt)
# after find_package(Zephyr), on mps2/an385 with common/boards/nfcs_emul.overlay and
# nfcs_emul.conf. A test whose reader is mimc's own session runner (an nfc-stack radio as
# nfc-radio0) takes the host alone: host.cmake.

include(${CMAKE_CURRENT_LIST_DIR}/host.cmake)
target_sources(app PRIVATE ${CMAKE_CURRENT_LIST_DIR}/nfcs_card.c)
