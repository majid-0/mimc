# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later

# A mimc listener as the logic of a card model of zephyr-nfc-stack's test support
# (nfcs_card_host.h), without the session of nfcs_card.c.

target_sources(app PRIVATE ${CMAKE_CURRENT_LIST_DIR}/nfcs_card_host.c
               ${CMAKE_CURRENT_LIST_DIR}/nfcs_listen_air.c)
target_include_directories(app PRIVATE ${CMAKE_CURRENT_LIST_DIR})
