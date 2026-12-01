# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later

# Scripted MIFARE Plus SL3 card for the poller and pair suites.
target_sources(app PRIVATE ${CMAKE_CURRENT_LIST_DIR}/card.c)
target_include_directories(app PRIVATE ${CMAKE_CURRENT_LIST_DIR})
