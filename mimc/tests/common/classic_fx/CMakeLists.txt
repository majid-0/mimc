# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later

# The Classic ".nfc" loader and saver of the tests (fx.c): fx_load() looks a fixture up by name
# with proto_fixture_get(), so the suite sets FIXTURE_LIST and includes common/proto_fixtures
# too. Included after find_package(Zephyr).
target_sources(app PRIVATE ${CMAKE_CURRENT_LIST_DIR}/fx.c)
target_include_directories(app PRIVATE ${CMAKE_CURRENT_LIST_DIR})
