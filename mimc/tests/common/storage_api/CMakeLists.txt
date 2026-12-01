# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later

# Backend-agnostic storage suite "storage_api" (and the MIFARE Ultralight fixtures it
# uses). A storage backend's test app pulls it in with
#   include(${CMAKE_CURRENT_SOURCE_DIR}/../common/storage_api/CMakeLists.txt)
# after find_package(Zephyr), and adds its own backend suite next to it.

include(${CMAKE_CURRENT_LIST_DIR}/../ul_fixtures/CMakeLists.txt)
target_sources(app PRIVATE ${CMAKE_CURRENT_LIST_DIR}/storage_api.c)
target_include_directories(app PRIVATE ${CMAKE_CURRENT_LIST_DIR})
