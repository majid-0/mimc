# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later

# Session-callback recorders (probe.h). A test app pulls it in with
#   include(${CMAKE_CURRENT_SOURCE_DIR}/../common/probe/CMakeLists.txt)
# after find_package(Zephyr).

target_sources(app PRIVATE ${CMAKE_CURRENT_LIST_DIR}/probe.c)
target_include_directories(app PRIVATE ${CMAKE_CURRENT_LIST_DIR})
