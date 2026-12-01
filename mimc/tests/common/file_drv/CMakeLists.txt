# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later

# The ".nfc" line driver of the ISO15693-3 and SLIX suites (file_drv.h). A test
# app pulls it in with
#   include(${CMAKE_CURRENT_SOURCE_DIR}/../common/file_drv/CMakeLists.txt)
# after find_package(Zephyr).

target_sources(app PRIVATE ${CMAKE_CURRENT_LIST_DIR}/file_drv.c
               ${CMAKE_CURRENT_LIST_DIR}/file_drv_models.c)
target_include_directories(app PRIVATE ${CMAKE_CURRENT_LIST_DIR})
