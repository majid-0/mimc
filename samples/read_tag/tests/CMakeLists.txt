# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later

cmake_minimum_required(VERSION 3.20.0)

list(APPEND ZEPHYR_EXTRA_MODULES ${CMAKE_CURRENT_SOURCE_DIR}/../../..)

find_package(Zephyr REQUIRED HINTS $ENV{ZEPHYR_BASE})
project(read_tag_test)

# On a zephyr-nfc-stack radio, the tag a card model of its test support.
target_sources(app PRIVATE src/test_nfcs.c ../src/sample.c)
target_include_directories(app PRIVATE ../src)
