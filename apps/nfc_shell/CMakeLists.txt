# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later

cmake_minimum_required(VERSION 3.20.0)

# The mimc module lives at the repo root (zephyr/module.yml).
list(APPEND ZEPHYR_EXTRA_MODULES ${CMAKE_CURRENT_SOURCE_DIR}/../..)

find_package(Zephyr REQUIRED HINTS $ENV{ZEPHYR_BASE})
project(nfc_shell)

target_sources(app PRIVATE src/main.c src/shell_nfc.c)

# The build id of `nfc version`: the first 12 hex digits of the source identity
# (scripts/hw_bench.sh passes it); twister and manual builds print "unknown".
if(NOT DEFINED MIMC_STACK_ID)
  set(MIMC_STACK_ID unknown)
endif()
target_compile_definitions(app PRIVATE MIMC_STACK_ID="${MIMC_STACK_ID}")
