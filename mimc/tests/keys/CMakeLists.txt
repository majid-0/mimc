# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later

cmake_minimum_required(VERSION 3.20.0)

list(APPEND ZEPHYR_EXTRA_MODULES ${CMAKE_CURRENT_SOURCE_DIR}/../../..)

find_package(Zephyr REQUIRED HINTS $ENV{ZEPHYR_BASE})
project(mimc_keys_test)

# The Classic and MIFARE DESFire rows of main.c need those protocols; without them only the
# not-built answers are tested (scenario mimc.keys.not_built).
if(CONFIG_MIMC_MF_CLASSIC OR CONFIG_MIMC_MF_DESFIRE)
  target_sources(app PRIVATE src/main.c src/test_auth_for.c src/test_factory_keys.c)
else()
  target_sources(app PRIVATE src/test_not_built.c)
endif()
