# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later

# The stack high-water rule shared by the felica, mf_ultralight and pair_felica suites. A test
# app pulls it in with
#   include(${CMAKE_CURRENT_SOURCE_DIR}/../common/stack_rule/CMakeLists.txt)
# after find_package(Zephyr).

target_sources(app PRIVATE ${CMAKE_CURRENT_LIST_DIR}/stack_rule.c)
