# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later

# nfc_fixture(<out_var> <relative path>...)
#
# Sets <out_var> to the absolute paths of the given files under mimc/tests/fixtures/ (the
# directory of this file), in the same order. A file that does not exist is a configure error,
# so a moved or deleted fixture can never leave a suite building with fewer cases. Every suite
# and every mimc/tests/common/*_fixtures/CMakeLists.txt names its fixtures only through this:
#   include(${ZEPHYR_MIMC_MODULE_DIR}/mimc/tests/fixtures/fixtures.cmake)
#   nfc_fixture(MY_CARD type4/Type4_uri.nfc)

set(NFC_FIXTURE_ROOT ${CMAKE_CURRENT_LIST_DIR})

function(nfc_fixture out_var)
  set(paths "")
  foreach(rel IN LISTS ARGN)
    set(abs ${NFC_FIXTURE_ROOT}/${rel})
    if(NOT EXISTS ${abs})
      message(FATAL_ERROR "fixture missing: ${rel}")
    endif()
    list(APPEND paths ${abs})
  endforeach()
  set(${out_var} ${paths} PARENT_SCOPE)
endfunction()
