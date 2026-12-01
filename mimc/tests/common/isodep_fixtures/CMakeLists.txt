# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later

# ISO-DEP family fixtures: the ".nfc" files of mimc/tests/fixtures/
# {isodep,type4,desfire,emv,aliro}/, embedded as byte arrays and looked up by
# name with isodep_fixture_get(). Each protocol task appends its entries, as
# "<name>:<path to the .nfc file>" (the path from nfc_fixture()), to FIXTURE_LIST before the include:
#   nfc_fixture(fx_path type4/ndef_small.nfc)
#   list(APPEND FIXTURE_LIST ndef_small:${fx_path})
#   include(${CMAKE_CURRENT_SOURCE_DIR}/../common/isodep_fixtures/CMakeLists.txt)
# after find_package(Zephyr). An empty list is valid (the lookup then always
# returns NULL). <name> is a C identifier fragment ([A-Za-z0-9_]).

set(ISODEP_FX_GEN ${ZEPHYR_BINARY_DIR}/include/generated)
set(ISODEP_FX_DATA "")
set(ISODEP_FX_TABLE "")
foreach(entry IN LISTS FIXTURE_LIST)
  string(REGEX MATCH "^([A-Za-z0-9_]+):(.+)$" _m "${entry}")
  if(NOT _m)
    message(FATAL_ERROR "isodep_fixtures: bad FIXTURE_LIST entry '${entry}' (want <name>:<path>)")
  endif()
  set(fx_name ${CMAKE_MATCH_1})
  set(fx_path ${CMAKE_MATCH_2})
  generate_inc_file_for_target(app ${fx_path} ${ISODEP_FX_GEN}/isodep_${fx_name}_nfc.inc)
  # The trailing 0 only terminates the array (not part of the text).
  string(APPEND ISODEP_FX_DATA
    "static const char fx_${fx_name}[] = {\n#include \"isodep_${fx_name}_nfc.inc\"\n\t0x00\n};\n")
  string(APPEND ISODEP_FX_TABLE
    "\t{ \"${fx_name}\", fx_${fx_name}, sizeof(fx_${fx_name}) - 1U },\n")
endforeach()
file(WRITE ${ISODEP_FX_GEN}/isodep_fixture_data.inc "${ISODEP_FX_DATA}")
file(WRITE ${ISODEP_FX_GEN}/isodep_fixture_table.inc "${ISODEP_FX_TABLE}")

target_sources(app PRIVATE ${CMAKE_CURRENT_LIST_DIR}/isodep_fixtures.c)
target_include_directories(app PRIVATE ${CMAKE_CURRENT_LIST_DIR})
