# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later

if(CONFIG_MIMC_UTIL)
  zephyr_library_named(mimc_util)
  zephyr_library_sources(mimc_buf.c)
  zephyr_library_sources(mimc_crc.c)
  zephyr_library_sources(mimc_des.c)
  zephyr_library_sources(mimc_kv.c)
  # These modules join the library when their source file exists.
  foreach(m mimc_apdu mimc_isodep mimc_ndef_build mimc_crypto1 mimc_isodep_link mimc_aes mimc_ev2)
    if(EXISTS ${CMAKE_CURRENT_SOURCE_DIR}/${m}.c)
      zephyr_library_sources(${m}.c)
    endif()
  endforeach()
  # mimc_buf.h is private to the nfc module, not to this library: other layers
  # include it as "util/mimc_buf.h" through the shared mimc/src root
  # (mimc/CMakeLists.txt). Layer direction: scripts/check_nfc_layers.py in CI.
  zephyr_library_include_directories(.)
endif()
