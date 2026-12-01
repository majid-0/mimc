# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later

if(CONFIG_MIMC)
  # Only include/mimc/ is public. Include direction between layers is enforced
  # by scripts/check_nfc_layers.py, not by include paths.
  zephyr_include_directories(include)

  # src/ is a shared include root: private headers are included layer-qualified
  # ("util/mimc_buf.h", "protocols/..."), which scripts/check_nfc_layers.py can rank. It
  # is not part of the public include path.
  zephyr_include_directories(src)

  # Low to high. A layer is built once its src/<layer>/CMakeLists.txt exists.
  foreach(layer util protocols l3 device storage keys svc)
    if(EXISTS ${CMAKE_CURRENT_LIST_DIR}/src/${layer}/CMakeLists.txt)
      add_subdirectory(src/${layer})
    endif()
  endforeach()
endif()
