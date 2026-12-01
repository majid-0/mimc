# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later

if(CONFIG_MIMC_TYPE4)
  zephyr_library_named(mimc_type4)
  zephyr_library_sources(
    type4.c
    type4_file.c
    type4_listener.c
  )
  zephyr_library_sources_ifdef(CONFIG_MIMC_NFCS type4_nfcs.c)
endif()
