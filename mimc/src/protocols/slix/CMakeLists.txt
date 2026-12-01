# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later

if(CONFIG_MIMC_SLIX)
  zephyr_library_named(mimc_slix)
  zephyr_library_sources(
    slix.c
    slix_file.c
  )
  zephyr_library_sources_ifdef(CONFIG_MIMC_ISO15693_3_EMULATION slix_listener.c)
  zephyr_library_sources_ifdef(CONFIG_MIMC_NFCS slix_nfcs.c)
endif()
