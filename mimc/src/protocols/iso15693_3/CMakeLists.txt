# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later

if(CONFIG_MIMC_ISO15693_3)
  zephyr_library_named(mimc_iso15693_3)
  zephyr_library_sources(
    iso15693_3.c
    iso15693_3_file.c
  )
  zephyr_library_sources_ifdef(CONFIG_MIMC_ISO15693_3_EMULATION iso15693_3_listener.c)
  zephyr_library_sources_ifdef(CONFIG_MIMC_NFCS iso15693_3_nfcs.c)
endif()
