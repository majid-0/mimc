# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later

if(CONFIG_MIMC_ISO14443_4B)
  zephyr_library_named(mimc_iso14443_4b)
  zephyr_library_sources(
    iso14443_4b.c
    iso14443_4b_file.c
    iso14443_4b_listener.c
  )
  zephyr_library_sources_ifdef(CONFIG_MIMC_NFCS iso14443_4b_nfcs.c)
endif()
