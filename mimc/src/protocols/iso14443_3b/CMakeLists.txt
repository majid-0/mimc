# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later

if(CONFIG_MIMC_ISO14443_3B)
  zephyr_library_named(mimc_iso14443_3b)
  zephyr_library_sources(
    iso14443_3b.c
    iso14443_3b_file.c
  )
  # The 4B listener embeds the 3B one.
  if(CONFIG_MIMC_ISO14443_3B_EMULATION OR CONFIG_MIMC_ISO14443_4B)
    zephyr_library_sources(iso14443_3b_listener.c)
  endif()
  zephyr_library_sources_ifdef(CONFIG_MIMC_NFCS iso14443_3b_nfcs.c)
endif()
