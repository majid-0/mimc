# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later

if(CONFIG_MIMC_ISO14443_4A)
  zephyr_library_named(mimc_iso14443_4a)
  zephyr_library_sources(
    iso14443_4a.c
    iso14443_4a_file.c
    iso14443_4a_listener.c
  )
endif()
