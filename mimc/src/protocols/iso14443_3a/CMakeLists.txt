# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later

if(CONFIG_MIMC_ISO14443_3A)
  zephyr_library_named(mimc_iso14443_3a)
  zephyr_library_sources(
    iso14443_3a.c
    iso14443_3a_file.c
    iso14443_3a_listener.c
  )
endif()
