# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later

if(CONFIG_MIMC_EMV)
  zephyr_library_named(mimc_emv)
  zephyr_library_sources(
    emv.c
    emv_file.c
    emv_listener.c
  )
  zephyr_library_sources_ifdef(CONFIG_MIMC_NFCS emv_nfcs.c)
endif()
