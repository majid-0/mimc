# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later

if(CONFIG_MIMC_ALIRO)
  zephyr_library_named(mimc_aliro)
  zephyr_library_sources(
    aliro.c
    aliro_file.c
    aliro_rsp.c
    aliro_listener.c
  )
  zephyr_library_sources_ifdef(CONFIG_MIMC_NFCS aliro_nfcs.c)
endif()
