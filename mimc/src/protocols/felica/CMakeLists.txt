# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later

if(CONFIG_MIMC_FELICA)
  zephyr_library_named(mimc_felica)
  zephyr_library_sources(
    felica.c
    felica_frame.c
    felica_file.c
    felica_listener.c
  )
  zephyr_library_sources_ifdef(CONFIG_MIMC_NFCS felica_nfcs.c)
endif()
