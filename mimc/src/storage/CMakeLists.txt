# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later

if(CONFIG_MIMC_STORAGE)
  zephyr_library_named(mimc_storage)
  zephyr_library_sources(mimc_storage_name.c mimc_storage_lock.c mimc_storage_track.c)
  zephyr_library_sources_ifdef(CONFIG_MIMC_STORAGE_RAM mimc_storage_ram.c)
  zephyr_library_sources_ifdef(CONFIG_MIMC_STORAGE_FS mimc_storage_fs.c)
endif()
