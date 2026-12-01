# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later

if(CONFIG_MIMC_DEVICE)
  zephyr_library_named(mimc_device)
  zephyr_library_sources(mimc_device.c mimc_device_text.c)
  # The file API (save/load/list/remove/cat) on the storage backend.
  zephyr_library_sources_ifdef(CONFIG_MIMC_STORAGE mimc_device_file.c)
endif()
