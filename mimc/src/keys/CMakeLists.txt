# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later

if(CONFIG_MIMC_KEYS)
  zephyr_library_named(mimc_keys)
  zephyr_library_sources(mimc_keys.c)
endif()
