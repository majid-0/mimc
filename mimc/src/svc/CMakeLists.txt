# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later

if(CONFIG_MIMC_SVC)
  zephyr_library_named(mimc_svc)
  zephyr_library_sources(mimc_svc_read.c mimc_svc_clone.c mimc_svc_replay.c mimc_svc_verify.c)
endif()
