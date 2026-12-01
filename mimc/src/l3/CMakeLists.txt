# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later

if(CONFIG_MIMC_L3)
  zephyr_library_named(mimc_l3)
  zephyr_library_sources(
    mimc_l3.c
    mimc_l3_claim.c
    mimc_radio.c
    mimc_poller.c
    mimc_detect.c
    mimc_listener.c
  )
  zephyr_library_sources_ifdef(CONFIG_MIMC_L3_WRITER mimc_writer.c)
  zephyr_library_sources_ifdef(CONFIG_MIMC_NFCS mimc_run.c mimc_nfcs.c mimc_nfcs_listen.c)
  zephyr_library_sources_ifdef(CONFIG_MIMC_MF_DESFIRE mimc_desfire_admin.c)
  # The writer's and admin's frames run on the core worker's stack: none may
  # hold a card model by value (one event with its report is the largest).
  if(CMAKE_C_COMPILER_ID STREQUAL "GNU")
    set_source_files_properties(mimc_writer.c mimc_desfire_admin.c PROPERTIES COMPILE_OPTIONS
      -Werror=frame-larger-than=192)
  endif()
endif()
