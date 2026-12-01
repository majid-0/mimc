# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later

if(CONFIG_MIMC_MF_PLUS)
  zephyr_library_named(mimc_mf_plus)
  zephyr_library_sources(
    mf_plus.c
    mf_plus_cmd.c
    mf_plus_file.c
    mf_plus_rules.c
    mf_plus_listener.c
  )
  zephyr_library_sources_ifdef(CONFIG_MIMC_NFCS mf_plus_nfcs.c)
  # No function may hold a session/block buffer by value; the worker's stack
  # runs every exchange. 192 B is above the deepest frame and below one
  # block plus a MAC.
  if(CMAKE_C_COMPILER_ID STREQUAL "GNU")
    zephyr_library_compile_options(-Werror=frame-larger-than=192)
  endif()
endif()
