# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later

if(CONFIG_MIMC_MF_ULTRALIGHT)
  zephyr_library_named(mimc_mf_ultralight)
  zephyr_library_sources(
    mf_ultralight.c
    mf_ultralight_aes.c
    mf_ultralight_file.c
    mf_ultralight_listener.c
  )
  zephyr_library_sources_ifdef(CONFIG_MIMC_NFCS mf_ultralight_nfcs.c mf_ultralight_nfcs_auth.c)
  # The reader runs on the session runner's stack and the listener on the
  # core worker's: no frame may hold a page buffer or a key by value.
  if(CMAKE_C_COMPILER_ID STREQUAL "GNU")
    zephyr_library_compile_options(-Werror=frame-larger-than=192)
  endif()
endif()
