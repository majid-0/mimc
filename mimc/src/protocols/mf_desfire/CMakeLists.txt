# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later

if(CONFIG_MIMC_MF_DESFIRE)
  zephyr_library_named(mimc_mf_desfire)
  zephyr_library_sources(
    mf_desfire.c
    mf_desfire_cmd.c
    mf_desfire_ev1.c
    mf_desfire_file.c
    mf_desfire_listener.c
  )
  zephyr_library_sources_ifdef(CONFIG_MIMC_NFCS mf_desfire_nfcs.c mf_desfire_nfcs_write.c
                               mf_desfire_nfcs_admin.c)
  # No function here may hold a struct mf_desfire_file (or
  # anything FILE_MAX-sized) by value; its frames run on the session runner's
  # stack (reader, writer) and the core worker's (listener). 192 B is above
  # the deepest frame today (DEFAULTS.md "Stack") and below one file copy at
  # the smallest useful FILE_MAX.
  if(CMAKE_C_COMPILER_ID STREQUAL "GNU")
    zephyr_library_compile_options(-Werror=frame-larger-than=192)
  endif()
endif()
