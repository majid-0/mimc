# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later

if(CONFIG_MIMC_NTAG424)
  zephyr_library_named(mimc_ntag424)
  zephyr_library_sources(
    ntag424.c
    ntag424_file.c
    ntag424_listener.c
  )
  zephyr_library_sources_ifdef(CONFIG_MIMC_NFCS ntag424_nfcs.c ntag424_nfcs_write.c)
  # The emulation is the stack's APDU card (ce.h); without it the profile cannot start.
  zephyr_library_sources_ifdef(CONFIG_NFC_STACK_CE_APDU ntag424_nfcs_listen.c)
  # No handler may hold a command/reply frame on the worker's stack: the
  # write's 7 B header + 51 B plaintext + 8 B MAC and its 48 B padded
  # ciphertext live in the caller-owned struct ntag424_nfcs. 192 B is above the
  # deepest frame today and below one file model.
  if(CMAKE_C_COMPILER_ID STREQUAL "GNU")
    zephyr_library_compile_options(-Werror=frame-larger-than=192)
  endif()
endif()
