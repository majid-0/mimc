# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later

if(CONFIG_MIMC_MF_CLASSIC)
  zephyr_library_named(mimc_mf_classic)
  zephyr_library_sources(
    mf_classic.c
    mf_classic_file.c
    mf_classic_listener.c
  )
  # On zephyr-nfc-stack radios: the engine, the card emulation and the two links.
  if(CONFIG_NFC_STACK)
    zephyr_library_sources(mf_classic_nfcs.c mf_classic_nfcs_card.c)
    zephyr_library_sources_ifdef(CONFIG_NFC_STACK_RF mf_classic_nfcs_rf.c)
    zephyr_library_sources_ifdef(CONFIG_NFC_STACK_CE mf_classic_nfcs_listen.c)
    zephyr_library_sources_ifdef(CONFIG_NFC_STACK_RW mf_classic_nfcs_vendor.c)
    if(CONFIG_NFC_STACK_RF AND CONFIG_NFC_STACK_RW)
      zephyr_library_sources(mf_classic_nfcs_session.c)
    endif()
  endif()
endif()
