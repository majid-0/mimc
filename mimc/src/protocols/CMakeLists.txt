# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later

# Protocols layer root. One directory (and one library) per protocol, plus the
# protocol table (mimc_protocols.c) here. A protocol includes only its own
# headers and its parent's (scripts/check_nfc_layers.py R6).
if(CONFIG_MIMC_PROTOCOLS)
  zephyr_library_named(mimc_protocols)
  zephyr_library_sources(mimc_protocols.c mimc_protocol_files.c mimc_protocol_creds.c
                         mimc_protocol_write.c mimc_protocol_listen.c mimc_emul.c)
  zephyr_library_sources_ifdef(CONFIG_MIMC_NFCS mimc_protocol_nfcs.c mimc_nfcs_io.c)
  # The listeners as the stack's card emulation profiles (ce.h): the ISO-DEP type A cards as its
  # APDU card (without CONFIG_NFC_STACK_CE_APDU that profile cannot start, and no row reaches
  # it), the frame-level type A ones (3A, MIFARE Ultralight) as its frame card, and the type B, FeliCa
  # and NFC-V cards as its frame kinds; without card emulation the profile cannot start, and no
  # row of mimc_nfcs_listen_profile() reaches it.
  if(CONFIG_MIMC_NFCS AND CONFIG_NFC_STACK_CE)
    zephyr_library_sources(mimc_nfcs_emul.c)
  endif()

  # A protocol joins the build when its directory has a CMakeLists.txt.
  foreach(p iso14443_3a mf_ultralight iso14443_4a type4 mf_desfire emv aliro
          mf_classic iso14443_3b iso14443_4b felica iso15693_3 slix
          mf_plus ntag424)
    if(EXISTS ${CMAKE_CURRENT_SOURCE_DIR}/${p}/CMakeLists.txt)
      add_subdirectory(${p})
    endif()
  endforeach()
endif()
