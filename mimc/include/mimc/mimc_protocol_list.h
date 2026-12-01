/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/** @file mimc_protocol_list.h
 *  The list of the protocols this build has: the one place of the public
 *  headers that names a protocol's Kconfig symbol. Each protocol has one block
 *  that defines, when the protocol is built, four object-like macros and,
 *  always, one:
 *  - MIMC_PROTOCOL_MEMBER_<P>_: its member of union mimc_protocol_data;
 *  - MIMC_PROTOCOL_ENTRY_<P>_: its row of the protocol-entry table
 *    (protocols/mimc_protocols.h);
 *  - MIMC_PROTOCOL_FILE_<P>_: its row of the ".nfc" file-hook table (same header);
 *  - MIMC_PROTOCOL_DECL_<P>_: the declaration of its entry and file hooks, whether
 *    or not it is built (so a protocol's own files always see them).
 *  A protocol that is not built defines the first three empty. The macros take
 *  no argument: nothing is pasted together and no macro parameter is used as a
 *  macro name. The aggregates MIMC_PROTOCOL_MEMBERS, MIMC_PROTOCOL_ENTRY_ROWS,
 *  MIMC_PROTOCOL_FILE_ROWS and MIMC_PROTOCOL_DECLS list every protocol in enum
 *  order; a new protocol adds its block and one name to each.
 *  See API.md.
 *
 *  @ingroup nfc_api_device
 */

#ifndef MIMC_NFC_PROTOCOL_LIST_H_
#define MIMC_NFC_PROTOCOL_LIST_H_

#include <mimc/protocols/iso14443_3a.h>

/** @cond NFC_PROTOCOL_LIST_BLOCKS (one block per protocol, same shape) */

/* ISO14443-3A: always listed (the 3A part of the other models). */
#define MIMC_PROTOCOL_MEMBER_ISO14443_3A_ struct iso14443_3a_data iso14443_3a;
#define MIMC_PROTOCOL_ENTRY_ISO14443_3A_ [MIMC_PROTOCOL_ISO14443_3A] = &iso14443_3a_entry,
#define MIMC_PROTOCOL_FILE_ISO14443_3A_ [MIMC_PROTOCOL_ISO14443_3A] = &iso14443_3a_file_ops,
#define MIMC_PROTOCOL_DECL_ISO14443_3A_ \
	extern const struct mimc_protocol_entry iso14443_3a_entry; \
	extern const struct mimc_protocol_file_ops iso14443_3a_file_ops;

#if defined(CONFIG_MIMC_MF_ULTRALIGHT)
#include <mimc/protocols/mf_ultralight.h>
#define MIMC_PROTOCOL_MEMBER_MF_ULTRALIGHT_ struct mf_ultralight_data mf_ultralight;
#define MIMC_PROTOCOL_ENTRY_MF_ULTRALIGHT_ [MIMC_PROTOCOL_MF_ULTRALIGHT] = &mf_ultralight_entry,
#define MIMC_PROTOCOL_FILE_MF_ULTRALIGHT_ [MIMC_PROTOCOL_MF_ULTRALIGHT] = &mf_ultralight_file_ops,
#else
#define MIMC_PROTOCOL_MEMBER_MF_ULTRALIGHT_
#define MIMC_PROTOCOL_ENTRY_MF_ULTRALIGHT_
#define MIMC_PROTOCOL_FILE_MF_ULTRALIGHT_
#endif
#define MIMC_PROTOCOL_DECL_MF_ULTRALIGHT_ \
	extern const struct mimc_protocol_entry mf_ultralight_entry; \
	extern const struct mimc_protocol_file_ops mf_ultralight_file_ops;

#if defined(CONFIG_MIMC_ISO14443_4A)
#include <mimc/protocols/iso14443_4a.h>
#define MIMC_PROTOCOL_MEMBER_ISO14443_4A_ struct iso14443_4a_data iso14443_4a;
#define MIMC_PROTOCOL_ENTRY_ISO14443_4A_ [MIMC_PROTOCOL_ISO14443_4A] = &iso14443_4a_entry,
#define MIMC_PROTOCOL_FILE_ISO14443_4A_ [MIMC_PROTOCOL_ISO14443_4A] = &iso14443_4a_file_ops,
#else
#define MIMC_PROTOCOL_MEMBER_ISO14443_4A_
#define MIMC_PROTOCOL_ENTRY_ISO14443_4A_
#define MIMC_PROTOCOL_FILE_ISO14443_4A_
#endif
#define MIMC_PROTOCOL_DECL_ISO14443_4A_ \
	extern const struct mimc_protocol_entry iso14443_4a_entry; \
	extern const struct mimc_protocol_file_ops iso14443_4a_file_ops;

#if defined(CONFIG_MIMC_TYPE4)
#include <mimc/protocols/type4.h>
#define MIMC_PROTOCOL_MEMBER_TYPE4_ struct type4_data type4;
#define MIMC_PROTOCOL_ENTRY_TYPE4_ [MIMC_PROTOCOL_TYPE4] = &type4_entry,
#define MIMC_PROTOCOL_FILE_TYPE4_ [MIMC_PROTOCOL_TYPE4] = &type4_file_ops,
#else
#define MIMC_PROTOCOL_MEMBER_TYPE4_
#define MIMC_PROTOCOL_ENTRY_TYPE4_
#define MIMC_PROTOCOL_FILE_TYPE4_
#endif
#define MIMC_PROTOCOL_DECL_TYPE4_ \
	extern const struct mimc_protocol_entry type4_entry; \
	extern const struct mimc_protocol_file_ops type4_file_ops;

#if defined(CONFIG_MIMC_MF_DESFIRE)
#include <mimc/protocols/mf_desfire.h>
#define MIMC_PROTOCOL_MEMBER_MF_DESFIRE_ struct mf_desfire_data mf_desfire;
#define MIMC_PROTOCOL_ENTRY_MF_DESFIRE_ [MIMC_PROTOCOL_MF_DESFIRE] = &mf_desfire_entry,
#define MIMC_PROTOCOL_FILE_MF_DESFIRE_ [MIMC_PROTOCOL_MF_DESFIRE] = &mf_desfire_file_ops,
#else
#define MIMC_PROTOCOL_MEMBER_MF_DESFIRE_
#define MIMC_PROTOCOL_ENTRY_MF_DESFIRE_
#define MIMC_PROTOCOL_FILE_MF_DESFIRE_
#endif
#define MIMC_PROTOCOL_DECL_MF_DESFIRE_ \
	extern const struct mimc_protocol_entry mf_desfire_entry; \
	extern const struct mimc_protocol_file_ops mf_desfire_file_ops;

#if defined(CONFIG_MIMC_EMV)
#include <mimc/protocols/emv.h>
#define MIMC_PROTOCOL_MEMBER_EMV_ struct emv_data emv;
#define MIMC_PROTOCOL_ENTRY_EMV_ [MIMC_PROTOCOL_EMV] = &emv_entry,
#define MIMC_PROTOCOL_FILE_EMV_ [MIMC_PROTOCOL_EMV] = &emv_file_ops,
#else
#define MIMC_PROTOCOL_MEMBER_EMV_
#define MIMC_PROTOCOL_ENTRY_EMV_
#define MIMC_PROTOCOL_FILE_EMV_
#endif
#define MIMC_PROTOCOL_DECL_EMV_ \
	extern const struct mimc_protocol_entry emv_entry; \
	extern const struct mimc_protocol_file_ops emv_file_ops;

#if defined(CONFIG_MIMC_ALIRO)
#include <mimc/protocols/aliro.h>
#define MIMC_PROTOCOL_MEMBER_ALIRO_ struct aliro_data aliro;
#define MIMC_PROTOCOL_ENTRY_ALIRO_ [MIMC_PROTOCOL_ALIRO] = &aliro_entry,
#define MIMC_PROTOCOL_FILE_ALIRO_ [MIMC_PROTOCOL_ALIRO] = &aliro_file_ops,
#else
#define MIMC_PROTOCOL_MEMBER_ALIRO_
#define MIMC_PROTOCOL_ENTRY_ALIRO_
#define MIMC_PROTOCOL_FILE_ALIRO_
#endif
#define MIMC_PROTOCOL_DECL_ALIRO_ \
	extern const struct mimc_protocol_entry aliro_entry; \
	extern const struct mimc_protocol_file_ops aliro_file_ops;

#if defined(CONFIG_MIMC_MF_CLASSIC)
#include <mimc/protocols/mf_classic.h>
#define MIMC_PROTOCOL_MEMBER_MF_CLASSIC_ struct mf_classic_data mf_classic;
#define MIMC_PROTOCOL_ENTRY_MF_CLASSIC_ [MIMC_PROTOCOL_MF_CLASSIC] = &mf_classic_entry,
#define MIMC_PROTOCOL_FILE_MF_CLASSIC_ [MIMC_PROTOCOL_MF_CLASSIC] = &mf_classic_file_ops,
#else
#define MIMC_PROTOCOL_MEMBER_MF_CLASSIC_
#define MIMC_PROTOCOL_ENTRY_MF_CLASSIC_
#define MIMC_PROTOCOL_FILE_MF_CLASSIC_
#endif
#define MIMC_PROTOCOL_DECL_MF_CLASSIC_ \
	extern const struct mimc_protocol_entry mf_classic_entry; \
	extern const struct mimc_protocol_file_ops mf_classic_file_ops;

#if defined(CONFIG_MIMC_ISO14443_3B)
#include <mimc/protocols/iso14443_3b.h>
#define MIMC_PROTOCOL_MEMBER_ISO14443_3B_ struct iso14443_3b_data iso14443_3b;
#define MIMC_PROTOCOL_ENTRY_ISO14443_3B_ [MIMC_PROTOCOL_ISO14443_3B] = &iso14443_3b_entry,
#define MIMC_PROTOCOL_FILE_ISO14443_3B_ [MIMC_PROTOCOL_ISO14443_3B] = &iso14443_3b_file_ops,
#else
#define MIMC_PROTOCOL_MEMBER_ISO14443_3B_
#define MIMC_PROTOCOL_ENTRY_ISO14443_3B_
#define MIMC_PROTOCOL_FILE_ISO14443_3B_
#endif
#define MIMC_PROTOCOL_DECL_ISO14443_3B_ \
	extern const struct mimc_protocol_entry iso14443_3b_entry; \
	extern const struct mimc_protocol_file_ops iso14443_3b_file_ops;

#if defined(CONFIG_MIMC_ISO14443_4B)
#include <mimc/protocols/iso14443_4b.h>
#define MIMC_PROTOCOL_MEMBER_ISO14443_4B_ struct iso14443_4b_data iso14443_4b;
#define MIMC_PROTOCOL_ENTRY_ISO14443_4B_ [MIMC_PROTOCOL_ISO14443_4B] = &iso14443_4b_entry,
#define MIMC_PROTOCOL_FILE_ISO14443_4B_ [MIMC_PROTOCOL_ISO14443_4B] = &iso14443_4b_file_ops,
#else
#define MIMC_PROTOCOL_MEMBER_ISO14443_4B_
#define MIMC_PROTOCOL_ENTRY_ISO14443_4B_
#define MIMC_PROTOCOL_FILE_ISO14443_4B_
#endif
#define MIMC_PROTOCOL_DECL_ISO14443_4B_ \
	extern const struct mimc_protocol_entry iso14443_4b_entry; \
	extern const struct mimc_protocol_file_ops iso14443_4b_file_ops;

#if defined(CONFIG_MIMC_FELICA)
#include <mimc/protocols/felica.h>
#define MIMC_PROTOCOL_MEMBER_FELICA_ struct felica_data felica;
#define MIMC_PROTOCOL_ENTRY_FELICA_ [MIMC_PROTOCOL_FELICA] = &felica_entry,
#define MIMC_PROTOCOL_FILE_FELICA_ [MIMC_PROTOCOL_FELICA] = &felica_file_ops,
#else
#define MIMC_PROTOCOL_MEMBER_FELICA_
#define MIMC_PROTOCOL_ENTRY_FELICA_
#define MIMC_PROTOCOL_FILE_FELICA_
#endif
#define MIMC_PROTOCOL_DECL_FELICA_ \
	extern const struct mimc_protocol_entry felica_entry; \
	extern const struct mimc_protocol_file_ops felica_file_ops;

#if defined(CONFIG_MIMC_ISO15693_3)
#include <mimc/protocols/iso15693_3.h>
#define MIMC_PROTOCOL_MEMBER_ISO15693_3_ struct iso15693_3_data iso15693_3;
#define MIMC_PROTOCOL_ENTRY_ISO15693_3_ [MIMC_PROTOCOL_ISO15693_3] = &iso15693_3_entry,
#define MIMC_PROTOCOL_FILE_ISO15693_3_ [MIMC_PROTOCOL_ISO15693_3] = &iso15693_3_file_ops,
#else
#define MIMC_PROTOCOL_MEMBER_ISO15693_3_
#define MIMC_PROTOCOL_ENTRY_ISO15693_3_
#define MIMC_PROTOCOL_FILE_ISO15693_3_
#endif
#define MIMC_PROTOCOL_DECL_ISO15693_3_ \
	extern const struct mimc_protocol_entry iso15693_3_entry; \
	extern const struct mimc_protocol_file_ops iso15693_3_file_ops;

#if defined(CONFIG_MIMC_SLIX)
#include <mimc/protocols/slix.h>
#define MIMC_PROTOCOL_MEMBER_SLIX_ struct slix_data slix;
#define MIMC_PROTOCOL_ENTRY_SLIX_ [MIMC_PROTOCOL_SLIX] = &slix_entry,
#define MIMC_PROTOCOL_FILE_SLIX_ [MIMC_PROTOCOL_SLIX] = &slix_file_ops,
#else
#define MIMC_PROTOCOL_MEMBER_SLIX_
#define MIMC_PROTOCOL_ENTRY_SLIX_
#define MIMC_PROTOCOL_FILE_SLIX_
#endif
#define MIMC_PROTOCOL_DECL_SLIX_ \
	extern const struct mimc_protocol_entry slix_entry; \
	extern const struct mimc_protocol_file_ops slix_file_ops;

#if defined(CONFIG_MIMC_MF_PLUS)
#include <mimc/protocols/mf_plus.h>
#define MIMC_PROTOCOL_MEMBER_MF_PLUS_ struct mf_plus_data mf_plus;
#define MIMC_PROTOCOL_ENTRY_MF_PLUS_ [MIMC_PROTOCOL_MF_PLUS] = &mf_plus_entry,
#define MIMC_PROTOCOL_FILE_MF_PLUS_ [MIMC_PROTOCOL_MF_PLUS] = &mf_plus_file_ops,
#else
#define MIMC_PROTOCOL_MEMBER_MF_PLUS_
#define MIMC_PROTOCOL_ENTRY_MF_PLUS_
#define MIMC_PROTOCOL_FILE_MF_PLUS_
#endif
#define MIMC_PROTOCOL_DECL_MF_PLUS_ \
	extern const struct mimc_protocol_entry mf_plus_entry; \
	extern const struct mimc_protocol_file_ops mf_plus_file_ops;

#if defined(CONFIG_MIMC_NTAG424)
#include <mimc/protocols/ntag424.h>
#define MIMC_PROTOCOL_MEMBER_NTAG424_ struct ntag424_data ntag424;
#define MIMC_PROTOCOL_ENTRY_NTAG424_ [MIMC_PROTOCOL_NTAG424] = &ntag424_entry,
#define MIMC_PROTOCOL_FILE_NTAG424_ [MIMC_PROTOCOL_NTAG424] = &ntag424_file_ops,
#else
#define MIMC_PROTOCOL_MEMBER_NTAG424_
#define MIMC_PROTOCOL_ENTRY_NTAG424_
#define MIMC_PROTOCOL_FILE_NTAG424_
#endif
#define MIMC_PROTOCOL_DECL_NTAG424_ \
	extern const struct mimc_protocol_entry ntag424_entry; \
	extern const struct mimc_protocol_file_ops ntag424_file_ops;
/** @endcond */

/** The union members of the protocols of this build, in MIMC_PROTOCOL_* order. */
#define MIMC_PROTOCOL_MEMBERS \
	MIMC_PROTOCOL_MEMBER_ISO14443_3A_ \
	MIMC_PROTOCOL_MEMBER_MF_ULTRALIGHT_ \
	MIMC_PROTOCOL_MEMBER_ISO14443_4A_ \
	MIMC_PROTOCOL_MEMBER_TYPE4_ \
	MIMC_PROTOCOL_MEMBER_MF_DESFIRE_ \
	MIMC_PROTOCOL_MEMBER_EMV_ \
	MIMC_PROTOCOL_MEMBER_ALIRO_ \
	MIMC_PROTOCOL_MEMBER_MF_CLASSIC_ \
	MIMC_PROTOCOL_MEMBER_ISO14443_3B_ \
	MIMC_PROTOCOL_MEMBER_ISO14443_4B_ \
	MIMC_PROTOCOL_MEMBER_FELICA_ \
	MIMC_PROTOCOL_MEMBER_ISO15693_3_ \
	MIMC_PROTOCOL_MEMBER_SLIX_ \
	MIMC_PROTOCOL_MEMBER_MF_PLUS_ \
	MIMC_PROTOCOL_MEMBER_NTAG424_

/** The rows of the protocol-entry table of this build. */
#define MIMC_PROTOCOL_ENTRY_ROWS \
	MIMC_PROTOCOL_ENTRY_ISO14443_3A_ \
	MIMC_PROTOCOL_ENTRY_MF_ULTRALIGHT_ \
	MIMC_PROTOCOL_ENTRY_ISO14443_4A_ \
	MIMC_PROTOCOL_ENTRY_TYPE4_ \
	MIMC_PROTOCOL_ENTRY_MF_DESFIRE_ \
	MIMC_PROTOCOL_ENTRY_EMV_ \
	MIMC_PROTOCOL_ENTRY_ALIRO_ \
	MIMC_PROTOCOL_ENTRY_MF_CLASSIC_ \
	MIMC_PROTOCOL_ENTRY_ISO14443_3B_ \
	MIMC_PROTOCOL_ENTRY_ISO14443_4B_ \
	MIMC_PROTOCOL_ENTRY_FELICA_ \
	MIMC_PROTOCOL_ENTRY_ISO15693_3_ \
	MIMC_PROTOCOL_ENTRY_SLIX_ \
	MIMC_PROTOCOL_ENTRY_MF_PLUS_ \
	MIMC_PROTOCOL_ENTRY_NTAG424_

/** The rows of the file-hook table of this build. */
#define MIMC_PROTOCOL_FILE_ROWS \
	MIMC_PROTOCOL_FILE_ISO14443_3A_ \
	MIMC_PROTOCOL_FILE_MF_ULTRALIGHT_ \
	MIMC_PROTOCOL_FILE_ISO14443_4A_ \
	MIMC_PROTOCOL_FILE_TYPE4_ \
	MIMC_PROTOCOL_FILE_MF_DESFIRE_ \
	MIMC_PROTOCOL_FILE_EMV_ \
	MIMC_PROTOCOL_FILE_ALIRO_ \
	MIMC_PROTOCOL_FILE_MF_CLASSIC_ \
	MIMC_PROTOCOL_FILE_ISO14443_3B_ \
	MIMC_PROTOCOL_FILE_ISO14443_4B_ \
	MIMC_PROTOCOL_FILE_FELICA_ \
	MIMC_PROTOCOL_FILE_ISO15693_3_ \
	MIMC_PROTOCOL_FILE_SLIX_ \
	MIMC_PROTOCOL_FILE_MF_PLUS_ \
	MIMC_PROTOCOL_FILE_NTAG424_

/** The declarations of every protocol entry and file hook, built or not. */
#define MIMC_PROTOCOL_DECLS \
	MIMC_PROTOCOL_DECL_ISO14443_3A_ \
	MIMC_PROTOCOL_DECL_MF_ULTRALIGHT_ \
	MIMC_PROTOCOL_DECL_ISO14443_4A_ \
	MIMC_PROTOCOL_DECL_TYPE4_ \
	MIMC_PROTOCOL_DECL_MF_DESFIRE_ \
	MIMC_PROTOCOL_DECL_EMV_ \
	MIMC_PROTOCOL_DECL_ALIRO_ \
	MIMC_PROTOCOL_DECL_MF_CLASSIC_ \
	MIMC_PROTOCOL_DECL_ISO14443_3B_ \
	MIMC_PROTOCOL_DECL_ISO14443_4B_ \
	MIMC_PROTOCOL_DECL_FELICA_ \
	MIMC_PROTOCOL_DECL_ISO15693_3_ \
	MIMC_PROTOCOL_DECL_SLIX_ \
	MIMC_PROTOCOL_DECL_MF_PLUS_ \
	MIMC_PROTOCOL_DECL_NTAG424_

#endif /* MIMC_NFC_PROTOCOL_LIST_H_ */
