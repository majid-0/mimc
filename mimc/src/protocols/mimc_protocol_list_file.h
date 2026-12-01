/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/** @file mimc_protocol_list_file.h
 *  The ".nfc" text bound of each protocol of this build: the include of its
 *  file header and its NFC_DEVICE_TEXT_MAX_<P> term (0 when the protocol is
 *  not built), and MIMC_PROTOCOL_TEXTS, which lists the terms that exist.
 *  One of the list headers: the only code (with mimc_protocol_list.h and its
 *  companions) that names a protocol's Kconfig symbol. Private to the
 *  protocol layer.
 */

#ifndef PROTOCOLS_NFC_PROTOCOL_LIST_FILE_H_
#define PROTOCOLS_NFC_PROTOCOL_LIST_FILE_H_

#include <stddef.h>

#include <zephyr/sys/util.h>

#include "protocols/mimc_protocol_list_names.h"

#if defined(CONFIG_MIMC_MF_ULTRALIGHT)
#include "protocols/mf_ultralight/mf_ultralight_file.h"
#endif
#if defined(CONFIG_MIMC_TYPE4)
#include "protocols/type4/type4_file.h"
#endif
#if defined(CONFIG_MIMC_MF_DESFIRE)
#include "protocols/mf_desfire/mf_desfire_file.h"
#endif
#if defined(CONFIG_MIMC_EMV)
#include "protocols/emv/emv_file.h"
#endif
#if defined(CONFIG_MIMC_ALIRO)
#include "protocols/aliro/aliro_file.h"
#endif
#if defined(CONFIG_MIMC_MF_CLASSIC)
#include "protocols/mf_classic/mf_classic_file.h"
#endif
#if defined(CONFIG_MIMC_FELICA)
#include "protocols/felica/felica_file.h"
#endif
#if defined(CONFIG_MIMC_ISO15693_3)
#include "protocols/iso15693_3/iso15693_3_file.h"
#endif
#if defined(CONFIG_MIMC_SLIX)
#include "protocols/slix/slix_file.h"
#endif
#if defined(CONFIG_MIMC_MF_PLUS_EMULATION)
#include "protocols/mf_plus/mf_plus_file.h"
#endif


#if defined(CONFIG_MIMC_MF_ULTRALIGHT)
#define MIMC_DEVICE_TEXT_MAX_UL ((size_t)MF_UL_FILE_TEXT_MAX(MF_UL_FILE_TEXT_PAGES))
#else
#define MIMC_DEVICE_TEXT_MAX_UL ((size_t)0U)
#endif
#if defined(CONFIG_MIMC_TYPE4)
#define MIMC_DEVICE_TEXT_MAX_T4 ((size_t)TYPE4_FILE_TEXT_MAX(CONFIG_MIMC_TYPE4_NDEF_MAX))
#else
#define MIMC_DEVICE_TEXT_MAX_T4 ((size_t)0U)
#endif
#if defined(CONFIG_MIMC_MF_DESFIRE)
#define MIMC_DEVICE_TEXT_MAX_DF ((size_t)MF_DESFIRE_FILE_TEXT_MAX)
#else
#define MIMC_DEVICE_TEXT_MAX_DF ((size_t)0U)
#endif
#if defined(CONFIG_MIMC_EMV)
#define MIMC_DEVICE_TEXT_MAX_EMV ((size_t)EMV_FILE_TEXT_MAX)
#else
#define MIMC_DEVICE_TEXT_MAX_EMV ((size_t)0U)
#endif
#if defined(CONFIG_MIMC_ALIRO)
#define MIMC_DEVICE_TEXT_MAX_ALIRO ((size_t)ALIRO_FILE_TEXT_MAX)
#else
#define MIMC_DEVICE_TEXT_MAX_ALIRO ((size_t)0U)
#endif

/* A bound that counts the types comment adds MIMC_PROTOCOL_TYPES_LEN (the ISO-DEP
 * names and the names of the Classic, FeliCa, ISO 15693 and SLIX bounds below).
 *
 * Classic: the card types that fit this build (a type with at most MAX_BLOCKS
 * blocks). A 4K card read by a 64-block build is a partial card whose file keeps
 * every "Block n" line of the type (15.8 KB): like the oversize 15693 card
 * (ISO15693_3_FILE_TEXT_PARTIAL_MAX) it is not part of the RAM slot bound, and
 * its save is -ENOSPC when the slot is too small (the old file survives).
 */
#if defined(CONFIG_MIMC_MF_CLASSIC)
#define MIMC_DEVICE_TEXT_MAX_CLASSIC                                                               \
	((size_t)700U + MIMC_PROTOCOL_TYPES_LEN +                                           \
	 ((size_t)CONFIG_MIMC_MF_CLASSIC_MAX_BLOCKS * 59U))
#else
#define MIMC_DEVICE_TEXT_MAX_CLASSIC ((size_t)0U)
#endif
#if defined(CONFIG_MIMC_FELICA)
#define MIMC_DEVICE_TEXT_MAX_FELICA (FELICA_FILE_TEXT_MAX + MIMC_PROTOCOL_TYPES_LEN)
#else
#define MIMC_DEVICE_TEXT_MAX_FELICA ((size_t)0U)
#endif
#if defined(CONFIG_MIMC_ISO15693_3)
#define MIMC_DEVICE_TEXT_MAX_15693 (ISO15693_3_FILE_TEXT_MAX + MIMC_PROTOCOL_TYPES_LEN)
#else
#define MIMC_DEVICE_TEXT_MAX_15693 ((size_t)0U)
#endif
#if defined(CONFIG_MIMC_SLIX)
#define MIMC_DEVICE_TEXT_MAX_SLIX (SLIX_FILE_TEXT_MAX + MIMC_PROTOCOL_TYPES_LEN)
#else
#define MIMC_DEVICE_TEXT_MAX_SLIX ((size_t)0U)
#endif

#if defined(CONFIG_MIMC_MF_PLUS_EMULATION)
#define MIMC_DEVICE_TEXT_MAX_MFP ((size_t)MF_PLUS_FILE_TEXT_MAX)
#else
#define MIMC_DEVICE_TEXT_MAX_MFP ((size_t)0U)
#endif

/** The largest ".nfc" text of a card of this build, LF line endings. 3B and 4B
 *  files stay under MIMC_DEVICE_TEXT_MAX_BASE.
 */

/** The text bound of each protocol of this build that has one, as a char array of that
 *  size: MIMC_DEVICE_FILE_TEXT_MAX is the size of a union of them (the largest). A
 *  protocol with no bound of its own, or not built, adds nothing.
 */
#if defined(CONFIG_MIMC_MF_ULTRALIGHT)
#define MIMC_PROTOCOL_TEXT_MF_ULTRALIGHT_ char mf_ultralight[MIMC_DEVICE_TEXT_MAX_UL];
#else
#define MIMC_PROTOCOL_TEXT_MF_ULTRALIGHT_
#endif
#if defined(CONFIG_MIMC_TYPE4)
#define MIMC_PROTOCOL_TEXT_TYPE4_ char type4[MIMC_DEVICE_TEXT_MAX_T4];
#else
#define MIMC_PROTOCOL_TEXT_TYPE4_
#endif
#if defined(CONFIG_MIMC_MF_DESFIRE)
#define MIMC_PROTOCOL_TEXT_MF_DESFIRE_ char mf_desfire[MIMC_DEVICE_TEXT_MAX_DF];
#else
#define MIMC_PROTOCOL_TEXT_MF_DESFIRE_
#endif
#if defined(CONFIG_MIMC_EMV)
#define MIMC_PROTOCOL_TEXT_EMV_ char emv[MIMC_DEVICE_TEXT_MAX_EMV];
#else
#define MIMC_PROTOCOL_TEXT_EMV_
#endif
#if defined(CONFIG_MIMC_ALIRO)
#define MIMC_PROTOCOL_TEXT_ALIRO_ char aliro[MIMC_DEVICE_TEXT_MAX_ALIRO];
#else
#define MIMC_PROTOCOL_TEXT_ALIRO_
#endif
#if defined(CONFIG_MIMC_MF_CLASSIC)
#define MIMC_PROTOCOL_TEXT_MF_CLASSIC_ char mf_classic[MIMC_DEVICE_TEXT_MAX_CLASSIC];
#else
#define MIMC_PROTOCOL_TEXT_MF_CLASSIC_
#endif
#if defined(CONFIG_MIMC_FELICA)
#define MIMC_PROTOCOL_TEXT_FELICA_ char felica[MIMC_DEVICE_TEXT_MAX_FELICA];
#else
#define MIMC_PROTOCOL_TEXT_FELICA_
#endif
#if defined(CONFIG_MIMC_ISO15693_3)
#define MIMC_PROTOCOL_TEXT_ISO15693_3_ char iso15693_3[MIMC_DEVICE_TEXT_MAX_15693];
#else
#define MIMC_PROTOCOL_TEXT_ISO15693_3_
#endif
#if defined(CONFIG_MIMC_SLIX)
#define MIMC_PROTOCOL_TEXT_SLIX_ char slix[MIMC_DEVICE_TEXT_MAX_SLIX];
#else
#define MIMC_PROTOCOL_TEXT_SLIX_
#endif
#if defined(CONFIG_MIMC_MF_PLUS_EMULATION)
#define MIMC_PROTOCOL_TEXT_MF_PLUS_ char mf_plus[MIMC_DEVICE_TEXT_MAX_MFP];
#else
#define MIMC_PROTOCOL_TEXT_MF_PLUS_
#endif
#define MIMC_PROTOCOL_TEXTS \
	MIMC_PROTOCOL_TEXT_MF_ULTRALIGHT_ \
	MIMC_PROTOCOL_TEXT_TYPE4_ \
	MIMC_PROTOCOL_TEXT_MF_DESFIRE_ \
	MIMC_PROTOCOL_TEXT_EMV_ \
	MIMC_PROTOCOL_TEXT_ALIRO_ \
	MIMC_PROTOCOL_TEXT_MF_CLASSIC_ \
	MIMC_PROTOCOL_TEXT_FELICA_ \
	MIMC_PROTOCOL_TEXT_ISO15693_3_ \
	MIMC_PROTOCOL_TEXT_SLIX_ \
	MIMC_PROTOCOL_TEXT_MF_PLUS_

#endif /* PROTOCOLS_NFC_PROTOCOL_LIST_FILE_H_ */
