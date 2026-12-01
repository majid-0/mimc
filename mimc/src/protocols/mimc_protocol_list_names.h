/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/** @file mimc_protocol_list_names.h
 *  The protocol names and the length the names of this build add to the
 *  "# Device type can be ..." comment of a ".nfc" file. One of the list
 *  headers: the only code (with mimc_protocol_list.h and its companions) that
 *  names a protocol's Kconfig symbol. Private to the protocol layer.
 */

#ifndef PROTOCOLS_NFC_PROTOCOL_LIST_NAMES_H_
#define PROTOCOLS_NFC_PROTOCOL_LIST_NAMES_H_

#include <stddef.h>

/** Protocol names (Flipper ISO14443_3A_PROTOCOL_NAME, MF_ULTRALIGHT_PROTOCOL_NAME):
 *  the one source for the table, the ".nfc" loaders and keys built from them
 *  ("NTAG/Ultralight type").
 */
#define MIMC_PROTOCOL_NAME_ISO14443_3A    "ISO14443-3A"
#define MIMC_PROTOCOL_NAME_MF_ULTRALIGHT  "NTAG/Ultralight"
/* ISO-DEP family (Flipper ISO14443_4A_PROTOCOL_NAME, TYPE_4_TAG_PROTOCOL_NAME,
 * MF_DESFIRE_PROTOCOL_NAME; EMV and Aliro are ours).
 */
#define MIMC_PROTOCOL_NAME_ISO14443_4A    "ISO14443-4A"
#define MIMC_PROTOCOL_NAME_TYPE4          "Type 4 Tag"
#define MIMC_PROTOCOL_NAME_MF_DESFIRE     "Mifare DESFire"
#define MIMC_PROTOCOL_NAME_EMV            "EMV"
#define MIMC_PROTOCOL_NAME_ALIRO          "Aliro"
/* the Flipper Zero firmware's protocol_names for the remaining protocols. */
#define MIMC_PROTOCOL_NAME_MF_CLASSIC     "Mifare Classic"
#define MIMC_PROTOCOL_NAME_ISO14443_3B    "ISO14443-3B"
#define MIMC_PROTOCOL_NAME_ISO14443_4B    "ISO14443-4B"
#define MIMC_PROTOCOL_NAME_FELICA         "FeliCa"
#define MIMC_PROTOCOL_NAME_ISO15693_3     "ISO15693-3"
#define MIMC_PROTOCOL_NAME_SLIX           "SLIX"
/* The appended ISO-DEP slots (MIFARE Plus and NTAG 424 DNA: both read and write). */
#define MIMC_PROTOCOL_NAME_MF_PLUS        "Mifare Plus"
#define MIMC_PROTOCOL_NAME_NTAG424        "NTAG 424 DNA"

/* ", <name>" in the "# Device type can be ..." comment of every ".nfc" file,
 * one per ISO-DEP protocol of this build (0 when off).
 */
#define MIMC_PROTOCOL_TYPE_ITEM_(name) ((size_t)2U + sizeof(name) - (size_t)1U)
#if defined(CONFIG_MIMC_ISO14443_4A)
#define MIMC_PROTOCOL_TYPES_4A_ MIMC_PROTOCOL_TYPE_ITEM_(MIMC_PROTOCOL_NAME_ISO14443_4A)
#else
#define MIMC_PROTOCOL_TYPES_4A_ ((size_t)0U)
#endif
#if defined(CONFIG_MIMC_TYPE4)
#define MIMC_PROTOCOL_TYPES_T4_ MIMC_PROTOCOL_TYPE_ITEM_(MIMC_PROTOCOL_NAME_TYPE4)
#else
#define MIMC_PROTOCOL_TYPES_T4_ ((size_t)0U)
#endif
#if defined(CONFIG_MIMC_MF_DESFIRE)
#define MIMC_PROTOCOL_TYPES_DF_ MIMC_PROTOCOL_TYPE_ITEM_(MIMC_PROTOCOL_NAME_MF_DESFIRE)
#else
#define MIMC_PROTOCOL_TYPES_DF_ ((size_t)0U)
#endif
#if defined(CONFIG_MIMC_EMV)
#define MIMC_PROTOCOL_TYPES_EMV_ MIMC_PROTOCOL_TYPE_ITEM_(MIMC_PROTOCOL_NAME_EMV)
#else
#define MIMC_PROTOCOL_TYPES_EMV_ ((size_t)0U)
#endif
#if defined(CONFIG_MIMC_ALIRO)
#define MIMC_PROTOCOL_TYPES_ALIRO_ MIMC_PROTOCOL_TYPE_ITEM_(MIMC_PROTOCOL_NAME_ALIRO)
#else
#define MIMC_PROTOCOL_TYPES_ALIRO_ ((size_t)0U)
#endif
#if defined(CONFIG_MIMC_MF_PLUS)
#define MIMC_PROTOCOL_TYPES_MFP_ MIMC_PROTOCOL_TYPE_ITEM_(MIMC_PROTOCOL_NAME_MF_PLUS)
#else
#define MIMC_PROTOCOL_TYPES_MFP_ ((size_t)0U)
#endif
#if defined(CONFIG_MIMC_NTAG424)
#define MIMC_PROTOCOL_TYPES_424_ MIMC_PROTOCOL_TYPE_ITEM_(MIMC_PROTOCOL_NAME_NTAG424)
#else
#define MIMC_PROTOCOL_TYPES_424_ ((size_t)0U)
#endif
#if defined(CONFIG_MIMC_MF_CLASSIC)
#define MIMC_PROTOCOL_TYPES_MFC_ MIMC_PROTOCOL_TYPE_ITEM_(MIMC_PROTOCOL_NAME_MF_CLASSIC)
#else
#define MIMC_PROTOCOL_TYPES_MFC_ ((size_t)0U)
#endif
#if defined(CONFIG_MIMC_ISO14443_3B)
#define MIMC_PROTOCOL_TYPES_3B_ MIMC_PROTOCOL_TYPE_ITEM_(MIMC_PROTOCOL_NAME_ISO14443_3B)
#else
#define MIMC_PROTOCOL_TYPES_3B_ ((size_t)0U)
#endif
#if defined(CONFIG_MIMC_ISO14443_4B)
#define MIMC_PROTOCOL_TYPES_4B_ MIMC_PROTOCOL_TYPE_ITEM_(MIMC_PROTOCOL_NAME_ISO14443_4B)
#else
#define MIMC_PROTOCOL_TYPES_4B_ ((size_t)0U)
#endif
#if defined(CONFIG_MIMC_FELICA)
#define MIMC_PROTOCOL_TYPES_FELICA_ MIMC_PROTOCOL_TYPE_ITEM_(MIMC_PROTOCOL_NAME_FELICA)
#else
#define MIMC_PROTOCOL_TYPES_FELICA_ ((size_t)0U)
#endif
#if defined(CONFIG_MIMC_ISO15693_3)
#define MIMC_PROTOCOL_TYPES_15693_ MIMC_PROTOCOL_TYPE_ITEM_(MIMC_PROTOCOL_NAME_ISO15693_3)
#else
#define MIMC_PROTOCOL_TYPES_15693_ ((size_t)0U)
#endif
#if defined(CONFIG_MIMC_SLIX)
#define MIMC_PROTOCOL_TYPES_SLIX_ MIMC_PROTOCOL_TYPE_ITEM_(MIMC_PROTOCOL_NAME_SLIX)
#else
#define MIMC_PROTOCOL_TYPES_SLIX_ ((size_t)0U)
#endif
/** Bytes the ISO-DEP protocols of this build add to the types comment
 *  (the ", " and the name of each: 4A, Type 4, DESFire, EMV, Aliro, Plus and
 *  424). A protocol's text bound that counts that comment adds it.
 */
#define MIMC_PROTOCOL_TYPES_ISODEP_LEN                                                  \
	(MIMC_PROTOCOL_TYPES_4A_ + MIMC_PROTOCOL_TYPES_T4_ + MIMC_PROTOCOL_TYPES_DF_ +       \
	 MIMC_PROTOCOL_TYPES_EMV_ + MIMC_PROTOCOL_TYPES_ALIRO_ + MIMC_PROTOCOL_TYPES_MFP_ +   \
	 MIMC_PROTOCOL_TYPES_424_)
/** The same for the six remaining names (", MIFARE Classic, ISO14443-3B,
 *  ISO14443-4B, FeliCa, ISO15693-3, SLIX") by Kconfig. Written to the comment
 *  once built() is on; MIMC_PROTOCOL_TYPES_LEN counts both.
 */
#define MIMC_PROTOCOL_TYPES_P5_LEN                                                      \
	(MIMC_PROTOCOL_TYPES_MFC_ + MIMC_PROTOCOL_TYPES_3B_ + MIMC_PROTOCOL_TYPES_4B_ +      \
	 MIMC_PROTOCOL_TYPES_FELICA_ + MIMC_PROTOCOL_TYPES_15693_ + MIMC_PROTOCOL_TYPES_SLIX_)
/** Every name after the first two in the "# Device type can be" comment of this
 *  build: the ISO-DEP names and the six remaining names. The text bound of
 *  every protocol whose file counts the comment adds this.
 */
#define MIMC_PROTOCOL_TYPES_LEN (MIMC_PROTOCOL_TYPES_ISODEP_LEN + MIMC_PROTOCOL_TYPES_P5_LEN)

#endif /* PROTOCOLS_NFC_PROTOCOL_LIST_NAMES_H_ */
