/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/** @file mimc_protocol.h
 *  Protocol identifiers and their display names.
 *
 *  The identifiers follow Flipper NfcProtocol order where they overlap; the Plus and 424
 *  slots are appended. The identifiers are plain constants and the name lookup is
 *  usable from any thread. See mimc/src/protocols/API.md.
 *
 *  @ingroup nfc_api_device
 */

#ifndef MIMC_NFC_PROTOCOL_H_
#define MIMC_NFC_PROTOCOL_H_

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Protocol identifiers: typed defines (uint8_t), as NFC_LEVEL_*, so a
 *  protocol value is stored and compared without an enum conversion
 *  (MISRA 10.x). MIMC_PROTOCOL_COUNT is the number of protocols, not a value.
 *  @{
 */
#define MIMC_PROTOCOL_ISO14443_3A   ((uint8_t)0U)  /**< ISO/IEC 14443-3A */
#define MIMC_PROTOCOL_MF_ULTRALIGHT ((uint8_t)1U)  /**< MIFARE Ultralight and NTAG */
#define MIMC_PROTOCOL_ISO14443_4A   ((uint8_t)2U)  /**< ISO/IEC 14443-4A (ISO-DEP) */
#define MIMC_PROTOCOL_TYPE4         ((uint8_t)3U)  /**< NFC Forum Type 4 Tag */
#define MIMC_PROTOCOL_MF_DESFIRE    ((uint8_t)4U)  /**< MIFARE DESFire */
#define MIMC_PROTOCOL_EMV           ((uint8_t)5U)  /**< EMV payment card */
#define MIMC_PROTOCOL_ALIRO         ((uint8_t)6U)  /**< Aliro access credential */
#define MIMC_PROTOCOL_MF_CLASSIC    ((uint8_t)7U)  /**< MIFARE Classic */
#define MIMC_PROTOCOL_ISO14443_3B   ((uint8_t)8U)  /**< ISO/IEC 14443-3B */
#define MIMC_PROTOCOL_ISO14443_4B   ((uint8_t)9U)  /**< ISO/IEC 14443-4B */
#define MIMC_PROTOCOL_FELICA        ((uint8_t)10U) /**< FeliCa */
#define MIMC_PROTOCOL_ISO15693_3    ((uint8_t)11U) /**< ISO/IEC 15693-3 */
#define MIMC_PROTOCOL_SLIX          ((uint8_t)12U) /**< SLIX */
#define MIMC_PROTOCOL_MF_PLUS       ((uint8_t)13U) /**< MIFARE Plus */
#define MIMC_PROTOCOL_NTAG424       ((uint8_t)14U) /**< NTAG 424 DNA */
#define MIMC_PROTOCOL_COUNT         ((uint8_t)15U) /**< number of protocols, not a value */
/** No protocol: an empty (reset) device. */
#define MIMC_PROTOCOL_INVALID       ((uint8_t)0xFFU)
/** @} */

/** Get a protocol's display name.
 *
 *  the Flipper Zero firmware's protocol_name, also the ".nfc" "Device type" value:
 *  "ISO14443-3A", "NTAG/Ultralight", "ISO14443-4A", "Type 4 Tag",
 *  "Mifare DESFire"; EMV and Aliro are ours ("EMV", "Aliro"); the rest follow Flipper:
 *  "Mifare Classic", "ISO14443-3B", "ISO14443-4B", "FeliCa", "ISO15693-3", "SLIX",
 *  "Mifare Plus", "NTAG 424 DNA".
 *
 *  @param p  MIMC_PROTOCOL_*
 *  @return static string; NULL if @p p is not a protocol of this build
 *          (out of range, MIMC_PROTOCOL_INVALID, or its Kconfig is off)
 *          A protocol whose Kconfig is off has no name: "not built" gives NULL. The private
 *          registry (protocols/mimc_protocols.h) follows the same rule in mimc_protocol_info();
 *          its mimc_protocol_row() ignores Kconfig and returns the row of every protocol id.
 *  @note Thread: any.
 *  @ingroup nfc_api_device
 */
const char *mimc_protocol_name(uint8_t p);

#ifdef __cplusplus
}
#endif

#endif /* MIMC_NFC_PROTOCOL_H_ */
