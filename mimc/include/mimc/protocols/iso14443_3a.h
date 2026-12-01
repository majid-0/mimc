/*
 * Derived from Flipper Zero firmware (GPL-3.0-only; its file has no copyright line):
 * lib/nfc/protocols/iso14443_3a/iso14443_3a.h
 * Modified by Majid Ahmed, 2026: ported to Zephyr and zephyr-nfc-stack.
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-only
 */

/** @file iso14443_3a.h
 *  ISO/IEC 14443-3 type A card model: UID, ATQA, SAK (L2 data model, public).
 *  Pure data: every function is thread any and the caller owns the struct.
 *  The ".nfc" line loader, the poller and the listener are private
 *  (mimc/src/protocols/iso14443_3a/). See mimc/src/protocols/iso14443_3a/API.md.
 */

#ifndef MIMC_PROTOCOLS_ISO14443_3A_H_
#define MIMC_PROTOCOLS_ISO14443_3A_H_

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Longest UID: triple size, cascade level 3.
 *  @ingroup nfc_proto_iso14443_3a
 */
#define ISO14443_3A_UID_MAX 10U

/** Last ".nfc" format version that stores ATQA in on-air order; later
 *  versions store it byte-swapped (as Flipper does).
 *  @ingroup nfc_proto_iso14443_3a
 */
#define ISO14443_3A_ATQA_ONAIR_FORMAT_VERSION 2U

/** Type A card model (UID, ATQA, SAK). Caller-owned; no heap.
 *  @ingroup nfc_proto_iso14443_3a
 */
struct iso14443_3a_data {
	uint8_t uid[ISO14443_3A_UID_MAX]; /**< UID bytes; only the first uid_len are valid */
	uint8_t uid_len;  /**< UID length in bytes: 0 (reset), 4, 7 or 10 */
	uint8_t atqa[2];  /**< ATQA in on-air order: {0x44, 0x00} for NTAG */
	uint8_t sak;      /**< SAK byte of the last cascade level */
};

/** Zero every field.
 *  @param d  caller-owned, filled
 *  @note Thread: any.
 *  @ingroup nfc_proto_iso14443_3a
 */
void iso14443_3a_reset(struct iso14443_3a_data *d);

/** Copy a card model.
 *  @param dst  caller-owned, filled
 *  @param src  borrowed
 *  @note Thread: any.
 *  @ingroup nfc_proto_iso14443_3a
 */
void iso14443_3a_copy(struct iso14443_3a_data *dst, const struct iso14443_3a_data *src);

/** Compare two card models: same uid_len, same first uid_len UID bytes, same
 *  ATQA and same SAK.
 *  @param a  borrowed
 *  @param b  borrowed
 *  @return true if equal; false if any field differs, or if uid_len is above
 *          ISO14443_3A_UID_MAX (an invalid model is never equal)
 *  @note Thread: any.
 *  @ingroup nfc_proto_iso14443_3a
 */
bool iso14443_3a_is_equal(const struct iso14443_3a_data *a, const struct iso14443_3a_data *b);

#ifdef __cplusplus
}
#endif

#endif /* MIMC_PROTOCOLS_ISO14443_3A_H_ */
