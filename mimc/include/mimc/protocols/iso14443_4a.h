/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/** @file iso14443_4a.h
 *  ISO/IEC 14443-4 type A (ISO-DEP) card model: the 3A identity plus the ATS
 *  (TL..Tk) (L2 data model, public). Pure data: every function is thread any
 *  and the caller owns the struct. The ".nfc" loader, the reader and the
 *  card-emulation filter are private (mimc/src/protocols/iso14443_4a/).
 *  See mimc/src/protocols/iso14443_4a/API.md.
 */

#ifndef MIMC_PROTOCOLS_ISO14443_4A_H_
#define MIMC_PROTOCOLS_ISO14443_4A_H_

#include <stdbool.h>
#include <stdint.h>

#include <mimc/protocols/iso14443_3a.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Longest ATS in bytes: TL counts itself (ISO/IEC 14443-4 §5.2.1: TL <= FSD - 2)
 *  and the model's ATS buffer carries 32 bytes.
 *  @ingroup nfc_proto_iso14443_4a
 */
#define ISO14443_4A_ATS_MAX 32U

/** Default FWT in microseconds when the ATS has no TB(1) (FWI 4, §5.2.5).
 *  @ingroup nfc_proto_iso14443_4a
 */
#define ISO14443_4A_FWT_DEFAULT_US 4834U

/** SAK bit 6: the card is compliant with ISO/IEC 14443-4 (ISO/IEC 14443-3
 *  §6.5.3.4).
 *  @ingroup nfc_proto_iso14443_4a
 */
#define ISO14443_4A_SAK_ISO_DEP 0x20U

/** ISO-DEP card model: the 3A identity plus the ATS. Caller-owned; no heap.
 *  @ingroup nfc_proto_iso14443_4a
 */
struct iso14443_4a_data {
	struct iso14443_3a_data iso14443_3a; /**< the 3A identity (UID, ATQA, SAK) */
	uint8_t ats[ISO14443_4A_ATS_MAX]; /**< TL, T0, TA(1), TB(1), TC(1), T1..Tk; no CRC */
	uint8_t ats_len;                  /**< ATS bytes: 0 = none, else ats[0] == ats_len */
};

/** Zero every field (ats_len 0).
 *  @param d  caller-owned, filled
 *  @note Thread: any.
 *  @ingroup nfc_proto_iso14443_4a
 */
void iso14443_4a_reset(struct iso14443_4a_data *d);

/** Copy a card model.
 *  @param dst  caller-owned, filled
 *  @param src  borrowed
 *  @note Thread: any.
 *  @ingroup nfc_proto_iso14443_4a
 */
void iso14443_4a_copy(struct iso14443_4a_data *dst, const struct iso14443_4a_data *src);

/** Compare two card models: the 3A parts equal, same ats_len and the first
 *  ats_len ATS bytes equal.
 *  @param a  borrowed
 *  @param b  borrowed
 *  @return true if equal; false otherwise, and for an ats_len above
 *          ISO14443_4A_ATS_MAX (an invalid model is never equal)
 *  @note Thread: any.
 *  @ingroup nfc_proto_iso14443_4a
 */
bool iso14443_4a_is_equal(const struct iso14443_4a_data *a, const struct iso14443_4a_data *b);

/** Read the card's FSC (largest frame it accepts) from the ATS FSCI.
 *  @param d  borrowed
 *  @return FSC in bytes, CRC included; 32 (FSCI 2) when there is no T0
 *          (ats_len < 2) or the ATS does not parse; FSCI 13..15 read as 4096
 *  @note Thread: any.
 *  @ingroup nfc_proto_iso14443_4a
 */
uint16_t iso14443_4a_fsc(const struct iso14443_4a_data *d);

/** Read the card's frame waiting time from TB(1)'s FWI.
 *  @param d  borrowed
 *  @return FWT in microseconds; ISO14443_4A_FWT_DEFAULT_US without TB(1) or
 *          with an ATS that does not parse; never above
 *          CONFIG_MIMC_ISO14443_4A_WTX_MAX_MS * 1000
 *  @note Thread: any.
 *  @ingroup nfc_proto_iso14443_4a
 */
uint32_t iso14443_4a_fwt_us(const struct iso14443_4a_data *d);

/** Tell whether the SAK announces ISO/IEC 14443-4 (bit ISO14443_4A_SAK_ISO_DEP).
 *  @param a  borrowed; the 3A identity of the card
 *  @return true if SAK bit 0x20 is set
 *  @note Thread: any.
 *  @ingroup nfc_proto_iso14443_4a
 */
bool iso14443_4a_supports_iso_dep(const struct iso14443_3a_data *a);

#ifdef __cplusplus
}
#endif

#endif /* MIMC_PROTOCOLS_ISO14443_4A_H_ */
