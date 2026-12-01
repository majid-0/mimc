/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/** @file iso14443_4b.h
 *  ISO/IEC 14443-4 type B (ISO-DEP) card model: the 3B identity and nothing
 *  more (a type B card has no ATS; its frame size and FWT are in the ATQB)
 *  (L2 data model, public). Pure data: every function is thread any and the
 *  caller owns the struct. The ".nfc" loader, the reader and the
 *  card-emulation filter are private (mimc/src/protocols/iso14443_4b/).
 *  See mimc/src/protocols/iso14443_4b/API.md.
 */

#ifndef MIMC_PROTOCOLS_ISO14443_4B_H_
#define MIMC_PROTOCOLS_ISO14443_4B_H_

#include <stdbool.h>
#include <stdint.h>

#include <mimc/protocols/iso14443_3b.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Largest frame size code a type B card may announce (ISO/IEC 14443-3 §7.9:
 *  9..15 are RFU and read as this: 256 bytes).
 *  @ingroup nfc_proto_iso14443_4b
 */
#define ISO14443_4B_FSCI_MAX 8U

/** ISO-DEP type B card model: the 3B identity. Caller-owned; no heap.
 *  @ingroup nfc_proto_iso14443_4b
 */
struct iso14443_4b_data {
	struct iso14443_3b_data iso14443_3b; /**< the 3B identity (the ATQB) */
};

/** Zero every field.
 *  @param d  caller-owned, filled
 *  @note Thread: any.
 *  @ingroup nfc_proto_iso14443_4b
 */
void iso14443_4b_reset(struct iso14443_4b_data *d);

/** Compare two card models: the 3B parts (11 bytes) equal.
 *  @param a  borrowed
 *  @param b  borrowed
 *  @return true if equal
 *  @note Thread: any.
 *  @ingroup nfc_proto_iso14443_4b
 */
bool iso14443_4b_is_equal(const struct iso14443_4b_data *a, const struct iso14443_4b_data *b);

/** Read the card's FSC (largest frame it accepts) from the ATQB max frame
 *  size code (proto_info[1] >> 4).
 *  @param d  borrowed
 *  @return FSC in bytes, CRC_B included; codes above ISO14443_4B_FSCI_MAX
 *          (RFU) read as 256, not as the type A 4096
 *  @note Thread: any.
 *  @ingroup nfc_proto_iso14443_4b
 */
uint16_t iso14443_4b_fsc(const struct iso14443_4b_data *d);

/** Read the card's frame waiting time from the ATQB FWI (proto_info[2] >> 4).
 *  @param d  borrowed
 *  @return FWT in microseconds; an FWI above 14 reads as 4; never above
 *          CONFIG_MIMC_ISO14443_4B_WTX_MAX_MS * 1000
 *  @note Thread: any.
 *  @ingroup nfc_proto_iso14443_4b
 */
uint32_t iso14443_4b_fwt_us(const struct iso14443_4b_data *d);

#ifdef __cplusplus
}
#endif

#endif /* MIMC_PROTOCOLS_ISO14443_4B_H_ */
