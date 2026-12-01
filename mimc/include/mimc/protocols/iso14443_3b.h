/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/** @file iso14443_3b.h
 *  ISO/IEC 14443-3 type B card model: PUPI, application data and protocol
 *  info (the ATQB) (L2 data model, public). Pure data: every function is
 *  thread any and the caller owns the struct. The ".nfc" line loader, the
 *  poller and the listener are private (mimc/src/protocols/iso14443_3b/).
 *  See mimc/src/protocols/iso14443_3b/API.md.
 */

#ifndef MIMC_PROTOCOLS_ISO14443_3B_H_
#define MIMC_PROTOCOLS_ISO14443_3B_H_

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** PUPI length in bytes (the ".nfc" file's "UID").
 *  @ingroup nfc_proto_iso14443_3b
 */
#define ISO14443_3B_PUPI_LEN       4U
/** ATQB application data length in bytes.
 *  @ingroup nfc_proto_iso14443_3b
 */
#define ISO14443_3B_APP_DATA_LEN   4U
/** ATQB protocol info length in bytes.
 *  @ingroup nfc_proto_iso14443_3b
 */
#define ISO14443_3B_PROTO_INFO_LEN 3U
/** Default frame FWT of a type B reader, in ms; the floor of every host wait.
 *  @ingroup nfc_proto_iso14443_3b
 */
#define ISO14443_3B_FWT_FRAME_MS   5U

/** Type B card model (the ATQB). Caller-owned; no heap.
 *  @ingroup nfc_proto_iso14443_3b
 */
struct iso14443_3b_data {
	uint8_t pupi[ISO14443_3B_PUPI_LEN];         /**< PUPI, 4 bytes */
	uint8_t app_data[ISO14443_3B_APP_DATA_LEN]; /**< application data, 4 bytes */
	/** [0] bit rate capability, [1] max frame size code (high nibble) and
	 *  protocol type (low nibble), [2] FWI (high nibble), ADC, FO. */
	uint8_t proto_info[ISO14443_3B_PROTO_INFO_LEN];
};

/** Zero every field.
 *  @param d  caller-owned, filled
 *  @note Thread: any.
 *  @ingroup nfc_proto_iso14443_3b
 */
void iso14443_3b_reset(struct iso14443_3b_data *d);

/** Compare two card models: all 11 bytes (PUPI, application data, protocol
 *  info) equal.
 *  @param a  borrowed
 *  @param b  borrowed
 *  @return true if equal
 *  @note Thread: any.
 *  @ingroup nfc_proto_iso14443_3b
 */
bool iso14443_3b_is_equal(const struct iso14443_3b_data *a, const struct iso14443_3b_data *b);

/** Tell whether the card speaks ISO/IEC 14443-4: protocol type bit 0 of the
 *  ATQB (proto_info[1] & 0x01).
 *  @param d  borrowed
 *  @return true if the card supports ISO-DEP
 *  @note Thread: any.
 *  @ingroup nfc_proto_iso14443_3b
 */
bool iso14443_3b_supports_iso_dep(const struct iso14443_3b_data *d);

/** Read the max frame size code (FSCI) of the card: proto_info[1] >> 4.
 *  @param d  borrowed
 *  @return FSCI, 0..15 (a value above 8 is a larger frame than the library uses)
 *  @note Thread: any.
 *  @ingroup nfc_proto_iso14443_3b
 */
uint8_t iso14443_3b_fsci(const struct iso14443_3b_data *d);

/** Read the frame waiting time integer (FWI) of the card: proto_info[2] >> 4.
 *  @param d  borrowed
 *  @return FWI, 0..15
 *  @note Thread: any.
 *  @ingroup nfc_proto_iso14443_3b
 */
uint8_t iso14443_3b_fwi(const struct iso14443_3b_data *d);

#ifdef __cplusplus
}
#endif

#endif /* MIMC_PROTOCOLS_ISO14443_3B_H_ */
