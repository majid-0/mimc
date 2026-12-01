/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/** @file ntag424.h
 *  NTAG 424 DNA card model: the ISO-DEP identity plus the version/UID and the
 *  NDEF file (file 2) an authenticated EV2 read returns (L2 data model,
 *  public). Child of iso14443_4a. Pure data: every function is thread any and
 *  the caller owns the struct. Card emulation is keyless: an emulated card
 *  refuses the authentication and serves only a plain file. The ".nfc"
 *  loader, the reader, the native
 *  file-2 write mode and the card-emulation filter are private
 *  (mimc/src/protocols/ntag424/). The model has no save format, so the write
 *  mode is not wired to L3. See mimc/src/protocols/ntag424/API.md.
 */

#ifndef MIMC_PROTOCOLS_NTAG424_H_
#define MIMC_PROTOCOLS_NTAG424_H_

#include <stdbool.h>
#include <stdint.h>

#include <mimc/protocols/iso14443_4a.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Sizes and ids.
 *  @ingroup nfc_proto_ntag424
 */
#define NTAG424_VERSION_SIZE 28U  /**< GET_VERSION reply length in bytes */
#define NTAG424_UID_SIZE     7U   /**< UID length in bytes */
#define NTAG424_FILE_ID      2U   /**< the NDEF file (CC is 1) */
#define NTAG424_FILE_MAX     256U /**< largest NDEF file the model holds, in bytes */

/** NTAG 424 DNA card model. Caller-owned; no heap.
 *  @ingroup nfc_proto_ntag424
 */
struct ntag424_data {
	struct iso14443_4a_data iso14443_4a;   /**< the 4A identity */
	uint8_t version[NTAG424_VERSION_SIZE]; /**< GET_VERSION: hw, sw, UID, batch */
	bool has_version;                      /**< version holds a reply */
	uint8_t uid[NTAG424_UID_SIZE];         /**< UID from GET_VERSION */
	uint8_t uid_len;                       /**< bytes in uid */
	uint8_t file_comm;  /**< NDEF file communication setting, bits 1..0 */
	uint16_t file_size; /**< bytes valid in file */
	uint8_t file[NTAG424_FILE_MAX]; /**< NDEF file (file 2) content */
};

/** Zero every field.
 *  @param d  caller-owned, filled
 *  @note Thread: any.
 *  @ingroup nfc_proto_ntag424
 */
void ntag424_reset(struct ntag424_data *d);

/** Compare two card models: the 4A identity, has_version, version, UID
 *  (uid_len and its bytes) and the NDEF file (file_comm, file_size and its
 *  bytes) equal.
 *  @param a  borrowed
 *  @param b  borrowed
 *  @return true if equal; false otherwise, and for a uid_len above
 *          NTAG424_UID_SIZE (an invalid model is never equal)
 *  @note Thread: any.
 *  @ingroup nfc_proto_ntag424
 */
bool ntag424_is_equal(const struct ntag424_data *a, const struct ntag424_data *b);

#ifdef __cplusplus
}
#endif

#endif /* MIMC_PROTOCOLS_NTAG424_H_ */
