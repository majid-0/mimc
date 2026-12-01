/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/** @file type4.h
 *  NFC Forum Type 4 Tag (T4T) card model: the 4A identity, the capability
 *  container (CC) values and the NDEF message (L2 data model, public). Child
 *  of iso14443_4a. Pure data: every function is thread any and the caller
 *  owns the struct. Needs CONFIG_MIMC_TYPE4 (the message buffer is sized by
 *  CONFIG_MIMC_TYPE4_NDEF_MAX). The ".nfc" loader, the reader and the
 *  card-emulation filter are private (mimc/src/protocols/type4/).
 *  See mimc/src/protocols/type4/API.md.
 */

#ifndef MIMC_PROTOCOLS_TYPE4_H_
#define MIMC_PROTOCOLS_TYPE4_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <mimc/protocols/iso14443_4a.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Size of the CC file this module reads and builds in bytes (CCLEN 000Fh,
 *  one NDEF File Control TLV).
 *  @ingroup nfc_proto_type4
 */
#define TYPE4_CC_SIZE 15U

/** Mapping version emulated by default: 2.0 (major nibble 2).
 *  @ingroup nfc_proto_type4
 */
#define TYPE4_VERSION_DEFAULT 0x20U

/** Ids of the emulated card's NDEF file and CC file.
 *  @ingroup nfc_proto_type4
 */
#define TYPE4_NDEF_FILE_ID_DEFAULT 0xE104U /**< NDEF file id */
#define TYPE4_CC_FILE_ID           0xE103U /**< CC file id */

/** CC read/write access byte values.
 *  @ingroup nfc_proto_type4
 */
#define TYPE4_ACCESS_OPEN 0x00U /**< open */
#define TYPE4_ACCESS_NONE 0xFFU /**< no access */

/** Largest NDEF file the model holds in bytes: NLEN plus NDEF_MAX message
 *  bytes (what the emulated CC advertises as the maximum NDEF file size).
 *  @ingroup nfc_proto_type4
 */
#define TYPE4_NDEF_FILE_MAX ((uint16_t)((uint32_t)CONFIG_MIMC_TYPE4_NDEF_MAX + 2U))

/** Bytes of the NLEN field at the start of the NDEF file.
 *  @ingroup nfc_proto_type4
 */
#define TYPE4_NLEN_SIZE 2U

/** Emulation defaults for MLe and MLc, in bytes (the loader's, before a
 *  listener clamps them to its level): a short R-APDU holding Le data bytes,
 *  and a short-form UPDATE BINARY (5-byte header, Lc at most 255).
 *  TYPE4_APDU_MAX_U is the APDU bound as an unsigned value.
 *  @ingroup nfc_proto_type4
 */
#define TYPE4_APDU_MAX_U ((uint32_t)CONFIG_MIMC_ISO14443_4A_APDU_MAX)
/** Default MLe in bytes: APDU bound minus 2.
 *  @ingroup nfc_proto_type4
 */
#define TYPE4_MLE_DEFAULT ((uint16_t)(TYPE4_APDU_MAX_U - 2U))
/** Default MLc in bytes: APDU bound minus 5, at most 255.
 *  @ingroup nfc_proto_type4
 */
#define TYPE4_MLC_DEFAULT ((uint16_t)(((TYPE4_APDU_MAX_U - 5U) < 255U) ? (TYPE4_APDU_MAX_U - 5U) : 255U))

/** Type 4 Tag model. Caller-owned; no heap.
 *  @ingroup nfc_proto_type4
 */
struct type4_data {
	struct iso14443_4a_data iso14443_4a; /**< the 4A identity (UID, ATQA, SAK, ATS) */
	uint8_t t4t_version;   /**< CC[2], 0x20 for v2.0 */
	uint16_t mle;          /**< CC: maximum Le (bytes of one READ BINARY) */
	uint16_t mlc;          /**< CC: maximum Lc (bytes of one UPDATE BINARY) */
	uint16_t ndef_file_id; /**< CC: NDEF file id (E104h by default) */
	uint16_t ndef_max_len; /**< CC: maximum NDEF file size, NLEN included */
	uint8_t read_lock;     /**< CC read access: 00h open */
	uint8_t write_lock;    /**< CC write access: 00h open, FFh none */
	uint16_t ndef_len;     /**< NLEN on the card (the message length) */
	uint16_t ndef_read;    /**< valid bytes in ndef[]; < ndef_len for a partial card */
	uint8_t ndef[CONFIG_MIMC_TYPE4_NDEF_MAX]; /**< the NDEF message: no NLEN, no TLV */
};

/** Zero every field.
 *  @param d  caller-owned, filled
 *  @note Thread: any.
 *  @ingroup nfc_proto_type4
 */
void type4_reset(struct type4_data *d);

/** Compare two card models: the 4A parts equal, same ndef_len, same ndef_read
 *  and ndef[0..ndef_read) equal. The CC values (mle, mlc, ndef_file_id,
 *  ndef_max_len, the locks) are not compared.
 *  @param a  borrowed
 *  @param b  borrowed
 *  @return true if equal; false otherwise, and for an ndef_read above
 *          CONFIG_MIMC_TYPE4_NDEF_MAX (an invalid model is never equal)
 *  @note Thread: any.
 *  @ingroup nfc_proto_type4
 */
bool type4_is_equal(const struct type4_data *a, const struct type4_data *b);

/** Build the 15-byte CC file from the model: 00 0F, version, MLe, MLc,
 *  04 06, file id, maximum NDEF file size, read and write access.
 *  @param d   borrowed
 *  @param cc  caller-owned, TYPE4_CC_SIZE bytes, filled on 0
 *  @return 0; -EINVAL a value the CC cannot carry: version major nibble not
 *          1..3, MLe < 15, MLc < 1, maximum size < 5, or a reserved file id
 *          (0000, E102, E103, 3F00, 3FFF, FFFF)
 *  @note Thread: any.
 *  @ingroup nfc_proto_type4
 */
int type4_cc_build(const struct type4_data *d, uint8_t cc[TYPE4_CC_SIZE]);

/** Parse a CC file of @p n bytes: version, MLe, MLc and the first NDEF File
 *  Control TLV (T 04, L 06) inside min(CCLEN, n); other TLVs are skipped
 *  (L FFh is a 2-byte length).
 *  @param d   caller-owned; the CC fields are filled on 0, unchanged on error
 *  @param cc  borrowed
 *  @param n   length of @p cc in bytes
 *  @return 0; -EBADMSG @p n < 15, CCLEN < 15, version major nibble not 1..3,
 *          MLe < 15, MLc < 1, no NDEF File Control TLV inside the CC (the
 *          first TLV with T 04 decides: its L must be 06 and it must fit), a
 *          reserved file id, or a maximum size < 5
 *  @note Thread: any.
 *  @ingroup nfc_proto_type4
 */
int type4_cc_parse(struct type4_data *d, const uint8_t *cc, size_t n);

#ifdef __cplusplus
}
#endif

#endif /* MIMC_PROTOCOLS_TYPE4_H_ */
