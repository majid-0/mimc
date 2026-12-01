/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/** @file type4_priv.h
 *  Helpers shared by the Type 4 sources (private to protocols/type4/). */

#ifndef MIMC_PROTOCOLS_TYPE4_TYPE4_PRIV_H_
#define MIMC_PROTOCOLS_TYPE4_TYPE4_PRIV_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <mimc/protocols/type4.h>

/** NDEF file ids a CC may carry: not the reserved 0000h, E102h, E103h (the CC),
 *  3F00h (MF), 3FFFh, FFFFh (NFC Forum T4T, file identifiers). */
static inline bool type4_file_id_ok(uint16_t id)
{
	return (id != 0x0000U) && (id != 0xE102U) && (id != TYPE4_CC_FILE_ID) && (id != 0x3F00U) &&
	       (id != 0x3FFFU) && (id != 0xFFFFU);
}

/** The fields of a valid CC (T4T 7.5.2). */
struct type4_cc_fields {
	uint8_t version;
	uint16_t mle;
	uint16_t mlc;
	uint16_t file_id;
	uint16_t max_len;
	uint8_t read_lock;
	uint8_t write_lock;
};

/** Decode a CC of @p n bytes into @p f: the test of type4_cc_parse, but the
 *  card model is not touched (the writer holds no model of the card).
 *  @return 0 valid, @p f filled; -EBADMSG not, @p f unchanged
 *  @param cc borrowed  @param f caller-owned
 */
int type4_cc_decode(const uint8_t *cc, size_t n, struct type4_cc_fields *f);

/** Is @p cc (@p n bytes read from the CC file) a valid Type 4 CC: the same test as
 *  type4_cc_parse (CCLEN >= 15, mapping version, an NDEF File Control TLV inside CCLEN,
 *  values in range), but stores nothing. Used by the Type 4 detect (type4_nfcs_detect()).
 *  @return 0 valid; -EBADMSG not
 */
int type4_cc_check(const uint8_t *cc, size_t n);

#endif /* MIMC_PROTOCOLS_TYPE4_TYPE4_PRIV_H_ */
