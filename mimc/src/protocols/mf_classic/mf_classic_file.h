/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/** @file mf_classic_file.h
 *  Private ".nfc" text I/O for the Classic model. the Flipper Zero firmware's
 *  keys: "Mifare Classic type", "Data format version" (2), "Block n"
 *  with bytes "XX" or "??". Thread: any. See API.md.
 */

#ifndef MIMC_PROTOCOLS_MF_CLASSIC_MF_CLASSIC_FILE_H_
#define MIMC_PROTOCOLS_MF_CLASSIC_MF_CLASSIC_FILE_H_

#include <stddef.h>
#include <stdint.h>

#include <mimc/mimc_file.h>
#include <mimc/protocols/mf_classic.h>

#include "util/mimc_kv.h"
#include "protocols/mimc_protocols.h"

#ifdef __cplusplus
extern "C" {
#endif

/** Upper bound of the whole ".nfc" file of a 4K card (LF endings): header, 3A
 *  and Classic keys, the ISO-DEP names in the types comment, and 256 "Block n"
 *  lines of at most 59 bytes. */
#define MF_CLASSIC_FILE_TEXT_MAX \
	((size_t)700U + MIMC_PROTOCOL_TYPES_LEN + ((size_t)256U * 59U))

/** Flipper Zero file value "Mifare Classic type": "MINI", "1K", "4K"; NULL if unknown. */
const char *mf_classic_type_key(uint8_t type);

/** Consume one ".nfc" line: the 3A keys first, then "Device type" (only
 *  "Mifare Classic"), "Mifare Classic type", "Data format version", "Block n".
 *  A block's "??" bytes stay unknown (zero); a block past the model's
 *  MAX_BLOCKS is checked and dropped. On error @p d is unchanged.
 *  @return 0 consumed; -ENOENT not ours; -EBADMSG bad value; -ENOTSUP unknown type */
int mf_classic_load_line(struct mf_classic_data *d, const struct mimc_kv_line *l, uint32_t version);

/** As mf_classic_load_line, and on 0 records the key in @p req. "Block n" must
 *  come in order from 0, after the type; a repeated key is -EBADMSG. */
int mf_classic_load_line_req(struct mf_classic_data *d, const struct mimc_kv_line *l,
			     uint32_t version, struct mimc_file_req *req);

/** Required keys: the 3A keys, "Mifare Classic type" and every "Block n" of the
 *  type. A file without "Data format version" 2 or later is old format: every
 *  key and block is then unknown (Flipper).
 *  @return 0, or -EBADMSG */
int mf_classic_load_check(const struct mimc_file_req *req, struct mf_classic_data *d);

/** No Classic key streams (lines are 47 bytes): -EMSGSIZE for one of ours,
 *  else the 3A answer. */
int mf_classic_load_hex_begin(struct mf_classic_data *d, const struct mimc_kv_line *key,
			      uint8_t **dst, size_t *cap, struct mimc_file_req *req);
/** Never reached. @return -EBADMSG */
int mf_classic_load_hex_end(struct mf_classic_data *d, const struct mimc_kv_line *key, size_t n,
			    struct mimc_file_req *req);

/** Write the Classic section: the 3A section, "# Mifare Classic specific data",
 *  "Mifare Classic type", "Data format version: 2", the blocks comment, then
 *  "Block 0" .. "Block blocks_total-1" with "??" for unknown bytes and for every
 *  block past the model's ceiling.
 *  @return 0; -EINVAL unknown type; the sink's error */
int mf_classic_save(const struct mf_classic_data *d, mimc_line_sink sink, void *ctx);

#ifdef __cplusplus
}
#endif

#endif /* MIMC_PROTOCOLS_MF_CLASSIC_MF_CLASSIC_FILE_H_ */
