/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/** @file type4_file.h
 *  Private ".nfc" text I/O for the Type 4 Tag model. Keys after the
 *  4A keys: "NDEF Data Size" (decimal), "NDEF Data" repeated, 16 bytes a
 *  line, in order (Flipper type_4_tag_i.c:7-8,121-160) and, for a partial
 *  card only, "NDEF Length" (ours). Thread: any. See API.md.
 */

#ifndef MIMC_PROTOCOLS_TYPE4_TYPE4_FILE_H_
#define MIMC_PROTOCOLS_TYPE4_TYPE4_FILE_H_

#include <stddef.h>
#include <stdint.h>

#include <mimc/mimc_file.h>
#include <mimc/protocols/type4.h>

#include "util/mimc_kv.h"
#include "protocols/iso14443_4a/iso14443_4a_file.h"

#ifdef __cplusplus
extern "C" {
#endif

/** Required-key bits of the Type 4 keys (struct mimc_file_req.seen), above the
 *  4A bits. */
#define TYPE4_REQ_SIZE ((uint32_t)1U << 12)
#define TYPE4_REQ_LEN  ((uint32_t)1U << 13)

/** Bytes of "NDEF Data" per line. */
#define TYPE4_FILE_LINE_BYTES 16U

/** Bytes of the whole ".nfc" file mimc_card_serialize writes for a Type 4
 *  card holding @p n message bytes, at its longest: a build with every
 *  protocol (the device header is 188 B + Version and UID, 234 B in all), a 10-byte UID, the full 31-byte
 *  ATS, a partial card's "NDEF Length"; a data line is "NDEF Data: " (11 B)
 *  and 3 B a byte (blank or line ending). Exact for that worst case
 *  (mimc/tests/nfcs_families test_file_text_max_is_exact). */
#define TYPE4_FILE_TEXT_MAX(n)                                                                 \
	((size_t)TYPE4_FILE_FIXED + ((size_t)11U * (((size_t)(n) + 15U) / 16U)) +                \
	 ((size_t)3U * (size_t)(n)))

/** Header, 3A, 4A and Type 4 lines that do not depend on the message. */
#define TYPE4_FILE_FIXED 505U

/** Consume one ".nfc" line: a 3A/4A key (iso14443_4a_load_line_req) or a Type 4
 *  key. "NDEF Data Size" first sets the emulation defaults (version 2.0, MLe,
 *  MLc, E104h, maximum size NDEF_MAX, open access); each "NDEF Data" line
 *  (1..16 bytes) is appended; a line past the declared size is -EBADMSG;
 *  "NDEF Length" (after all the data, >= the declared size) sets ndef_len.
 *  On error @p d is unchanged.
 *  @return 0 consumed; -ENOENT not a key of ours; -EBADMSG bad value,
 *          repeated or out-of-order key, too much data; -ENOTSUP the declared
 *          size exceeds CONFIG_MIMC_TYPE4_NDEF_MAX
 *  @param d caller-owned, filled on 0 (reset it before the first line)
 *  @param l borrowed  @param req caller-owned, updated on 0 (next_index holds
 *         the declared size) */
int type4_load_line_req(struct type4_data *d, const struct mimc_kv_line *l, uint32_t version,
			struct mimc_file_req *req);

/** @return 0 if the 4A keys, "NDEF Data Size" and exactly that many data
 *          bytes were loaded; -EBADMSG otherwise
 *  @param req borrowed  @param d borrowed */
int type4_load_check(const struct mimc_file_req *req, const struct type4_data *d);

/** Long-line hooks: no Type 4 key is long (16 B a line).
 *  @return -EMSGSIZE for a Type 4 key or (through 4A/3A) a key of theirs;
 *          -ENOENT any other key (the parser skips the line)
 *  @param dst @param cap untouched */
int type4_load_hex_begin(struct type4_data *d, const struct mimc_kv_line *key, uint8_t **dst,
			 size_t *cap, struct mimc_file_req *req);

/** Never reached. @return -EBADMSG */
int type4_load_hex_end(struct type4_data *d, const struct mimc_kv_line *key, size_t n,
		       struct mimc_file_req *req);

/** Write the 3A and 4A sections, "# Type 4 Tag specific data", "NDEF Data
 *  Size: <ndef_read>", the data 16 bytes a line and, when ndef_read <
 *  ndef_len, "NDEF Length: <ndef_len>".
 *  @return 0; -EINVAL ndef_read > ndef_len or > NDEF_MAX; the sink's error
 *  @param d borrowed */
int type4_save(const struct type4_data *d, mimc_line_sink sink, void *ctx);

#ifdef __cplusplus
}
#endif

#endif /* MIMC_PROTOCOLS_TYPE4_TYPE4_FILE_H_ */
