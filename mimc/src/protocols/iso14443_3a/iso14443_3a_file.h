/*
 * Derived from Flipper Zero firmware (GPL-3.0-only; its file has no copyright line):
 * lib/nfc/protocols/iso14443_3a/iso14443_3a.h
 * Modified by Majid Ahmed, 2026: ported to Zephyr and zephyr-nfc-stack.
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-only
 */

/** @file iso14443_3a_file.h
 *  Private ".nfc" text I/O for the 3A model (the model is public
 *  in <mimc/protocols/iso14443_3a.h>, file parsing stays private). Thread: any.
 *  See API.md.
 */

#ifndef MIMC_PROTOCOLS_ISO14443_3A_ISO14443_3A_FILE_H_
#define MIMC_PROTOCOLS_ISO14443_3A_ISO14443_3A_FILE_H_

#include <stddef.h>
#include <stdint.h>

#include <mimc/mimc_file.h>
#include <mimc/protocols/iso14443_3a.h>

#include "util/mimc_kv.h"

#ifdef __cplusplus
extern "C" {
#endif

/** Consume one ".nfc" line if it is "UID", "ATQA" or "SAK".
 *  UID: 4, 7 or 10 hex bytes. ATQA: 2 bytes, on-air order in the file for
 *  @p version <= ISO14443_3A_ATQA_ONAIR_FORMAT_VERSION, byte-swapped after.
 *  SAK: 1 byte. On error @p d is unchanged.
 *  @return 0 consumed, -ENOENT not a 3A key, -EBADMSG bad value
 *  @param d  caller-owned, filled on 0
 *  @param l  borrowed */
int iso14443_3a_load_line(struct iso14443_3a_data *d, const struct mimc_kv_line *l,
			  uint32_t version);

/** Required-key bits of a strict load (struct mimc_file_req.seen). A child
 *  protocol uses the bits above ISO14443_3A_REQ_ALL for its own keys. */
#define ISO14443_3A_REQ_UID  ((uint32_t)1U << 0)
#define ISO14443_3A_REQ_ATQA ((uint32_t)1U << 1)
#define ISO14443_3A_REQ_SAK  ((uint32_t)1U << 2)
#define ISO14443_3A_REQ_ALL  (ISO14443_3A_REQ_UID | ISO14443_3A_REQ_ATQA | ISO14443_3A_REQ_SAK)

/** As iso14443_3a_load_line, and on 0 records the key in @p req
 *  (ISO14443_3A_REQ_UID, _ATQA or _SAK in req->seen). A key already seen is
 *  -EBADMSG (no last-wins) and @p d stays unchanged.
 *  @return as iso14443_3a_load_line, plus -EBADMSG for a repeated key
 *  @param d    caller-owned, filled on 0
 *  @param l    borrowed
 *  @param req  caller-owned, updated on 0
 */
int iso14443_3a_load_line_req(struct iso14443_3a_data *d, const struct mimc_kv_line *l,
			      uint32_t version, struct mimc_file_req *req);

/** @return 0 if UID, ATQA and SAK were all seen, else -EBADMSG.
 *  @param req borrowed */
int iso14443_3a_load_check(const struct mimc_file_req *req);

/** Long-line hooks (mimc_card_parse_part): a line longer than
 *  MIMC_DEVICE_LINE_MAX in the body. 3A has no streamable key (UID, ATQA,
 *  SAK are short), so begin never streams; end is never reached. Both exist
 *  so every protocol has the same hooks.
 *  @return -EMSGSIZE for "UID", "ATQA", "SAK" (a 3A key that is never long:
 *          the line is refused); -ENOENT any other key (not 3A's: the
 *          parser skips the line, as a short unknown key)
 *  @param d unused  @param key borrowed  @param dst @param cap untouched
 *  @param req unused */
int iso14443_3a_load_hex_begin(struct iso14443_3a_data *d, const struct mimc_kv_line *key,
			       uint8_t **dst, size_t *cap, struct mimc_file_req *req);

/** See iso14443_3a_load_hex_begin: never reached. @return -EBADMSG */
int iso14443_3a_load_hex_end(struct iso14443_3a_data *d, const struct mimc_kv_line *key, size_t n,
			     struct mimc_file_req *req);

/** Write the 3A section (Flipper iso14443_3a_save): "# ISO14443-3A specific
 *  data", "ATQA: <atqa[1]> <atqa[0]>" (Flipper writes it MSB first), "SAK".
 *  The UID is written by the device header, not here.
 *  @return 0 or the sink's error  @param d borrowed */
int iso14443_3a_save(const struct iso14443_3a_data *d, mimc_line_sink sink, void *ctx);

#ifdef __cplusplus
}
#endif

#endif /* MIMC_PROTOCOLS_ISO14443_3A_ISO14443_3A_FILE_H_ */
