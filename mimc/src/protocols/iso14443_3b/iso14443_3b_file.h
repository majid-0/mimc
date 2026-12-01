/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/** @file iso14443_3b_file.h
 *  Private ".nfc" text I/O for the 3B model. Thread: any.
 *  See API.md.
 */

#ifndef MIMC_PROTOCOLS_ISO14443_3B_ISO14443_3B_FILE_H_
#define MIMC_PROTOCOLS_ISO14443_3B_ISO14443_3B_FILE_H_

#include <stddef.h>
#include <stdint.h>

#include <mimc/mimc_file.h>
#include <mimc/protocols/iso14443_3b.h>

#include "util/mimc_kv.h"

#ifdef __cplusplus
extern "C" {
#endif

/** Consume one ".nfc" line if it is "UID" (the PUPI, 4 bytes),
 *  "Application data" (4 bytes) or "Protocol info" (3 bytes). On error @p d
 *  is unchanged.
 *  @return 0 consumed, -ENOENT not a 3B key, -EBADMSG bad value
 *  @param d  caller-owned, filled on 0
 *  @param l  borrowed */
int iso14443_3b_load_line(struct iso14443_3b_data *d, const struct mimc_kv_line *l);

/** Required-key bits of a strict load (struct mimc_file_req.seen). A child
 *  protocol uses the bits above ISO14443_3B_REQ_ALL for its own keys. */
#define ISO14443_3B_REQ_UID        ((uint32_t)1U << 0)
#define ISO14443_3B_REQ_APP_DATA   ((uint32_t)1U << 1)
#define ISO14443_3B_REQ_PROTO_INFO ((uint32_t)1U << 2)
#define ISO14443_3B_REQ_ALL                                                                 \
	(ISO14443_3B_REQ_UID | ISO14443_3B_REQ_APP_DATA | ISO14443_3B_REQ_PROTO_INFO)

/** As iso14443_3b_load_line, and on 0 records the key in @p req; a key seen
 *  twice is -EBADMSG (no last-wins; @p d unchanged).
 *  @param req caller-owned, updated on 0 */
int iso14443_3b_load_line_req(struct iso14443_3b_data *d, const struct mimc_kv_line *l,
			      struct mimc_file_req *req);

/** @return 0 if UID, Application data and Protocol info were all seen, else
 *  -EBADMSG. @param req borrowed */
int iso14443_3b_load_check(const struct mimc_file_req *req);

/** Long-line hooks: 3B has no streamable key, so @p key is never
 *  accepted. Both exist so every protocol has the same hooks.
 *  @return -ENOENT (not a streamable 3B key: the parser skips a long unknown
 *          line and refuses a long line of a 3B key as it does any other)
 *  @param d unused  @param key borrowed  @param dst @param cap untouched
 *  @param req unused */
int iso14443_3b_load_hex_begin(struct iso14443_3b_data *d, const struct mimc_kv_line *key,
			       uint8_t **dst, size_t *cap, struct mimc_file_req *req);

/** See iso14443_3b_load_hex_begin: never reached. @return -EBADMSG */
int iso14443_3b_load_hex_end(struct iso14443_3b_data *d, const struct mimc_kv_line *key, size_t n,
			     struct mimc_file_req *req);

/** Write the 3B section: "# ISO14443-3B specific data", "Application data",
 *  "Protocol info". The UID (the PUPI) is written by the device header, not
 *  here.
 *  @return 0 or the sink's error  @param d borrowed */
int iso14443_3b_save(const struct iso14443_3b_data *d, mimc_line_sink sink, void *ctx);

#ifdef __cplusplus
}
#endif

#endif /* MIMC_PROTOCOLS_ISO14443_3B_ISO14443_3B_FILE_H_ */
