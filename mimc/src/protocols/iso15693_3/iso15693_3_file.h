/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/** @file iso15693_3_file.h
 *  Private ".nfc" text I/O for the ISO15693-3 model. Keys are
 *  the Flipper Zero firmware's (iso15693_3.c:13-21): UID (device header, here a protocol key as
 *  in 3A), DSFID, AFI, IC Reference, Lock DSFID, Lock AFI, Block Count (decimal),
 *  Block Size (hex), Data Content and Security Status (streamed long lines).
 *  One key is ours: "Blocks Read", written only for a partial card.
 *  Thread: any. See API.md.
 */

#ifndef MIMC_PROTOCOLS_ISO15693_3_ISO15693_3_FILE_H_
#define MIMC_PROTOCOLS_ISO15693_3_ISO15693_3_FILE_H_

#include <stddef.h>
#include <stdint.h>

#include <mimc/mimc_file.h>
#include <mimc/protocols/iso15693_3.h>

#include "util/mimc_kv.h"

#ifdef __cplusplus
extern "C" {
#endif

/** Required-key bits (struct mimc_file_req.seen). */
#define ISO15693_3_REQ_UID    ((uint32_t)1U << 0)
#define ISO15693_3_REQ_COUNT  ((uint32_t)1U << 1)
#define ISO15693_3_REQ_SIZE   ((uint32_t)1U << 2)
#define ISO15693_3_REQ_DATA   ((uint32_t)1U << 3)
#define ISO15693_3_REQ_SEC    ((uint32_t)1U << 4)
#define ISO15693_3_REQ_BREAD  ((uint32_t)1U << 5)

/** Bytes of the whole ".nfc" file text (LF endings) for a card of @p blocks x
 *  @p bsize: about 700 B of header and comments, "XX " per data byte and per
 *  status byte. A save writes block_count x block_size bytes even when the card is
 *  partial, so a partial 256 x 32 B card needs ISO15693_3_FILE_TEXT_PARTIAL_MAX. */
#define ISO15693_3_FILE_TEXT(blocks, bsize)                                            \
	((size_t)700U + ((size_t)3U * (size_t)(blocks) * (size_t)(bsize)) +            \
	 ((size_t)3U * (size_t)(blocks)))

/** The text of the largest card this build keeps whole (its ceilings). */
#define ISO15693_3_FILE_TEXT_MAX                                                       \
	((size_t)700U +                                                                \
	 ((size_t)3U * (size_t)CONFIG_MIMC_ISO15693_3_MAX_BLOCKS *                   \
	  ((size_t)CONFIG_MIMC_ISO15693_3_DATA_MAX /                                 \
	   (size_t)CONFIG_MIMC_ISO15693_3_MAX_BLOCKS)) +                             \
	 ((size_t)3U * (size_t)CONFIG_MIMC_ISO15693_3_MAX_BLOCKS))

/** The text of a partial 256 x 32 B card (the largest 15693 card): a RAM slot
 *  smaller than this gives -ENOSPC (old file kept); use the FS backend or a
 *  larger MIMC_STORAGE_RAM_SLOT_SIZE. */
#define ISO15693_3_FILE_TEXT_PARTIAL_MAX ISO15693_3_FILE_TEXT(256U, 32U)

/** Consume one short ".nfc" line of this protocol (Data Content and Security
 *  Status too, when short) and, on 0, record the key in @p req. On error @p d is
 *  unchanged except by a partly consumed value line. A repeated key and "Data
 *  Content" before "Block Count" and "Block Size" (or "Security Status" before
 *  "Data Content") are -EBADMSG.
 *  @return 0 consumed; -ENOENT not a key of this protocol; -EBADMSG bad value
 *  @param d caller-owned  @param l borrowed  @param version unused
 *  @param req caller-owned, updated on 0 */
int iso15693_3_load_line_req(struct iso15693_3_data *d, const struct mimc_kv_line *l,
			     uint32_t version, struct mimc_file_req *req);

/** @return 0 if UID was seen, Block Count and Block Size came together or not
 *  at all, and Data Content came with them; -EBADMSG otherwise.
 *  @param req borrowed */
int iso15693_3_load_check(const struct mimc_file_req *req);

/** Long-line hooks (mimc_card_parse_part). "Data Content" streams
 *  into d->data (cap MIN(total, DATA_MAX)) and "Security Status" into
 *  d->security (cap MIN(Block Count, MAX_BLOCKS)).
 *  @return 0 streaming into *dst, *cap; -EMSGSIZE a key of ours that is never
 *          long (or a streamed key out of order); -ENOENT any other key */
int iso15693_3_load_hex_begin(struct iso15693_3_data *d, const struct mimc_kv_line *key,
			      uint8_t **dst, size_t *cap, struct mimc_file_req *req);

/** The streamed value is in: @p n bytes (at most cap + 1: cap + 1 means it
 *  did not fit, a partial card).
 *  @return 0; -EBADMSG the byte count is not the card's */
int iso15693_3_load_hex_end(struct iso15693_3_data *d, const struct mimc_kv_line *key, size_t n,
			    struct mimc_file_req *req);

/** Write the ISO15693-3 section (Flipper iso15693_3_save). A partial card
 *  (blocks_read < block_count) is written whole: unread blocks as 00, plus
 *  "Blocks Read" so the load restores it exactly.
 *  @return 0; -EINVAL inconsistent model (block_count set, block_size 0 or
 *          blocks_read > block_count); the sink's error
 *  @param d borrowed */
int iso15693_3_save(const struct iso15693_3_data *d, mimc_line_sink sink, void *ctx);

#ifdef __cplusplus
}
#endif

#endif /* MIMC_PROTOCOLS_ISO15693_3_ISO15693_3_FILE_H_ */
