/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/** @file mf_plus_file.h
 *  Private ".nfc" text I/O for the MIFARE Plus model: the 4A identity, the
 *  GET_VERSION bytes, Card Type, Security Level and Memory Size. No key is
 *  ever written. Thread: any. See API.md.
 */

#ifndef MIMC_PROTOCOLS_MF_PLUS_MF_PLUS_FILE_H_
#define MIMC_PROTOCOLS_MF_PLUS_MF_PLUS_FILE_H_

#include <stddef.h>
#include <stdint.h>

#include <zephyr/sys/util.h>

#include <mimc/mimc_file.h>
#include <mimc/protocols/mf_plus.h>

#include "util/mimc_kv.h"

#ifdef __cplusplus
extern "C" {
#endif

#if defined(CONFIG_MIMC_MF_PLUS_EMULATION)
/** Bytes (LF line endings) of the longest ".nfc" text of a Plus card: the
 *  4A/Plus header and read state, plus "Blocks data" as one streamed hex
 *  value of MF_PLUS_BLOCKS_4K * 16 B. A bound, not an exact worst case.
 */
#define MF_PLUS_FILE_TEXT_MAX ((size_t)1024U + ((size_t)MF_PLUS_BLOCKS_4K * 16U * 3U) + 512U)

#if defined(CONFIG_MIMC_STORAGE_RAM)
BUILD_ASSERT(MF_PLUS_FILE_TEXT_MAX <= (size_t)CONFIG_MIMC_STORAGE_RAM_SLOT_SIZE,
	     "MIMC_STORAGE_RAM_SLOT_SIZE below the largest Plus text of this build");
#endif
#endif

/** Consume one ".nfc" line (a 4A key or one of the four Plus keys).
 *  @return 0; -ENOENT a key the 4A part does not know either (skipped);
 *          -EBADMSG a malformed value; -EINVAL a bad argument
 *  @param d caller-owned  @param l borrowed  @param version file version
 *  @param req caller-owned, advanced */
int mf_plus_load_line_req(struct mf_plus_data *d, const struct mimc_kv_line *l, uint32_t version,
			  struct mimc_file_req *req);

/** Every Plus key must have been seen.
 *  @return 0; -EBADMSG a missing key, or a 4A error
 *  @param req borrowed  @param d borrowed */
int mf_plus_load_check(const struct mimc_file_req *req, const struct mf_plus_data *d);

/** The Plus model has no long key in the default build; the 4A part may have
 *  one. With CONFIG_MIMC_MF_PLUS_EMULATION the "Blocks data" key streams
 *  into d->blocks (cap = blocks_total * 16 bytes), once per card.
 *  @return as iso14443_4a_load_hex_begin; with the gate, 0 for "Blocks data"
 *          and -EBADMSG for a repeated key or a model whose blocks_total is
 *          not a card size
 *  @param dst @param cap caller-owned
 */
int mf_plus_load_hex_begin(struct mf_plus_data *d, const struct mimc_kv_line *key, uint8_t **dst,
			   size_t *cap, struct mimc_file_req *req);

/** @return as iso14443_4a_load_hex_end; with the gate, "Blocks data" is 0 only
 *          when @p n is exactly blocks_total * 16 bytes, else -EBADMSG
 *  @param d caller-owned
 */
int mf_plus_load_hex_end(struct mf_plus_data *d, const struct mimc_kv_line *key, size_t n,
			 struct mimc_file_req *req);

/** Write the 4A identity and the four Plus keys, no key material.
 *  @return 0; -EINVAL an inconsistent model; the sink's error
 *  @param d borrowed  @param sink called synchronously  @param ctx passed through */
int mf_plus_save(const struct mf_plus_data *d, mimc_line_sink sink, void *ctx);

#ifdef __cplusplus
}
#endif

#endif /* MIMC_PROTOCOLS_MF_PLUS_MF_PLUS_FILE_H_ */
