/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/** @file aliro_file.h
 *  Private ".nfc" text I/O for the Aliro model. "Device type:
 *  Aliro" (ours, no Flipper format exists); after the 4A section:
 *  "# Aliro specific data", "# Aliro framing: " ALIRO_FRAMING_SOURCE, then
 *  "Select Response", "AUTH0 Request", "AUTH0 Response",
 *  "Transcript" (hex, in that order, each required, each may be empty). Each
 *  may pass 255 B and is streamed. Thread: any. See API.md.
 */

#ifndef MIMC_PROTOCOLS_ALIRO_ALIRO_FILE_H_
#define MIMC_PROTOCOLS_ALIRO_ALIRO_FILE_H_

#include <stddef.h>
#include <stdint.h>

#include <mimc/mimc_file.h>
#include <mimc/protocols/aliro.h>

#include "util/mimc_kv.h"
#include "protocols/iso14443_4a/iso14443_4a_file.h"

#ifdef __cplusplus
extern "C" {
#endif

/** Required-key bits (struct mimc_file_req.seen), above the 4A bits. */
#define ALIRO_REQ_SELECT     ((uint32_t)1U << 12)
#define ALIRO_REQ_AUTH0_REQ  ((uint32_t)1U << 13)
#define ALIRO_REQ_AUTH0_RSP  ((uint32_t)1U << 14)
#define ALIRO_REQ_TRANSCRIPT ((uint32_t)1U << 15)
#define ALIRO_REQ_ALL                                                                              \
	(ALIRO_REQ_SELECT | ALIRO_REQ_AUTH0_REQ | ALIRO_REQ_AUTH0_RSP | ALIRO_REQ_TRANSCRIPT)

/** Bytes (LF endings) of the whole ".nfc" file of an Aliro card at its
 *  longest: 1024 B for the header, the 3A and 4A sections and the two
 *  comments (a full 32-byte ATS and a 10-byte UID need under 700 B), plus
 *  the four keys with "XX " per byte (tested in mimc/tests/nfcs_apps): 3968 B at
 *  TRANSCRIPT_MAX 512; build-asserted against the RAM storage slot. */
#define ALIRO_FILE_TEXT_MAX                                                                        \
	((size_t)1024U +                                                                           \
	 ((size_t)3U * ((size_t)ALIRO_FCI_MAX + (2U * (size_t)ALIRO_AUTH0_MAX) +                   \
			(size_t)CONFIG_MIMC_ALIRO_TRANSCRIPT_MAX)) +                             \
	 (size_t)64U)

/** Consume one ".nfc" line: a 3A/4A key (iso14443_4a_load_line_req), or an
 *  Aliro key, in order (Select Response, AUTH0 Request, AUTH0 Response,
 *  Transcript). On error @p d is unchanged.
 *  @return 0 consumed; -ENOENT not a 3A, 4A or Aliro key; -EBADMSG bad hex,
 *          a repeated key, a key out of order, the 4A errors; -ENOTSUP a
 *          value over its array (ALIRO_FCI_MAX, ALIRO_AUTH0_MAX,
 *          TRANSCRIPT_MAX: a card larger than this build)
 *  @param d    caller-owned, filled on 0 (reset it before the first line)
 *  @param l    borrowed
 *  @param req  caller-owned, updated on 0 */
int aliro_load_line_req(struct aliro_data *d, const struct mimc_kv_line *l, uint32_t version,
			struct mimc_file_req *req);

/** @return 0 if the 4A check passes and the four Aliro keys were seen;
 *          -EBADMSG otherwise
 *  @param req borrowed */
int aliro_load_check(const struct mimc_file_req *req);

/** Write the 4A section, "# Aliro specific data", "# Aliro framing: <source>",
 *  then the four keys (mimc_kv_write_hex_parts: any of them may be long).
 *  @return 0, the sink's error, the 4A save's error; -EINVAL a length over
 *          its array (nothing more is written)
 *  @param d borrowed */
int aliro_save(const struct aliro_data *d, mimc_line_sink sink, void *ctx);

/** Streamed hex hook. The four Aliro keys stream into the model
 *  (cap = the array; the key's order rule as load_line_req, else
 *  -EBADMSG); other keys: iso14443_4a_load_hex_begin (-EMSGSIZE for a 3A/4A
 *  key, -ENOENT for a key that is not ours).
 *  @param d borrowed  @param key borrowed  @param dst @param cap filled on 0
 *  @param req borrowed */
int aliro_load_hex_begin(struct aliro_data *d, const struct mimc_kv_line *key, uint8_t **dst,
			 size_t *cap, struct mimc_file_req *req);

/** End of a streamed value of @p n bytes (n saturates at cap + 1).
 *  @return 0, the length stored and the key recorded in @p req; -ENOTSUP
 *          @p n over the array (a card larger than this build); -EBADMSG a
 *          key begin never accepted
 *  @param req caller-owned, updated on 0 */
int aliro_load_hex_end(struct aliro_data *d, const struct mimc_kv_line *key, size_t n,
		       struct mimc_file_req *req);

#ifdef __cplusplus
}
#endif

#endif /* MIMC_PROTOCOLS_ALIRO_ALIRO_FILE_H_ */
