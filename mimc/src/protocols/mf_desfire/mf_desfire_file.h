/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/** @file mf_desfire_file.h
 *  Private ".nfc" text I/O for the DESFire model. Keys exactly
 *  as the Flipper Zero firmware's mf_desfire_i.c:9-54 after the 4A keys: "PICC
 *  Version", "PICC Free Memory", the key settings, "PICC Key N Version",
 *  "Application Count", "Application IDs", then per application
 *  "Application xxxxxx ..." (lowercase hex id) with its key settings, key
 *  versions, "File IDs" and per file "File N Type" ... and "File N" (data).
 *  Long lines (a file's data, "Application IDs") stream through
 *  mf_desfire_load_hex_begin/_end. Thread: any. See API.md.
 */

#ifndef MIMC_PROTOCOLS_MF_DESFIRE_MF_DESFIRE_FILE_H_
#define MIMC_PROTOCOLS_MF_DESFIRE_MF_DESFIRE_FILE_H_

#include <stddef.h>
#include <stdint.h>

#include <mimc/mimc_file.h>
#include <mimc/protocols/mf_desfire.h>

#include "util/mimc_kv.h"
#include "protocols/iso14443_4a/iso14443_4a_file.h"

#ifdef __cplusplus
extern "C" {
#endif

/** Bytes (LF line endings) of the whole ".nfc" file of a DESFire card at its
 *  longest, device header included (allowance 320 B): 1200 B fixed (header,
 *  3A/4A sections, PICC keys with 14 key versions, the app count and ids
 *  head), per application 869 B (key settings, 14 key versions, "File IDs"
 *  head, its id in "Application IDs"), per file MAX(476, 382 + 3 *
 *  FILE_MAX) + 3 B (a value file's settings, or a record file's settings and
 *  data; its id in "File IDs"). Checked against a worst-case model by
 *  mimc/tests/nfcs_desfire test_text_max_bounds_worst_case. */
#define MF_DESFIRE_FILE_TEXT_FILE                                                          \
	(((382U + (3U * (uint32_t)CONFIG_MIMC_MF_DESFIRE_FILE_MAX)) > 476U)                \
		 ? (385U + (3U * (uint32_t)CONFIG_MIMC_MF_DESFIRE_FILE_MAX))               \
		 : 479U)
#define MF_DESFIRE_FILE_TEXT_MAX                                                           \
	((size_t)1200U +                                                                    \
	 ((size_t)CONFIG_MIMC_MF_DESFIRE_MAX_APPS *                                       \
	  ((size_t)869U + ((size_t)CONFIG_MIMC_MF_DESFIRE_MAX_FILES *                    \
			   (size_t)MF_DESFIRE_FILE_TEXT_FILE))))

/** Required-key bits (struct mimc_file_req.seen), above the 4A bits. */
#define MF_DESFIRE_REQ_VERSION   ((uint32_t)1U << 12)
#define MF_DESFIRE_REQ_CKI       ((uint32_t)1U << 13)
#define MF_DESFIRE_REQ_CC        ((uint32_t)1U << 14)
#define MF_DESFIRE_REQ_FCD       ((uint32_t)1U << 15)
#define MF_DESFIRE_REQ_FDL       ((uint32_t)1U << 16)
#define MF_DESFIRE_REQ_KC        ((uint32_t)1U << 17)
#define MF_DESFIRE_REQ_MAXK      ((uint32_t)1U << 18)
#define MF_DESFIRE_REQ_APP_COUNT ((uint32_t)1U << 19)
#define MF_DESFIRE_REQ_APP_IDS   ((uint32_t)1U << 20)
#define MF_DESFIRE_REQ_FREE_MEM  ((uint32_t)1U << 21) /**< optional */
#define MF_DESFIRE_REQ_FLAGS     ((uint32_t)1U << 22) /**< optional */

/** Consume one ".nfc" line of at most 255 B: a 3A/4A key
 *  (iso14443_4a_load_line_req) or a DESFire key. PICC keys once each, "PICC
 *  Key N Version" in order from 0 below MIN(Max Keys, 14) ("Max Keys"
 *  first); "Application IDs" after "Application Count" with exactly 3 x
 *  count bytes (the first MAX_APPS kept, apps_total = count); application
 *  keys after "Application IDs" (keys of an application past MAX_APPS, or
 *  of a file past MAX_FILES, are consumed and dropped); "File N" fields of a
 *  file listed in "File IDs"; a kept file's data over FILE_MAX is consumed,
 *  the file kept with data_len 0 and counted (files_skipped).
 *  @return 0 consumed; -ENOENT not a 3A/4A/DESFire key; -EBADMSG bad value,
 *          a repeated PICC key, a key out of order, an unknown application
 *          or file
 *  @param d caller-owned, filled (reset it before the first line)
 *  @param l borrowed  @param req caller-owned, updated */
int mf_desfire_load_line_req(struct mf_desfire_data *d, const struct mimc_kv_line *l,
			     uint32_t version, struct mimc_file_req *req);

/** the Flipper Zero firmware's required keys: the 4A ones, "PICC Version", the PICC key
 *  settings (Change Key ID, Config Changeable, Free Create Delete, Free
 *  Directory List, Key Changeable, Max Keys), every "PICC Key N Version"
 *  below MIN(Max Keys, 14), "Application Count", and "Application IDs" when
 *  the count is not 0; and every kept file had "Access Rights" (its
 *  settings block) and, as a transaction MAC file with an LRP key option, a
 *  counter limit of at most 0xFFFF.
 *  @return 0 or -EBADMSG  @param req borrowed  @param d borrowed */
int mf_desfire_load_check(const struct mimc_file_req *req, const struct mf_desfire_data *d);

/** Long-line hook. "Application IDs" streams into app_ids
 *  (cap 3 x app_count; needs "Application Count" first); "Application
 *  xxxxxx File N" streams into that file's data (cap FILE_MAX), or is
 *  consumed (dst NULL, cap 0) for an application or file this build does
 *  not keep.
 *  @return 0 stream; -EMSGSIZE a DESFire key that is never long, or a 3A/4A
 *          key; -EBADMSG "Application IDs" before the count, an application
 *          key before "Application IDs", a file not in "File IDs"; -ENOENT
 *          not our key (the line is skipped) */
int mf_desfire_load_hex_begin(struct mf_desfire_data *d, const struct mimc_kv_line *key,
			      uint8_t **dst, size_t *cap, struct mimc_file_req *req);

/** End of a streamed value of @p n bytes (n stops at cap + 1).
 *  "Application IDs": n must be 3 x count (or cap + 1 when the count is over
 *  MAX_APPS: the first MAX_APPS kept). A kept file: n > FILE_MAX is skipped
 *  and counted (data_len 0, files_skipped++); else data_len = n.
 *  @return 0; -EBADMSG */
int mf_desfire_load_hex_end(struct mf_desfire_data *d, const struct mimc_kv_line *key, size_t n,
			    struct mimc_file_req *req);

/** Write the 4A section (iso14443_4a_save), "# MIFARE DESFire specific
 *  data" and the DESFire keys in Flipper's order (mf_desfire.c save). "PICC
 *  Free Memory" only when has_free_memory, "Flags" always (as Flipper
 *  mf_desfire_i.c:672; optional on load), "Application IDs" and file
 *  data through mimc_kv_write_hex_parts (a line of any length, in parts).
 *  @return 0; the sink's error; -EINVAL a count over its bound
 *  @param d borrowed */
int mf_desfire_save(const struct mf_desfire_data *d, mimc_line_sink sink, void *ctx);

#ifdef __cplusplus
}
#endif

#endif /* MIMC_PROTOCOLS_MF_DESFIRE_MF_DESFIRE_FILE_H_ */
