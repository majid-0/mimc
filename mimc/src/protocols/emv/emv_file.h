/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/** @file emv_file.h
 *  Private ".nfc" text I/O for the EMV model. "Device type: EMV"
 *  (ours: Flipper has no EMV protocol), the 3A and 4A sections, then
 *  "# EMV specific data" and, in this order: "PPSE FCI", "Application AID",
 *  "Application FCI", "GPO Data", "GPO Response", "Record Count", and per
 *  record n (0..count-1) "Record n SFI", "Record n Number", "Record n".
 *  The FCIs and records may pass 255 B and stream. Thread: any.
 *  See API.md.
 */

#ifndef MIMC_PROTOCOLS_EMV_EMV_FILE_H_
#define MIMC_PROTOCOLS_EMV_EMV_FILE_H_

#include <stddef.h>
#include <stdint.h>

#include <mimc/mimc_file.h>
#include <mimc/protocols/emv.h>

#include "util/mimc_kv.h"
#include "protocols/iso14443_4a/iso14443_4a_file.h"

#ifdef __cplusplus
extern "C" {
#endif

/** Required-key bits (struct mimc_file_req.seen), above ISO14443_4A_REQ_ALL. */
#define EMV_REQ_PPSE    ((uint32_t)1U << 16)
#define EMV_REQ_AID     ((uint32_t)1U << 17)
#define EMV_REQ_APP_FCI ((uint32_t)1U << 18)
#define EMV_REQ_GPO_DATA ((uint32_t)1U << 19)
#define EMV_REQ_GPO_RSP ((uint32_t)1U << 20)
#define EMV_REQ_COUNT   ((uint32_t)1U << 21)
#define EMV_REQ_ALL                                                                         \
	(EMV_REQ_PPSE | EMV_REQ_AID | EMV_REQ_APP_FCI | EMV_REQ_GPO_DATA | EMV_REQ_GPO_RSP | \
	 EMV_REQ_COUNT)

/** Upper bound of the header, 3A and 4A text (10-byte UID, 32-byte ATS, the
 *  device-types comment); checked by mimc/tests/nfcs_apps test_file_text_max. */
#define EMV_FILE_HEAD_MAX 512U

/** Upper bound (LF endings) of the whole ".nfc" text of an EMV card in this
 *  build: the head, 1332 B of EMV keys at their longest (both FCIs 128 B,
 *  GPO data 66 B, GPO response 64 B, "Record Count: 16", "Records cut short: 1"), and per record
 *  "Record nn SFI: 30", "Record nn Number: 255" and "Record nn: " with
 *  RECORD_MAX bytes (51 + 3 x RECORD_MAX). */
#define EMV_FILE_TEXT_MAX                                                                   \
	((size_t)EMV_FILE_HEAD_MAX + (size_t)1332U +                                        \
	 ((size_t)CONFIG_MIMC_EMV_MAX_RECORDS *                                           \
	  ((size_t)51U + ((size_t)3U * (size_t)CONFIG_MIMC_EMV_RECORD_MAX))))

/** Consume one ".nfc" line of at most 255 B: a 3A/4A key
 *  (iso14443_4a_load_line_req), or an EMV key, in the order above. "GPO
 *  Response" also sets aip/afl_data and the view; each record updates the view.
 *  @return 0 consumed; -ENOENT not a 3A, 4A or EMV key; -EBADMSG bad value
 *          (hex over its field, SFI not 1..30, Number not 1..255, a GPO
 *          response without AIP/AFL), repeated key, key out of order, a record
 *          index other than the next; -ENOTSUP "Record Count" over
 *          CONFIG_MIMC_EMV_MAX_RECORDS or a record over
 *          CONFIG_MIMC_EMV_RECORD_MAX (a card larger than this build)
 *  @param d    caller-owned, filled on 0 (emv_reset it before the first line)
 *  @param l    borrowed
 *  @param req  caller-owned, updated on 0 */
int emv_load_line_req(struct emv_data *d, const struct mimc_kv_line *l, uint32_t version,
		      struct mimc_file_req *req);

/** @return 0 if the 4A check passes, every EMV key was seen and all
 *          "Record Count" records were loaded; -EBADMSG otherwise
 *  @param req borrowed  @param d borrowed */
int emv_load_check(const struct mimc_file_req *req, const struct emv_data *d);

/** Long-line hook: 0 with *dst and *cap for "PPSE FCI" and "Application
 *  FCI" (EMV_FCI_MAX) and the next "Record n" (CONFIG_MIMC_EMV_RECORD_MAX),
 *  in the order emv_load_line_req wants; -EMSGSIZE for an EMV key that is
 *  never long; -EBADMSG a streamable key out of order or repeated; otherwise
 *  iso14443_4a_load_hex_begin (-EMSGSIZE for a 3A/4A key, -ENOENT not ours).
 *  @param d caller-owned  @param key borrowed  @param dst @param cap filled on 0
 *  @param req caller-owned */
int emv_load_hex_begin(struct emv_data *d, const struct mimc_kv_line *key, uint8_t **dst,
		       size_t *cap, struct mimc_file_req *req);

/** End of a streamed value of @p n bytes (n saturates at cap + 1).
 *  @return 0 stored; -ENOTSUP @p n over the field (a card larger than this
 *          build: refused, as Ultralight); -EBADMSG key not streamable */
int emv_load_hex_end(struct emv_data *d, const struct mimc_kv_line *key, size_t n,
		     struct mimc_file_req *req);

/** Write the 3A and 4A sections (iso14443_4a_save), "# EMV specific data",
 *  then the EMV keys above; FCIs and records with mimc_kv_write_hex_parts.
 *  @return 0; the sink's error; -EINVAL a length over its field (nothing
 *          more written) or as iso14443_4a_save
 *  @param d borrowed */
int emv_save(const struct emv_data *d, mimc_line_sink sink, void *ctx);

#ifdef __cplusplus
}
#endif

#endif /* MIMC_PROTOCOLS_EMV_EMV_FILE_H_ */
