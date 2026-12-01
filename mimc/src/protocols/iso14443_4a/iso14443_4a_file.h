/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/** @file iso14443_4a_file.h
 *  Private ".nfc" text I/O for the 4A model. Keys:
 *  the 3A keys, then the Flipper Zero firmware's "T0", "TA(1)", "TB(1)", "TC(1)", "T1...Tk"
 *  (F iso14443_4a.c:7-11,148-188), in that order; the legacy one-line
 *  "ATS: <TL..Tk>" is accepted on load instead. Thread: any. See API.md.
 */

#ifndef MIMC_PROTOCOLS_ISO14443_4A_ISO14443_4A_FILE_H_
#define MIMC_PROTOCOLS_ISO14443_4A_ISO14443_4A_FILE_H_

#include <stddef.h>
#include <stdint.h>

#include <mimc/mimc_file.h>
#include <mimc/protocols/iso14443_4a.h>

#include "util/mimc_kv.h"
#include "protocols/iso14443_3a/iso14443_3a_file.h"

#ifdef __cplusplus
extern "C" {
#endif

/** Required-key bits of the 4A keys (struct mimc_file_req.seen), above the 3A
 *  bits. All optional: a TL 1 card has none. A child protocol uses the bits
 *  above ISO14443_4A_REQ_ALL. */
#define ISO14443_4A_REQ_T0   ((uint32_t)1U << 3)
#define ISO14443_4A_REQ_TA1  ((uint32_t)1U << 4)
#define ISO14443_4A_REQ_TB1  ((uint32_t)1U << 5)
#define ISO14443_4A_REQ_TC1  ((uint32_t)1U << 6)
#define ISO14443_4A_REQ_HIST ((uint32_t)1U << 7)
#define ISO14443_4A_REQ_ATS  ((uint32_t)1U << 8) /**< legacy one-line "ATS" */
/** Set by "T0" for each interface byte it announces; load_check wants the
 *  matching key (Flipper iso14443_4a.c:104-118 fails the load without it). */
#define ISO14443_4A_REQ_WANT_TA1 ((uint32_t)1U << 9)
#define ISO14443_4A_REQ_WANT_TB1 ((uint32_t)1U << 10)
#define ISO14443_4A_REQ_WANT_TC1 ((uint32_t)1U << 11)
#define ISO14443_4A_REQ_ALL                                                                        \
	(ISO14443_4A_REQ_T0 | ISO14443_4A_REQ_TA1 | ISO14443_4A_REQ_TB1 | ISO14443_4A_REQ_TC1 |    \
	 ISO14443_4A_REQ_HIST | ISO14443_4A_REQ_ATS | ISO14443_4A_REQ_WANT_TA1 |                   \
	 ISO14443_4A_REQ_WANT_TB1 | ISO14443_4A_REQ_WANT_TC1)

/** Consume one ".nfc" line: a 3A key (iso14443_3a_load_line_req), or a 4A key.
 *  The ATS is rebuilt with its TL: the first consumed line makes it {TL 01}
 *  (a TL 1 card has no 4A keys); "T0" then "TA(1)"/"TB(1)"/"TC(1)" (each only
 *  if T0 announces it, in this order) then "T1...Tk" (1..ATS_MAX - TL bytes);
 *  or the legacy "ATS" (TL..Tk, TL == byte count, parsed by nfc_isodep).
 *  @return 0 consumed; -ENOENT not a 3A or 4A key; -EBADMSG bad value,
 *          repeated key, a key out of order or not announced by T0, Flipper
 *          keys mixed with "ATS", or an ATS over ISO14443_4A_ATS_MAX
 *  @param d    caller-owned, filled on 0 (reset it before the first line)
 *  @param l    borrowed
 *  @param req  caller-owned, updated on 0 */
int iso14443_4a_load_line_req(struct iso14443_4a_data *d, const struct mimc_kv_line *l,
			      uint32_t version, struct mimc_file_req *req);

/** @return 0 if the 3A keys were seen and every interface byte T0 announces
 *          was loaded; -EBADMSG otherwise
 *  @param req borrowed */
int iso14443_4a_load_check(const struct mimc_file_req *req);

/** Write the 3A section, "# ISO14443-4A specific data", then (when ats_len > 1)
 *  "T0", the announced "TA(1)"/"TB(1)"/"TC(1)" and "T1...Tk" when there are
 *  historical bytes (F iso14443_4a.c:148-188). Writes the stored TA(1), not
 *  the emulated one.
 *  @return 0, the sink's error, or -EINVAL if the stored ATS does not parse
 *  @param d borrowed */
int iso14443_4a_save(const struct iso14443_4a_data *d, mimc_line_sink sink, void *ctx);

/** Streamed hex hook: no 4A key is long.
 *  @return -EMSGSIZE for a 4A key (T0, TA(1), TB(1), TC(1), T1...Tk, ATS);
 *          otherwise iso14443_3a_load_hex_begin (-EMSGSIZE for a 3A key,
 *          -ENOENT for a key that is not ours) */
int iso14443_4a_load_hex_begin(struct iso14443_4a_data *d, const struct mimc_kv_line *key,
			       uint8_t **dst, size_t *cap, struct mimc_file_req *req);

/** Never reached (begin accepts no key). @return -EBADMSG */
int iso14443_4a_load_hex_end(struct iso14443_4a_data *d, const struct mimc_kv_line *key, size_t n,
			     struct mimc_file_req *req);

#ifdef __cplusplus
}
#endif

#endif /* MIMC_PROTOCOLS_ISO14443_4A_ISO14443_4A_FILE_H_ */
