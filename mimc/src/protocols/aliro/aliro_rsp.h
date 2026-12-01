/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/** @file aliro_rsp.h
 *  Private: Aliro reply-shape checks (CSA Aliro 1.0 Tables 10-2, 8-5) over a
 *  bounds-checked DER-TLV walk (§8.3.2.4). Used by the reader (accept) and
 *  the loader. Pure; thread: any. See API.md.
 */

#ifndef MIMC_PROTOCOLS_ALIRO_ALIRO_RSP_H_
#define MIMC_PROTOCOLS_ALIRO_ALIRO_RSP_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <mimc/protocols/aliro.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Status word length. */
#define ALIRO_SW_LEN 2U

/* One DER-TLV (ISO/IEC 8825-1 via §8.3.2.4): tag of one or two bytes,
 * definite length in the minimal form (short, 81 xx >= 80, 82 xxxx >= 100). */
struct aliro_tlv {
	uint16_t tag;
	size_t len;
	size_t val; /* offset of the value in the buffer */
	size_t end; /* offset just past the value */
};

/** Decode the DER-TLV at @p off of @p b[0..n): one- or two-byte tag, minimal
 *  definite length (short, 81 xx >= 80, 82 xxxx >= 0100), value within @p n.
 *  @return 0 (@p t filled); -EBADMSG truncated, non-minimal or past @p n
 *  @param b borrowed  @param t caller-owned, filled on 0 */
int aliro_tlv_at(const uint8_t *b, size_t n, size_t off, struct aliro_tlv *t);

/** SELECT response (Table 10-2): "6F{.. 84 09 <expedited AID> ..} 90 00",
 *  the 6F filling the body. @param r borrowed, @p n bytes */
bool aliro_select_rsp_ok(const uint8_t *r, size_t n);

/** AUTH0 response (Table 8-5): "86 41 04 <x||y>", then well-formed TLVs,
 *  never 9D (§8.3.3.2.8), then 90 00. @p truncated: the response was stored
 *  cut to ALIRO_AUTH0_MAX - 2 bytes + SW; a TLV cut at the end is accepted.
 *  @return 0; -EACCES a status word other than 90 00; -EBADMSG malformed;
 *          -EPROTO a 9D field
 *  @param r borrowed, @p n bytes */
int aliro_auth0_rsp_check(const uint8_t *r, size_t n, bool truncated);

#ifdef __cplusplus
}
#endif

#endif /* MIMC_PROTOCOLS_ALIRO_ALIRO_RSP_H_ */
