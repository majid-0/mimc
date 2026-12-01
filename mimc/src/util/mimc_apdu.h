/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/** @file mimc_apdu.h
 *  ISO/IEC 7816-4 C-APDU / R-APDU codec, short and extended length.
 *
 *  Pure codec over caller memory: no heap, no state, thread: any. A failing
 *  call returns a negative errno and leaves its output unchanged.
 *  Reference behaviour (not copied): Flipper lib/nfc/helpers/iso14443_4_layer.c
 *  and the ISO/IEC 7816-4:2013 section 5.1 case table.
 */

#ifndef MIMC_SRC_UTIL_NFC_APDU_H_
#define MIMC_SRC_UTIL_NFC_APDU_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "util/mimc_buf.h"

#ifdef __cplusplus
extern "C" {
#endif

/** Status words (ISO/IEC 7816-4 table 6 and following), SW1 SW2 as a 16-bit value.
 *  @{
 */
#define MIMC_SW_OK                  0x9000U /**< success */
#define MIMC_SW_WRONG_LENGTH        0x6700U /**< wrong length */
#define MIMC_SW_SECURITY_STATUS     0x6982U /**< security status not satisfied */
#define MIMC_SW_CONDITIONS_NOT_SAT  0x6985U /**< conditions of use not satisfied */
#define MIMC_SW_NO_EF               0x6986U /**< command not allowed, no current EF */
#define MIMC_SW_FUNC_NOT_SUPPORTED  0x6A81U /**< function not supported */
#define MIMC_SW_FILE_NOT_FOUND      0x6A82U /**< file or application not found */
#define MIMC_SW_RECORD_NOT_FOUND    0x6A83U /**< record not found */
#define MIMC_SW_WRONG_P1P2          0x6A86U /**< incorrect P1 or P2 */
#define MIMC_SW_WRONG_OFFSET        0x6B00U /**< wrong offset (outside the file) */
#define MIMC_SW_INS_NOT_SUPPORTED   0x6D00U /**< instruction not supported */
#define MIMC_SW_CLA_NOT_SUPPORTED   0x6E00U /**< class not supported */
/** @} */

/** Largest Le: extended Le 0000 means 65536. */
#define MIMC_APDU_LE_MAX 65536UL

/** A parsed or to-be-built command APDU. */
struct mimc_apdu {
	uint8_t cla;         /**< class byte */
	uint8_t ins;         /**< instruction byte */
	uint8_t p1;          /**< parameter 1 */
	uint8_t p2;          /**< parameter 2 */
	const uint8_t *data; /**< lc bytes; borrowed (points into the parsed buffer) */
	uint16_t lc;         /**< 0 when there is no command data */
	uint32_t le;         /**< 1..65536 when has_le; short 00 / extended 0000 are 256 / 65536 */
	bool has_le;         /**< an Le field is present */
	bool extended;       /**< extended-length encoding */
};

/** Parse a C-APDU: cases 1, 2S, 3S, 4S, 2E, 3E, 4E (7816-4 section 5.1).
 *
 *  Case lengths: 1 (4 bytes), 2S (5), 3S (5+Lc, Lc 1..255), 4S (6+Lc), 2E (7: `00 Le2`),
 *  3E (7+Lc: `00 Lc2`), 4E (9+Lc). A 5-byte APDU is always case 2S; a short Le 00 is 256
 *  and an extended Le 0000 is 65536. Anything else (short Lc 00 with under 7 bytes,
 *  extended Lc 0 with a body, any length mismatch) is -EBADMSG. A failing call leaves
 *  @p out unchanged.
 *
 *  @param buf  borrowed, @p len bytes; @p out->data points into it
 *  @param len  bytes in @p buf
 *  @param out  caller-owned, filled
 *  @return 0; -EBADMSG the length does not fit any case; -EINVAL @p buf or @p out is NULL
 *  @note Thread: any.
 */
int mimc_apdu_parse(const uint8_t *buf, size_t len, struct mimc_apdu *out);

/** Build a C-APDU into @p tx (reset first).
 *
 *  The extended form is used when @p c->extended is set, lc > 255 or le > 256, and then both
 *  fields are extended (Le 65536 is 0000). Honouring @c extended makes build(parse(x)) equal
 *  x for 2E/3E/4E inputs that would fit the short form.
 *
 *  @param tx  caller-owned, filled (unchanged on error)
 *  @param c   borrowed
 *  @return 0; -EMSGSIZE it does not fit; -EINVAL NULL data with lc > 0, or has_le with le 0
 *          or above 65536
 *  @note Thread: any.
 */
int mimc_apdu_build(struct mimc_buf *tx, const struct mimc_apdu *c);

/** Build an R-APDU: @p data then SW1 SW2 (reset first).
 *  @param tx    caller-owned, filled (unchanged on error)
 *  @param data  borrowed, @p n bytes; may be NULL when @p n is 0
 *  @param n     bytes of response data
 *  @param sw    status word, SW1 in the high byte
 *  @return 0; -EMSGSIZE it does not fit; -EINVAL NULL @p data with @p n > 0
 *  @note Thread: any.
 */
int mimc_apdu_rsp(struct mimc_buf *tx, const uint8_t *data, size_t n, uint16_t sw);

/** Split an R-APDU into status word and data length (data = first
 *  @p data_len bytes).
 *  @param rx        borrowed
 *  @param sw        caller-owned, filled with the last two bytes, SW1 in the high byte
 *  @param data_len  caller-owned, filled with the buffer size minus 2
 *  @return 0; -EBADMSG under 2 bytes; -EINVAL a NULL argument
 *  @note Thread: any.
 */
int mimc_apdu_sw(const struct mimc_buf *rx, uint16_t *sw, size_t *data_len);

/** CLA of an ISO-wrapped native command (DESFire, NTAG 424 DNA). */
#define MIMC_APDU_NATIVE_CLA 0x90U
/** SW1 of the answer to a wrapped native command: SW2 is the native status. */
#define MIMC_APDU_NATIVE_SW1 0x91U
/** Most argument bytes of a wrapped native command: the Lc is one byte. */
#define MIMC_APDU_NATIVE_ARGS_MAX 255U

/** Build an ISO-wrapped native command into @p tx (reset first): "90 cmd 00 00 [Lc args] 00",
 *  the Lc and args only when @p n is above 0, Le the short 00.
 *  @param tx    caller-owned, filled
 *  @param cmd   native command code
 *  @param args  borrowed, @p n bytes; may be NULL when @p n is 0
 *  @param n     bytes of arguments, at most MIMC_APDU_NATIVE_ARGS_MAX (one Lc byte)
 *  @return 0; -EINVAL @p n is above 255 (nothing is written); -EMSGSIZE it does not fit
 *  @note Thread: any.
 */
int mimc_apdu_native_wrap(struct mimc_buf *tx, uint8_t cmd, const uint8_t *args, size_t n);

/** Check the answer to a wrapped native command, "data 91 xx".
 *  @return 0 when @p rx is at least 2 bytes and ends 91 xx; -EBADMSG otherwise
 *  @param rx        borrowed
 *  @param status    caller-owned, filled with xx on 0
 *  @param data_len  caller-owned, filled with the length without the 2 status bytes on 0
 *  @note Thread: any.
 */
int mimc_apdu_native_reply(const struct mimc_buf *rx, uint8_t *status, uint16_t *data_len);

#ifdef __cplusplus
}
#endif

#endif /* MIMC_SRC_UTIL_NFC_APDU_H_ */
