/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/** @file nfcs_listen_air.h
 *  The wire between a reader of mimc and the APDU handler of a card emulation profile
 *  (test-only): each command the reader sends is given to the profile's handler as the
 *  stack's pump gives it (the answer buffer of the stack's APDU kind), and what the handler
 *  answers goes back to the reader. A scripted exchange, so a test can reach the profile
 *  through mimc_nfcs_listen_profile() without a session on a radio.
 */

#ifndef MIMC_TESTS_COMMON_NFCS_CARD_NFCS_LISTEN_AIR_H_
#define MIMC_TESTS_COMMON_NFCS_CARD_NFCS_LISTEN_AIR_H_

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/ztest.h>

#include <nfc_stack/ce.h>
#include <nfc_stack/xfer.h>

#include "protocols/mimc_nfcs_io.h"
#if defined(CONFIG_MIMC_ISO14443_4A)
#include "protocols/iso14443_4a/iso14443_4a_listener.h"
#include "util/mimc_isodep.h"
#endif

/** What the wire does. Zero it, then set @c profile. */
struct nfcs_listen_air {
	const struct nfcs_ce_profile *profile; /**< whose handler answers */
	size_t rsp_cap;                        /**< answer room; 0: CONFIG_NFC_STACK_CE_APDU_MAX */
	uint32_t commands;                     /**< commands the handler took */
	enum nfcs_ce_action last;              /**< what it did last */
};

/** One command to the handler of @p a->profile: @p cmd, and the answer in @p rsp. Asserts that
 *  the handler sends (an action SEND).
 *  @return the bytes of the answer
 */
size_t nfcs_listen_air_cmd(struct nfcs_listen_air *a, const uint8_t *cmd, size_t cmd_len,
			   uint8_t *rsp, size_t rsp_cap);

/** One frame to the handler of @p a->profile, a frame-kind profile (ce.h NFCS_CE_FRAME): @p cmd
 *  is the frame without its CRC_A, the answer's data bits are in @p rsp and their number in
 *  @p rsp_bits (a 4-bit ACK or NAK is 4). Unlike nfcs_listen_air_cmd() it asserts nothing about
 *  the action: a frame may be left unanswered or send the card to idle or sleep.
 *  @return what the handler told the stack to do
 */
enum nfcs_ce_action nfcs_listen_air_frame(struct nfcs_listen_air *a, const uint8_t *cmd,
					  size_t cmd_len, uint8_t *rsp, size_t rsp_cap,
					  size_t *rsp_bits);

/** The exchange of a struct mimc_nfcs_io whose @c ctx is a struct nfcs_listen_air. */
int nfcs_listen_air_xchg(void *ctx, struct nfcs_xfer *x);

#if defined(CONFIG_MIMC_ISO14443_4A)
/** What the stack is given as the ATS of the ISO-DEP card @p p (nfcs_ce_ats_of(): TA(1), the
 *  historical bytes, and the member @c fsci, the bytes of the ATS a caller gives) against the ATS
 *  the 4A listener presents for @p card at its begin (@c ats of its params): the caller's ATS, TA(1)
 *  as the listener's ATS holds it (0 where it holds none), the same historical bytes, and the FSCI
 *  of the listener's T0 where it is one a listener announces (2h to Ch, NFCS_CE_FSCI_MIN to
 *  NFCS_CE_FSCI_MAX), 0 (not stated) for a card without an ATS or an FSCI outside that range;
 *  the member @c tb1, the listener's TB(1) with each nibble capped at 8, 0 for none. Asserts.
 *  @return the FSCI the stack is given (0: none stated)
 */
static inline uint8_t nfcs_listen_air_expect_ats(const struct nfcs_ce_profile *p,
						 const struct iso14443_4a_data *card)
{
	static struct iso14443_4a_listener l;
	static struct mimc_emul_params params;
	struct mimc_isodep_ats a = {0};
	const uint8_t *hist = NULL;
	size_t hist_len = 0U;
	uint8_t ta1 = 0xFFU;
	uint8_t want = 0U;

	(void)memset(&params, 0, sizeof(params));
	zassert_ok(iso14443_4a_listener_begin(&l, card, MIMC_LEVEL_APDU, &params));
	zassert_ok(mimc_isodep_ats_parse(params.ats, params.ats_len, &a));
	zassert_true(p->ats_given, "the profile carries the caller's ATS");
	zassert_ok(nfcs_ce_ats_of(p, &ta1, &hist, &hist_len));
	zassert_equal(ta1, a.has_ta1 ? a.ta1 : 0U, "TA(1) is the listener's");
	zassert_equal(hist_len, (size_t)a.hist_len, "the historical bytes are the listener's");
	if (hist_len != 0U) {
		zassert_mem_equal(hist, a.hist, hist_len);
	}
	if ((a.tl > 1U) && ((a.t0 & 0x0FU) >= NFCS_CE_FSCI_MIN) &&
	    ((a.t0 & 0x0FU) <= NFCS_CE_FSCI_MAX)) {
		want = (uint8_t)(a.t0 & 0x0FU);
	}
	zassert_equal(p->ats->fsci, want, "the FSCI of T0 is the listener's, or not stated");
	want = 0U;
	if (a.has_tb1) {
		want = (uint8_t)((MIN((uint8_t)(a.tb1 >> 4), 8U) << 4) | MIN((uint8_t)(a.tb1 & 0x0FU), 8U));
	}
	zassert_equal(p->ats->tb1, want, "TB(1) is the listener's, each nibble at most 8, or none");
	return p->ats->fsci;
}
#endif /* CONFIG_MIMC_ISO14443_4A */

#endif /* MIMC_TESTS_COMMON_NFCS_CARD_NFCS_LISTEN_AIR_H_ */
