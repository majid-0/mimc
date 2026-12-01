/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* The ISO-DEP block engine with frames in and out, no radio. The 4A poller/listener block
 * cases of mimc/tests/iso14443_4a re-expressed on util/nfc_isodep_link: blocks are PCB
 * (+ CID) + INF, CRC already stripped, as the engine sees them. */

#include <errno.h>
#include <string.h>

#include <zephyr/ztest.h>

#include "util/mimc_buf.h"
#include "util/mimc_isodep.h"
#include "util/mimc_isodep_link.h"

#define SEND MIMC_ISODEP_LINK_SEND
#define DONE MIMC_ISODEP_LINK_DONE
#define DESEL MIMC_ISODEP_LINK_DESELECTED

MIMC_BUF_DEFINE(txb, 300);
MIMC_BUF_DEFINE(rxb, 300);
MIMC_BUF_DEFINE(small_tx, 4);

static struct mimc_isodep_pcd pcd;
static struct mimc_isodep_picc picc;
static uint8_t capdu[1100];
static uint8_t rapdu[1100];
static uint8_t big[1100];
static size_t out_len;
static uint32_t wait;

static struct mimc_isodep_link_cfg cfg_pcd(uint16_t fsx)
{
	return (struct mimc_isodep_link_cfg){
		.fsx = fsx, .retries = 2U, .wtx_max_ms = 5000U, .fwt_us = 1000000U, .apdu_max = 1024U,
	};
}

static struct mimc_isodep_link_cfg cfg_picc(uint16_t fsx, uint16_t apdu_max)
{
	return (struct mimc_isodep_link_cfg){.fsx = fsx, .retries = 2U, .apdu_max = apdu_max};
}

static void feed_fill(uint8_t *p, size_t n, uint8_t seed)
{
	for (size_t i = 0U; i < n; i++) {
		p[i] = (uint8_t)(seed + i);
	}
}

/* Put a block into rxb (what the peer sent, CRC stripped). */
static void peer_block(enum mimc_isodep_kind kind, uint8_t num, bool chain, const uint8_t *inf, uint16_t len)
{
	const struct mimc_isodep_block b = {
		.kind = kind, .block_num = num, .chaining = chain, .inf = inf, .inf_len = len};

	zassert_equal(mimc_isodep_encode(&rxb, &b), 0);
}

static void peer_block_cid(enum mimc_isodep_kind kind, uint8_t num, bool chain, uint8_t cid,
			   const uint8_t *inf, uint16_t len)
{
	const struct mimc_isodep_block b = {.kind = kind, .block_num = num, .chaining = chain,
					   .cid_present = true, .cid = cid, .inf = inf, .inf_len = len};

	zassert_equal(mimc_isodep_encode(&rxb, &b), 0);
}

static struct mimc_isodep_block out_block(void)
{
	struct mimc_isodep_block b;

	zassert_equal(mimc_isodep_decode(mimc_buf_cdata(&txb), mimc_buf_size_bytes(&txb), &b), 0);
	return b;
}

static int pcd_rx(const struct mimc_buf *rx, size_t n)
{
	out_len = 0U;
	return mimc_isodep_pcd_on_rx(&pcd, capdu, n, rx, &txb, rapdu, sizeof(rapdu), &out_len, &wait);
}

static void pcd_start(uint16_t fsx, size_t n)
{
	const struct mimc_isodep_link_cfg c = cfg_pcd(fsx);

	feed_fill(capdu, n, 0x10U);
	mimc_isodep_pcd_init(&pcd, &c);
	zassert_equal(mimc_isodep_pcd_begin(&pcd, capdu, n, &txb, &wait), SEND);
}

/* ---- PCD ---- */

ZTEST(util_isodep_link, test_pcd_chained_tx_rx_fsc_64)
{
	static const uint8_t r1[40] = {1, 2, 3};
	static const uint8_t r2[10] = {9, 8, 7};
	struct mimc_isodep_block b;

	pcd_start(64U, 150U);
	zassert_equal(wait, 1000000U);
	b = out_block();
	zassert_equal(b.kind, MIMC_ISODEP_I);
	zassert_equal(b.block_num, 0U);
	zassert_true(b.chaining);
	zassert_equal(b.inf_len, 61U, "FSC 64 - PCB - CRC");
	zassert_mem_equal(b.inf, capdu, 61U);

	peer_block(MIMC_ISODEP_R_ACK, 0U, false, NULL, 0U);
	zassert_equal(pcd_rx(&rxb, 150U), SEND);
	b = out_block();
	zassert_equal(b.block_num, 1U);
	zassert_true(b.chaining);
	zassert_mem_equal(b.inf, &capdu[61], 61U);

	peer_block(MIMC_ISODEP_R_ACK, 1U, false, NULL, 0U);
	zassert_equal(pcd_rx(&rxb, 150U), SEND);
	b = out_block();
	zassert_equal(b.block_num, 0U);
	zassert_false(b.chaining);
	zassert_equal(b.inf_len, 28U);
	zassert_mem_equal(b.inf, &capdu[122], 28U);

	/* a chained reply: R(ACK) with the toggled number, then the last block */
	peer_block(MIMC_ISODEP_I, 0U, true, r1, sizeof(r1));
	zassert_equal(pcd_rx(&rxb, 150U), SEND);
	b = out_block();
	zassert_equal(b.kind, MIMC_ISODEP_R_ACK);
	zassert_equal(b.block_num, 1U);
	peer_block(MIMC_ISODEP_I, 1U, false, r2, sizeof(r2));
	zassert_equal(pcd_rx(&rxb, 150U), DONE);
	zassert_equal(out_len, 50U);
	zassert_mem_equal(rapdu, r1, sizeof(r1));
	zassert_mem_equal(&rapdu[40], r2, sizeof(r2));
	zassert_equal(pcd.state, MIMC_ISODEP_PCD_IDLE);
}

ZTEST(util_isodep_link, test_pcd_wtx_bounded_bad_wtxm_ebadmsg)
{
	static const uint8_t two = 2U;
	static const uint8_t zero = 0U;
	static const uint8_t sixty = 60U;
	struct mimc_isodep_block b;

	pcd_start(64U, 3U);
	/* fwt 1 s, WTXM 2: 2 s a grant, 5 s of budget: two grants, the third is over */
	peer_block(MIMC_ISODEP_S_WTX, 0U, false, &two, 1U);
	zassert_equal(pcd_rx(&rxb, 3U), SEND);
	b = out_block();
	zassert_equal(b.kind, MIMC_ISODEP_S_WTX);
	zassert_equal(b.inf[0], 2U);
	zassert_equal(wait, 2000000U);
	zassert_equal(pcd_rx(&rxb, 3U), SEND);
	zassert_equal(wait, 2000000U);
	zassert_equal(pcd_rx(&rxb, 3U), -ETIMEDOUT);

	pcd_start(64U, 3U);
	peer_block(MIMC_ISODEP_S_WTX, 0U, false, &zero, 1U);
	zassert_equal(pcd_rx(&rxb, 3U), -EBADMSG);
	pcd_start(64U, 3U);
	peer_block(MIMC_ISODEP_S_WTX, 0U, false, &sixty, 1U);
	zassert_equal(pcd_rx(&rxb, 3U), -EBADMSG);

	/* one grant is capped by the budget: WTXM 59 at 1 s asks 59 s, grants 5 s */
	static const uint8_t m59 = 59U;

	pcd_start(64U, 3U);
	peer_block(MIMC_ISODEP_S_WTX, 0U, false, &m59, 1U);
	zassert_equal(pcd_rx(&rxb, 3U), SEND);
	zassert_equal(wait, 5000000U);
	/* the answer to the S(WTX) is then followed by a normal reply: the exchange goes on */
	static const uint8_t ok[2] = {0x90, 0x00};

	peer_block(MIMC_ISODEP_I, 0U, false, ok, sizeof(ok));
	zassert_equal(pcd_rx(&rxb, 3U), DONE);
	zassert_equal(out_len, 2U);
}

ZTEST(util_isodep_link, test_pcd_lost_reply_rnak_then_etimedout)
{
	struct mimc_isodep_block b;

	pcd_start(64U, 3U);
	zassert_equal(pcd_rx(NULL, 3U), SEND);
	b = out_block();
	zassert_equal(b.kind, MIMC_ISODEP_R_NAK);
	zassert_equal(b.block_num, 0U);
	zassert_equal(wait, 1000000U);
	zassert_equal(pcd_rx(NULL, 3U), SEND);
	zassert_equal(out_block().kind, MIMC_ISODEP_R_NAK);
	zassert_equal(pcd_rx(NULL, 3U), -ETIMEDOUT, "retries (2) exhausted");
	zassert_equal(pcd.state, MIMC_ISODEP_PCD_IDLE);

	/* a reply after a NAK ends the exchange normally */
	static const uint8_t ok[2] = {0x90, 0x00};

	pcd_start(64U, 3U);
	zassert_equal(pcd_rx(NULL, 3U), SEND);
	peer_block(MIMC_ISODEP_I, 0U, false, ok, sizeof(ok));
	zassert_equal(pcd_rx(&rxb, 3U), DONE);

	/* silence while the card chains: R(ACK), not R(NAK) */
	static const uint8_t part[4] = {1, 2, 3, 4};

	pcd_start(64U, 3U);
	peer_block(MIMC_ISODEP_I, 0U, true, part, sizeof(part));
	zassert_equal(pcd_rx(&rxb, 3U), SEND);
	zassert_equal(pcd_rx(NULL, 3U), SEND);
	b = out_block();
	zassert_equal(b.kind, MIMC_ISODEP_R_ACK);
	zassert_equal(b.block_num, 1U);

	/* invalid blocks (bad PCB) count as bad frames: -EBADMSG after the retries */
	static const uint8_t bad[1] = {0x00U};

	pcd_start(64U, 3U);
	zassert_equal(mimc_buf_set(&rxb, bad, sizeof(bad)), 0);
	zassert_equal(pcd_rx(&rxb, 3U), SEND);
	zassert_equal(pcd_rx(&rxb, 3U), SEND);
	zassert_equal(pcd_rx(&rxb, 3U), -EBADMSG);

	/* a frame that is not whole bytes too */
	pcd_start(64U, 3U);
	zassert_equal(mimc_buf_set(&rxb, ok, sizeof(ok)), 0);
	zassert_equal(mimc_buf_set_size_bits(&rxb, 12U), 0);
	zassert_equal(pcd_rx(&rxb, 3U), SEND);
}

ZTEST(util_isodep_link, test_pcd_reply_over_cap_drained_emsgsize)
{
	static const uint8_t a[8] = {1, 2, 3, 4, 5, 6, 7, 8};
	const struct mimc_isodep_link_cfg c = cfg_pcd(64U);

	feed_fill(capdu, 3U, 1U);
	mimc_isodep_pcd_init(&pcd, &c);
	zassert_equal(mimc_isodep_pcd_begin(&pcd, capdu, 3U, &txb, &wait), SEND);

	peer_block(MIMC_ISODEP_I, 0U, true, a, sizeof(a));
	out_len = 7U;
	zassert_equal(mimc_isodep_pcd_on_rx(&pcd, capdu, 3U, &rxb, &txb, rapdu, 10U, &out_len, &wait), SEND);
	peer_block(MIMC_ISODEP_I, 1U, false, a, sizeof(a));
	zassert_equal(mimc_isodep_pcd_on_rx(&pcd, capdu, 3U, &rxb, &txb, rapdu, 10U, &out_len, &wait),
		      -EMSGSIZE);
	zassert_equal(out_len, 0U);
	/* in step for the next APDU: the numbers went 0 -> 1 -> 0 */
	zassert_equal(pcd.block_num, 0U);
	zassert_equal(mimc_isodep_pcd_begin(&pcd, capdu, 3U, &txb, &wait), SEND);
	zassert_equal(out_block().block_num, 0U);
}

ZTEST(util_isodep_link, test_pcd_lost_request_rule6_resend)
{
	struct mimc_isodep_block b;

	pcd_start(64U, 3U);
	/* an R(ACK) with the other number: the card did not get the I-block, send it again */
	peer_block(MIMC_ISODEP_R_ACK, 1U, false, NULL, 0U);
	zassert_equal(pcd_rx(&rxb, 3U), SEND);
	b = out_block();
	zassert_equal(b.kind, MIMC_ISODEP_I);
	zassert_equal(b.block_num, 0U);
	zassert_equal(b.inf_len, 3U);
	zassert_equal(pcd_rx(&rxb, 3U), SEND);
	zassert_equal(pcd_rx(&rxb, 3U), -EBADMSG, "resend budget (2) spent");
}

ZTEST(util_isodep_link, test_pcd_rejects_unexpected_blocks)
{
	pcd_start(64U, 3U);
	peer_block(MIMC_ISODEP_R_NAK, 0U, false, NULL, 0U);
	zassert_equal(pcd_rx(&rxb, 3U), -EBADMSG);

	pcd_start(64U, 3U);
	zassert_equal(mimc_isodep_encode(&rxb, &(struct mimc_isodep_block){.kind = MIMC_ISODEP_S_DESELECT}), 0);
	zassert_equal(pcd_rx(&rxb, 3U), -EBADMSG);

	/* an I-block with the wrong number */
	static const uint8_t ok[2] = {0x90, 0x00};

	pcd_start(64U, 3U);
	peer_block(MIMC_ISODEP_I, 1U, false, ok, sizeof(ok));
	zassert_equal(pcd_rx(&rxb, 3U), -EBADMSG);

	/* idle engine: nothing to receive */
	zassert_equal(pcd_rx(&rxb, 3U), -EINVAL);
	/* an empty C-APDU is not sent */
	zassert_equal(mimc_isodep_pcd_begin(&pcd, capdu, 0U, &txb, &wait), -EINVAL);
}

ZTEST(util_isodep_link, test_pcd_deselect_and_cid_overhead)
{
	struct mimc_isodep_link_cfg c = cfg_pcd(64U);
	struct mimc_isodep_block b;

	c.cid_present = true;
	c.cid = 3U;
	feed_fill(capdu, 100U, 0U);
	mimc_isodep_pcd_init(&pcd, &c);
	zassert_equal(mimc_isodep_pcd_begin(&pcd, capdu, 100U, &txb, &wait), SEND);
	b = out_block();
	zassert_true(b.cid_present);
	zassert_equal(b.cid, 3U);
	zassert_equal(b.inf_len, 60U, "FSC 64 - PCB - CID - CRC");

	zassert_equal(mimc_isodep_pcd_deselect(&pcd, &txb), SEND);
	b = out_block();
	zassert_equal(b.kind, MIMC_ISODEP_S_DESELECT);

	/* a block that does not fit the caller's buffer */
	mimc_buf_reset(&small_tx);
	zassert_equal(mimc_isodep_pcd_begin(&pcd, capdu, 100U, &small_tx, &wait), -EMSGSIZE);
}

/* ---- PICC ---- */

static int picc_rx(const struct mimc_buf *rx, size_t cap)
{
	out_len = 0U;
	return mimc_isodep_picc_on_rx(&picc, rx, capdu, cap, &out_len, &txb);
}

static void picc_start(uint16_t fsx, uint16_t apdu_max)
{
	const struct mimc_isodep_link_cfg c = cfg_picc(fsx, apdu_max);

	mimc_isodep_picc_init(&picc, &c);
}

ZTEST(util_isodep_link, test_picc_chain_over_apdu_max_6700_then_ok)
{
	static const uint8_t sw[2] = {0x67, 0x00};
	static const uint8_t next[5] = {0xA0, 0xA1, 0xA2, 0xA3, 0xA4};
	struct mimc_isodep_block b;

	picc_start(64U, 40U);
	feed_fill(big, 60U, 0x40U);
	peer_block(MIMC_ISODEP_I, 0U, true, big, 20U);
	zassert_equal(picc_rx(&rxb, sizeof(capdu)), SEND);
	b = out_block();
	zassert_equal(b.kind, MIMC_ISODEP_R_ACK);
	zassert_equal(b.block_num, 0U);
	peer_block(MIMC_ISODEP_I, 1U, true, &big[20], 20U);
	zassert_equal(picc_rx(&rxb, sizeof(capdu)), SEND);
	zassert_equal(out_block().block_num, 1U);
	peer_block(MIMC_ISODEP_I, 0U, false, &big[40], 20U);
	zassert_equal(picc_rx(&rxb, sizeof(capdu)), SEND, "over APDU_MAX: 67 00 instead");
	b = out_block();
	zassert_equal(b.kind, MIMC_ISODEP_I);
	zassert_equal(b.block_num, 0U);
	zassert_false(b.chaining);
	zassert_equal(b.inf_len, 2U);
	zassert_mem_equal(b.inf, sw, 2U);

	/* the next C-APDU is assembled afresh */
	peer_block(MIMC_ISODEP_I, 1U, false, next, sizeof(next));
	zassert_equal(picc_rx(&rxb, sizeof(capdu)), DONE);
	zassert_equal(out_len, sizeof(next));
	zassert_mem_equal(capdu, next, sizeof(next));
}

ZTEST(util_isodep_link, test_picc_chained_capdu_assembled)
{
	picc_start(64U, 200U);
	feed_fill(big, 90U, 5U);
	peer_block(MIMC_ISODEP_I, 0U, true, big, 50U);
	zassert_equal(picc_rx(&rxb, sizeof(capdu)), SEND);
	peer_block(MIMC_ISODEP_I, 1U, false, &big[50], 40U);
	zassert_equal(picc_rx(&rxb, sizeof(capdu)), DONE);
	zassert_equal(out_len, 90U);
	zassert_mem_equal(capdu, big, 90U);
	/* the caller's own buffer bounds it too */
	picc_start(64U, 200U);
	peer_block(MIMC_ISODEP_I, 0U, false, big, 50U);
	zassert_equal(picc_rx(&rxb, 40U), SEND, "50 bytes into a 40 byte buffer: 67 00");
}

ZTEST(util_isodep_link, test_picc_rnak_retransmits_last_block)
{
	static const uint8_t r[5] = {1, 2, 3, 0x90, 0x00};
	static const uint8_t c[3] = {0x00, 0xA4, 0x04};
	uint8_t first[8];
	size_t first_len;
	struct mimc_isodep_block b;

	picc_start(64U, 261U);
	peer_block(MIMC_ISODEP_I, 0U, false, c, sizeof(c));
	zassert_equal(picc_rx(&rxb, sizeof(capdu)), DONE);
	zassert_equal(mimc_isodep_picc_send(&picc, r, sizeof(r), &txb), SEND);
	b = out_block();
	zassert_equal(b.kind, MIMC_ISODEP_I);
	zassert_equal(b.block_num, 0U);
	first_len = mimc_buf_size_bytes(&txb);
	(void)memcpy(first, mimc_buf_cdata(&txb), first_len);

	/* rule 11: R(NAK) with our number: the same block again */
	peer_block(MIMC_ISODEP_R_NAK, 0U, false, NULL, 0U);
	zassert_equal(picc_rx(&rxb, sizeof(capdu)), SEND);
	zassert_equal(mimc_buf_size_bytes(&txb), first_len);
	zassert_mem_equal(mimc_buf_cdata(&txb), first, first_len);
	/* an R(ACK) with our number: also the last block again (rule 11) */
	peer_block(MIMC_ISODEP_R_ACK, 0U, false, NULL, 0U);
	zassert_equal(picc_rx(&rxb, sizeof(capdu)), SEND);
	zassert_mem_equal(mimc_buf_cdata(&txb), first, first_len);
	/* rule 12: R(NAK) with the other number: R(ACK) */
	peer_block(MIMC_ISODEP_R_NAK, 1U, false, NULL, 0U);
	zassert_equal(picc_rx(&rxb, sizeof(capdu)), SEND);
	zassert_equal(out_block().kind, MIMC_ISODEP_R_ACK);
	/* and an R(ACK) with the other number when nothing is chained: ignored */
	peer_block(MIMC_ISODEP_R_ACK, 1U, false, NULL, 0U);
	zassert_equal(picc_rx(&rxb, sizeof(capdu)), 0);
}

ZTEST(util_isodep_link, test_picc_rapdu_chained_on_racks)
{
	struct mimc_isodep_block b;
	static const uint8_t c[1] = {0x01};

	picc_start(32U, 261U);
	feed_fill(big, 70U, 0x20U);
	peer_block(MIMC_ISODEP_I, 0U, false, c, sizeof(c));
	zassert_equal(picc_rx(&rxb, sizeof(capdu)), DONE);
	zassert_equal(mimc_isodep_picc_send(&picc, big, 70U, &txb), SEND);
	b = out_block();
	zassert_true(b.chaining);
	zassert_equal(b.inf_len, 29U, "FSD 32 - PCB - CRC");
	zassert_equal(b.block_num, 0U);
	peer_block(MIMC_ISODEP_R_ACK, 1U, false, NULL, 0U); /* rule 13 */
	zassert_equal(picc_rx(&rxb, sizeof(capdu)), SEND);
	b = out_block();
	zassert_equal(b.block_num, 1U);
	zassert_true(b.chaining);
	zassert_mem_equal(b.inf, &big[29], 29U);
	peer_block(MIMC_ISODEP_R_ACK, 0U, false, NULL, 0U);
	zassert_equal(picc_rx(&rxb, sizeof(capdu)), SEND);
	b = out_block();
	zassert_false(b.chaining);
	zassert_equal(b.inf_len, 12U);
	zassert_mem_equal(b.inf, &big[58], 12U);
	/* over apdu_max: refused */
	zassert_equal(mimc_isodep_picc_send(&picc, big, 262U, &txb), -EMSGSIZE);
}

ZTEST(util_isodep_link, test_picc_deselect)
{
	picc_start(64U, 261U);
	zassert_equal(mimc_isodep_encode(&rxb, &(struct mimc_isodep_block){.kind = MIMC_ISODEP_S_DESELECT}), 0);
	zassert_equal(picc_rx(&rxb, sizeof(capdu)), DESEL);
	zassert_equal(out_block().kind, MIMC_ISODEP_S_DESELECT);
}

ZTEST(util_isodep_link, test_picc_wtx_request_then_redelivery)
{
	static const uint8_t c[4] = {0x80, 0xCA, 0x00, 0x00};
	static const uint8_t four = 4U;
	struct mimc_isodep_block b;

	picc_start(64U, 261U);
	peer_block(MIMC_ISODEP_I, 0U, false, c, sizeof(c));
	zassert_equal(picc_rx(&rxb, sizeof(capdu)), DONE);

	zassert_equal(mimc_isodep_picc_wtx(&picc, 0U, &txb), -EINVAL);
	zassert_equal(mimc_isodep_picc_wtx(&picc, 60U, &txb), -EINVAL);
	zassert_equal(mimc_isodep_picc_wtx(&picc, 4U, &txb), SEND);
	b = out_block();
	zassert_equal(b.kind, MIMC_ISODEP_S_WTX);
	zassert_equal(b.inf[0], 4U);

	/* the reader's S(WTX) answer re-delivers the pending C-APDU, once */
	peer_block(MIMC_ISODEP_S_WTX, 0U, false, &four, 1U);
	zassert_equal(picc_rx(&rxb, sizeof(capdu)), DONE);
	zassert_equal(out_len, sizeof(c));
	zassert_mem_equal(capdu, c, sizeof(c));
	zassert_equal(picc_rx(&rxb, sizeof(capdu)), 0, "no S(WTX) pending any more");

	/* R(NAK) while the S(WTX) is the last block: it goes again (rule 11) */
	zassert_equal(mimc_isodep_picc_wtx(&picc, 4U, &txb), SEND);
	peer_block(MIMC_ISODEP_R_NAK, 0U, false, NULL, 0U);
	zassert_equal(picc_rx(&rxb, sizeof(capdu)), SEND);
	zassert_equal(out_block().kind, MIMC_ISODEP_S_WTX);
}

ZTEST(util_isodep_link, test_cid_mirrored_when_present)
{
	static const uint8_t c[2] = {0x00, 0xB0};
	static const uint8_t r[2] = {0x90, 0x00};
	struct mimc_isodep_link_cfg k = cfg_picc(64U, 261U);
	struct mimc_isodep_block b;

	/* CID supported, id 0: a block with the CID field is answered with it, without it, without */
	k.cid_supported = true;
	k.cid = 0U;
	mimc_isodep_picc_init(&picc, &k);
	peer_block_cid(MIMC_ISODEP_I, 0U, false, 0U, c, sizeof(c));
	zassert_equal(picc_rx(&rxb, sizeof(capdu)), DONE);
	zassert_true(picc.cfg.cid_present);
	zassert_equal(mimc_isodep_picc_send(&picc, r, sizeof(r), &txb), SEND);
	b = out_block();
	zassert_true(b.cid_present);
	zassert_equal(b.cid, 0U);
	peer_block(MIMC_ISODEP_I, 1U, false, c, sizeof(c));
	zassert_equal(picc_rx(&rxb, sizeof(capdu)), DONE);
	zassert_false(picc.cfg.cid_present);
	zassert_equal(mimc_isodep_picc_send(&picc, r, sizeof(r), &txb), SEND);
	zassert_false(out_block().cid_present);

	/* CID 1: blocks without the field or for another id are not ours; the room shrinks by one */
	k.cid = 1U;
	k.cid_present = true;
	mimc_isodep_picc_init(&picc, &k);
	peer_block(MIMC_ISODEP_I, 0U, false, c, sizeof(c));
	zassert_equal(picc_rx(&rxb, sizeof(capdu)), 0);
	peer_block_cid(MIMC_ISODEP_I, 0U, false, 2U, c, sizeof(c));
	zassert_equal(picc_rx(&rxb, sizeof(capdu)), 0);
	peer_block_cid(MIMC_ISODEP_I, 0U, false, 1U, c, sizeof(c));
	zassert_equal(picc_rx(&rxb, sizeof(capdu)), DONE);
	feed_fill(big, 100U, 0U);
	zassert_equal(mimc_isodep_picc_send(&picc, big, 100U, &txb), SEND);
	b = out_block();
	zassert_true(b.cid_present);
	zassert_equal(b.cid, 1U);
	zassert_equal(b.inf_len, 60U, "FSD 64 - PCB - CID - CRC");

	/* no CID support: a block with a CID field is not ours */
	k.cid_supported = false;
	k.cid = 0U;
	k.cid_present = false;
	mimc_isodep_picc_init(&picc, &k);
	peer_block_cid(MIMC_ISODEP_I, 0U, false, 0U, c, sizeof(c));
	zassert_equal(picc_rx(&rxb, sizeof(capdu)), 0);
	peer_block(MIMC_ISODEP_I, 0U, false, c, sizeof(c));
	zassert_equal(picc_rx(&rxb, sizeof(capdu)), DONE);
}

ZTEST(util_isodep_link, test_picc_ignores_invalid_blocks)
{
	static const uint8_t bad[1] = {0x00U};

	picc_start(64U, 261U);
	zassert_equal(mimc_buf_set(&rxb, bad, sizeof(bad)), 0);
	zassert_equal(picc_rx(&rxb, sizeof(capdu)), 0);
	mimc_buf_reset(&rxb);
	zassert_equal(picc_rx(&rxb, sizeof(capdu)), 0);
}

/* ---- both engines against each other ---- */

static void loopback(uint16_t fsx_pcd, uint16_t fsx_picc, size_t n)
{
	struct mimc_isodep_link_cfg a = cfg_pcd(fsx_pcd);
	struct mimc_isodep_link_cfg b = cfg_picc(fsx_picc, 1100U);
	static uint8_t reply[1100];
	size_t clen = 0U;
	int ret;
	int r;
	uint32_t w = 0U;

	feed_fill(big, n, 0x33U);
	mimc_isodep_pcd_init(&pcd, &a);
	mimc_isodep_picc_init(&picc, &b);
	ret = mimc_isodep_pcd_begin(&pcd, big, n, &txb, &w);
	zassert_equal(ret, SEND);
	for (uint32_t guard = 0U; guard < 200U; guard++) {
		/* txb -> PICC */
		(void)mimc_buf_copy(&rxb, &txb);
		r = mimc_isodep_picc_on_rx(&picc, &rxb, capdu, sizeof(capdu), &clen, &txb);
		if (r == DONE) {
			zassert_equal(clen, n);
			zassert_mem_equal(capdu, big, n);
			/* the child answers with the C-APDU reversed: a chained R-APDU back */
			for (size_t i = 0U; i < n; i++) {
				reply[i] = capdu[n - 1U - i];
			}
			zassert_equal(mimc_isodep_picc_send(&picc, reply, n, &txb), SEND);
		} else {
			zassert_equal(r, SEND);
		}
		/* txb -> PCD */
		(void)mimc_buf_copy(&rxb, &txb);
		ret = mimc_isodep_pcd_on_rx(&pcd, big, n, &rxb, &txb, rapdu, sizeof(rapdu), &out_len, &w);
		if (ret == DONE) {
			zassert_equal(out_len, n);
			for (size_t i = 0U; i < n; i++) {
				zassert_equal(rapdu[i], big[n - 1U - i], "byte %zu", i);
			}
			return;
		}
		zassert_equal(ret, SEND);
	}
	zassert_unreachable("no end");
}

ZTEST(util_isodep_link, test_pcd_against_picc_chained_both_ways)
{
	loopback(64U, 64U, 1000U);
	loopback(16U, 256U, 700U);
	loopback(256U, 16U, 33U);
	loopback(64U, 64U, 1U);
	/* a second APDU on the same link: the block numbers stayed in step */
	feed_fill(big, 10U, 1U);
	zassert_equal(mimc_isodep_pcd_begin(&pcd, big, 10U, &txb, &wait), SEND);
	(void)mimc_buf_copy(&rxb, &txb);
	zassert_equal(mimc_isodep_picc_on_rx(&picc, &rxb, capdu, sizeof(capdu), &out_len, &txb), DONE);
}

/* ---- the helpers the 4A and 4B modules share ---- */

/* Fails if mimc_isodep_pcd_cfg drops one of its inputs: the frame size is the smallest of the
 * card's FSC, the radio's frame and our buffer (each of the three limits once), and the
 * retries, the WTX bound and the FWT pass through (a 4A and a 4B set of Kconfig values).
 */
ZTEST(util_isodep_link, test_pcd_cfg_4a_4b)
{
	struct mimc_isodep_link_cfg c = mimc_isodep_pcd_cfg(256U, 64U, 256U, 2U, 5000U, 4833U);

	zassert_equal(c.fsx, 64U, "the radio frame is the smallest");
	zassert_equal(c.retries, 2U);
	zassert_equal(c.wtx_max_ms, 5000U);
	zassert_equal(c.fwt_us, 4833U);
	zassert_equal(c.apdu_max, 0U);
	zassert_false(c.cid_present);
	zassert_equal(c.cid, 0U);
	zassert_false(c.cid_supported);

	c = mimc_isodep_pcd_cfg(32U, 256U, 128U, 3U, 100U, 1U);
	zassert_equal(c.fsx, 32U, "the card's FSC is the smallest");
	zassert_equal(c.retries, 3U);
	zassert_equal(c.wtx_max_ms, 100U);
	zassert_equal(c.fwt_us, 1U);

	c = mimc_isodep_pcd_cfg(256U, 256U, 19U, 0U, 60000U, 4096000U);
	zassert_equal(c.fsx, 19U, "our buffer is the smallest");
	zassert_equal(c.retries, 0U);
	zassert_equal(c.wtx_max_ms, 60000U);
	zassert_equal(c.fwt_us, 4096000U);

	c = mimc_isodep_pcd_cfg(0U, 256U, 256U, 2U, 5000U, 0U);
	zassert_equal(c.fsx, 0U, "no FSC: no frame");
}

MIMC_BUF_DEFINE(cbuf, 64);

/* Fails unless mimc_isodep_picc_block gives the listener's contract: DONE is 1 with the
 * C-APDU out, a block the engine answers is the engine's act (the caller transmits), an
 * ignored block is 0, and a C-APDU that does not fit @c capdu_buf is -EMSGSIZE with nothing out.
 */
ZTEST(util_isodep_link, test_picc_block_done_send_ignored)
{
	static const uint8_t apdu[5] = {0x00, 0xA4, 0x04, 0x00, 0x00};
	const struct mimc_buf *out = NULL;
	int act = -1;

	picc_start(64U, 200U);
	cbuf.size_bits = 0U;
	peer_block(MIMC_ISODEP_I, 0U, false, apdu, sizeof(apdu));
	zassert_equal(mimc_isodep_picc_block(&picc, &rxb, capdu, sizeof(capdu), &cbuf, &out, &txb,
					    &act), 1);
	zassert_equal(act, DONE);
	zassert_equal_ptr(out, &cbuf);
	zassert_equal(mimc_buf_size_bytes(&cbuf), sizeof(apdu));

	out = NULL;
	feed_fill(big, 60U, 5U);
	peer_block(MIMC_ISODEP_I, 1U, true, big, 20U); /* chained: the engine ACKs */
	zassert_equal(mimc_isodep_picc_block(&picc, &rxb, capdu, sizeof(capdu), &cbuf, &out, &txb,
					    &act), SEND);
	zassert_equal(act, SEND);
	zassert_is_null(out);
	zassert_equal(out_block().kind, MIMC_ISODEP_R_ACK);

	peer_block(MIMC_ISODEP_S_DESELECT, 0U, false, NULL, 0U);
	zassert_equal(mimc_isodep_picc_block(&picc, &rxb, capdu, sizeof(capdu), &cbuf, &out, &txb,
					    &act), DESEL);
	zassert_equal(act, DESEL);
	zassert_is_null(out);

	/* a block that is not for this link: ignored */
	mimc_buf_reset(&rxb);
	zassert_equal(mimc_isodep_picc_block(&picc, &rxb, capdu, sizeof(capdu), &cbuf, &out, &txb,
					    &act), 0);
	zassert_equal(act, 0);
	zassert_is_null(out);

	/* a C-APDU that fits the engine's buffer but not the caller's mimc_buf */
	picc_start(64U, 200U);
	peer_block(MIMC_ISODEP_I, 0U, false, big, 6U);
	zassert_equal(mimc_isodep_picc_block(&picc, &rxb, capdu, sizeof(capdu), &small_tx, &out,
					    &txb, &act), -EMSGSIZE);
	zassert_equal(act, DONE);
	zassert_is_null(out);
}

/* Fails unless a plain card answers SELECT with 6A 82 and any other command (and a command
 * too short to have an INS) with 6D 00, and a buffer under two bytes is -EMSGSIZE.
 */
ZTEST(util_isodep_link, test_plain_sw)
{
	static const uint8_t select[4] = {0x00, 0xA4, 0x04, 0x00};
	static const uint8_t read[5] = {0x00, 0xB0, 0x00, 0x00, 0x10};
	static const uint8_t one[1] = {0xA4};
	uint8_t data[2];
	uint8_t parity[1];
	struct mimc_buf sw;
	struct mimc_buf cmd = {.data = (uint8_t *)select, .parity = parity, .capacity = 4U,
			       .size_bits = 32U};

	zassert_ok(mimc_isodep_plain_sw(&sw, data, parity, sizeof(data), &cmd));
	zassert_equal(mimc_buf_size_bytes(&sw), 2U);
	zassert_equal(mimc_buf_cdata(&sw)[0], 0x6AU);
	zassert_equal(mimc_buf_cdata(&sw)[1], 0x82U);

	cmd.data = (uint8_t *)read;
	cmd.capacity = 5U;
	cmd.size_bits = 40U;
	zassert_ok(mimc_isodep_plain_sw(&sw, data, parity, sizeof(data), &cmd));
	zassert_equal(mimc_buf_cdata(&sw)[0], 0x6DU);
	zassert_equal(mimc_buf_cdata(&sw)[1], 0x00U);

	cmd.data = (uint8_t *)one;
	cmd.capacity = 1U;
	cmd.size_bits = 8U;
	zassert_ok(mimc_isodep_plain_sw(&sw, data, parity, sizeof(data), &cmd));
	zassert_equal(mimc_buf_cdata(&sw)[0], 0x6DU);
	zassert_equal(mimc_buf_cdata(&sw)[1], 0x00U);

	zassert_equal(mimc_isodep_plain_sw(&sw, data, parity, 1U, &cmd), -EMSGSIZE);
}

ZTEST_SUITE(util_isodep_link, NULL, NULL, NULL, NULL, NULL);
