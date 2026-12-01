/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* The Classic vendor link on zephyr-nfc-stack's emulated PN7160 with its chip-run Classic
 * interface on (CONFIG_NFC_STACK_PN7160_TAGCMD): the stack polls, the card is reported
 * on the vendor interface, mimc gives the key and the commands. The emulated chip's
 * Classic target is a script (the emulator's test interface, pn7160_emul.h: test
 * equipment only): it takes the one key it was given and answers a table of commands;
 * there is no cipher on this path, the chip runs it. */

#include <string.h>

#include <zephyr/devicetree.h>
#include <zephyr/drivers/emul.h>
#include <zephyr/ztest.h>

#include <nfc_stack/rw.h>
#include <nfc_stack/stack.h>

#include <mimc/mimc_write_types.h>

#include "card_img.h"
#include "pn7160_emul.h"
#include "protocols/mf_classic/mf_classic_nfcs.h"

#define RADIO DT_ALIAS(nfc_radio0)

NFCS_STACK_DT_DEFINE(pn_stack, RADIO);

static const struct emul *const chip = EMUL_DT_GET(RADIO);
static const struct nfcs_discovery_cfg poll_a = {
	.poll_techs = NFCS_TECH_BIT((uint32_t)NFCS_TECH_A),
};

static struct mf_classic_data img;
static struct mf_classic_data got;
static struct pn7160_emul_tagcmd tc;
/* The chip's table holds four commands, one sector's: a read that must not meet a silent
 * card starts at sector 1 and ends after it. */
static bool sector_1_only;

static void entry(uint8_t i, const uint8_t *cmd, uint8_t cl, const uint8_t *ans, uint8_t al)
{
	(void)memcpy(tc.table[i].cmd, cmd, cl);
	tc.table[i].cmd_len = cl;
	(void)memcpy(tc.table[i].ans, ans, al);
	tc.table[i].ans_len = al;
	tc.entries = (uint8_t)MAX(tc.entries, i + 1U);
}

/* What a card gives for a trailer READ: key A as zeros, the access bits, key B. */
static void trailer_as_read(uint16_t t, uint8_t out[16])
{
	(void)memcpy(out, img.block[t], 16U);
	(void)memset(out, 0, 6U);
}

static void before(void *f)
{
	ARG_UNUSED(f);
	card_img_1k(&img);
	(void)memset(&got, 0, sizeof(got));
	(void)memset(&tc, 0, sizeof(tc));
	sector_1_only = false;
	tc.sens_res[0] = 0x04U;
	tc.sens_res[1] = 0x00U;
	(void)memcpy(tc.nfcid1, card_uid, 4U);
	tc.nfcid1_len = 4U;
	tc.sel_res = 0x08U;
	(void)memcpy(tc.key, card_keys_a[0], 6U);
}

static void after(void *f)
{
	ARG_UNUSED(f);
	(void)nfcs_stop(&pn_stack);
}

/* Poll until the run ends: one engine step per target found on the vendor interface. */
static int run(struct mfc_run *r, bool reading, uint32_t *targets)
{
	struct mfc_vendor_link vl;
	struct mfc_link link;
	int ret = -EAGAIN;
	bool begun = !reading;

	zassert_ok(pn7160_emul_tagcmd_add(chip, 0U, &tc));
	zassert_ok(nfcs_start(&pn_stack, &poll_a));
	for (int i = 0; (i < 400) && (ret == -EAGAIN); i++) {
		struct nfcs_event ev;
		int p = nfcs_process(&pn_stack, &ev, K_MSEC(500));

		if ((p != 0) || (ev.type != NFCS_EVT_TARGET_FOUND)) {
			continue;
		}
		zassert_true(mfc_vendor_target(ev.target), "not on the vendor interface");
		(*targets)++;
		if (!begun) {
			const struct nfcs_nfca_params *a = nfcs_target_nfca(ev.target);

			zassert_not_null(a);
			(void)memcpy(got.iso14443_3a.uid, ev.target->id, ev.target->id_len);
			got.iso14443_3a.uid_len = ev.target->id_len;
			got.iso14443_3a.sak = a->sel_res;
			zassert_ok(mfc_nfcs_type_of(a->sel_res, &got.type));
			mfc_nfcs_read_begin(r, &got, card_keys_a, 1U);
			if (sector_1_only) {
				r->sector = 1U;
				r->sectors = 2U;
			}
			begun = true;
		}
		mfc_vendor_open(&vl, &pn_stack, &link);
		ret = mfc_nfcs_step(r, &link);
		(void)nfcs_rw_release(&pn_stack, NFCS_RELEASE_DROP);
	}
	return ret;
}

ZTEST(nfcs_classic_pn7160, test_read_through_the_chip)
{
	struct mfc_run r;
	uint32_t targets = 0U;
	uint8_t c4[2] = {0x30U, 4U};
	uint8_t c5[2] = {0x30U, 5U};
	uint8_t c6[2] = {0x30U, 6U};
	uint8_t c7[2] = {0x30U, 7U};
	uint8_t t7[16];
	struct pn7160_emul_tagcmd_stats st;

	trailer_as_read(7U, t7);
	entry(0U, c4, 2U, img.block[4], 16U);
	entry(1U, c5, 2U, img.block[5], 16U);
	entry(2U, c6, 2U, img.block[6], 16U);
	entry(3U, c7, 2U, t7, 16U);
	sector_1_only = true;
	zassert_ok(run(&r, true, &targets));
	zassert_equal(got.iso14443_3a.uid_len, 4U);
	zassert_mem_equal(got.iso14443_3a.uid, card_uid, 4U);
	zassert_equal(got.type, MF_CLASSIC_1K);
	zassert_true(mf_classic_block_is_read(&got, 4U));
	zassert_mem_equal(got.block[4], img.block[4], 16U);
	zassert_mem_equal(got.block[5], img.block[5], 16U);
	zassert_true((got.key_a_found & BIT(1)) != 0U);
	pn7160_emul_tagcmd_stats_get(chip, &st);
	zassert_true(st.auths_ok > 0U);
	/* The request as UM11495 Table 56 lays it out: sector, key selector, key. */
	zassert_equal(st.last_auth[0], MFC_NFCS_VENDOR_OP_AUTH);
	zassert_equal(st.last_auth_len, 9U);
	zassert_true((st.last_auth[2] & MFC_NFCS_VENDOR_KEY_IN_CMD) != 0U);
}

/* Fails if a card that stops answering inside a sector (the chip answers RF_TIMEOUT_ERROR to
 * the fourth READ: trailer, block 0, block 1, block 2) leaves the read a success, or what was
 * read is lost. */
ZTEST(nfcs_classic_pn7160, test_card_silent_mid_sector_ends_the_read)
{
	struct mfc_run r;
	uint32_t targets = 0U;
	uint8_t c3[2] = {0x30U, 3U};
	uint8_t c0[2] = {0x30U, 0U};
	uint8_t c1[2] = {0x30U, 1U};
	uint8_t t3[16];

	trailer_as_read(3U, t3);
	entry(0U, c3, 2U, t3, 16U);
	entry(1U, c0, 2U, img.block[0], 16U);
	entry(2U, c1, 2U, img.block[1], 16U);
	zassert_equal(run(&r, true, &targets), -ETIMEDOUT);
	zassert_true(mf_classic_block_is_read(&got, 0U));
	zassert_mem_equal(got.block[0], img.block[0], 16U);
	zassert_true(mf_classic_block_is_read(&got, 1U));
	zassert_mem_equal(got.block[1], img.block[1], 16U);
	zassert_false(mf_classic_block_is_read(&got, 2U), "what the card did not give stays unknown");
}

ZTEST(nfcs_classic_pn7160, test_wrong_key_reads_nothing)
{
	struct mfc_run r;
	uint32_t targets = 0U;
	uint8_t c4[2] = {0x30U, 4U};

	tc.key[0] ^= 0xFFU; /* the card takes another key than the user's */
	entry(0U, c4, 2U, img.block[4], 16U);
	zassert_ok(run(&r, true, &targets));
	zassert_false(mf_classic_block_is_read(&got, 4U));
	zassert_equal(got.key_a_found, 0U);
}

ZTEST(nfcs_classic_pn7160, test_write_through_the_chip)
{
	static const uint8_t nb[16] = {0xFE, 0xDC, 0xBA, 0x98, 0x76, 0x54, 0x32, 0x10,
				       0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF};
	const uint8_t ack = MF_CLASSIC_ACK;
	uint8_t c7[2] = {0x30U, 7U};
	uint8_t w6[2] = {0xA0U, 6U};
	uint8_t r6[2] = {0x30U, 6U};
	uint8_t t7[16];
	struct mf_classic_data src;
	struct mfc_run r;
	uint32_t targets = 0U;

	trailer_as_read(7U, t7);
	entry(0U, c7, 2U, t7, 16U);
	entry(1U, w6, 2U, &ack, 1U);
	entry(2U, nb, 16U, &ack, 1U);
	entry(3U, r6, 2U, nb, 16U);
	(void)memset(&src, 0, sizeof(src));
	src.iso14443_3a = img.iso14443_3a;
	src.type = MF_CLASSIC_1K;
	src.blocks_total = 64U;
	mf_classic_block_set(&src, 6U, nb);
	mfc_nfcs_write_begin(&r, &src, card_keys_a, 1U);
	zassert_ok(run(&r, false, &targets));
	zassert_true(r.w.verified);
	zassert_equal(r.w.done, 1U);
}

/* ---- the writer's cases of the old poller's chip-command level ---- */

static const uint8_t wr_nb[16] = {0xFE, 0xDC, 0xBA, 0x98, 0x76, 0x54, 0x32, 0x10,
				  0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF};

/* A file of the card's identity with one data block, @p b, to write. */
static void file_with(struct mf_classic_data *s, uint16_t b)
{
	(void)memset(s, 0, sizeof(*s));
	s->iso14443_3a = img.iso14443_3a;
	s->type = MF_CLASSIC_1K;
	s->blocks_total = 64U;
	mf_classic_block_set(s, b, wr_nb);
}

/* Fails if a card the chip does not authenticate with the saved key is not NO_KEY with
 * everything skipped, or anything is written. */
ZTEST(nfcs_classic_pn7160, test_write_wrong_key_is_no_key)
{
	struct mf_classic_data s;
	struct mfc_run r;
	uint32_t targets = 0U;

	tc.key[0] ^= 0xFFU;
	file_with(&s, 6U);
	mfc_nfcs_write_begin(&r, &s, card_keys_a, 1U);
	zassert_equal(run(&r, false, &targets), -EACCES);
	zassert_equal(r.w.reason, (uint8_t)MIMC_WRITE_R_NO_KEY);
	zassert_equal(r.w.done, 0U);
	zassert_equal(r.w.skipped, 47U);
	zassert_false(r.w.verified);
	zassert_equal(r.auths, 2U, "key A, then key B with the same saved key");
}

/* Fails if a WRITE the chip answers with a NAK is not LOCKED with at = that block. */
ZTEST(nfcs_classic_pn7160, test_write_nak_locked_at)
{
	const uint8_t nak = MF_CLASSIC_NAK_INVALID;
	uint8_t c7[2] = {0x30U, 7U};
	uint8_t w6[2] = {0xA0U, 6U};
	uint8_t t7[16];
	struct mf_classic_data s;
	struct mfc_run r;
	uint32_t targets = 0U;

	trailer_as_read(7U, t7);
	entry(0U, c7, 2U, t7, 16U);
	entry(1U, w6, 2U, &nak, 1U);
	file_with(&s, 6U);
	mfc_nfcs_write_begin(&r, &s, card_keys_a, 1U);
	zassert_equal(run(&r, false, &targets), -EACCES);
	zassert_equal(r.w.reason, (uint8_t)MIMC_WRITE_R_LOCKED);
	zassert_equal(r.w.at, 6);
	zassert_equal(r.w.done, 0U);
	zassert_false(r.w.verified);
}

/* A 4-bit answer with the status that says so: STATUS_OK_4_BIT, 14h (NCI 2.0 Table 129). */
#define STATUS_4_BIT 0x14U

/* Fails if a WRITE whose two ACKs the chip reports as 4-bit answers (status 14h) is not
 * written and verified: the other form of the same ACK, a byte with STATUS_OK, is the case of
 * test_write_through_the_chip.
 */
ZTEST(nfcs_classic_pn7160, test_write_with_the_acks_as_4_bit_answers)
{
	const uint8_t ack = MF_CLASSIC_ACK;
	uint8_t c7[2] = {0x30U, 7U};
	uint8_t w6[2] = {0xA0U, 6U};
	uint8_t r6[2] = {0x30U, 6U};
	uint8_t t7[16];
	struct mf_classic_data s;
	struct mfc_run r;
	uint32_t targets = 0U;

	trailer_as_read(7U, t7);
	entry(0U, c7, 2U, t7, 16U);
	entry(1U, w6, 2U, &ack, 1U);
	entry(2U, (uint8_t *)wr_nb, 16U, &ack, 1U);
	entry(3U, r6, 2U, wr_nb, 16U);
	tc.table[1].ans_status = STATUS_4_BIT;
	tc.table[2].ans_status = STATUS_4_BIT;
	file_with(&s, 6U);
	mfc_nfcs_write_begin(&r, &s, card_keys_a, 1U);
	zassert_ok(run(&r, false, &targets));
	zassert_true(r.w.verified);
	zassert_equal(r.w.done, 1U);
}

/* Fails if a NAK the chip reports as a 4-bit answer ends the session as a failure of the chip
 * instead of LOCKED with at = that block.
 */
ZTEST(nfcs_classic_pn7160, test_write_nak_as_a_4_bit_answer_is_locked_at)
{
	const uint8_t nak = MF_CLASSIC_NAK_INVALID;
	uint8_t c7[2] = {0x30U, 7U};
	uint8_t w6[2] = {0xA0U, 6U};
	uint8_t t7[16];
	struct mf_classic_data s;
	struct mfc_run r;
	uint32_t targets = 0U;

	trailer_as_read(7U, t7);
	entry(0U, c7, 2U, t7, 16U);
	entry(1U, w6, 2U, &nak, 1U);
	tc.table[1].ans_status = STATUS_4_BIT;
	file_with(&s, 6U);
	mfc_nfcs_write_begin(&r, &s, card_keys_a, 1U);
	zassert_equal(run(&r, false, &targets), -EACCES);
	zassert_equal(r.w.reason, (uint8_t)MIMC_WRITE_R_LOCKED);
	zassert_equal(r.w.at, 6);
	zassert_equal(r.w.done, 0U);
}

/* Fails if a block that reads back different is not VERIFY with at = that block. */
ZTEST(nfcs_classic_pn7160, test_write_readback_differs_verify_at)
{
	const uint8_t ack = MF_CLASSIC_ACK;
	uint8_t other[16];
	uint8_t c7[2] = {0x30U, 7U};
	uint8_t w6[2] = {0xA0U, 6U};
	uint8_t r6[2] = {0x30U, 6U};
	uint8_t t7[16];
	struct mf_classic_data s;
	struct mfc_run r;
	uint32_t targets = 0U;

	(void)memcpy(other, wr_nb, 16U);
	other[0] ^= 0xFFU;
	trailer_as_read(7U, t7);
	entry(0U, c7, 2U, t7, 16U);
	entry(1U, w6, 2U, &ack, 1U);
	entry(2U, (uint8_t *)wr_nb, 16U, &ack, 1U);
	entry(3U, r6, 2U, other, 16U);
	file_with(&s, 6U);
	mfc_nfcs_write_begin(&r, &s, card_keys_a, 1U);
	zassert_equal(run(&r, false, &targets), -EIO);
	zassert_equal(r.w.reason, (uint8_t)MIMC_WRITE_R_VERIFY);
	zassert_equal(r.w.at, 6);
	zassert_equal(r.w.done, 0U);
	zassert_false(r.w.verified);
}

/* Fails if a data part the chip never answers is not CARD_LOST with at = that block. */
ZTEST(nfcs_classic_pn7160, test_write_torn_block_report_at)
{
	const uint8_t ack = MF_CLASSIC_ACK;
	uint8_t c7[2] = {0x30U, 7U};
	uint8_t w6[2] = {0xA0U, 6U};
	uint8_t t7[16];
	struct mf_classic_data s;
	struct mfc_run r;
	uint32_t targets = 0U;

	trailer_as_read(7U, t7);
	entry(0U, c7, 2U, t7, 16U);
	entry(1U, w6, 2U, &ack, 1U);
	file_with(&s, 6U);
	mfc_nfcs_write_begin(&r, &s, card_keys_a, 1U);
	zassert_equal(run(&r, false, &targets), -ETIMEDOUT);
	zassert_equal(r.w.reason, (uint8_t)MIMC_WRITE_R_CARD_LOST);
	zassert_equal(r.w.at, 6);
	zassert_equal(r.w.done, 0U);
	zassert_false(r.w.verified);
}

ZTEST_SUITE(nfcs_classic_pn7160, NULL, NULL, before, after, NULL);
