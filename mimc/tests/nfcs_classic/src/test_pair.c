/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* Reader against card, both mimc's, with no radio between them: the Classic engine over
 * the RF link (mimc's Crypto1, caller parity frames, its own NFC-A activation) reads and
 * writes the card emulation of a model (mimc's Crypto1, the raw NFC-A handler), through
 * the test air of air.c. The keys are test values, not any real card's. */

#include <string.h>

#include <zephyr/ztest.h>

#include <mimc/mimc_write_types.h>

#include "air.h"
#include "card_img.h"
#include "fx.h"

static struct mf_classic_data img;  /* the card */
static struct mf_classic_data got;  /* what the reader read */
static struct mfc_card card;
static struct test_air air;
static struct mfc_rf_link rl;
static struct mfc_link link;
static struct nfcs_listen_a id;

static void *setup(void)
{
	return NULL;
}

/* The link the engine runs on, with a log of every command it sends (n, first byte, second
 * byte; the 16-byte data part of a WRITE is logged by its length) and a hook that runs after
 * each answered command. */
struct sent {
	uint8_t n;
	uint8_t c0;
	uint8_t c1;
};

static const struct mfc_link_ops *real_ops;
static struct mfc_link_ops spy_ops;
static struct sent sent_log[1024]; /* a whole 4K card: about 600 commands */
static uint32_t sent_n;
static uint8_t spy_wblock; /* the block of the last WRITE command */
static void (*after_cmd)(const struct sent *s);

static int spy_cmd(void *ctx, const uint8_t *c, size_t n, uint8_t *rsp, size_t cap, size_t *len,
		   int *nibble)
{
	const struct sent s = {.n = (uint8_t)n, .c0 = c[0], .c1 = (n > 1U) ? c[1] : 0U};
	int ret;

	if (sent_n < ARRAY_SIZE(sent_log)) {
		sent_log[sent_n] = s;
	}
	sent_n++;
	if ((n == 2U) && (c[0] == MF_CLASSIC_CMD_WRITE)) {
		spy_wblock = c[1];
	}
	ret = real_ops->cmd(ctx, c, n, rsp, cap, len, nibble);
	if ((ret == 0) && (after_cmd != NULL)) {
		after_cmd(&s);
	}
	return ret;
}

static void spy_install(void)
{
	real_ops = link.ops;
	spy_ops = *real_ops;
	spy_ops.cmd = spy_cmd;
	link.ops = &spy_ops;
	sent_n = 0U;
	after_cmd = NULL;
}

/* Commands of kind @p c (two bytes: command and block) the engine sent. */
static uint32_t sent_count(uint8_t c)
{
	uint32_t k = 0U;

	for (uint32_t i = 0U; (i < sent_n) && (i < ARRAY_SIZE(sent_log)); i++) {
		if ((sent_log[i].n == 2U) && (sent_log[i].c0 == c)) {
			k++;
		}
	}
	return k;
}

/* A card of @p make's kind in the field, the link open on the test air. */
static void begin_with(void (*make)(struct mf_classic_data *))
{
	make(&img);
	zassert_ok(mfc_card_begin(&card, &img, &id));
	test_air_init(&air, &card, &img);
	mfc_rf_open_io(&rl, &air.io, &link);
	spy_install();
	(void)memset(&got, 0, sizeof(got));
}

static void make_4k(struct mf_classic_data *m)
{
	card_img_type(m, MF_CLASSIC_4K);
}

static void make_2k(struct mf_classic_data *m)
{
	card_img_type(m, MF_CLASSIC_2K);
}

static void before(void *f)
{
	ARG_UNUSED(f);
	begin_with(card_img_1k);
}

/* Run @p r to its end, activating anew whenever the engine asks. */
static int run(struct mfc_run *r)
{
	int ret = -EAGAIN;

	for (int i = 0; (i < 400) && (ret == -EAGAIN); i++) {
		struct iso14443_3a_data a;

		ret = mfc_rf_activate(&rl, &a);
		if (ret == 0) {
			zassert_mem_equal(a.uid, img.iso14443_3a.uid, 4U);
			ret = mfc_nfcs_step(r, &link);
		}
	}
	return ret;
}

static void read_run(const uint8_t (*keys)[6], uint8_t n, struct mfc_run *r)
{
	struct iso14443_3a_data a;

	zassert_ok(mfc_rf_activate(&rl, &a));
	got.iso14443_3a = a;
	zassert_ok(mfc_nfcs_type_of(a.sak, &got.type));
	mfc_nfcs_read_begin(r, &got, keys, n);
	zassert_ok(run(r));
}

static void read_with(const uint8_t (*keys)[6], uint8_t n)
{
	struct mfc_run r;

	read_run(keys, n, &r);
}

ZTEST(nfcs_classic_pair, test_identity_from_activation)
{
	struct iso14443_3a_data a;

	zassert_ok(mfc_rf_activate(&rl, &a));
	zassert_equal(a.uid_len, 4U);
	zassert_mem_equal(a.uid, img.iso14443_3a.uid, 4U);
	zassert_equal(a.sak, 0x08U);
	zassert_equal(a.atqa[0], 0x04U);
	zassert_equal(id.sel_res, 0x08U);
	zassert_equal(id.nfcid1_len, 4U);
}

ZTEST(nfcs_classic_pair, test_type_of_sak)
{
	uint8_t t = 0xFFU;

	zassert_ok(mfc_nfcs_type_of(0x08U, &t));
	zassert_equal(t, MF_CLASSIC_1K);
	zassert_ok(mfc_nfcs_type_of(0x09U, &t));
	zassert_equal(t, MF_CLASSIC_MINI);
	zassert_ok(mfc_nfcs_type_of(0x18U, &t));
	zassert_equal(t, MF_CLASSIC_4K);
	zassert_ok(mfc_nfcs_type_of(0x19U, &t));
	zassert_equal(t, MF_CLASSIC_2K);
	zassert_ok(mfc_nfcs_type_of(0x38U, &t)); /* a phone's or a Flipper Zero's 4K emulation */
	zassert_equal(t, MF_CLASSIC_4K);
	zassert_ok(mfc_nfcs_type_of(0x39U, &t)); /* an emulated 2K */
	zassert_equal(t, MF_CLASSIC_2K);
	zassert_equal(mfc_nfcs_type_of(0x00U, &t), -ENODEV);
	zassert_equal(mfc_nfcs_type_of(0x20U, &t), -ENODEV);
}

ZTEST(nfcs_classic_pair, test_no_key_reads_type_and_uid_only)
{
	read_with(NULL, 0U);
	zassert_equal(got.type, MF_CLASSIC_1K);
	zassert_equal(got.blocks_total, 64U);
	for (uint16_t b = 0U; b < 64U; b++) {
		zassert_false(mf_classic_block_is_read(&got, b), "block %u", b);
	}
	zassert_equal(got.key_a_found, 0U);
}

ZTEST(nfcs_classic_pair, test_key_a_reads_every_block)
{
	read_with(card_keys_a, 1U);
	for (uint16_t b = 0U; b < 64U; b++) {
		zassert_true(mf_classic_block_is_read(&got, b), "block %u", b);
		if (mf_classic_is_trailer(b)) {
			/* key A as used, access bits as read, key B readable with A (001) */
			zassert_mem_equal(got.block[b], img.block[b], 16U, "trailer %u", b);
		} else {
			zassert_mem_equal(got.block[b], img.block[b], 16U, "block %u", b);
		}
	}
	zassert_equal(got.key_a_found, 0xFFFFU);
	zassert_equal(got.key_b_found, 0xFFFFU);
}

ZTEST(nfcs_classic_pair, test_wrong_key_then_right_key)
{
	static const uint8_t keys[2][6] = {
		{0x10, 0x20, 0x30, 0x40, 0x50, 0x60}, /* not the card's */
		CARD_KEY_A,
	};

	read_with(keys, 2U);
	zassert_true(mf_classic_block_is_read(&got, 1U));
	zassert_mem_equal(got.block[1], img.block[1], 16U);
	zassert_equal(got.key_a_found, 0xFFFFU);
}

ZTEST(nfcs_classic_pair, test_wrong_key_only_leaves_blocks_unknown)
{
	static const uint8_t keys[1][6] = {{0x10, 0x20, 0x30, 0x40, 0x50, 0x60}};

	read_with(keys, 1U);
	for (uint16_t b = 0U; b < 64U; b++) {
		zassert_false(mf_classic_block_is_read(&got, b), "block %u", b);
	}
	zassert_equal(got.key_a_found, 0U);
	zassert_equal(got.key_b_found, 0U);
}

ZTEST(nfcs_classic_pair, test_key_b_only_where_access_allows)
{
	/* Sector 1 data readable by key B only (C1C2C3 011 for groups 0..2, trailer 011). */
	card_img_sector_b_only(&img, 1U);
	read_with(card_keys_b, 1U);
	zassert_true(mf_classic_block_is_read(&got, 4U));
	zassert_mem_equal(got.block[4], img.block[4], 16U);
	zassert_true((got.key_b_found & BIT(1)) != 0U);
	/* Default sectors: key B never reads data under 000? It does (A B); 001 trailer. */
	zassert_true(mf_classic_block_is_read(&got, 8U));
}

ZTEST(nfcs_classic_pair, test_write_data_blocks_and_verify)
{
	struct mf_classic_data src;
	struct mfc_run r;
	struct iso14443_3a_data a;
	static const uint8_t nb[16] = {0xC0, 0xFF, 0xEE, 0x01, 0x02, 0x03, 0x04, 0x05,
				       0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D};
	uint8_t trailer3[16];
	uint8_t block0[16];

	(void)memcpy(trailer3, img.block[3], 16U);
	(void)memcpy(block0, img.block[0], 16U);
	src = img;
	(void)memcpy(src.block[1], nb, 16U);
	(void)memcpy(src.block[6], nb, 16U);
	src.block[0][15] ^= 0xFFU;   /* must never be written */
	src.block[3][9] ^= 0xFFU;    /* a trailer: never written */
	zassert_ok(mfc_rf_activate(&rl, &a));
	mfc_nfcs_write_begin(&r, &src, card_keys_a, 1U);
	zassert_ok(run(&r));
	zassert_true(r.w.verified);
	zassert_mem_equal(img.block[1], nb, 16U);
	zassert_mem_equal(img.block[6], nb, 16U);
	zassert_mem_equal(img.block[0], block0, 16U);
	zassert_mem_equal(img.block[3], trailer3, 16U);
	zassert_true(card.dirty);
}

ZTEST(nfcs_classic_pair, test_write_wrong_key_is_no_key)
{
	static const uint8_t keys[1][6] = {{0x10, 0x20, 0x30, 0x40, 0x50, 0x60}};
	struct mf_classic_data src = img;
	struct mfc_run r;
	struct iso14443_3a_data a;

	src.block[1][0] ^= 0x5AU;
	zassert_ok(mfc_rf_activate(&rl, &a));
	mfc_nfcs_write_begin(&r, &src, keys, 1U);
	zassert_equal(run(&r), -EACCES);
	zassert_equal(r.w.reason, (uint8_t)MIMC_WRITE_R_NO_KEY);
	zassert_false(card.dirty);
}

ZTEST(nfcs_classic_pair, test_card_needs_a_known_key)
{
	struct mf_classic_data m;
	struct mfc_card c2;
	struct nfcs_listen_a i2;

	card_img_1k(&m);
	m.key_a_found = 0U;
	m.key_b_found = 0U;
	zassert_equal(mfc_card_begin(&c2, &m, &i2), -EINVAL);
}

static uint32_t frames_left;

/* The air for the first frames, then a radio that refuses the call (rf.h: -EBUSY). */
static int refusing_xchg(void *ctx, struct nfcs_rf_frame *f)
{
	ARG_UNUSED(ctx);
	if (frames_left == 0U) {
		return -EBUSY;
	}
	frames_left--;
	return air.io.xchg(air.io.ctx, f);
}

ZTEST(nfcs_classic_pair, test_refused_call_ends_the_run_not_a_key)
{
	struct mfc_rf_io io = air.io;
	struct mfc_run r;
	struct iso14443_3a_data a;

	io.xchg = refusing_xchg;
	mfc_rf_open_io(&rl, &io, &link);
	frames_left = 3U; /* ALL_REQ, SDD, SEL of a 4-byte UID */
	zassert_ok(mfc_rf_activate(&rl, &a));
	mfc_nfcs_read_begin(&r, &got, card_keys_a, 1U);
	zassert_equal(mfc_nfcs_step(&r, &link), -EBUSY, "not -EACCES: not a refused key");
}

/* Fails if a 7-byte UID card is not activated over two cascade levels, or its key (the cipher
 * keys on UID[3..6]) is not the one the card derives: no block would be read. */
ZTEST(nfcs_classic_pair, test_7_byte_uid_reads_every_block)
{
	begin_with(card_img_1k_7b);
	read_with(card_keys_a, 1U);
	zassert_equal(got.iso14443_3a.uid_len, 7U);
	zassert_mem_equal(got.iso14443_3a.uid, img.iso14443_3a.uid, 7U);
	for (uint16_t b = 0U; b < 64U; b++) {
		zassert_true(mf_classic_block_is_read(&got, b), "block %u", b);
		zassert_mem_equal(got.block[b], img.block[b], 16U, "block %u", b);
	}
	zassert_equal(got.key_a_found, 0xFFFFU);
}

/* Fails if a Mini is read as a 1K (blocks past 19 asked for), or its 20 blocks are not read. */
ZTEST(nfcs_classic_pair, test_mini_reads_its_twenty_blocks)
{
	begin_with(card_img_mini);
	read_with(card_keys_a, 1U);
	zassert_equal(got.type, MF_CLASSIC_MINI);
	zassert_equal(got.blocks_total, 20U);
	for (uint16_t b = 0U; b < 20U; b++) {
		zassert_true(mf_classic_block_is_read(&got, b), "block %u", b);
		zassert_mem_equal(got.block[b], img.block[b], 16U, "block %u", b);
	}
	zassert_equal(got.key_a_found, 0x1FU, "five sectors");
}

/* Fails if a block key A may not read is asked for again with a key that is not saved, is
 * recorded as read, or the sector's key B is recorded as found: sector 1 holds blocks 5 and 6
 * for key B only, and key B is not saved. */
ZTEST(nfcs_classic_pair, test_partial_sector_leaves_key_b_blocks_unknown)
{
	card_img_sector_key_b_reads(&img, 1U);
	read_with(card_keys_a, 1U);
	zassert_true(mf_classic_block_is_read(&got, 4U));
	zassert_mem_equal(got.block[4], img.block[4], 16U);
	zassert_false(mf_classic_block_is_read(&got, 5U));
	zassert_false(mf_classic_block_is_read(&got, 6U));
	zassert_true((got.key_a_found & BIT(1)) != 0U);
	zassert_false((got.key_b_found & BIT(1)) != 0U);
	zassert_true(mf_classic_block_is_read(&got, 8U), "the next sector is read whole");
}

/* Fails if the trailer of a sector whose data key A reads only in part is left unread: the
 * card NAKs block 5 for key A and leaves the session, so a reader that asks for the data
 * blocks before the trailer never gets the access bits (bench: MfClassic_1K_partial.nfc,
 * block 7 read back with its access bits unknown). The card knows no key B for sector 1 and
 * holds blocks 5 and 6 unknown, as that file does. */
ZTEST(nfcs_classic_pair, test_partial_sector_reads_its_trailer)
{
	card_img_sector_key_b_reads(&img, 1U);
	img.key_b_found &= ~BIT64(1);
	img.block_read[0] &= (uint8_t)~(BIT(5) | BIT(6));
	read_with(card_keys_a, 1U);
	zassert_true(mf_classic_block_is_read(&got, 7U), "sector 1's access bits not read");
	zassert_mem_equal(&got.block[7][6], &img.block[7][6], 4U);
	zassert_true((got.key_a_found & BIT64(1)) != 0U);
	zassert_false((got.key_b_found & BIT64(1)) != 0U, "key B is unknown to the card");
	zassert_true(mf_classic_block_is_read(&got, 4U));
	zassert_false(mf_classic_block_is_read(&got, 5U));
	zassert_false(mf_classic_block_is_read(&got, 6U));
}

/* Fails if a write of one changed block changes any other block of the card, or a fresh read
 * does not give the new block back. */
ZTEST(nfcs_classic_pair, test_one_block_written_then_read_back)
{
	static const uint8_t nb[16] = {0xCA, 0xFE, 0xBA, 0xBE, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12};
	struct mf_classic_data src = img;
	struct mf_classic_data before_w = img;
	struct mfc_run r;
	struct iso14443_3a_data a;

	(void)memcpy(src.block[1], nb, 16U);
	zassert_ok(mfc_rf_activate(&rl, &a));
	mfc_nfcs_write_begin(&r, &src, card_keys_a, 1U);
	zassert_ok(run(&r));
	zassert_true(card.dirty);
	zassert_mem_equal(img.block[1], nb, 16U);

	read_with(card_keys_a, 1U);
	for (uint16_t b = 0U; b < 64U; b++) {
		const uint8_t *want = (b == 1U) ? nb : before_w.block[b];

		zassert_mem_equal(got.block[b], want, 16U, "block %u", b);
	}
}

/* Fails if the write of a whole card's data does not report every block written and read back,
 * touches block 0 or a trailer, or a fresh read does not give the file back. */
ZTEST(nfcs_classic_pair, test_every_data_block_written_then_read_back)
{
	struct mf_classic_data src = img;
	struct mf_classic_data before_w = img;
	struct mfc_run r;
	struct iso14443_3a_data a;

	for (uint16_t b = 1U; b < 64U; b++) {
		if (!mf_classic_is_trailer(b)) {
			uint8_t d[16];

			for (uint8_t k = 0U; k < 16U; k++) {
				d[k] = (uint8_t)((b + (uint16_t)k) ^ 0x3CU);
			}
			mf_classic_block_set(&src, b, d);
		}
	}
	zassert_ok(mfc_rf_activate(&rl, &a));
	mfc_nfcs_write_begin(&r, &src, card_keys_a, 1U);
	zassert_ok(run(&r));
	zassert_equal(r.w.reason, (uint8_t)MIMC_WRITE_R_NONE);
	zassert_true(r.w.verified);
	zassert_equal(r.w.done, 47U, "3 data blocks of each of 15 sectors, 2 of sector 0");
	zassert_equal(r.w.skipped, 0U);
	zassert_equal(r.w.at, -1);
	zassert_true(card.dirty);
	for (uint16_t b = 0U; b < 64U; b++) {
		const struct mf_classic_data *want = ((b != 0U) && !mf_classic_is_trailer(b)) ? &src
											       : &before_w;

		zassert_mem_equal(img.block[b], want->block[b], 16U, "block %u", b);
	}

	read_with(card_keys_a, 1U);
	for (uint16_t b = 0U; b < 64U; b++) {
		zassert_mem_equal(got.block[b], img.block[b], 16U, "re-read block %u", b);
	}
}

/* Fails if a card that stops answering inside a sector (after the authentication, the trailer
 * and two data blocks: five answers on the air) leaves the read a success, or what was read is
 * lost. */
ZTEST(nfcs_classic_pair, test_card_silent_mid_sector_ends_the_read)
{
	struct mfc_run r;
	struct iso14443_3a_data a;

	zassert_ok(mfc_rf_activate(&rl, &a));
	got.iso14443_3a = a;
	zassert_ok(mfc_nfcs_type_of(a.sak, &got.type));
	mfc_nfcs_read_begin(&r, &got, card_keys_a, 1U);
	air.silent_after = 5U; /* {nt}, {at}, trailer, block 0, block 1 */
	zassert_equal(run(&r), -ETIMEDOUT);
	zassert_true(mf_classic_block_is_read(&got, 0U));
	zassert_mem_equal(got.block[0], img.block[0], 16U);
	zassert_true(mf_classic_block_is_read(&got, 1U));
	zassert_mem_equal(got.block[1], img.block[1], 16U);
	zassert_false(mf_classic_block_is_read(&got, 2U), "what the card did not give stays unknown");
	zassert_equal(got.key_a_found, BIT64(0), "only the key that opened sector 0 is known");
}

/* ---- the reader's cases of the old poller's matrix ---- */

static const uint8_t keys_wrong[2][6] = {{0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5},
					 {0xB0, 0xB1, 0xB2, 0xB3, 0xB4, 0xB5}};
static char saved[5000]; /* a 1K card's text */
static struct mf_classic_data again;

/* Fails if a 1K card with a saved key A is not read to equal the card, or a key B is
 * authenticated that the trailer gives, or an authentication has no fresh activation. */
ZTEST(nfcs_classic_pair, test_read_1k_golden)
{
	struct mfc_run r;

	read_run(card_keys_a, 1U, &r);
	zassert_true(mf_classic_is_equal(&got, &img), "model differs from the card");
	zassert_equal(r.auths, 16U, "key B is read from the trailer, not authenticated");
	zassert_true(r.auths <= r.auth_max);
	zassert_true(air.fields >= (2U * r.auths), "a fresh activation for every authentication");
}

/* Fails for a 7-byte UID (the cipher keys on UID[3..6]). */
ZTEST(nfcs_classic_pair, test_read_1k_7b_golden)
{
	struct mfc_run r;

	begin_with(card_img_1k_7b);
	read_run(card_keys_a, 1U, &r);
	zassert_true(mf_classic_is_equal(&got, &img));
	zassert_equal(r.auths, 16U);
}

/* Fails if the sector that key A opens only in part is not left partial (no unsaved key is
 * tried), the run leaves its authentication bound, or the partial card does not save and reload
 * equal. */
ZTEST(nfcs_classic_pair, test_partial_sector_counts_and_reloads)
{
	struct mfc_run r;
	size_t n = 0U;

	card_img_sector_key_b_reads(&img, 1U);
	read_run(card_keys_a, 1U, &r);
	zassert_true(r.auths <= r.auth_max);
	zassert_equal(r.auths, 17U, "16 key A and the one key B attempt of sector 1");
	zassert_true((got.key_a_found & BIT(1)) != 0U);
	zassert_false((got.key_b_found & BIT(1)) != 0U, "key B was never saved");
	zassert_false(mf_classic_block_is_read(&got, 5U));
	zassert_ok(fx_save(&got, saved, sizeof(saved), &n));
	zassert_ok(fx_load_text(saved, n, &again));
	zassert_true(mf_classic_is_equal(&got, &again), "the partial card does not reload equal");
}

/* Fails if keys that fit nowhere do not end the run with every sector unknown, the count at the
 * bound exactly (sectors x 2 x keys), a fresh activation missing before an authentication, or
 * the type and the UID unknown. */
ZTEST(nfcs_classic_pair, test_wrong_keys_reactivate_plain_auth_only)
{
	struct mfc_run r;

	read_run(keys_wrong, 2U, &r);
	zassert_equal(r.auths, 64U, "2 keys x (A, B) x 16 sectors");
	zassert_equal(r.auths, r.auth_max, "the bound is used up exactly");
	zassert_equal(got.key_a_found, 0U);
	zassert_equal(got.key_b_found, 0U);
	zassert_false(mf_classic_block_is_read(&got, 0U));
	zassert_equal(got.type, MF_CLASSIC_1K, "type and UID are known without a key");
	zassert_equal(got.iso14443_3a.uid_len, 4U);
	zassert_true(air.fields >= (2U * 64U), "a fresh activation for every authentication");
}

/* Fails if a wrong first key costs more than one authentication per sector, or the right one
 * then does not read the whole card. */
ZTEST(nfcs_classic_pair, test_wrong_key_first_then_right)
{
	static const uint8_t keys[2][6] = {{0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5}, CARD_KEY_A};
	struct mfc_run r;

	read_run(keys, 2U, &r);
	zassert_true(mf_classic_is_equal(&got, &img));
	zassert_equal(r.auths, 32U);
}

/* Fails if a 4K card is not read whole when the model holds 256 blocks, and up to the ceiling
 * (a partial card, a success) otherwise. */
ZTEST(nfcs_classic_pair, test_read_4k)
{
	struct mfc_run r;

	begin_with(make_4k);
	read_run(card_keys_a, 1U, &r);
	zassert_equal(got.type, MF_CLASSIC_4K);
	zassert_equal(got.blocks_total, 256U);
#if CONFIG_MIMC_MF_CLASSIC_MAX_BLOCKS >= 256
	zassert_true(mf_classic_is_equal(&got, &img));
	zassert_equal(r.auths, 40U);
#else
	zassert_equal(got.key_a_found, 0xFFFFULL, "sectors 0..15 only");
	zassert_equal(r.auths, 16U);
	for (uint16_t b = 0U; b < 64U; b++) {
		zassert_true(mf_classic_block_is_read(&got, b) == mf_classic_block_is_read(&img, b),
			     "block %u", b);
	}
#endif
}

/* Fails if the end of a session leaves the cipher state, a frame or the session on the link. */
ZTEST(nfcs_classic_pair, test_no_nonce_in_the_link)
{
	static const uint8_t zero[MFC_NFCS_FRAME_MAX];
	static const struct mimc_crypto1 zero_cipher;
	const uint8_t c[2] = {MF_CLASSIC_CMD_READ, 0U};
	struct iso14443_3a_data a;
	uint8_t b[16];
	size_t len = 0U;
	int nib = -1;

	zassert_ok(mfc_rf_activate(&rl, &a));
	zassert_ok(link.ops->auth(link.ctx, 0U, MF_CLASSIC_KEY_A, card_keys_a[0]));
	zassert_ok(link.ops->cmd(link.ctx, c, sizeof(c), b, sizeof(b), &len, &nib));
	zassert_true(rl.authed);
	zassert_not_equal(rl.rx_data[0] | rl.rx_data[1] | rl.rx_data[2], 0, "a frame is held");
	link.ops->end(link.ctx);
	zassert_false(rl.authed);
	zassert_mem_equal(&rl.c, &zero_cipher, sizeof(rl.c), "the cipher state is kept");
	zassert_mem_equal(rl.tx_data, zero, sizeof(rl.tx_data));
	zassert_mem_equal(rl.rx_data, zero, sizeof(rl.rx_data));
}

/* ---- the writer's cases of the old poller's matrix ---- */

static struct mf_classic_data src;   /* the file */
static struct mf_classic_data pre;   /* the card before the write */

static bool is_data_block(uint16_t b)
{
	return (b != 0U) && !mf_classic_is_trailer(b);
}

/* Sectors of @p d's type the model holds whole. */
static uint8_t covered(const struct mf_classic_data *d)
{
	uint8_t n = 0U;

	while ((n < mf_classic_sectors(d->type)) &&
	       ((mf_classic_first_block(n) + mf_classic_blocks_in(n)) <=
		(uint16_t)CONFIG_MIMC_MF_CLASSIC_MAX_BLOCKS)) {
		n++;
	}
	return n;
}

/* Data blocks (block 0 and trailers excluded) of the covered sectors. */
static uint16_t data_blocks(const struct mf_classic_data *d)
{
	uint16_t n = 0U;

	for (uint8_t s = 0U; s < covered(d); s++) {
		n += (uint16_t)(mf_classic_blocks_in(s) - 1U);
	}
	return n - 1U;
}

/* The file: the card's own image with every data block given a new pattern. */
static void prep_write(void)
{
	src = img;
	pre = img;
	for (uint16_t b = 0U; b < (uint16_t)CONFIG_MIMC_MF_CLASSIC_MAX_BLOCKS; b++) {
		if (is_data_block(b) && mf_classic_block_is_read(&src, b)) {
			uint8_t d[16];

			for (uint8_t i = 0U; i < 16U; i++) {
				d[i] = (uint8_t)(((b * 7U) + i) ^ 0xA5U);
			}
			mf_classic_block_set(&src, b, d);
		}
	}
}

/* A write run of the file with @p keys; the engine's last result. */
static int write_run(const uint8_t (*keys)[6], uint8_t n, struct mfc_run *r)
{
	struct iso14443_3a_data a;

	zassert_ok(mfc_rf_activate(&rl, &a));
	mfc_nfcs_write_begin(r, &src, keys, n);
	return run(r);
}

/* The file's trailers differ from the card's in every covered sector: a trailer write would
 * show on the card. */
static void other_trailers(struct mf_classic_data *d)
{
	static const uint8_t tr[16] = {0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x7F, 0x07,
				       0x88, 0x40, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE};

	for (uint8_t s = 0U; s < covered(d); s++) {
		mf_classic_block_set(d, (uint16_t)(mf_classic_first_block(s) +
						   mf_classic_blocks_in(s) - 1U), tr);
	}
}

/* Block 0 and every trailer are as before, every data block is the file's, and no WRITE named
 * block 0 or a trailer. */
static void expect_data_blocks_only(const char *what)
{
	for (uint8_t s = 0U; s < covered(&src); s++) {
		const uint16_t first = mf_classic_first_block(s);
		const uint16_t end = (uint16_t)(first + mf_classic_blocks_in(s));

		for (uint16_t b = first; b < end; b++) {
			const struct mf_classic_data *want = is_data_block(b) ? &src : &pre;

			zassert_mem_equal(img.block[b], want->block[b], 16U, "%s: block %u", what, b);
		}
	}
	zassert_true(sent_n <= ARRAY_SIZE(sent_log), "%s: log full", what);
	for (uint32_t i = 0U; i < sent_n; i++) {
		if ((sent_log[i].n == 2U) && (sent_log[i].c0 == MF_CLASSIC_CMD_WRITE)) {
			zassert_true(is_data_block(sent_log[i].c1), "%s: WRITE to block %u", what,
				     sent_log[i].c1);
		}
	}
}

/* Fails if the card's data blocks are not the file's after a write with the saved key, a block
 * is not read back (done counts verified blocks), or the counts of commands are not WRITE and
 * READ of every block plus one trailer READ per sector. */
ZTEST(nfcs_classic_pair, test_write_same_uid_data_blocks_verified)
{
	struct mfc_run r;

	prep_write();
	zassert_ok(write_run(card_keys_a, 1U, &r));
	zassert_equal(r.w.reason, (uint8_t)MIMC_WRITE_R_NONE);
	zassert_true(r.w.verified);
	zassert_equal(r.w.done, 47U);
	zassert_equal(r.w.skipped, 0U);
	zassert_equal(r.w.at, -1);
	zassert_true(mf_classic_is_equal(&img, &src), "the card is not the file");
	zassert_true(card.dirty);
	zassert_equal(sent_count(MF_CLASSIC_CMD_WRITE), 47U);
	zassert_equal(sent_count(MF_CLASSIC_CMD_READ), 47U + 16U, "each WRITE read back, 16 trailers");
	zassert_equal(r.auths, 16U, "key A writes every block: no key B pass");
}

/* Fails if a geometry the reader supports (Mini, 1K with a 7-byte UID, 2K, 4K up to the model)
 * is not written whole, a block 0 or a trailer is written, or a sector is authenticated twice. */
ZTEST(nfcs_classic_pair, test_write_every_geometry)
{
	static void (*const make[])(struct mf_classic_data *) = {card_img_mini, card_img_1k_7b,
								 make_2k, make_4k};
	static const char *const name[] = {"mini", "1k_7b", "2k", "4k"};

	for (size_t i = 0U; i < ARRAY_SIZE(make); i++) {
		struct mfc_run r;

		begin_with(make[i]);
		prep_write();
		other_trailers(&src);
		zassert_ok(write_run(card_keys_a, 1U, &r), "%s", name[i]);
		zassert_true(r.w.verified, "%s", name[i]);
		zassert_equal(r.w.done, data_blocks(&src), "%s: done %u", name[i], r.w.done);
		zassert_equal(r.w.skipped, 0U, "%s", name[i]);
		expect_data_blocks_only(name[i]);
		zassert_equal(r.auths, covered(&src), "%s", name[i]);
	}
}

/* Fails if block 0 or a trailer is written, even when the file's differ. */
ZTEST(nfcs_classic_pair, test_write_never_block0_or_trailer)
{
	struct mfc_run r;
	uint8_t b0[16];

	prep_write();
	(void)memcpy(b0, src.block[0], sizeof(b0));
	b0[15] ^= 0xFFU;
	mf_classic_block_set(&src, 0U, b0);
	other_trailers(&src);
	zassert_ok(write_run(card_keys_a, 1U, &r));
	zassert_equal(r.w.done, 47U);
	expect_data_blocks_only("block 0 and trailers");
}

/* Fails if a block the access bits deny to every saved key is written or not counted, or a key
 * B pass is made where key B could write nothing. Sector 1: data read-only (8F 07 87). Sector 2:
 * key B writes (78 77 88), and key B is not saved. */
ZTEST(nfcs_classic_pair, test_write_skips_block_access_denies_counted)
{
	static const uint8_t ro[4] = {0x8F, 0x07, 0x87, 0x69};
	static const uint8_t b_writes[4] = {0x78, 0x77, 0x88, 0x69};
	struct mfc_run r;

	memcpy(&img.block[7][6], ro, 4U);
	memcpy(&img.block[11][6], b_writes, 4U);
	prep_write();
	zassert_ok(write_run(card_keys_a, 1U, &r));
	zassert_equal(r.w.reason, (uint8_t)MIMC_WRITE_R_NONE);
	zassert_true(r.w.verified);
	zassert_equal(r.w.done, 41U);
	zassert_equal(r.w.skipped, 6U);
	zassert_equal(r.w.done + r.w.skipped, 47U);
	for (uint16_t b = 4U; b < 11U; b++) {
		if (b != 7U) {
			zassert_mem_equal(img.block[b], pre.block[b], 16U, "denied block %u written", b);
		}
	}
	zassert_mem_equal(img.block[12], src.block[12], 16U);
	zassert_equal(r.auths, 17U, "16 key A, one key B try in sector 2 only");
}

/* Fails if a saved key B does not write the blocks key A may not: sector 1 (key A opens it but
 * may not write), sector 2 (key A unknown, key B saved). */
ZTEST(nfcs_classic_pair, test_write_key_b_writes_where_key_a_may_not)
{
	static const uint8_t keys[2][6] = {CARD_KEY_A, CARD_KEY_B};
	static const uint8_t acc[4] = {0x78, 0x77, 0x88, 0x69};
	static const uint8_t other_a[6] = {0x11, 0x12, 0x13, 0x14, 0x15, 0x16};
	struct mfc_run r;

	memcpy(&img.block[7][6], acc, 4U);
	memcpy(&img.block[11][6], acc, 4U);
	memcpy(&img.block[11][0], other_a, 6U);
	prep_write();
	zassert_ok(write_run(keys, 2U, &r));
	zassert_equal(r.w.reason, (uint8_t)MIMC_WRITE_R_NONE);
	zassert_true(r.w.verified);
	zassert_equal(r.w.done, 47U);
	zassert_equal(r.w.skipped, 0U);
	for (uint16_t b = 4U; b < 11U; b++) {
		if (b != 7U) {
			zassert_mem_equal(img.block[b], src.block[b], 16U, "block %u", b);
		}
	}
	/* 14 sectors: key A at once. Sector 1: A, B (key A's bytes) refused, B. Sector 2: A twice
	 * refused, B (key A's bytes) refused, B. */
	zassert_equal(r.auths, 14U + 3U + 4U);
}

/* Fails if a block the file does not know is written (as zeros or anything), or a sector with
 * nothing known is authenticated. */
ZTEST(nfcs_classic_pair, test_write_skips_unknown_src_block)
{
	static const uint8_t zero[16];
	struct mfc_run r;

	prep_write();
	mf_classic_block_set(&src, 5U, zero);
	src.block_read[0] &= (uint8_t)~(1U << 5U);
	for (uint16_t b = 12U; b < 15U; b++) {
		mf_classic_block_set(&src, b, zero);
		src.block_read[b / 8U] &= (uint8_t)~(1U << (b % 8U));
	}
	zassert_ok(write_run(card_keys_a, 1U, &r));
	zassert_equal(r.w.done, 43U);
	zassert_equal(r.w.skipped, 4U);
	zassert_mem_equal(img.block[5], pre.block[5], 16U, "unknown block 5 written");
	for (uint16_t b = 12U; b < 15U; b++) {
		zassert_mem_equal(img.block[b], pre.block[b], 16U, "block %u written", b);
	}
	zassert_equal(r.auths, 15U, "sector 3 holds nothing to write: not authenticated");
}

/* Fails if a card no saved key opens is not NO_KEY with everything skipped, or anything is
 * written; with no saved key at all nothing is authenticated. */
ZTEST(nfcs_classic_pair, test_write_no_key_opens_no_sector_no_key)
{
	struct mfc_run r;

	prep_write();
	zassert_equal(write_run(keys_wrong, 2U, &r), -EACCES);
	zassert_equal(r.w.reason, (uint8_t)MIMC_WRITE_R_NO_KEY);
	zassert_equal(r.w.done, 0U);
	zassert_equal(r.w.skipped, 47U);
	zassert_equal(r.w.at, -1);
	zassert_false(r.w.verified);
	zassert_equal(r.auths, 64U, "2 keys x (A, B) x 16 sectors");
	zassert_equal(sent_count(MF_CLASSIC_CMD_WRITE), 0U);
	zassert_false(card.dirty);

	zassert_equal(write_run(NULL, 0U, &r), -EACCES);
	zassert_equal(r.w.reason, (uint8_t)MIMC_WRITE_R_NO_KEY);
	zassert_equal(r.auths, 0U);
	zassert_equal(r.w.skipped, 47U);
}

/* Fails if a key that was not given is tried, or the authentications exceed sectors x 2 x
 * keys: a wrong first key costs one AUTH per sector, then the saved one. */
ZTEST(nfcs_classic_pair, test_write_uses_only_given_keys)
{
	static const uint8_t keys[2][6] = {{0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5}, CARD_KEY_A};
	struct mfc_run r;

	prep_write();
	zassert_ok(write_run(keys, 2U, &r));
	zassert_equal(r.w.done, 47U);
	zassert_true(r.auths <= (16U * 2U * 2U));
	zassert_equal(r.auths, 32U);
}

/* Fails if a value command (C0, C1, C2, B0) is ever sent. Block 1 of the file starts with those
 * bytes: a WRITE's data part carries them as data, not as commands. */
ZTEST(nfcs_classic_pair, test_write_no_value_commands)
{
	static const uint8_t vals[16] = {0xC0, 0xC1, 0xC2, 0xB0, 0xC0, 0xC1, 0xC2, 0xB0,
					 0xC0, 0xC1, 0xC2, 0xB0, 0xC0, 0xC1, 0xC2, 0xB0};
	struct mfc_run r;

	prep_write();
	mf_classic_block_set(&src, 1U, vals);
	zassert_ok(write_run(card_keys_a, 1U, &r));
	zassert_mem_equal(img.block[1], vals, 16U);
	zassert_true(sent_n > 0U);
	zassert_true(sent_n <= ARRAY_SIZE(sent_log));
	for (uint32_t i = 0U; i < sent_n; i++) {
		if (sent_log[i].n == 2U) {
			zassert_true((sent_log[i].c0 == MF_CLASSIC_CMD_READ) ||
					     (sent_log[i].c0 == MF_CLASSIC_CMD_WRITE),
				     "command %02x in frame %u", sent_log[i].c0, i);
		}
	}
}

/* Fails if a WRITE whose data part gets no answer is not CARD_LOST with at = that block and
 * done = the blocks read back before it. Answers on the air: {nt}, {at}, the trailer READ,
 * A0 1, data 1, READ 1, A0 2; the data part of block 2 is not answered. */
ZTEST(nfcs_classic_pair, test_write_torn_block_report_at)
{
	struct mfc_run r;

	prep_write();
	air.silent_after = 7U;
	zassert_equal(write_run(card_keys_a, 1U, &r), -ETIMEDOUT);
	zassert_equal(r.w.reason, (uint8_t)MIMC_WRITE_R_CARD_LOST);
	zassert_equal(r.w.at, 2);
	zassert_equal(r.w.done, 1U);
	zassert_false(r.w.verified);
	zassert_mem_equal(img.block[1], src.block[1], 16U);
}

/* Made after the trailer READ: the card's access bits make the data blocks read-only. */
static void lock_after_trailer(const struct sent *s)
{
	if ((s->n == 2U) && (s->c0 == MF_CLASSIC_CMD_READ) && (s->c1 == 3U)) {
		static const uint8_t ro[4] = {0x8F, 0x07, 0x87, 0x69};

		(void)memcpy(&img.block[3][6], ro, 4U);
	}
}

/* Made after the data part of block 5: the card holds other bytes than it was given. */
static void corrupt_block_5(const struct sent *s)
{
	if ((s->n == 16U) && (spy_wblock == 5U)) {
		img.block[5][0] ^= 0xFFU;
	}
}

/* Fails if a WRITE the card NAKs (its access bits changed after the trailer read) is not LOCKED
 * with at = that block, or the run goes on writing. */
ZTEST(nfcs_classic_pair, test_write_nak_locked_at)
{
	struct mfc_run r;

	prep_write();
	after_cmd = lock_after_trailer;
	zassert_equal(write_run(card_keys_a, 1U, &r), -EACCES);
	zassert_equal(r.w.reason, (uint8_t)MIMC_WRITE_R_LOCKED);
	zassert_equal(r.w.at, 1);
	zassert_equal(r.w.done, 0U);
	zassert_false(r.w.verified);
	zassert_equal(sent_count(MF_CLASSIC_CMD_WRITE), 1U, "a WRITE after the NAK");
	zassert_false(card.dirty);
}

/* Fails if a block that reads back different is not VERIFY with at = that block. */
ZTEST(nfcs_classic_pair, test_write_readback_differs_verify_at)
{
	struct mfc_run r;

	prep_write();
	after_cmd = corrupt_block_5;
	zassert_equal(write_run(card_keys_a, 1U, &r), -EIO);
	zassert_equal(r.w.reason, (uint8_t)MIMC_WRITE_R_VERIFY);
	zassert_equal(r.w.at, 5);
	zassert_equal(r.w.done, 3U, "blocks 1, 2 and 4");
	zassert_false(r.w.verified);
}

/* Fails if a run where saved keys open every sector but the access bits let no key write any
 * block the file holds ends as a success: nothing written is NO_KEY, the card unchanged. */
ZTEST(nfcs_classic_pair, test_write_keys_open_but_nothing_writable_no_key)
{
	static const uint8_t ro[4] = {0x8F, 0x07, 0x87, 0x69};
	struct mfc_run r;

	for (uint16_t b = 3U; b < 64U; b += 4U) {
		(void)memcpy(&img.block[b][6], ro, 4U);
	}
	prep_write();
	zassert_equal(write_run(card_keys_a, 1U, &r), -EACCES);
	zassert_equal(r.w.reason, (uint8_t)MIMC_WRITE_R_NO_KEY);
	zassert_false(r.w.verified);
	zassert_equal(r.w.done, 0U);
	zassert_equal(r.w.skipped, 47U);
	zassert_equal(r.w.at, -1);
	zassert_equal(r.auths, 16U, "key A opened each sector");
	zassert_equal(sent_count(MF_CLASSIC_CMD_WRITE), 0U);
	zassert_false(card.dirty);
	zassert_true(mf_classic_is_equal(&img, &pre), "the card changed");
}

ZTEST_SUITE(nfcs_classic_pair, NULL, setup, before, NULL, NULL);
