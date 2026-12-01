/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* The Classic RF link on zephyr-nfc-stack's emulated ST25R3916B, claimed whole through
 * <nfc_stack/rf.h>: mimc's reader (its Crypto1, caller parity, its NFC-A activation)
 * against mimc's card emulation, which sits in the emulated chip's field as a listener
 * (the emulator's test interface, st25r3916_emul.h: test equipment only). Every frame
 * goes through the real radio layer, the chip driver and the emulated chip's FIFO, with
 * the parity bits the chip carries for the caller (DS13541 section 4.5.6 Table 28). */

#include <string.h>

#include <zephyr/devicetree.h>
#include <zephyr/drivers/emul.h>
#include <zephyr/ztest.h>

#include <nfc_stack/rf.h>

#include <mimc/mimc_write_types.h>

#include "card_img.h"
#include "st_card.h"

#define RADIO DT_ALIAS(nfc_radio0)

static const struct emul *const chip = EMUL_DT_GET(RADIO);
static const struct nfcs_rf *const rf = NFCS_RF_DT_GET(RADIO);

static struct mf_classic_data img;
static struct mf_classic_data got;
static struct mfc_card card;
static struct front fe;
static struct mfc_rf_link rl;
static struct mfc_link link;
static struct nfcs_listen_a id;

static void before(void *f)
{
	ARG_UNUSED(f);
	st25r3916_emul_reset(chip);
	st25r3916_emul_make_ready(chip);
	card_img_1k(&img);
	zassert_ok(mfc_card_begin(&card, &img, &id));
	front_init(&fe, &card, &img);
	zassert_ok(st_card_attach(chip, &fe));
	zassert_ok(nfcs_rf_claim(rf));
	zassert_ok(mfc_rf_open(&rl, rf, &link));
	(void)memset(&got, 0, sizeof(got));
}

static void after(void *f)
{
	ARG_UNUSED(f);
	mfc_rf_close(&rl);
	(void)nfcs_rf_release(rf);
}

static int run(struct mfc_run *r)
{
	int ret = -EAGAIN;

	for (int i = 0; (i < 200) && (ret == -EAGAIN); i++) {
		struct iso14443_3a_data a;

		ret = mfc_rf_activate(&rl, &a);
		if (ret == 0) {
			ret = mfc_nfcs_step(r, &link);
		}
	}
	return ret;
}

ZTEST(nfcs_classic_st25r, test_radio_carries_the_rf_link)
{
	zassert_true(mfc_rf_usable(rf));
}

ZTEST(nfcs_classic_st25r, test_activation_over_rf)
{
	struct iso14443_3a_data a;

	zassert_ok(mfc_rf_activate(&rl, &a));
	zassert_equal(a.uid_len, 4U);
	zassert_mem_equal(a.uid, card_uid, 4U);
	zassert_equal(a.sak, 0x08U);
	zassert_equal(a.atqa[0], 0x04U);
}

ZTEST(nfcs_classic_st25r, test_no_card_is_enodev)
{
	struct iso14443_3a_data a;

	st25r3916_emul_listeners_clear(chip);
	zassert_equal(mfc_rf_activate(&rl, &a), -ENODEV);
}

ZTEST(nfcs_classic_st25r, test_read_with_key_a)
{
	struct mfc_run r;
	struct iso14443_3a_data a;

	zassert_ok(mfc_rf_activate(&rl, &a));
	got.iso14443_3a = a;
	zassert_ok(mfc_nfcs_type_of(a.sak, &got.type));
	mfc_nfcs_read_begin(&r, &got, card_keys_a, 1U);
	zassert_ok(run(&r));
	for (uint16_t b = 0U; b < 64U; b++) {
		zassert_true(mf_classic_block_is_read(&got, b), "block %u", b);
		zassert_mem_equal(got.block[b], img.block[b], 16U, "block %u", b);
	}
	zassert_equal(got.key_a_found, 0xFFFFU);
}

ZTEST(nfcs_classic_st25r, test_write_then_read_back)
{
	static const uint8_t nb[16] = {0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
				       0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xF0, 0x0F};
	struct mf_classic_data src;
	struct mfc_run r;
	struct iso14443_3a_data a;

	/* The file: the card's identity and one block, so one sector is visited. */
	(void)memset(&src, 0, sizeof(src));
	src.iso14443_3a = img.iso14443_3a;
	src.type = MF_CLASSIC_1K;
	src.blocks_total = 64U;
	mf_classic_block_set(&src, 9U, nb);
	zassert_ok(mfc_rf_activate(&rl, &a));
	mfc_nfcs_write_begin(&r, &src, card_keys_a, 1U);
	zassert_ok(run(&r));
	zassert_true(r.w.verified);
	zassert_equal(r.w.done, 1U);
	zassert_equal(r.auths, 1U, "one sector, one authentication");
	zassert_mem_equal(img.block[9], nb, 16U);
}

ZTEST(nfcs_classic_st25r, test_wrong_key_reads_nothing)
{
	static const uint8_t keys[1][6] = {{0x10, 0x20, 0x30, 0x40, 0x50, 0x60}};
	struct mfc_run r;
	struct iso14443_3a_data a;

	zassert_ok(mfc_rf_activate(&rl, &a));
	got.iso14443_3a = a;
	got.type = MF_CLASSIC_1K;
	mfc_nfcs_read_begin(&r, &got, keys, 1U);
	zassert_ok(run(&r));
	zassert_false(mf_classic_block_is_read(&got, 1U));
	zassert_equal(got.key_a_found, 0U);
}

ZTEST_SUITE(nfcs_classic_st25r, NULL, NULL, before, after, NULL);
