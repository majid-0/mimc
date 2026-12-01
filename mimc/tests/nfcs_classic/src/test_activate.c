/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* The NFC-A activation of the Classic RF link (mfc_rf_activate: ALL_REQ, then SDD and SEL per
 * cascade level, ISO/IEC 14443-3 6.5.3) against a scripted card: what it answers at each
 * level is the test's. No radio and no card emulation between them. */

#include <errno.h>
#include <string.h>

#include <zephyr/ztest.h>

#include "protocols/mf_classic/mf_classic_nfcs.h"

struct script {
	uint8_t cl[3][5];      /* the answer to SDD at cascade level n: CLn and its BCC */
	uint8_t sak[3];        /* the answer to SEL at level n */
	bool silent_sel[3];    /* no answer to SEL at level n */
};

static struct script sc;
static struct mfc_rf_link rl;
static struct mfc_link link;
static struct iso14443_3a_data id;

static int xchg(void *ctx, struct nfcs_rf_frame *f)
{
	ARG_UNUSED(ctx);
	if ((f->flags & NFCS_RF_SHORT_FRAME) != 0U) {
		f->rx[0] = 0x44U;
		f->rx[1] = 0x00U;
		f->rx_bits = 16U;
		return 0;
	}
	const uint8_t lvl = (uint8_t)((f->tx[0] - 0x93U) / 2U);

	if ((f->flags & NFCS_RF_SDD_FRAME) != 0U) {
		(void)memcpy(f->rx, sc.cl[lvl], 5U);
		f->rx_bits = 40U;
		return 0;
	}
	if (sc.silent_sel[lvl]) {
		f->rx_bits = 0U;
		return -ETIMEDOUT;
	}
	f->rx[0] = sc.sak[lvl];
	f->rx_bits = 8U;
	return 0;
}

static int field(void *ctx, bool on)
{
	ARG_UNUSED(ctx);
	ARG_UNUSED(on);
	return 0;
}

/* Level @p n answers b0..b3 and the right BCC. */
static void level(uint8_t n, uint8_t b0, uint8_t b1, uint8_t b2, uint8_t b3, uint8_t sak)
{
	sc.cl[n][0] = b0;
	sc.cl[n][1] = b1;
	sc.cl[n][2] = b2;
	sc.cl[n][3] = b3;
	sc.cl[n][4] = (uint8_t)(b0 ^ b1 ^ b2 ^ b3);
	sc.sak[n] = sak;
}

static void before(void *f)
{
	static const struct mfc_rf_io io = {.xchg = xchg, .field = field};

	ARG_UNUSED(f);
	(void)memset(&sc, 0, sizeof(sc));
	mfc_rf_open_io(&rl, &io, &link);
}

/* Fails if the second cascade level is not read: a 7-byte UID is u0..u2 of level 1 behind the
 * cascade tag and u3..u6 of level 2. */
ZTEST(nfcs_classic_activate, test_uid7_two_levels)
{
	static const uint8_t uid[7] = {0x04, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66};

	level(0U, 0x88U, 0x04U, 0x11U, 0x22U, 0x04U);
	level(1U, 0x33U, 0x44U, 0x55U, 0x66U, 0x00U);
	zassert_ok(mfc_rf_activate(&rl, &id));
	zassert_equal(id.uid_len, 7U);
	zassert_mem_equal(id.uid, uid, sizeof(uid));
	zassert_equal(id.sak, 0x00U);
	zassert_equal(id.atqa[0], 0x44U);
}

/* Fails if the third level is not read: ten bytes, three levels, the last SAK is the card's. */
ZTEST(nfcs_classic_activate, test_uid10_three_levels)
{
	static const uint8_t uid[10] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10};

	level(0U, 0x88U, 1U, 2U, 3U, 0x04U);
	level(1U, 0x88U, 4U, 5U, 6U, 0x04U);
	level(2U, 7U, 8U, 9U, 10U, 0x20U);
	zassert_ok(mfc_rf_activate(&rl, &id));
	zassert_equal(id.uid_len, 10U);
	zassert_mem_equal(id.uid, uid, sizeof(uid));
	zassert_equal(id.sak, 0x20U);
}

/* Fails if a level whose BCC does not match is accepted. */
ZTEST(nfcs_classic_activate, test_bad_bcc_is_ebadmsg)
{
	level(0U, 0xDEU, 0xADU, 0xBEU, 0xEFU, 0x08U);
	sc.cl[0][4] ^= 0x01U;
	zassert_equal(mfc_rf_activate(&rl, &id), -EBADMSG);
}

/* Fails if a card that still sets the SAK cascade bit at level 3 is accepted, or overflows the
 * 10-byte UID. */
ZTEST(nfcs_classic_activate, test_four_cascade_levels_is_ebadmsg)
{
	level(0U, 0x88U, 1U, 2U, 3U, 0x04U);
	level(1U, 0x88U, 4U, 5U, 6U, 0x04U);
	level(2U, 0x88U, 7U, 8U, 9U, 0x04U);
	zassert_equal(mfc_rf_activate(&rl, &id), -EBADMSG);
}

/* Fails if silence for SEL, after the card answered ALL_REQ and SDD, is reported as anything but
 * "no card": the RF link reports -ENODEV, not -EBADMSG (a project decision). */
ZTEST(nfcs_classic_activate, test_silent_sel_is_enodev)
{
	level(0U, 0xDEU, 0xADU, 0xBEU, 0xEFU, 0x08U);
	sc.silent_sel[0] = true;
	zassert_equal(mfc_rf_activate(&rl, &id), -ENODEV);
}

/* Fails if a level with the cascade bit in its SAK whose CLn does not start with the cascade tag
 * is accepted: CLn[1..3] would become UID bytes. */
ZTEST(nfcs_classic_activate, test_cascade_tag_missing_is_ebadmsg)
{
	level(0U, 0x11U, 0x22U, 0x33U, 0x44U, 0x04U);
	level(1U, 0x55U, 0x66U, 0x77U, 0x88U, 0x00U);
	zassert_equal(mfc_rf_activate(&rl, &id), -EBADMSG);
}

/* Fails if the final level (SAK without the cascade bit) is rejected because CLn[0] is 88: the SAK
 * decides whether the UID is complete, not the byte (ISO/IEC 14443-3 6.5.3.4). */
ZTEST(nfcs_classic_activate, test_cascade_tag_in_final_level_is_a_uid)
{
	static const uint8_t uid[4] = {0x88, 0x04, 0x11, 0x22};

	level(0U, 0x88U, 0x04U, 0x11U, 0x22U, 0x00U);
	zassert_ok(mfc_rf_activate(&rl, &id));
	zassert_equal(id.uid_len, 4U);
	zassert_mem_equal(id.uid, uid, sizeof(uid));
}

/* Fails if a 7-byte UID whose uid3 is 88 (CL2 = 88 44 55 66, SAK 00) is rejected or read
 * wrongly. */
ZTEST(nfcs_classic_activate, test_uid3_is_88)
{
	static const uint8_t uid[7] = {0x04, 0x11, 0x22, 0x88, 0x44, 0x55, 0x66};

	level(0U, 0x88U, 0x04U, 0x11U, 0x22U, 0x04U);
	level(1U, 0x88U, 0x44U, 0x55U, 0x66U, 0x00U);
	zassert_ok(mfc_rf_activate(&rl, &id));
	zassert_equal(id.uid_len, 7U);
	zassert_mem_equal(id.uid, uid, sizeof(uid));
}

/* Fails if an intermediate SAK with bits other than the cascade bit set (24, as the nRF54L NFCT
 * sends for a final SAK 20) is not read as "UID not complete", or those bits leak into the final
 * SAK. ISO/IEC 14443-3 6.5.3.4 (Table 9): with b3 set the reader ignores the other bits. */
ZTEST(nfcs_classic_activate, test_intermediate_sak_extra_bits_are_ignored)
{
	level(0U, 0x88U, 0x04U, 0x11U, 0x22U, 0x24U);
	level(1U, 0x33U, 0x44U, 0x55U, 0x66U, 0x20U);
	zassert_ok(mfc_rf_activate(&rl, &id));
	zassert_equal(id.uid_len, 7U);
	zassert_equal(id.sak, 0x20U);
}

ZTEST_SUITE(nfcs_classic_activate, NULL, NULL, before, NULL, NULL);
