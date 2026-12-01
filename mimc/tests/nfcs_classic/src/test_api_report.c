/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* What a Classic write through mimc_writer_start() reports and refuses on nfc-radio0, the
 * emulated ST25R3916B (the RF link) or the emulated PN7160 (the vendor link): the unit and the
 * range of the report (mimc_write_types.h), and the start that needs no card (mimc_writer.h).
 */

#include <string.h>

#include <zephyr/devicetree.h>
#include <zephyr/drivers/emul.h>
#include <zephyr/sys/atomic.h>
#include <zephyr/ztest.h>

#include <mimc/mimc_auth.h>
#include <mimc/mimc_device.h>
#include <mimc/mimc_protocol.h>
#include <mimc/mimc_write_types.h>
#include <mimc/mimc_writer.h>

#include "card_img.h"
#include "l3/mimc_l3.h"
#include "protocols/mf_classic/mf_classic_nfcs.h"

#if defined(CONFIG_TEST_NFCS_CLASSIC_API_ST25R)
#include "st_card.h"
#else
#include "nci_emul_rf.h"
#include "pn7160_emul.h"
#endif

#define RADIO DT_ALIAS(nfc_radio0)
#define WRITE_BLOCK 6U /* a data block of sector 1, whose trailer is block 7 */

static const struct device *const radio = DEVICE_DT_GET(RADIO);
static const struct emul *const chip = EMUL_DT_GET(RADIO);

static struct mf_classic_data img;
static struct mimc_card src;
static K_SEM_DEFINE(done, 0, 1);
static atomic_t events;
static int got_type;
static struct mimc_write_report got_rep;

#if defined(CONFIG_TEST_NFCS_CLASSIC_API_ST25R)
static struct mfc_card card;
static struct front fe;
static struct nfcs_listen_a id;

static void place_card(void)
{
	st25r3916_emul_listeners_clear(chip);
	zassert_ok(mfc_card_begin(&card, &img, &id));
	front_init(&fe, &card, &img);
	zassert_ok(st_card_attach(chip, &fe));
}
#else
/* The chip's table holds what a write of WRITE_BLOCK says to the card: the trailer READ of
 * its sector, the WRITE command, the data part and the READ back.
 */
static void place_card(void)
{
	static struct pn7160_emul_tagcmd tc;
	static const uint8_t ack = MF_CLASSIC_ACK;
	const uint8_t c7[2] = {0x30U, 7U};
	const uint8_t w6[2] = {0xA0U, WRITE_BLOCK};
	const uint8_t r6[2] = {0x30U, WRITE_BLOCK};
	uint8_t t7[16];
	const struct {
		const uint8_t *cmd;
		uint8_t cmd_len;
		const uint8_t *ans;
		uint8_t ans_len;
	} rows[4] = {
		{c7, 2U, t7, 16U},
		{w6, 2U, &ack, 1U},
		{img.block[WRITE_BLOCK], 16U, &ack, 1U},
		{r6, 2U, img.block[WRITE_BLOCK], 16U},
	};

	(void)memset(&tc, 0, sizeof(tc));
	tc.sens_res[0] = 0x04U;
	tc.sel_res = 0x08U;
	(void)memcpy(tc.nfcid1, card_uid, 4U);
	tc.nfcid1_len = 4U;
	(void)memcpy(tc.key, card_keys_a[0], 6U);
	(void)memcpy(t7, img.block[7], 16U);
	(void)memset(t7, 0, 6U); /* a trailer READ gives key A as zeros */
	for (uint8_t i = 0U; i < 4U; i++) {
		(void)memcpy(tc.table[i].cmd, rows[i].cmd, rows[i].cmd_len);
		tc.table[i].cmd_len = rows[i].cmd_len;
		(void)memcpy(tc.table[i].ans, rows[i].ans, rows[i].ans_len);
		tc.table[i].ans_len = rows[i].ans_len;
	}
	tc.entries = 4U;
	zassert_ok(pn7160_emul_tagcmd_add(chip, 0U, &tc));
}
#endif

static enum mimc_step on_write(const struct mimc_writer_event *ev, void *ctx)
{
	ARG_UNUSED(ctx);
	got_type = (int)ev->type;
	got_rep = ev->report;
	(void)atomic_inc(&events);
	k_sem_give(&done);
	return MIMC_STEP_STOP;
}

static void before(void *f)
{
	ARG_UNUSED(f);
	card_img_1k(&img);
	k_sem_reset(&done);
	(void)atomic_set(&events, 0);
	got_type = -1;
	/* The file: the card's UID and the one data block to write, as the card has it. */
	mimc_card_reset(&src);
	src.protocol = MIMC_PROTOCOL_MF_CLASSIC;
	src.data.mf_classic.iso14443_3a = img.iso14443_3a;
	src.data.mf_classic.type = MF_CLASSIC_1K;
	src.data.mf_classic.blocks_total = 64U;
	mf_classic_block_set(&src.data.mf_classic, WRITE_BLOCK, img.block[WRITE_BLOCK]);
}

static void after(void *f)
{
	ARG_UNUSED(f);
	(void)mimc_writer_stop(radio);
}

/* Fails if the Classic report of a write on the stack path lacks the unit BLOCK or the range of
 * the old report (first block 1, last the last data block of the 1K file, 62).
 */
ZTEST(nfcs_classic_report, test_write_report_unit_and_range)
{
	const struct mimc_auth auth = {.classic_keys = card_keys_a, .classic_key_count = 1U};

	place_card();
	zassert_ok(mimc_writer_start(radio, &src, &auth, 0U, 3U, on_write, NULL));
	zassert_ok(k_sem_take(&done, K_SECONDS(240)), "no write event");
	zassert_ok(mimc_writer_stop(radio));
	zassert_equal(got_type, (int)MIMC_WRITER_EV_WRITE_SUCCESS, "event %d", got_type);
	zassert_equal(got_rep.protocol, MIMC_PROTOCOL_MF_CLASSIC);
	zassert_equal(got_rep.reason, MIMC_WRITE_R_NONE);
	zassert_equal(got_rep.unit, MIMC_WRITE_UNIT_BLOCK);
	zassert_equal(got_rep.first, 1U);
	zassert_equal(got_rep.last, 62U);
	zassert_equal(got_rep.done, 1U);
	zassert_equal(got_rep.skipped, 46U, "the 46 data blocks the file does not hold");
	zassert_true(got_rep.verified);
}

/* Fails if a write refused at the card (another UID than the file's) lacks the unit and the
 * range: the old report named them whatever the outcome.
 */
ZTEST(nfcs_classic_report, test_refused_report_has_unit_and_range)
{
	const struct mimc_auth auth = {.classic_keys = card_keys_a, .classic_key_count = 1U};

	src.data.mf_classic.iso14443_3a.uid[0] ^= 0x01U;
	place_card();
	zassert_ok(mimc_writer_start(radio, &src, &auth, 0U, 3U, on_write, NULL));
	zassert_ok(k_sem_take(&done, K_SECONDS(60)), "no write event");
	zassert_ok(mimc_writer_stop(radio));
	zassert_equal(got_type, (int)MIMC_WRITER_EV_WRITE_FAILED, "event %d", got_type);
	zassert_equal(got_rep.reason, MIMC_WRITE_R_UID_MISMATCH);
	zassert_equal(got_rep.unit, MIMC_WRITE_UNIT_BLOCK);
	zassert_equal(got_rep.first, 1U);
	zassert_equal(got_rep.last, 62U);
}

/* Fails if a Classic file is refused by mimc_writer_check(), or a key count over the build's
 * maximum is not -E2BIG with no event and the claim free.
 */
ZTEST(nfcs_classic_report, test_check_and_key_count)
{
	static uint8_t many[CONFIG_MIMC_MF_CLASSIC_KEYS_MAX + 1][6];
	const struct mimc_auth auth = {.classic_keys = many,
				       .classic_key_count = CONFIG_MIMC_MF_CLASSIC_KEYS_MAX + 1};

	zassert_ok(mimc_writer_check(&src));
	zassert_equal(mimc_writer_start(radio, &src, &auth, 0U, 1U, on_write, NULL), -E2BIG);
	zassert_equal(mimc_l3_owner(MIMC_ROLE_POLL), MIMC_L3_OWNER_NONE);
	zassert_equal(atomic_get(&events), 0);
}

ZTEST_SUITE(nfcs_classic_report, NULL, NULL, before, after, NULL);
