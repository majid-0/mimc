/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* Classic bench check, READ ONLY: the one mimc Classic API on three radios.
 *   1. ST25R3916B (nfc-radio0) reads the card on its antenna: UID and type, no key.
 *   2. PN7160 (nfc-radio1) reads the same card: UID and type, no key.
 *   3. The NFCT (nfc-radio2) emulates a test card (a built-in test image and test key,
 *      not a personal card) and the PN7160 reads it with that test key.
 * No write is reachable from this image: it never calls the writer. No key byte and no
 * block byte is printed; a read prints the UID, the type and counts only. */

#include <errno.h>
#include <string.h>

#include <zephyr/device.h>
#include <zephyr/devicetree.h>
#include <zephyr/kernel.h>
#include <zephyr/sys/printk.h>

#include <mimc/mimc_auth.h>
#include <mimc/mimc_device.h>
#include <mimc/mimc_listener.h>
#include <mimc/mimc_poller.h>
#include <mimc/mimc_protocol.h>

#define STEP_S 60

static const struct device *const st = DEVICE_DT_GET(DT_ALIAS(nfc_radio0));
static const struct device *const pn = DEVICE_DT_GET(DT_ALIAS(nfc_radio1));
static const struct device *const nfct = DEVICE_DT_GET(DT_ALIAS(nfc_radio2));

/* The emulated card's test key: a value of this image, no real card's. */
static const uint8_t test_key[1][6] = {{0xA1, 0x52, 0xC3, 0x14, 0xE5, 0x36}};
static const uint8_t test_uid[4] = {0x5C, 0x3A, 0x91, 0x07};

static struct mimc_card card;
static struct mimc_card emu;
static K_SEM_DEFINE(done, 0, 1);
static int ev_type;
static int ev_err;

static enum mimc_step on_read(const struct mimc_poller_event *ev, void *ctx)
{
	ARG_UNUSED(ctx);
	ev_type = (int)ev->type;
	ev_err = ev->err;
	k_sem_give(&done);
	return MIMC_STEP_STOP;
}

static enum mimc_step on_listen(const struct mimc_listener_event *ev, void *ctx)
{
	ARG_UNUSED(ctx);
	if (ev->type == MIMC_LISTENER_EV_ACTIVATED) {
		printk("CLASSIC-BENCH NFCT: activated by a reader\n");
	}
	return MIMC_STEP_CONTINUE;
}

static void report(const char *step, const struct mimc_card *c)
{
	const struct mf_classic_data *d = &c->data.mf_classic;
	unsigned int blocks = 0U;

	for (uint16_t b = 0U; b < CONFIG_MIMC_MF_CLASSIC_MAX_BLOCKS; b++) {
		blocks += mf_classic_block_is_read(d, b) ? 1U : 0U;
	}
	printk("CLASSIC-BENCH %s: PASS uid", step);
	for (uint8_t i = 0U; i < d->iso14443_3a.uid_len; i++) {
		printk(" %02x", d->iso14443_3a.uid[i]);
	}
	printk(" sak %02x type %s blocks_read %u\n", d->iso14443_3a.sak,
	       mf_classic_type_name(d->type), blocks);
}

/* One read: @return 0 when a Classic card was read. */
static int read_on(const char *step, const struct device *radio, const struct mimc_auth *auth)
{
	int ret;

	k_sem_reset(&done);
	ret = mimc_poller_start(radio, MIMC_PROTOCOL_MF_CLASSIC, &card, auth, 3U, on_read, NULL);
	if (ret != 0) {
		printk("CLASSIC-BENCH %s: FAIL start %d\n", step, ret);
		return ret;
	}
	ret = k_sem_take(&done, K_SECONDS(STEP_S));
	(void)mimc_poller_stop(radio);
	if (ret != 0) {
		printk("CLASSIC-BENCH %s: FAIL no card in %d s\n", step, STEP_S);
		return -ETIMEDOUT;
	}
	if (ev_type != (int)MIMC_POLLER_EV_READ_SUCCESS) {
		printk("CLASSIC-BENCH %s: FAIL event %d err %d\n", step, ev_type, ev_err);
		return -EIO;
	}
	report(step, &card);
	return 0;
}

/* The emulated test card: 1K, every trailer test key | FF 07 80 69 | test key. */
static void test_card(struct mimc_card *c)
{
	static const uint8_t acc[4] = {0xFF, 0x07, 0x80, 0x69};
	struct mf_classic_data *d = &c->data.mf_classic;

	mimc_card_reset(c);
	c->protocol = MIMC_PROTOCOL_MF_CLASSIC;
	(void)memcpy(d->iso14443_3a.uid, test_uid, 4U);
	d->iso14443_3a.uid_len = 4U;
	d->iso14443_3a.atqa[0] = 0x04U;
	d->iso14443_3a.sak = 0x08U;
	d->type = MF_CLASSIC_1K;
	d->blocks_total = 64U;
	for (uint16_t b = 0U; b < MIN(64U, CONFIG_MIMC_MF_CLASSIC_MAX_BLOCKS); b++) {
		uint8_t blk[16] = {0};

		if (mf_classic_is_trailer(b)) {
			(void)memcpy(blk, test_key[0], 6U);
			(void)memcpy(&blk[6], acc, 4U);
			(void)memcpy(&blk[10], test_key[0], 6U);
		} else {
			blk[0] = (uint8_t)b;
		}
		if (b == 0U) {
			(void)memcpy(blk, test_uid, 4U);
			blk[4] = test_uid[0] ^ test_uid[1] ^ test_uid[2] ^ test_uid[3];
			blk[5] = 0x08U;
		}
		mf_classic_block_set(d, b, blk);
	}
	d->key_a_found = 0xFFFFU;
	d->key_b_found = 0xFFFFU;
}

int main(void)
{
	const struct mimc_auth none = {0};
	const struct mimc_auth test = {.classic_keys = test_key, .classic_key_count = 1U};
	int ret;

	printk("CLASSIC-BENCH BEGIN read only\n");
	printk("CLASSIC-BENCH PROMPT 1: place the Classic 1K flat on the ST25R antenna (%d s)\n",
	       STEP_S);
	(void)read_on("STEP 1 st25r", st, &none);
	printk("CLASSIC-BENCH PROMPT 2: move the card to the PN7160 antenna (%d s)\n", STEP_S);
	k_sleep(K_SECONDS(5));
	(void)read_on("STEP 2 pn7160", pn, &none);
	printk("CLASSIC-BENCH PROMPT 3: remove the card from every antenna; keep the NFCT and "
	       "PN7160 antennas facing (15 s)\n");
	k_sleep(K_SECONDS(15));
	test_card(&emu);
	ret = mimc_listener_start(nfct, &emu, on_listen, NULL);
	if (ret != 0) {
		printk("CLASSIC-BENCH STEP 3 nfct: FAIL listener start %d\n", ret);
	} else {
		ret = read_on("STEP 3 pn7160<-nfct", pn, &test);
		if ((ret == 0) && (memcmp(card.data.mf_classic.iso14443_3a.uid, test_uid, 4U) != 0)) {
			printk("CLASSIC-BENCH STEP 3: FAIL another card read\n");
		}
		(void)mimc_listener_stop(nfct);
	}
	mimc_card_reset(&card);
	printk("CLASSIC-BENCH END\n");
	return 0;
}
