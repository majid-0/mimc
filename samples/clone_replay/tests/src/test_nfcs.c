/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * The clone_replay sample's clone and verify steps on a zephyr-nfc-stack radio: nfc-radio0 is
 * the stack's emulated ST25R3916B (the scenario's overlay) and the card a Type 2 card model of
 * the stack's test support on its antenna (<nfc_stack/test/card_model.h>). The whole path
 * runs: the sample, the app service, the session runner, the scan and the read on the stack,
 * its backend and the chip. The replay needs a second radio and the stack has no reader model
 * for a listening emulated chip, so the replay cases are pending. The sample's
 * printk output is captured and compared exactly.
 */

#include <ctype.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include <zephyr/device.h>
#include <zephyr/kernel.h>
#include <zephyr/sys/printk-hooks.h>
#include <zephyr/sys/util.h>
#include <zephyr/ztest.h>

#include <nfc_stack/test/card_model.h>

#include <mimc/mimc_device.h>
#include <mimc/mimc_keys.h>
#include <mimc/mimc_radio.h>
#include <mimc/mimc_svc.h>

#include "sample.h"
#include "storage/mimc_storage.h"
#ifdef CONFIG_NFC_STACK_NFCT
#include "classic_card.h"
#include "proto_fixtures.h"
#endif

#define RA     mimc_radio_get(0)
#define RB     mimc_radio_get(1)
#define CARD1   "card1"
/* The emulated chips log a line at every start of a poll: a second of "No tag" holds many. */
#define OUT_MAX 1024U

static const struct device *const antenna = DEVICE_DT_GET(DT_ALIAS(nfc_radio0));
#ifdef CONFIG_NFC_STACK_NFCT
static const struct emul *const chip = EMUL_DT_GET(DT_ALIAS(nfc_radio0));
static struct mimc_card src_dev; /* the card in the field of the keyed case */
#endif

/* A Type 2 tag with an empty NDEF message: capability container E1 10 06 00, then the TLV
 * 03 00 FE. */
static const struct nfcs_card_model_a id = {
	.sens_res = {0x44, 0x00},
	.sel_res = 0x00,
	.nfcid1 = {0x04, 0x51, 0x5C, 0xFA, 0x6F, 0x73, 0x81},
	.nfcid1_len = 7U,
};
static uint8_t mem[64] = {[12] = 0xE1, 0x10, 0x06, 0x00, [16] = 0x03, 0x00, 0xFE};
static struct nfcs_card_model card;

static struct mimc_card work_dev;

/* ---- printk capture ---- */

static char out[OUT_MAX];
static size_t out_len;
static printk_hook_fn_t old_hook;

static int capture_char(int c)
{
	if (out_len < (OUT_MAX - 1U)) {
		out[out_len] = (char)c;
		out_len++;
		out[out_len] = '\0';
	}
	return c;
}

static void capture_start(void)
{
	(void)memset(out, 0, sizeof(out));
	out_len = 0U;
	old_hook = __printk_get_hook();
	__printk_hook_install(capture_char);
}

/* Keep what was captured; append to it. */
/* Only the keyed case, which needs the NFCT (the replay's chip), resumes a capture. */
static void __maybe_unused capture_resume(void)
{
	old_hook = __printk_get_hook();
	__printk_hook_install(capture_char);
}

static void capture_end(void)
{
	__printk_hook_install(old_hook);
}

/* The emulated chip's driver logs through printk too, so the capture holds its lines before the
 * sample's: the sample's line is the last one.
 */
static void assert_last_line(const char *want)
{
	const size_t n = strlen(want);

	zassert_true(out_len >= n, "[%s]", out);
	zassert_str_equal(&out[out_len - n], want, "[%s]", out);
}

static void remove_if_present(const char *name)
{
	const int ret = mimc_card_remove(name);

	zassert_true((ret == 0) || (ret == -ENOENT), "remove %s: %d", name, ret);
}

static void before(void *f)
{
	ARG_UNUSED(f);
	remove_if_present(CARD1);
	while (mimc_keys_remove(0U) == 0) {
		/* an empty keys file: the clone looks up no key */
	}
	zassert_ok(nfcs_card_model_init_t2t(&card, &id, mem, sizeof(mem), false));
}

static void after(void *f)
{
	ARG_UNUSED(f);
	capture_end();
	(void)nfcs_card_model_remove(antenna);
#ifdef CONFIG_NFC_STACK_NFCT
	/* The replay of a case, if one is left running, and the Classic card of the keyed case. */
	(void)sample_stop(RB, NULL);
	classic_card_clear(chip);
#endif
}

ZTEST_SUITE(clone_replay_nfcs, NULL, NULL, before, after, NULL);

/* Fails if the clone does not save the card read on the stack radio, or prints another
 * protocol, label or UID than the card's.
 */
ZTEST(clone_replay_nfcs, test_clone_saves_and_reports)
{
	int ret;

	zassert_ok(nfcs_card_model_place(antenna, &card));
	capture_start();
	ret = sample_clone(RA, CARD1, SAMPLE_READ_TIMEOUT);
	capture_end();
	zassert_equal(ret, 0, "[%s]", out);
	zassert_ok(mimc_card_load(&work_dev, CARD1), "card1 not saved");
	assert_last_line("Cloned card1: ISO14443-3A / NTAG/Ultralight UID 04 51 5C FA 6F 73 81\n");
}

/* Fails if the card just cloned is not the same card on the stack radio, or another card is. */
ZTEST(clone_replay_nfcs, test_verify_same_and_different)
{
	bool equal = false;
	int ret;

	zassert_ok(nfcs_card_model_place(antenna, &card));
	zassert_ok(sample_clone(RA, CARD1, SAMPLE_READ_TIMEOUT));
	capture_start();
	ret = sample_verify(RA, CARD1, &equal);
	capture_end();
	zassert_equal(ret, 0, "[%s]", out);
	zassert_true(equal);
	assert_last_line("Same card\n");

	/* the same identity, other memory */
	mem[20] = 0x5A;
	capture_start();
	ret = sample_verify(RA, CARD1, &equal);
	capture_end();
	zassert_equal(ret, 0, "[%s]", out);
	zassert_false(equal);
	assert_last_line("Different card\n");
}

/* Fails if a board with one radio errors or hangs in the replay step. */
ZTEST(clone_replay_nfcs, test_single_radio_board_skips_replay)
{
	bool changed = true;
	int ret;

	capture_start();
	ret = sample_replay(NULL, CARD1);
	capture_end();
	zassert_equal(ret, 0);
	assert_last_line("One radio: replay skipped\n");
	capture_start();
	ret = sample_stop(NULL, &changed);
	capture_end();
	zassert_equal(ret, 0);
	zassert_false(changed);
	zassert_equal(out_len, 0U, "[%s]", out);
}

/* Fails if a keys file with a bad line does not stop the clone with the keys error, or if a
 * file is saved after it.
 */
ZTEST(clone_replay_nfcs, test_bad_keys_file_stops_the_clone)
{
	static const char bad[] = "bogus 11223344\n";
	static struct mimc_storage_file f;
	char want[48];
	int ret;

	(void)memset(&f, 0, sizeof(f));
	zassert_ok(mimc_storage_lock());
	zassert_ok(mimc_storage_open(&f, MIMC_STORAGE_KEYS, MIMC_STORAGE_KEYS_NAME, true));
	zassert_equal(mimc_storage_write(&f, (const uint8_t *)bad, sizeof(bad) - 1U),
		      (ssize_t)(sizeof(bad) - 1U));
	zassert_ok(mimc_storage_close(&f, true));
	mimc_storage_unlock();
	zassert_ok(nfcs_card_model_place(antenna, &card));
	capture_start();
	ret = sample_clone(RA, CARD1, SAMPLE_READ_TIMEOUT);
	capture_end();
	/* The next test starts with an empty keys file again. */
	(void)memset(&f, 0, sizeof(f));
	zassert_ok(mimc_storage_lock());
	zassert_ok(mimc_storage_open(&f, MIMC_STORAGE_KEYS, MIMC_STORAGE_KEYS_NAME, true));
	zassert_ok(mimc_storage_close(&f, true));
	mimc_storage_unlock();
	zassert_equal(ret, -EBADMSG, "[%s]", out);
	(void)snprintf(want, sizeof(want), "Keys file error: %d\n", -EBADMSG);
	assert_last_line(want);
	zassert_equal(mimc_card_load(&work_dev, CARD1), -ENOENT);
}

#ifdef CONFIG_NFC_STACK_NFCT
/* The keyed Classic card (scenario samples.clone_replay.nfcs_bench: radio 0 is the emulated
 * ST25R3916B, radio 1 the NFCT, the replay's chip). The card is a Classic card of the engine of
 * mimc/tests/common/classic_card in the field of the emulated chip: a card model of the stack's
 * test support has no Classic kind. The replay (radio 1) needs no reader; `sample_verify` reads
 * what the NFCT emulates and the stack has no reader for a listening chip, so it is not here
 *.
 */

static const char classic_key[] = "A0A1A2A3A4A5";
static const char transport_trailer[] = "FF FF FF FF FF FF FF 07 80 69";
static const char keyed_trailer[] = "A0 A1 A2 A3 A4 A5";
static char classic_text[2048];
static struct classic_card keyed;

/* The emulated chips log through printk too ("I: st25r3916b@0: IC type ..."): the capture without
 * those lines is what the sample printed.
 */
static void drop_chip_log_lines(void)
{
	size_t w = 0U;
	size_t r = 0U;

	while (r < out_len) {
		size_t end = r;

		while ((end < out_len) && (out[end] != '\n')) {
			end++;
		}
		end = (end < out_len) ? (end + 1U) : end;
		if ((end - r) < 3U || (strncmp(&out[r], "I: ", 3U) != 0)) {
			(void)memmove(&out[w], &out[r], end - r);
			w += end - r;
		}
		r = end;
	}
	out_len = w;
	out[w] = '\0';
}

static bool out_has_ci(const char *needle)
{
	const size_t n = strlen(needle);

	for (size_t i = 0U; (i + n) <= out_len; i++) {
		size_t k = 0U;

		while ((k < n) && (tolower((unsigned char)out[i + k]) ==
				   tolower((unsigned char)needle[k]))) {
			k++;
		}
		if (k == n) {
			return true;
		}
	}
	return false;
}

/* The Classic Mini of the fixtures whose five trailers hold key A A0A1A2A3A4A5 (and not the
 * transport key, so that the factory-key attempt alone opens no sector) as the card in the field.
 */
static void keyed_card_in_the_field(void)
{
	static struct mimc_storage_file f;
	const struct proto_fixture *fx = proto_fixture_get("mfc_mini");
	uint32_t trailers = 0U;
	char *p;

	zassert_not_null(fx);
	zassert_true(fx->len < sizeof(classic_text));
	(void)memcpy(classic_text, fx->text, fx->len + 1U);
	p = strstr(classic_text, transport_trailer);
	while (p != NULL) {
		(void)memcpy(p, keyed_trailer, strlen(keyed_trailer));
		trailers++;
		p = strstr(p, transport_trailer);
	}
	zassert_equal(trailers, 5U, "%u trailers", trailers);
	/* The model is the parsed file: the engine borrows its blocks. */
	(void)memset(&f, 0, sizeof(f));
	zassert_ok(mimc_storage_lock());
	zassert_ok(mimc_storage_open(&f, MIMC_STORAGE_CARD, "src", true));
	zassert_equal(mimc_storage_write(&f, (const uint8_t *)classic_text, fx->len),
		      (ssize_t)fx->len);
	zassert_ok(mimc_storage_close(&f, true));
	mimc_storage_unlock();
	zassert_ok(mimc_card_load(&src_dev, "src"));
	zassert_ok(mimc_card_remove("src"));
	classic_card_clear(chip);
	zassert_ok(classic_card_place(chip, &keyed, &src_dev.data.mf_classic));
}

/* A Classic Mini whose sector keys A are A0A1A2A3A4A5, that key in the keys file. Fails if the
 * clone does not read the whole card with the saved key, or if the clone, the replay or the stop
 * prints the key in any form, or a block.
 */
ZTEST(clone_replay_nfcs, test_keyed_card_never_prints_a_key)
{
	bool changed = true;
	int rc[3];

	zassert_ok(mimc_keys_add(MIMC_KEY_KIND_CLASSIC, classic_key, NULL));
	keyed_card_in_the_field();

	capture_start();
	rc[0] = sample_clone(RA, CARD1, K_SECONDS(120));
	capture_end();
	zassert_ok(rc[0], "%d [%s]", rc[0], out);
	drop_chip_log_lines();
	zassert_str_equal(out, "Cloned card1: Mifare Classic UID 04 DE AD CA\n", "[%s]", out);
	/* The read used the key: the whole card, not the UID only. */
	zassert_ok(mimc_card_load(&work_dev, CARD1));
	zassert_true(mimc_card_is_equal(&work_dev, &src_dev), "partial read: key not used");

	/* Replay and stop with the key in play; the codes are checked after the capture (a failed
	 * assert would print into it).
	 */
	capture_resume();
	rc[1] = sample_replay(RB, CARD1);
	rc[2] = sample_stop(RB, &changed);
	capture_end();
	for (size_t i = 1U; i < ARRAY_SIZE(rc); i++) {
		zassert_ok(rc[i], "step %zu: %d [%s]", i, rc[i], out);
	}
	drop_chip_log_lines();
	zassert_str_equal(out,
			  "Cloned card1: Mifare Classic UID 04 DE AD CA\nReplaying card1\n"
			  "Replay stopped\n",
			  "[%s]", out);
	zassert_false(changed);
	zassert_false(out_has_ci("A0A1A2A3A4A5"), "[%s]", out);
	zassert_false(out_has_ci("A0 A1 A2 A3 A4 A5"), "[%s]", out);
	zassert_false(out_has_ci("A0:A1:A2:A3:A4:A5"), "[%s]", out);
	zassert_false(out_has_ci("Block"), "[%s]", out);
	zassert_false(out_has_ci("Key"), "[%s]", out);
}
#endif /* CONFIG_NFC_STACK_NFCT */

/* Fails if an empty antenna is reported as anything but "No tag", or leaves a file. */
ZTEST(clone_replay_nfcs, test_empty_antenna_is_no_tag)
{
	int ret;

	capture_start();
	ret = sample_clone(RA, CARD1, K_SECONDS(1));
	capture_end();
	zassert_equal(ret, -ETIMEDOUT);
	assert_last_line("No tag\n");
	zassert_equal(mimc_card_load(&work_dev, CARD1), -ENOENT);
}
