/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* loyalty_card on a zephyr-nfc-stack radio: nfc-radio0 is the stack's emulated ST25R3916B or
 * PN7160 (the scenario's overlay), the tag mimc's NTAG listener hosted by a card model of the
 * stack's test support on its antenna (tests/common/nfcs_card/nfcs_card_host.h).
 */

#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/device.h>
#include <zephyr/kernel.h>
#include <zephyr/sys/util.h>
#include <zephyr/ztest.h>

#include <nfc_stack/test/card_model.h>

#include <mimc/mimc_ndef_build.h>
#include <mimc/mimc_radio.h>

#include "fixtures.h"
#include "nfcs_card_host.h"
#include "protocols/mf_ultralight/mf_ultralight_listener.h"
#include "sample.h"

#define RA           mimc_radio_get(0)
#define FIRST        4U
#define NTAG215_LAST 129U

static const struct device *const antenna = DEVICE_DT_GET(DT_ALIAS(nfc_radio0));

static struct mf_ultralight_data tag;
static struct mf_ultralight_data before;
static struct mf_ultralight_listener listener;
static struct mimc_emul_params params;
static struct nfcs_card_host host;

/* Runs after every step of the hosted tag, when a case sets it (a tag that misbehaves). */
static void (*after_step)(void);

static enum mimc_step card_cb(const struct mimc_emul_event *ev, void *ctx)
{
	ARG_UNUSED(ctx);
	const enum mimc_step s = mf_ultralight_listener_step(&listener, ev);

	if (after_step != NULL) {
		after_step();
	}
	return s;
}

/* A blank, unprotected NTAG215: user pages zero, no lock bits, no AUTH0. */
static void make_ntag215(void)
{
	zassert_ok(fixture_load(FX_NTAG215, &tag));
	for (uint32_t p = FIRST; p <= NTAG215_LAST; p++) {
		(void)memset(tag.page[p], 0, MF_UL_PAGE_SIZE);
	}
	tag.page[2][2] = 0U;
	tag.page[2][3] = 0U;
	(void)memset(tag.page[130], 0, MF_UL_PAGE_SIZE);
	tag.page[131][3] = 0xFFU;
	tag.page[132][0] = 0U;
}

static void seed_text(const char *text)
{
	uint8_t tlv[64];
	size_t n = 0U;

	zassert_ok(mimc_ndef_build_text(text, "en", tlv, sizeof(tlv), &n));
	for (size_t i = 0U; i < n; i++) {
		tag.page[FIRST + (i / MF_UL_PAGE_SIZE)][i % MF_UL_PAGE_SIZE] = tlv[i];
	}
}

static int stamp_once(uint32_t *count)
{
	const struct iso14443_4a_data id = {.iso14443_3a = tag.iso14443_3a};
	int rc;

	before = tag;
	*count = 77U;
	zassert_ok(mf_ultralight_listener_begin(&listener, &tag, MIMC_LEVEL_FRAME, &params));
	nfcs_card_host_init(&host, &id, false, &listener.iso, card_cb, NULL);
	zassert_ok(nfcs_card_model_place(antenna, &host.card));
	rc = sample_stamp(RA, count);
	zassert_ok(nfcs_card_model_remove(antenna));
	return rc;
}

static void expect_user_area(const uint8_t *exp, size_t n)
{
	for (size_t i = 0U; i < ((NTAG215_LAST - FIRST + 1U) * MF_UL_PAGE_SIZE); i++) {
		const uint8_t want = (i < n) ? exp[i] : 0U;
		const uint8_t got = tag.page[FIRST + (i / MF_UL_PAGE_SIZE)][i % MF_UL_PAGE_SIZE];

		zassert_equal(got, want, "user byte %u: 0x%02x, expected 0x%02x", (unsigned int)i,
			      got, want);
	}
}

static void after_each(void *f)
{
	ARG_UNUSED(f);
	after_step = NULL;
	(void)nfcs_card_model_remove(antenna);
}

ZTEST_SUITE(loyalty_card_nfcs, NULL, NULL, NULL, after_each, NULL);

ZTEST(loyalty_card_nfcs, test_first_stamp_on_blank_tag)
{
	/* 03 0F | D1 01 0B 54 02 'e' 'n' "stamps=1" | FE */
	static const uint8_t exp[] = {0x03, 0x0F, 0xD1, 0x01, 0x0B, 0x54, 0x02, 'e', 'n',
				      's',  't',  'a',  'm',  'p',  's',  '=',  '1', 0xFE};
	uint32_t count;

	make_ntag215();
	zassert_ok(stamp_once(&count));
	zassert_equal(count, 1U);
	expect_user_area(exp, sizeof(exp));
}

ZTEST(loyalty_card_nfcs, test_three_stamps_one_tag)
{
	uint32_t count;

	make_ntag215();
	for (uint32_t i = 1U; i <= 3U; i++) {
		zassert_ok(stamp_once(&count));
		zassert_equal(count, i);
	}
}

ZTEST(loyalty_card_nfcs, test_stamp_increments_to_a_reward)
{
	static const uint8_t exp[] = {0x03, 0x10, 0xD1, 0x01, 0x0C, 0x54, 0x02, 'e', 'n', 's',
				      't',  'a',  'm',  'p',  's',  '=',  '1',  '0', 0xFE};
	uint32_t count;

	make_ntag215();
	seed_text("stamps=9");
	zassert_ok(stamp_once(&count));
	zassert_equal(count, 10U);
	expect_user_area(exp, sizeof(exp));
}

ZTEST(loyalty_card_nfcs, test_bad_counter_is_refused_and_tag_untouched)
{
	uint32_t count;

	make_ntag215();
	seed_text("stamps=abc");
	zassert_equal(stamp_once(&count), -EBADMSG);
	zassert_mem_equal(&before, &tag, sizeof(tag), "the tag changed");
}

ZTEST(loyalty_card_nfcs, test_wait_removed_returns_when_no_tag_answers)
{
	zassert_ok(sample_wait_removed(RA, K_SECONDS(2)));
}

static void expect_unchanged(void)
{
	zassert_mem_equal(&before, &tag, sizeof(tag), "the tag changed");
}

static void line(int rc, uint32_t count, const char *exp)
{
	char out[96];

	sample_format_result(out, sizeof(out), count, rc);
	zassert_str_equal(out, exp, "printed '%s'", out);
}

ZTEST(loyalty_card_nfcs, test_result_lines)
{
	line(0, 1U, "Stamps: 1");
	line(0, 10U, "Stamps: 10\nReward");
	line(-EBADMSG, 77U, "Stamp not saved: EBADMSG");
	line(-ERANGE, 77U, "Stamp not saved: ERANGE");
	line(-EACCES, 77U, "Stamp not saved: EACCES");
	line(-EIO, 77U, "Stamp not saved: EIO");
}

ZTEST(loyalty_card_nfcs, test_bad_counter_is_refused_and_tag_untouched_for_every_form)
{
	static const char *const bad[] = {"stamps=-1", "stamps=99999", "stamps="};
	uint32_t count;

	for (size_t i = 0U; i < ARRAY_SIZE(bad); i++) {
		make_ntag215();
		seed_text(bad[i]);
		zassert_equal(stamp_once(&count), -EBADMSG, "%s", bad[i]);
		zassert_equal(count, 77U, "%s: count set", bad[i]);
		expect_unchanged();
	}
}

ZTEST(loyalty_card_nfcs, test_counter_at_the_limit_is_refused)
{
	uint32_t count;

	make_ntag215();
	seed_text("stamps=9999");
	zassert_equal(stamp_once(&count), -ERANGE);
	expect_unchanged();
}

ZTEST(loyalty_card_nfcs, test_write_failure_reported)
{
	uint32_t count;

	make_ntag215();
	seed_text("stamps=3");
	tag.page[2][2] = 0xFFU; /* static lock bits: read-only */
	zassert_equal(stamp_once(&count), -EACCES);
	zassert_equal(count, 77U, "count changed");
	expect_unchanged();
}

ZTEST(loyalty_card_nfcs, test_other_records_are_kept)
{
	/* 03 1F | 91 01 0C 55 04 "example.com" | 51 01 0B 54 02 'e' 'n' "stamps=3" | FE */
	static const uint8_t old[] = {0x03, 0x1F, 0x91, 0x01, 0x0C, 0x55, 0x04, 'e', 'x', 'a', 'm',
				      'p',  'l',  'e',  '.',  'c',  'o',  'm',  0x51, 0x01, 0x0B,
				      0x54, 0x02, 'e',  'n',  's',  't',  'a',  'm',  'p',  's',
				      '=',  '3',  0xFE};
	uint8_t exp[sizeof(old)];
	uint32_t count;

	(void)memcpy(exp, old, sizeof(old));
	exp[sizeof(exp) - 2U] = '4';
	make_ntag215();
	for (size_t i = 0U; i < sizeof(old); i++) {
		tag.page[FIRST + (i / MF_UL_PAGE_SIZE)][i % MF_UL_PAGE_SIZE] = old[i];
	}
	zassert_ok(stamp_once(&count));
	zassert_equal(count, 4U);
	expect_user_area(exp, sizeof(exp));
}

ZTEST(loyalty_card_nfcs, test_a_tag_without_the_counter_gets_it_appended)
{
	/* The URI record becomes the first of two (MB only), the counter record the last (ME). */
	static const uint8_t old[] = {0x03, 0x10, 0xD1, 0x01, 0x0C, 0x55, 0x04, 'e', 'x', 'a',
				      'm',  'p',  'l',  'e',  '.',  'c',  'o',  'm',  0xFE};
	static const uint8_t exp[] = {0x03, 0x1F, 0x91, 0x01, 0x0C, 0x55, 0x04, 'e', 'x', 'a', 'm',
				      'p',  'l',  'e',  '.',  'c',  'o',  'm',  0x51, 0x01, 0x0B,
				      0x54, 0x02, 'e',  'n',  's',  't',  'a',  'm',  'p',  's',
				      '=',  '1',  0xFE};
	uint32_t count;

	make_ntag215();
	for (size_t i = 0U; i < sizeof(old); i++) {
		tag.page[FIRST + (i / MF_UL_PAGE_SIZE)][i % MF_UL_PAGE_SIZE] = old[i];
	}
	zassert_ok(stamp_once(&count));
	zassert_equal(count, 1U);
	expect_user_area(exp, sizeof(exp));
}

/* The tag leaves in the middle of the write: when the first written page shows up in the
 * model, the card answers nothing any more (the library then gives up on it).
 */
static uint8_t old_page5;
static bool torn;

static void tear_after_first_page(void)
{
	if (!torn && (tag.page[5][0] != old_page5)) {
		torn = true;
	}
	if (torn) {
		/* The reply of this and of every later frame is dropped. */
		mimc_buf_reset(&host.cap);
	}
}

ZTEST(loyalty_card_nfcs, test_torn_write_is_detected_next_time)
{
	const struct iso14443_4a_data id = {.iso14443_3a = tag.iso14443_3a};
	uint32_t count;
	int rc;

	/* stamps=9 -> stamps=10: the message grows by a byte, so the first data page differs. */
	make_ntag215();
	seed_text("stamps=9");
	before = tag;
	old_page5 = tag.page[5][0];
	zassert_ok(mf_ultralight_listener_begin(&listener, &tag, MIMC_LEVEL_FRAME, &params));
	nfcs_card_host_init(&host, &id, false, &listener.iso, card_cb, NULL);
	zassert_ok(nfcs_card_model_place(antenna, &host.card));
	torn = false;
	after_step = tear_after_first_page;
	count = 77U;
	rc = sample_stamp(RA, &count);
	after_step = NULL;
	zassert_ok(nfcs_card_model_remove(antenna));
	zassert_true(torn, "the tag took no page");
	zassert_equal(rc, -EIO, "the torn write returned %d", rc);
	zassert_equal(count, 77U);
	zassert_true(memcmp(&before, &tag, sizeof(tag)) != 0, "the tear left no trace");

	/* The tag as the tear left it: the next stamp refuses it and writes nothing. */
	rc = stamp_once(&count);
	zassert_equal(rc, -EBADMSG, "the next call returned %d", rc);
	zassert_equal(count, 77U);
	expect_unchanged();
}

ZTEST(loyalty_card_nfcs, test_card_smaller_than_its_type_is_refused)
{
	/* An NTAG215 whose page count ends before its protection pages is never served: the
	 * listener fails closed, so no reader can see it at all. The sample's own size guard
	 * stays as a second line of defence.
	 */
	make_ntag215();
	tag.pages_total = 40U; /* config pages 131..134 are past it */
	tag.pages_read = 40U;
	before = tag;
	zassert_equal(mf_ultralight_listener_begin(&listener, &tag, MIMC_LEVEL_FRAME, &params),
		      -ENOTSUP);
	expect_unchanged();
}
