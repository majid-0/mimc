/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* write_ndef on a zephyr-nfc-stack radio: nfc-radio0 is the stack's emulated ST25R3916B or
 * PN7160 (the scenario's overlay), the tag mimc's NTAG listener hosted by a card model of the
 * stack's test support on its antenna (tests/common/nfcs_card/nfcs_card_host.h). The tag's
 * bytes are read from the model after the write.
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

#include <mimc/mimc_device.h>
#include <mimc/mimc_protocol.h>
#include <mimc/mimc_radio.h>

#include "fixtures.h"
#include "nfcs_card_host.h"
#include "protocols/mf_ultralight/mf_ultralight_listener.h"
#include "sample.h"

#define RA           mimc_radio_get(0)
#define READ_T       K_SECONDS(10)
#define NO_TAG_T     K_MSEC(500)
#define FIRST        4U
#define NTAG215_LAST 129U
#define NTAG213_LAST 39U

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

/* A blank, unprotected NTAG: the fixture with its user pages zero, no lock bits, no AUTH0. */
static void make_tag(enum fixture_id id, uint32_t last, uint32_t dyn_lock, uint32_t cfg)
{
	zassert_ok(fixture_load(id, &tag));
	for (uint32_t p = FIRST; p <= last; p++) {
		(void)memset(tag.page[p], 0, MF_UL_PAGE_SIZE);
	}
	tag.page[2][2] = 0U;
	tag.page[2][3] = 0U;
	(void)memset(tag.page[dyn_lock], 0, MF_UL_PAGE_SIZE);
	tag.page[cfg][3] = 0xFFU; /* AUTH0: nothing protected */
	tag.page[cfg + 1U][0] = 0U;
}

static void tag_place(void)
{
	const struct iso14443_4a_data id = {.iso14443_3a = tag.iso14443_3a};

	before = tag;
	zassert_ok(mf_ultralight_listener_begin(&listener, &tag, MIMC_LEVEL_FRAME, &params));
	nfcs_card_host_init(&host, &id, false, &listener.iso, card_cb, NULL);
	zassert_ok(nfcs_card_model_place(antenna, &host.card));
}

static void expect_user_area(const uint8_t *exp, size_t n, uint32_t last)
{
	for (size_t i = 0U; i < ((last - FIRST + 1U) * MF_UL_PAGE_SIZE); i++) {
		const uint8_t want = (i < n) ? exp[i] : 0U;
		const uint8_t got = tag.page[FIRST + (i / MF_UL_PAGE_SIZE)][i % MF_UL_PAGE_SIZE];

		zassert_equal(got, want, "user byte %u: 0x%02x, expected 0x%02x", (unsigned int)i,
			      got, want);
	}
}

static void expect_unchanged(void)
{
	zassert_mem_equal(&before, &tag, sizeof(tag), "the tag changed");
}

static void after_each(void *f)
{
	ARG_UNUSED(f);
	after_step = NULL;
	(void)nfcs_card_model_remove(antenna);
}

ZTEST_SUITE(write_ndef_nfcs, NULL, NULL, NULL, after_each, NULL);

ZTEST(write_ndef_nfcs, test_write_url_then_read_back)
{
	/* 03 len | D1 01 0C 55 04 "example.com" | FE */
	static const uint8_t exp[] = {0x03, 0x10, 0xD1, 0x01, 0x0C, 0x55, 0x04, 'e', 'x', 'a',
				      'm',  'p',  'l',  'e',  '.',  'c',  'o',  'm', 0xFE};

	make_tag(FX_NTAG215, NTAG215_LAST, 130U, 131U);
	tag_place();
	zassert_ok(sample_write_ndef(RA, SAMPLE_KIND_URL, "https://example.com", READ_T));
	expect_user_area(exp, sizeof(exp), NTAG215_LAST);
}

ZTEST(write_ndef_nfcs, test_write_text_record)
{
	/* 03 len | D1 01 08 54 02 'e' 'n' "hello" | FE */
	static const uint8_t exp[] = {0x03, 0x0C, 0xD1, 0x01, 0x08, 0x54, 0x02, 'e',
				      'n',  'h',  'e',  'l',  'l',  'o',  0xFE};

	make_tag(FX_NTAG215, NTAG215_LAST, 130U, 131U);
	tag_place();
	zassert_ok(sample_write_ndef(RA, SAMPLE_KIND_TEXT, "hello", READ_T));
	expect_user_area(exp, sizeof(exp), NTAG215_LAST);
}

ZTEST(write_ndef_nfcs, test_message_longer_than_the_tag_is_refused)
{
	/* 200 characters build (the buffer holds 900 B) but NTAG213 holds 144 B. */
	static char url[201];

	(void)memset(url, 'b', sizeof(url) - 1U);
	url[sizeof(url) - 1U] = '\0';
	(void)memcpy(url, "https://", 8U);
	make_tag(FX_NTAG213_LOCKED, NTAG213_LAST, 40U, 41U);
	tag_place();
	zassert_equal(sample_write_ndef(RA, SAMPLE_KIND_URL, url, READ_T), -EMSGSIZE);
	expect_unchanged();
}

ZTEST(write_ndef_nfcs, test_read_only_tag_reports_the_write_error)
{
	make_tag(FX_NTAG215, NTAG215_LAST, 130U, 131U);
	tag.page[2][2] = 0xFFU; /* static lock bits set */
	tag_place();
	zassert_equal(sample_write_ndef(RA, SAMPLE_KIND_URL, "https://example.com", READ_T),
		      -EACCES);
	expect_unchanged();
}

ZTEST(write_ndef_nfcs, test_no_tag_times_out)
{
	zassert_equal(sample_write_ndef(RA, SAMPLE_KIND_URL, "https://example.com", NO_TAG_T),
		      -ETIMEDOUT);
}

static void line(int rc, const char *text, const char *exp)
{
	char out[96];

	sample_format_result(out, sizeof(out), text, rc);
	zassert_str_equal(out, exp, "printed '%s'", out);
}

ZTEST(write_ndef_nfcs, test_result_lines)
{
	line(0, "https://example.com", "Wrote https://example.com");
	line(0, "hello", "Wrote hello");
	line(-EMSGSIZE, "x", "Write failed: EMSGSIZE");
	line(-EACCES, "x", "Write failed: EACCES");
	line(-EIO, "x", "Write failed: EIO");
	line(-ENOTSUP, "x", "Write failed: ENOTSUP");
	line(-ETIMEDOUT, "x", "No tag");
}

ZTEST(write_ndef_nfcs, test_message_too_long_is_refused_before_any_write)
{
	static char url[2001];

	(void)memset(url, 'a', sizeof(url) - 1U);
	url[sizeof(url) - 1U] = '\0';
	(void)memcpy(url, "https://", 8U);
	make_tag(FX_NTAG213_LOCKED, NTAG213_LAST, 40U, 41U);
	tag_place();
	zassert_equal(sample_write_ndef(RA, SAMPLE_KIND_URL, url, READ_T), -EMSGSIZE);
	expect_unchanged();
}

/* The test stands in for a tag that corrupts a byte after it took it: when the first
 * written page shows up in the model, flip a bit in it (once). The library's read-back then
 * differs from what was written.
 */
static bool corrupted;

static void corrupt_first_page(void)
{
	if (!corrupted && (tag.page[5][0] != 0U)) {
		tag.page[5][0] ^= 0x01U;
		corrupted = true;
	}
}

ZTEST(write_ndef_nfcs, test_read_back_mismatch_is_eio)
{
	int rc;

	make_tag(FX_NTAG215, NTAG215_LAST, 130U, 131U);
	tag_place();
	corrupted = false;
	after_step = corrupt_first_page;
	rc = sample_write_ndef(RA, SAMPLE_KIND_URL, "https://example.com", READ_T);
	zassert_true(corrupted, "the tag took no page");
	zassert_equal(rc, -EIO);
}

ZTEST(write_ndef_nfcs, test_card_smaller_than_its_type_is_refused)
{
	/* An NTAG215 whose page count ends before its protection pages is never served: the
	 * listener fails closed, so no reader can see it at all. The sample's own size guard
	 * stays as a second line of defence.
	 */
	make_tag(FX_NTAG215, NTAG215_LAST, 130U, 131U);
	tag.pages_total = 40U; /* config pages 131..134 are past it */
	tag.pages_read = 40U;
	before = tag;
	zassert_equal(mf_ultralight_listener_begin(&listener, &tag, MIMC_LEVEL_FRAME, &params),
		      -ENOTSUP);
	expect_unchanged();
}

ZTEST(write_ndef_nfcs, test_tag_not_ntag21x_is_refused_enotsup)
{
	/* Bench sitting 11 part 3c: "Write failed: ENOTSUP". The sample writes NTAG213/215/216
	 * only; any other tag it reads is refused before a write, here an Ultralight EV1
	 * (MF0UL11, a Type 2 tag the library itself could write).
	 */
	zassert_ok(fixture_load(FX_UL11, &tag));
	zassert_equal(tag.type, MF_UL_TYPE_UL11);
	tag_place();
	zassert_equal(sample_write_ndef(RA, SAMPLE_KIND_URL, "https://example.com", READ_T),
		      -ENOTSUP);
	expect_unchanged();
}
