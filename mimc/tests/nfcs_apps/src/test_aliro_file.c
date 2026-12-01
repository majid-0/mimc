/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* Tier 1: Aliro ".nfc" keys. The fixture loads, saves back to the same text
 * (long lines in parts of at most 255 B) and reloads equal; the keys are
 * required, ordered, once; a value over its array is refused (-ENOTSUP);
 * hex is checked on both the short and the streamed path. */

#include <errno.h>
#include <stdio.h>
#include <string.h>

#include <zephyr/ztest.h>

#include <mimc/protocols/aliro.h>

#include "aliro_text.h"
#include "isodep_fixtures.h"
#include "protocols/aliro/aliro_file.h"

#define BUILD_MAX 4096U

static struct aliro_data d1;
static struct aliro_data d2;
static char txt[BUILD_MAX];
static size_t txt_len;

static const char head[] = "Filetype: Flipper NFC device\n"
			   "Version: 4\n"
			   "Device type: Aliro\n"
			   "UID: 04 48 6A 32 33 58 80\n"
			   "ATQA: 03 44\n"
			   "SAK: 20\n"
			   "T0: 75\n"
			   "TA(1): 77\n"
			   "TB(1): 81\n"
			   "TC(1): 02\n"
			   "T1...Tk: 80\n";

static void put(const char *s)
{
	const size_t n = strlen(s);

	zassert_true((txt_len + n) < sizeof(txt));
	(void)memcpy(&txt[txt_len], s, n);
	txt_len += n;
	txt[txt_len] = '\0';
}

static void put_bytes(const char *key, const uint8_t *d, size_t n)
{
	char b[4];

	put(key);
	put(":");
	for (size_t i = 0U; i < n; i++) {
		(void)snprintf(b, sizeof(b), " %02X", (unsigned int)d[i]);
		put(b);
	}
	put("\n");
}

/* An AUTH0 response of exactly @p n bytes in the Table 8-5 shape (review N1:
 * the loader checks it): 86 41 04 <64 B>, a B2 filling the rest, 90 00. */
static void auth0_rsp_shape(uint8_t *out, size_t n)
{
	const size_t extra = n - 69U;
	size_t o = 0U;

	zassert_true((n >= 69U) && (extra != 1U) && (extra != 130U), "no shape of %u B",
		     (unsigned int)n);
	out[o++] = 0x86U;
	out[o++] = 0x41U;
	out[o++] = 0x04U;
	for (size_t i = 0U; i < 64U; i++) {
		out[o++] = (uint8_t)(0x30U + i);
	}
	if (extra >= 2U) {
		out[o++] = 0xB2U;
		if ((extra - 2U) < 0x80U) {
			out[o++] = (uint8_t)(extra - 2U);
		} else {
			out[o++] = 0x81U;
			out[o++] = (uint8_t)(extra - 3U);
		}
		while (o < (n - 2U)) {
			out[o++] = 0x5AU;
		}
	}
	out[o++] = 0x90U;
	out[o] = 0x00U;
}

/* "<key>: XX XX ...\n" with @p n bytes of value @p v. "AUTH0 Response" gets
 * the Table 8-5 shape instead, and is empty when @p n < 69. */
static void put_hex(const char *key, size_t n, uint8_t v)
{
	static uint8_t d[ALIRO_TEXT_OUT_MAX / 3U];

	zassert_true(n <= sizeof(d));
	if (strcmp(key, "AUTH0 Response") == 0) {
		n = (n < 69U) ? 0U : n;
		if (n > 0U) {
			auth0_rsp_shape(d, n);
		}
	} else {
		for (size_t i = 0U; i < n; i++) {
			d[i] = (uint8_t)(v + i);
		}
	}
	put_bytes(key, d, n);
}

static void start(void)
{
	txt_len = 0U;
	txt[0] = '\0';
	put(head);
}

/* A well-formed file with the given value lengths. */
static void build(size_t sel, size_t req, size_t rsp, size_t tr)
{
	start();
	put_hex("Select Response", sel, 0x10U);
	put_hex("AUTH0 Request", req, 0x20U);
	put_hex("AUTH0 Response", rsp, 0x30U);
	put_hex("Transcript", tr, 0x40U);
}

static int load(void)
{
	return aliro_text_load(txt, txt_len, &d1);
}

/* Fails if the fixture does not load to its CSA Aliro 1.0 shape:
 * SELECT = FCI 6F{84 <expedited AID, Table 10-3>, A5{80, 5C}} 90 00
 * (Table 10-2); AUTH0 = 80 80 00 00 81 || 41 01 00 | 42 01 01 | 5C 02 01 00 |
 * 87 41 04||G | 4C 10 00x16 | 4D 20 00x32 || 00 (Tables 8-3, 8-4); AUTH0
 * response = 86 41 04||2G 90 00 (Table 8-5, no 9D); transcript = the three. */
ZTEST(aliro_file, test_fixture_loads_spec_values)
{
	static const uint8_t sel_head[] = {0x6F, 0x15, 0x84, 0x09, 0xA0, 0x00, 0x00, 0x09,
					   0x09, 0xAC, 0xCE, 0x55, 0x01};
	static const uint8_t req_head[] = {0x80, 0x80, 0x00, 0x00, 0x81, 0x41, 0x01, 0x00,
					   0x42, 0x01, 0x01, 0x5C, 0x02, 0x01, 0x00, 0x87,
					   0x41, 0x04, 0x6B, 0x17, 0xD1, 0xF2};

	zassert_ok(aliro_text_load_fixture("aliro_sample", &d1));
	zassert_equal(d1.iso14443_4a.iso14443_3a.uid_len, 7U);
	zassert_equal(d1.iso14443_4a.ats_len, 6U);
	zassert_equal(d1.select_len, 25U);
	zassert_mem_equal(d1.select_rsp, sel_head, sizeof(sel_head));
	zassert_equal(d1.select_rsp[23], 0x90U);
	zassert_equal(d1.select_rsp[24], 0x00U);
	zassert_equal(d1.auth0_req_len, 135U);
	zassert_mem_equal(d1.auth0_req, req_head, sizeof(req_head));
	zassert_equal(d1.auth0_req[82], 0x4CU);
	zassert_equal(d1.auth0_req[100], 0x4DU);
	zassert_equal(d1.auth0_req[134], 0x00U);
	zassert_equal(d1.auth0_rsp_len, 69U);
	zassert_equal(d1.auth0_rsp[0], 0x86U);
	zassert_equal(d1.auth0_rsp[1], 0x41U);
	zassert_equal(d1.auth0_rsp[2], 0x04U);
	zassert_equal(d1.auth0_rsp[3], 0x7CU); /* 2G x */
	zassert_equal(d1.auth0_rsp[67], 0x90U);
	zassert_equal(d1.transcript_len, 25U + 135U + 69U);
	zassert_mem_equal(d1.transcript, d1.select_rsp, 25U);
	zassert_mem_equal(&d1.transcript[25], d1.auth0_req, 135U);
	zassert_mem_equal(&d1.transcript[160], d1.auth0_rsp, 69U);
}

/* Tier 1 round trip. Fails if the fixture does not save back to its own
 * text byte for byte (the long keys in parts of at most 255 B), or the saved
 * text does not reload equal. */
ZTEST(aliro_file, test_round_trip_fixture_exact)
{
	const struct isodep_fixture *fx = isodep_fixture_get("aliro_sample");

	zassert_ok(aliro_text_load_fixture("aliro_sample", &d1));
	zassert_ok(aliro_text_save(&d1));
	zassert_equal(aliro_text_out.len, fx->len, "saved %u B, fixture %u B",
		      (unsigned int)aliro_text_out.len, (unsigned int)fx->len);
	zassert_mem_equal(aliro_text_out.text, fx->text, fx->len);
	zassert_true(aliro_text_out.longest_part <= 255U);
	zassert_ok(aliro_text_load(aliro_text_out.text, aliro_text_out.len, &d2));
	zassert_true(aliro_is_equal(&d1, &d2));
}

/* Fails if short values (one-line path) or empty values do not round-trip. */
ZTEST(aliro_file, test_round_trip_short_and_empty_values)
{
	static const size_t sizes[][4] = {{2U, 5U, 0U, 9U}, {0U, 0U, 0U, 0U}, {64U, 70U, 71U, 70U}};

	for (size_t i = 0U; i < ARRAY_SIZE(sizes); i++) {
		build(sizes[i][0], sizes[i][1], sizes[i][2], sizes[i][3]);
		zassert_ok(load(), "case %u", (unsigned int)i);
		zassert_equal(d1.select_len, sizes[i][0]);
		zassert_equal(d1.auth0_req_len, sizes[i][1]);
		zassert_equal(d1.auth0_rsp_len, sizes[i][2]);
		zassert_equal(d1.transcript_len, sizes[i][3]);
		zassert_ok(aliro_text_save(&d1));
		zassert_ok(aliro_text_load(aliro_text_out.text, aliro_text_out.len, &d2));
		zassert_true(aliro_is_equal(&d1, &d2), "case %u", (unsigned int)i);
	}
}

/* Fails if values at their exact ceilings (64, 160, 160, TRANSCRIPT_MAX) do
 * not load, or one byte over any ceiling is not -ENOTSUP. */
ZTEST(aliro_file, test_ceilings_exact_ok_over_enotsup)
{
	const size_t tmax = CONFIG_MIMC_ALIRO_TRANSCRIPT_MAX;

	build(ALIRO_FCI_MAX, ALIRO_AUTH0_MAX, ALIRO_AUTH0_MAX, tmax);
	zassert_ok(load());
	zassert_equal(d1.transcript_len, tmax);
	zassert_equal(d1.transcript[tmax - 1U], (uint8_t)(0x40U + tmax - 1U));

	build(ALIRO_FCI_MAX + 1U, 1U, 1U, 1U);
	zassert_equal(load(), -ENOTSUP, "select over (long line)");
	build(1U, ALIRO_AUTH0_MAX + 1U, 1U, 1U);
	zassert_equal(load(), -ENOTSUP, "auth0 request over");
	build(1U, 1U, ALIRO_AUTH0_MAX + 1U, 1U);
	zassert_equal(load(), -ENOTSUP, "auth0 response over");
	build(1U, 1U, 1U, tmax + 1U);
	zassert_equal(load(), -ENOTSUP, "transcript over");
	build(1U, 1U, 1U, 60U); /* short transcript line over nothing: fine */
	zassert_ok(load());
}

/* Fails if a missing, repeated or out-of-order Aliro key loads. */
ZTEST(aliro_file, test_keys_required_ordered_once)
{
	start();
	put_hex("Select Response", 2U, 0U);
	put_hex("AUTH0 Request", 2U, 0U);
	put_hex("AUTH0 Response", 2U, 0U);
	zassert_equal(load(), -EBADMSG, "transcript missing");

	start();
	put_hex("AUTH0 Request", 2U, 0U);
	put_hex("Select Response", 2U, 0U);
	put_hex("AUTH0 Response", 2U, 0U);
	put_hex("Transcript", 2U, 0U);
	zassert_equal(load(), -EBADMSG, "out of order");

	start();
	put_hex("Select Response", 2U, 0U);
	put_hex("Select Response", 2U, 0U);
	put_hex("AUTH0 Request", 2U, 0U);
	put_hex("AUTH0 Response", 2U, 0U);
	put_hex("Transcript", 2U, 0U);
	zassert_equal(load(), -EBADMSG, "repeated");

	start();
	put_hex("Select Response", 2U, 0U);
	put_hex("AUTH0 Request", 100U, 0U); /* long */
	put_hex("AUTH0 Request", 100U, 0U); /* long, repeated */
	put_hex("AUTH0 Response", 2U, 0U);
	put_hex("Transcript", 2U, 0U);
	zassert_equal(load(), -EBADMSG, "repeated long");

	start();
	put_hex("Select Response", 2U, 0U);
	put_hex("AUTH0 Response", 100U, 0U); /* long, before AUTH0 Request */
	put_hex("AUTH0 Request", 2U, 0U);
	put_hex("Transcript", 2U, 0U);
	zassert_equal(load(), -EBADMSG, "long out of order");

	/* the 4A keys are still required */
	txt_len = 0U;
	put("Filetype: Flipper NFC device\nVersion: 4\nDevice type: Aliro\n");
	put_hex("Select Response", 2U, 0U);
	put_hex("AUTH0 Request", 2U, 0U);
	put_hex("AUTH0 Response", 2U, 0U);
	put_hex("Transcript", 2U, 0U);
	zassert_equal(load(), -EBADMSG, "no 3A keys");
}

/* Fails if bad hex is accepted on either path: an odd digit, a non-hex
 * character, a third digit. */
ZTEST(aliro_file, test_bad_hex_ebadmsg)
{
	static const char *const bad[] = {"0", "0G", "001", "00 1"};

	for (size_t i = 0U; i < ARRAY_SIZE(bad); i++) {
		/* short path */
		start();
		put("Select Response: ");
		put(bad[i]);
		put("\n");
		put_hex("AUTH0 Request", 2U, 0U);
		put_hex("AUTH0 Response", 2U, 0U);
		put_hex("Transcript", 2U, 0U);
		zassert_equal(load(), -EBADMSG, "short '%s'", bad[i]);
		/* streamed path: a long transcript ending in the bad value */
		start();
		put_hex("Select Response", 2U, 0U);
		put_hex("AUTH0 Request", 2U, 0U);
		put_hex("AUTH0 Response", 2U, 0U);
		put("Transcript:");
		for (size_t k = 0U; k < 100U; k++) {
			put(" AB");
		}
		put(" ");
		put(bad[i]);
		put("\n");
		zassert_equal(load(), -EBADMSG, "long '%s'", bad[i]);
	}
}

/* Fails if a long "Select Response" (up to 128 B since F4) does not
 * stream into the model, a long line with a 3A/4A key is not -EMSGSIZE, or a
 * long unknown key is not skipped. */
ZTEST(aliro_file, test_long_line_rules)
{
	uint8_t *dst = NULL;
	size_t cap = 0U;
	struct mimc_file_req req = {0};
	const struct mimc_kv_line sel = {.key = "Select Response", .key_len = 15U};
	const struct mimc_kv_line uid = {.key = "UID", .key_len = 3U};
	const struct mimc_kv_line t0 = {.key = "T0", .key_len = 2U};
	const struct mimc_kv_line other = {.key = "Something", .key_len = 9U};
	const struct mimc_kv_line tr = {.key = "Transcript", .key_len = 10U};

	aliro_reset(&d1);
	zassert_ok(aliro_load_hex_begin(&d1, &sel, &dst, &cap, &req));
	zassert_equal(dst, d1.select_rsp);
	zassert_equal(cap, ALIRO_FCI_MAX);
	zassert_ok(aliro_load_hex_end(&d1, &sel, ALIRO_FCI_MAX, &req));
	zassert_equal(d1.select_len, ALIRO_FCI_MAX);
	(void)memset(&req, 0, sizeof(req));
	zassert_equal(aliro_load_hex_begin(&d1, &uid, &dst, &cap, &req), -EMSGSIZE);
	zassert_equal(aliro_load_hex_begin(&d1, &t0, &dst, &cap, &req), -EMSGSIZE);
	zassert_equal(aliro_load_hex_begin(&d1, &other, &dst, &cap, &req), -ENOENT);
	zassert_equal(aliro_load_hex_end(&d1, &other, 3U, &req), -EBADMSG);

	build(2U, 2U, 2U, 2U);
	put("Vendor Blob:");
	for (size_t k = 0U; k < 120U; k++) {
		put(" 00");
	}
	put("\n");
	zassert_ok(load(), "long unknown key skipped");

	/* the transcript streams into the model with cap TRANSCRIPT_MAX */
	(void)memset(&req, 0, sizeof(req));
	req.seen = ALIRO_REQ_SELECT | ALIRO_REQ_AUTH0_REQ | ALIRO_REQ_AUTH0_RSP;
	zassert_ok(aliro_load_hex_begin(&d1, &tr, &dst, &cap, &req));
	zassert_equal(dst, d1.transcript);
	zassert_equal(cap, CONFIG_MIMC_ALIRO_TRANSCRIPT_MAX);
	zassert_equal(aliro_load_hex_end(&d1, &tr, cap + 1U, &req), -ENOTSUP);
}

/* Review N1. Fails if a loaded AUTH0 Response that breaks the model contract
 * loads: a 9D field (short line and streamed) is -EPROTO; a body without 86
 * 41 04, or another status word, is -EBADMSG. A valid one with B2 loads. */
ZTEST(aliro_file, test_load_auth0_response_shape_checked)
{
	static uint8_t r[140];

	/* 86 41 04 <64> 9D 40 <64> 90 00 = 135 B: a long line (streamed) */
	auth0_rsp_shape(r, 69U);
	r[67] = 0x9DU;
	r[68] = 0x40U;
	(void)memset(&r[69], 0xA0, 64U);
	r[133] = 0x90U;
	r[134] = 0x00U;
	start();
	put_hex("Select Response", 2U, 0U);
	put_hex("AUTH0 Request", 2U, 0U);
	put_bytes("AUTH0 Response", r, 135U);
	put_hex("Transcript", 2U, 0U);
	zassert_equal(load(), -EPROTO, "9D streamed");

	/* 86 41 04 <64> 9D 02 01 02 90 00 = 73 B: 233 chars, a short line */
	auth0_rsp_shape(r, 69U);
	r[67] = 0x9DU;
	r[68] = 0x02U;
	r[69] = 0x01U;
	r[70] = 0x02U;
	r[71] = 0x90U;
	r[72] = 0x00U;
	start();
	put_hex("Select Response", 2U, 0U);
	put_hex("AUTH0 Request", 2U, 0U);
	put_bytes("AUTH0 Response", r, 73U);
	put_hex("Transcript", 2U, 0U);
	zassert_equal(load(), -EPROTO, "9D short line");

	auth0_rsp_shape(r, 69U);
	r[0] = 0x87U; /* not 86 first */
	start();
	put_hex("Select Response", 2U, 0U);
	put_hex("AUTH0 Request", 2U, 0U);
	put_bytes("AUTH0 Response", r, 69U);
	put_hex("Transcript", 2U, 0U);
	zassert_equal(load(), -EBADMSG, "87 first");

	auth0_rsp_shape(r, 69U);
	r[67] = 0x69U; /* SW 69 82 */
	r[68] = 0x82U;
	start();
	put_hex("Select Response", 2U, 0U);
	put_hex("AUTH0 Request", 2U, 0U);
	put_bytes("AUTH0 Response", r, 69U);
	put_hex("Transcript", 2U, 0U);
	zassert_equal(load(), -EBADMSG, "error SW");

	build(2U, 2U, 100U, 2U); /* 86 + B2, valid */
	zassert_ok(load());
	zassert_equal(d1.auth0_rsp_len, 100U);
}

/* Fails if save writes a model whose lengths exceed its arrays. */
ZTEST(aliro_file, test_save_corrupt_lengths_einval)
{
	zassert_ok(aliro_text_load_fixture("aliro_sample", &d1));
	d1.select_len = ALIRO_FCI_MAX + 1U;
	zassert_equal(aliro_text_save(&d1), -EINVAL);
	zassert_ok(aliro_text_load_fixture("aliro_sample", &d1));
	d1.auth0_rsp_len = ALIRO_AUTH0_MAX + 1U;
	zassert_equal(aliro_text_save(&d1), -EINVAL);
	zassert_ok(aliro_text_load_fixture("aliro_sample", &d1));
	d1.transcript_len = CONFIG_MIMC_ALIRO_TRANSCRIPT_MAX + 1U;
	zassert_equal(aliro_text_save(&d1), -EINVAL);
}

/* Fails if the largest card (10-byte UID, 32-byte ATS, every value at its
 * ceiling) saves to more than ALIRO_FILE_TEXT_MAX. */
ZTEST(aliro_file, test_file_text_max_bounds_largest_card)
{
	struct iso14443_4a_data *f = &d1.iso14443_4a;

	aliro_reset(&d1);
	f->iso14443_3a.uid_len = 10U;
	(void)memset(f->iso14443_3a.uid, 0x88, 10U);
	f->iso14443_3a.sak = 0x20U;
	f->ats_len = ISO14443_4A_ATS_MAX;
	f->ats[0] = ISO14443_4A_ATS_MAX;
	f->ats[1] = 0x78U; /* TA, TB, TC present, FSCI 8 */
	f->ats[2] = 0x77U;
	f->ats[3] = 0x81U;
	f->ats[4] = 0x02U;
	(void)memset(&f->ats[5], 0x80, ISO14443_4A_ATS_MAX - 5U);
	d1.select_len = ALIRO_FCI_MAX;
	d1.auth0_req_len = ALIRO_AUTH0_MAX;
	d1.auth0_rsp_len = ALIRO_AUTH0_MAX;
	auth0_rsp_shape(d1.auth0_rsp, ALIRO_AUTH0_MAX);
	d1.transcript_len = CONFIG_MIMC_ALIRO_TRANSCRIPT_MAX;
	zassert_ok(aliro_text_save(&d1));
	TC_PRINT("largest card: %u B of ALIRO_FILE_TEXT_MAX %u\n",
		 (unsigned int)aliro_text_out.len, (unsigned int)ALIRO_FILE_TEXT_MAX);
	zassert_true(aliro_text_out.len <= ALIRO_FILE_TEXT_MAX);
	zassert_ok(aliro_text_load(aliro_text_out.text, aliro_text_out.len, &d2));
	zassert_true(aliro_is_equal(&d1, &d2));
}

ZTEST_SUITE(aliro_file, NULL, NULL, NULL, NULL, NULL);
