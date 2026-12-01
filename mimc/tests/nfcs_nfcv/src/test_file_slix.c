/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* Tier 1: the SLIX model, the type rule and the ".nfc" round trips of the five
 * fixtures (three Flipper files as they are, two synthetic ones). */

#include <errno.h>
#include <stdio.h>
#include <string.h>

#include <zephyr/ztest.h>

#include "file_drv.h"
#include "proto_fixtures.h"
#include "protocols/slix/slix_file.h"
#include "protocols/slix/slix_listener.h"
#include "protocols/mimc_protocols_test_support.h"

static struct slix_data fa, fb;
static struct fdrv drv;
static char cap[4096];
static size_t cap_n;
static char want_txt[4096];
static char got_txt[4096];

static int cap_sink(void *ctx, const char *part, size_t len, bool eol)
{
	ARG_UNUSED(ctx);
	zassert_true(cap_n + len + 1U < sizeof(cap), "capture overflow");
	(void)memcpy(&cap[cap_n], part, len);
	cap_n += len;
	if (eol) {
		cap[cap_n++] = '\n';
	}
	return 0;
}

static void load_fixture(const char *name, struct slix_data *d)
{
	const struct proto_fixture *fx = proto_fixture_get(name);

	zassert_not_null(fx, "fixture %s", name);
	fdrv_begin_slix(&drv, d);
	zassert_ok(fdrv_text(&drv, fx->text, fx->len), "load %s", name);
}

/* The lines of @p text that are not '#' comments, joined with LF. */
static void data_lines(const char *text, size_t len, char *out, size_t out_cap)
{
	size_t o = 0U;
	size_t i = 0U;

	while (i < len) {
		const char *nl = memchr(&text[i], '\n', len - i);
		const size_t end = (nl != NULL) ? (size_t)(nl - text) : len;

		if ((end > i) && (text[i] != '#')) {
			zassert_true((o + (end - i) + 2U) < out_cap);
			(void)memcpy(&out[o], &text[i], end - i);
			o += end - i;
			out[o++] = '\n';
		}
		i = end + 1U;
	}
	out[o] = '\0';
}

/* Save fa and compare its data lines with the fixture's, from the ISO15693-3
 * section on (the device header, UID included, is the device's). */
static void expect_save_equals_fixture(const char *name)
{
	const struct proto_fixture *fx = proto_fixture_get(name);
	const char *body = strstr(fx->text, "# ISO15693-3 specific data");

	zassert_not_null(body);
	cap_n = 0U;
	zassert_ok(slix_save(&fa, cap_sink, NULL));
	data_lines(cap, cap_n, got_txt, sizeof(got_txt));
	data_lines(body, strlen(body), want_txt, sizeof(want_txt));
	zassert_str_equal(got_txt, want_txt, "%s: saved data lines differ", name);
}

static void expect_reload_equal(void)
{
	fdrv_begin_slix(&drv, &fb);
	zassert_ok(slix_save(&fa, fdrv_sink, &drv));
	(void)memcpy(fb.iso15693_3.uid, fa.iso15693_3.uid, sizeof(fb.iso15693_3.uid));
	zassert_true(slix_is_equal(&fa, &fb));
}

ZTEST_SUITE(slix_file, NULL, NULL, NULL, NULL, NULL);

ZTEST(slix_file, test_type_from_uid)
{
	static const uint8_t slix[8] = {0xE0, 0x04, 0x01, 0x10, 1, 2, 3, 4};
	static const uint8_t slix2[8] = {0xE0, 0x04, 0x01, 0x08, 1, 2, 3, 4};
	static const uint8_t slix_s[8] = {0xE0, 0x04, 0x02, 0x00, 1, 2, 3, 4};
	static const uint8_t slix_l[8] = {0xE0, 0x04, 0x03, 0x00, 1, 2, 3, 4};
	static const uint8_t other_mfg[8] = {0xE0, 0x07, 0x01, 0x08, 1, 2, 3, 4};
	static const uint8_t bad_code[8] = {0xE0, 0x04, 0x04, 0x08, 1, 2, 3, 4};
	static const uint8_t no_ind[8] = {0xE0, 0x04, 0x01, 0x00, 1, 2, 3, 4};
	static const uint8_t ind3[8] = {0xE0, 0x04, 0x01, 0x18, 1, 2, 3, 4};

	zassert_equal(slix_type_of(slix), SLIX_TYPE_SLIX);
	zassert_equal(slix_type_of(slix2), SLIX_TYPE_SLIX2);
	zassert_equal(slix_type_of(slix_s), SLIX_TYPE_SLIX_S);
	zassert_equal(slix_type_of(slix_l), SLIX_TYPE_SLIX_L);
	zassert_equal(slix_type_of(other_mfg), SLIX_TYPE_UNKNOWN);
	zassert_equal(slix_type_of(bad_code), SLIX_TYPE_UNKNOWN);
	zassert_equal(slix_type_of(no_ind), SLIX_TYPE_UNKNOWN);
	zassert_equal(slix_type_of(ind3), SLIX_TYPE_UNKNOWN);
	zassert_str_equal(slix_type_name(SLIX_TYPE_SLIX), "SLIX");
	zassert_str_equal(slix_type_name(SLIX_TYPE_SLIX_S), "SLIX-S");
	zassert_str_equal(slix_type_name(SLIX_TYPE_SLIX_L), "SLIX-L");
	zassert_str_equal(slix_type_name(SLIX_TYPE_SLIX2), "SLIX2");
	zassert_is_null(slix_type_name(SLIX_TYPE_UNKNOWN));
}

ZTEST(slix_file, test_password_support_per_type)
{
	zassert_false(slix_type_has_password(SLIX_TYPE_SLIX, SLIX_PWD_READ));
	zassert_true(slix_type_has_password(SLIX_TYPE_SLIX, SLIX_PWD_EAS));
	zassert_false(slix_type_has_password(SLIX_TYPE_SLIX, SLIX_PWD_PRIVACY));
	zassert_true(slix_type_has_password(SLIX_TYPE_SLIX_S, SLIX_PWD_READ));
	zassert_true(slix_type_has_password(SLIX_TYPE_SLIX_S, SLIX_PWD_PRIVACY));
	zassert_false(slix_type_has_password(SLIX_TYPE_SLIX_L, SLIX_PWD_READ));
	zassert_true(slix_type_has_password(SLIX_TYPE_SLIX_L, SLIX_PWD_DESTROY));
	zassert_true(slix_type_has_password(SLIX_TYPE_SLIX2, SLIX_PWD_WRITE));
	zassert_false(slix_type_has_password(SLIX_TYPE_UNKNOWN, SLIX_PWD_EAS));
	zassert_true(slix_type_has_signature(SLIX_TYPE_SLIX2));
	zassert_true(slix_type_has_signature(SLIX_TYPE_SLIX_S));
	zassert_false(slix_type_has_signature(SLIX_TYPE_SLIX));
}

ZTEST(slix_file, test_reset_defaults)
{
	static const uint8_t pp[4] = {0x0F, 0x0F, 0x0F, 0x0F};
	static const uint8_t zero[4] = {0};

	(void)memset(&fa, 0xA5, sizeof(fa));
	slix_reset(&fa);
	zassert_equal(fa.capabilities, SLIX_CAP_DEFAULT);
	zassert_mem_equal(fa.password[SLIX_PWD_READ], zero, 4U);
	zassert_mem_equal(fa.password[SLIX_PWD_WRITE], zero, 4U);
	zassert_mem_equal(fa.password[SLIX_PWD_EAS], zero, 4U);
	zassert_mem_equal(fa.password[SLIX_PWD_PRIVACY], pp, 4U);
	zassert_mem_equal(fa.password[SLIX_PWD_DESTROY], pp, 4U);
	zassert_equal(fa.password_set, 0U);
	zassert_false(fa.has_signature);
	zassert_false(fa.privacy);
}

ZTEST(slix_file, test_cap_default_loads_and_round_trips)
{
	static const uint8_t uid[8] = {0xE0, 0x04, 0x01, 0x08, 0x49, 0xD0, 0xDC, 0x81};
	static const uint8_t pp[4] = {0x0F, 0x0F, 0x0F, 0x0F};

	load_fixture("slix_cap_default", &fa);
	zassert_mem_equal(fa.iso15693_3.uid, uid, 8U);
	zassert_equal(slix_data_type(&fa), SLIX_TYPE_SLIX2);
	zassert_equal(fa.iso15693_3.block_count, 80U);
	zassert_equal(fa.capabilities, SLIX_CAP_DEFAULT);
	zassert_mem_equal(fa.password[SLIX_PWD_PRIVACY], pp, 4U);
	zassert_equal(fa.password_set, 0x1FU);
	zassert_true(fa.has_signature);
	zassert_equal(fa.signature[0], 0xA6);
	zassert_equal(fa.signature[31], 0x3D);
	zassert_false(fa.privacy);
	zassert_equal(fa.protection_pointer, 0x32U); /* the file value is hex: 32 */
	zassert_equal(fa.protection_condition, 0x02U);
	zassert_true(fa.lock_eas);
	zassert_true(fa.lock_ppl);
	expect_save_equals_fixture("slix_cap_default");
	expect_reload_equal();
}

ZTEST(slix_file, test_cap_accept_all_loads_and_round_trips)
{
	load_fixture("slix_cap_accept_all", &fa);
	zassert_equal(fa.capabilities, SLIX_CAP_ACCEPT_ALL);
	expect_save_equals_fixture("slix_cap_accept_all");
	expect_reload_equal();
}

ZTEST(slix_file, test_cap_missed_defaults_and_round_trips)
{
	/* the file has no "Capabilities" line: Default */
	load_fixture("slix_cap_missed", &fa);
	zassert_equal(fa.capabilities, SLIX_CAP_DEFAULT);
	zassert_equal(slix_data_type(&fa), SLIX_TYPE_SLIX2);
	expect_reload_equal();
}

ZTEST(slix_file, test_privacy_fixture_round_trips)
{
	static const uint8_t ppw[4] = {0x5A, 0x3C, 0x96, 0xE1};

	load_fixture("slix2_privacy", &fa);
	zassert_true(fa.privacy);
	zassert_mem_equal(fa.password[SLIX_PWD_PRIVACY], ppw, 4U);
	expect_save_equals_fixture("slix2_privacy");
	expect_reload_equal();
}

ZTEST(slix_file, test_protected_fixture_round_trips)
{
	static const uint8_t rd[4] = {0x12, 0x34, 0x56, 0x78};
	static const uint8_t wr[4] = {0x9A, 0xBC, 0xDE, 0xF0};

	load_fixture("slix_protected", &fa);
	zassert_mem_equal(fa.password[SLIX_PWD_READ], rd, 4U);
	zassert_mem_equal(fa.password[SLIX_PWD_WRITE], wr, 4U);
	zassert_equal(fa.protection_pointer, 0x32U);
	zassert_equal(fa.protection_condition, 0x02U);
	expect_save_equals_fixture("slix_protected");
	expect_reload_equal();
}

ZTEST(slix_file, test_passwords_are_optional_per_type)
{
	/* SLIX2 without password lines: defaults held, none written back */
	load_fixture("slix_cap_default", &fa);
	fa.password_set = 0U;
	cap_n = 0U;
	zassert_ok(slix_save(&fa, cap_sink, NULL));
	cap[cap_n] = '\0';
	zassert_is_null(strstr(cap, "Password "));
	zassert_not_null(strstr(cap, "Capabilities: Default"));
	expect_reload_equal();
	zassert_equal(fb.password_set, 0U);
}

static int feed(const char *s)
{
	return fdrv_feed(&drv, s, strlen(s), true);
}

static void begin_slix2_header(void)
{
	fdrv_begin_slix(&drv, &fb);
	zassert_ok(feed("UID: E0 04 01 08 49 D0 DC 81"));
}

ZTEST(slix_file, test_load_rejects)
{
	begin_slix2_header();
	zassert_equal(feed("Capabilities: Sometimes"), -EBADMSG);
	begin_slix2_header();
	zassert_equal(feed("Password Read: 00 00 00"), -EBADMSG);
	begin_slix2_header();
	zassert_equal(feed("Password Read: 00 00 00 00 00"), -EBADMSG);
	begin_slix2_header();
	zassert_ok(feed("Password Read: 00 00 00 00"));
	zassert_equal(feed("Password Read: 00 00 00 00"), -EBADMSG);
	begin_slix2_header();
	zassert_equal(feed("Privacy Mode: maybe"), -EBADMSG);
	begin_slix2_header();
	zassert_equal(feed("Signature: A6 25"), -EBADMSG);
	begin_slix2_header();
	zassert_equal(feed("Protection Pointer: 32 33"), -EBADMSG);
	begin_slix2_header();
	zassert_equal(feed("Lock EAS: 1"), -EBADMSG);
	begin_slix2_header();
	zassert_equal(feed("Not A Slix Key: 1"), -ENOENT);
}

ZTEST(slix_file, test_unknown_type_is_rejected_at_check)
{
	fdrv_begin_slix(&drv, &fb);
	zassert_ok(feed("UID: E0 07 01 08 49 D0 DC 81"));
	zassert_equal(slix_load_check(&fb, &drv.req), -EBADMSG);
	zassert_equal(slix_save(&fb, cap_sink, NULL), -EINVAL);
}

ZTEST(slix_file, test_keys_of_other_types_are_taken_and_dropped)
{
	/* a SLIX-L has no read password: the line is consumed, not stored */
	fdrv_begin_slix(&drv, &fb);
	zassert_ok(feed("UID: E0 04 03 00 49 D0 DC 81"));
	zassert_ok(feed("Password Read: 01 02 03 04"));
	zassert_equal(fb.password_set, 0U);
	zassert_ok(feed("Password Privacy: 01 02 03 04"));
	zassert_equal(fb.password_set, (uint8_t)(1U << SLIX_PWD_PRIVACY));
}

ZTEST(slix_file, test_copy_and_equal)
{
	load_fixture("slix_cap_default", &fa);
	slix_copy(&fb, &fa);
	zassert_true(slix_is_equal(&fa, &fb));
	fb.password[SLIX_PWD_READ][0] ^= 1U;
	zassert_false(slix_is_equal(&fa, &fb));
	slix_copy(&fb, &fa);
	fb.privacy = true;
	zassert_false(slix_is_equal(&fa, &fb));
	slix_copy(&fb, &fa);
	fb.signature[5] ^= 1U;
	zassert_false(slix_is_equal(&fa, &fb));
	slix_copy(&fb, &fa);
	fb.capabilities = SLIX_CAP_ACCEPT_ALL;
	zassert_false(slix_is_equal(&fa, &fb));
}

/* Union rule: at the defaults a SLIX model fits the Ultralight-sized union. */
ZTEST(slix_file, test_model_size_under_the_union_bound)
{
	TC_PRINT("sizeof slix_data %u, slix_listener %u, iso15693_3_data %u\n",
		 (unsigned int)sizeof(struct slix_data), (unsigned int)sizeof(struct slix_listener),
		 (unsigned int)sizeof(struct iso15693_3_data));
	zassert_true(sizeof(struct slix_data) <= 1104U);
}
