/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* 4A ".nfc" keys (P4-9): the Flipper Zero firmware's T0/TA(1)/TB(1)/TC(1)/T1...Tk and the legacy
 * one-line ATS load equal; save writes the Flipper keys; a TL 1 card writes
 * none. The text is fed line by line through util/mimc_kv, as the device
 * parser does. */

#include <errno.h>
#include <stdio.h>
#include <string.h>

#include <zephyr/ztest.h>

#include "isodep_fixtures.h"
#include "util/mimc_kv.h"
#include "protocols/iso14443_4a/iso14443_4a_file.h"

#define TEXT_MAX 512U

static const uint8_t ats_sample[] = {0x06, 0x75, 0x77, 0x81, 0x02, 0x80};

/* Load @p text; device-level keys (Filetype, Version, Device type) skipped. */
static int load_text(const char *text, size_t len, struct iso14443_4a_data *d)
{
	struct mimc_kv_reader r;
	struct mimc_kv_line l;
	struct mimc_file_req req = {0};
	uint32_t version = 0U;
	int ret;

	iso14443_4a_reset(d);
	mimc_kv_reader_init(&r, text, len);
	while ((ret = mimc_kv_next(&r, &l)) == 0) {
		if (mimc_kv_key_is(&l, "Version")) {
			ret = mimc_kv_u32(&l, &version);
		} else {
			ret = iso14443_4a_load_line_req(d, &l, version, &req);
			if (ret == -ENOENT) {
				ret = 0; /* "Filetype", "Device type": device-level keys */
			}
		}
		if (ret != 0) {
			TC_PRINT("key '%.*s' gave %d\n", (int)l.key_len, l.key, ret);
			return ret;
		}
	}
	if (ret != -ENOENT) {
		return ret;
	}
	return iso14443_4a_load_check(&req);
}

static int load_fixture(const char *name, struct iso14443_4a_data *d)
{
	const struct isodep_fixture *fx = isodep_fixture_get(name);

	zassert_not_null(fx, "%s", name);
	return load_text(fx->text, fx->len, d);
}

/* Save sink: lines joined with '\n'. */
static struct {
	char text[TEXT_MAX];
	size_t len;
} out;

static int sink(void *ctx, const char *part, size_t len, bool eol)
{
	ARG_UNUSED(ctx);
	if ((out.len + len + 1U) > sizeof(out.text)) {
		return -ENOSPC;
	}
	(void)memcpy(&out.text[out.len], part, len);
	out.len += len;
	if (eol) {
		out.text[out.len] = '\n';
		out.len++;
	}
	return 0;
}

static void save(const struct iso14443_4a_data *d)
{
	(void)memset(&out, 0, sizeof(out));
	zassert_ok(iso14443_4a_save(d, sink, NULL));
	out.text[out.len] = '\0';
}

static bool has_line(const char *line)
{
	return strstr(out.text, line) != NULL;
}

/* Fails if the Flipper keys and the legacy ATS line do not load the same
 * 06 75 77 81 02 80, if save does not write the Flipper keys (and not the
 * legacy key), or if save → load does not give an equal model. */
ZTEST(nfcs_isodep_file, test_load_flipper_keys_and_legacy_ats_equal)
{
	static struct iso14443_4a_data a;
	static struct iso14443_4a_data b;
	static struct iso14443_4a_data c;
	static char text[2U * TEXT_MAX];

	zassert_ok(load_fixture("iso14443_4a_sample", &a));
	zassert_ok(load_fixture("iso14443_4a_legacy_ats", &b));
	zassert_equal(a.ats_len, sizeof(ats_sample));
	zassert_mem_equal(a.ats, ats_sample, sizeof(ats_sample));
	zassert_equal(a.iso14443_3a.sak, 0x20U);
	zassert_true(iso14443_4a_is_equal(&a, &b));

	save(&b);
	zassert_true(has_line("# ISO14443-4A specific data\n"), "%s", out.text);
	zassert_true(has_line("\nT0: 75\n"), "%s", out.text);
	zassert_true(has_line("\nTA(1): 77\n"));
	zassert_true(has_line("\nTB(1): 81\n"));
	zassert_true(has_line("\nTC(1): 02\n"));
	zassert_true(has_line("\nT1...Tk: 80\n"));
	zassert_false(has_line("ATS:"));
	/* the UID lives in the device header: add it back for the reload */
	(void)snprintf(text, sizeof(text), "Version: 4\nUID: 04 48 6A 32 33 58 80\n%s", out.text);
	zassert_ok(load_text(text, strlen(text), &c));
	zassert_true(iso14443_4a_is_equal(&a, &c));
}

/* Fails if a TL 1 card (no T0) writes any 4A key, or does not reload as
 * the TL 1 ATS {01}. */
ZTEST(nfcs_isodep_file, test_tl1_card_saves_no_4a_keys)
{
	static struct iso14443_4a_data a;
	static struct iso14443_4a_data b;
	static const char head[] = "Version: 4\nUID: 04 11 22 33\n";
	static char text[2U * TEXT_MAX];

	iso14443_4a_reset(&a);
	a.iso14443_3a = (struct iso14443_3a_data){
		.uid = {0x04, 0x11, 0x22, 0x33}, .uid_len = 4U, .atqa = {0x04, 0x00}, .sak = 0x20U};
	a.ats[0] = 0x01U;
	a.ats_len = 1U;
	save(&a);
	zassert_true(has_line("# ISO14443-4A specific data\n"), "%s", out.text);
	zassert_false(has_line("T0"), "%s", out.text);
	zassert_false(has_line("T1...Tk"));
	zassert_false(has_line("TA(1)"));

	(void)snprintf(text, sizeof(text), "%s%s", head, out.text);
	zassert_ok(load_text(text, strlen(text), &b));
	zassert_equal(b.ats_len, 1U);
	zassert_equal(b.ats[0], 1U);
	zassert_true(iso14443_4a_is_equal(&a, &b));
}

/* Fails if a T0 that announces TB(1) loads without it, if keys come out of
 * order or twice, if Flipper keys and ATS mix, or if a bad legacy ATS
 * (TL != length) loads. */
ZTEST(nfcs_isodep_file, test_load_rejects_inconsistent_keys)
{
	static struct iso14443_4a_data d;
	static const char base[] = "UID: 04 11 22 33\nATQA: 00 04\nSAK: 20\n";
	static char text[2U * TEXT_MAX];
	static const char *const bad[] = {
		"T0: 75\nTA(1): 77\nTC(1): 02\n",            /* TB(1) announced, missing */
		"T0: 75\nTB(1): 81\nTA(1): 77\nTC(1): 02\n", /* out of order */
		"T0: 08\nT0: 08\n",                         /* repeated */
		"T0: 20\nTA(1): 77\n",                      /* TA(1) not announced */
		"ATS: 06 75 77 81 02\n",                    /* TL != length */
		"ATS: 02 08\nT0: 08\n",                     /* mixed forms */
		"T0: 08\nATS: 02 08\n",                     /* mixed forms */
		"T0: 75 76\n",                              /* two bytes */
	};

	for (size_t i = 0U; i < ARRAY_SIZE(bad); i++) {
		(void)snprintf(text, sizeof(text), "%s%s", base, bad[i]);
		zassert_equal(load_text(text, strlen(text), &d), -EBADMSG, "case %u", (unsigned int)i);
	}
	(void)snprintf(text, sizeof(text), "%s%s", base, "T0: 08\nT1...Tk: 01 02 03\n");
	zassert_ok(load_text(text, strlen(text), &d));
	zassert_equal(d.ats_len, 5U);
	zassert_mem_equal(d.ats, ((const uint8_t[]){0x05, 0x08, 0x01, 0x02, 0x03}), 5U);
}

/* Fails if a 4A key (never long) is not -EMSGSIZE, a 3A key is not
 * delegated to the parent (-EMSGSIZE), a foreign key is not -ENOENT, or end
 * is not -EBADMSG (begin never accepts a key). */
ZTEST(nfcs_isodep_file, test_no_streamed_keys)
{
	static struct iso14443_4a_data d;
	struct mimc_kv_line l;
	struct mimc_file_req req = {0};
	uint8_t *dst = NULL;
	size_t cap = 0U;

	static const char *const own[] = {"T0: 75", "TA(1): 77", "TB(1): 81", "TC(1): 02",
					  "T1...Tk: 80", "ATS: 02 08"};

	for (size_t i = 0U; i < ARRAY_SIZE(own); i++) {
		zassert_ok(mimc_kv_parse_line(own[i], strlen(own[i]), &l));
		zassert_equal(iso14443_4a_load_hex_begin(&d, &l, &dst, &cap, &req), -EMSGSIZE,
			      "%s", own[i]);
	}
	zassert_ok(mimc_kv_parse_line("UID: 04 11 22 33", 16U, &l));
	zassert_equal(iso14443_4a_load_hex_begin(&d, &l, &dst, &cap, &req), -EMSGSIZE);
	zassert_ok(mimc_kv_parse_line("Foo: 00", 7U, &l));
	zassert_equal(iso14443_4a_load_hex_begin(&d, &l, &dst, &cap, &req), -ENOENT);
	zassert_equal(iso14443_4a_load_hex_end(&d, &l, 0U, &req), -EBADMSG);
}

ZTEST_SUITE(nfcs_isodep_file, NULL, NULL, NULL, NULL, NULL);
