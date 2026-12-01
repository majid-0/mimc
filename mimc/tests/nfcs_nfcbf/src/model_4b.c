/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* Tier 1: the 4B model and its ".nfc" file (the 3B keys, "Device type:
 * ISO14443-4B" is the device layer's). */

#include <errno.h>
#include <string.h>

#include <zephyr/ztest.h>

#include "proto_fixtures.h"
#include "protocols/iso14443_4b/iso14443_4b_file.h"
#include "util/mimc_kv.h"
#include "protocols/mimc_protocols_test_support.h"

static const struct iso14443_4b_data sample = {
	.iso14443_3b = {
		.pupi = {0x3A, 0x41, 0x27, 0x10},
		.app_data = {0, 0, 0, 0},
		.proto_info = {0x80, 0x71, 0x85},
	},
};

/* Fails if reset leaves a byte or copy/is_equal misses a field. */
ZTEST(iso14443_4b_model, test_reset_copy_equal)
{
	struct iso14443_4b_data a;
	struct iso14443_4b_data b;
	const struct iso14443_4b_data zero = {0};

	(void)memset(&a, 0xAA, sizeof(a));
	iso14443_4b_reset(&a);
	zassert_true(iso14443_4b_is_equal(&a, &zero));
	iso14443_4b_copy(&b, &sample);
	zassert_true(iso14443_4b_is_equal(&b, &sample));
	for (size_t i = 0U; i < sizeof(b); i++) {
		struct iso14443_4b_data c = b;

		((uint8_t *)&c)[i] ^= 0x01U;
		zassert_false(iso14443_4b_is_equal(&c, &b), "byte %u", (unsigned int)i);
	}
}

/* Fails if FSC is not the ATQB code's frame size (codes above 8 read as 256, not
 * the type A 4096), or FWT not 4096 * 2^FWI / fc capped at the WTX budget. */
ZTEST(iso14443_4b_model, test_fsc_fwt_from_atqb)
{
	static const struct {
		uint8_t fsci_proto;
		uint8_t fwi;
		uint16_t fsc;
		uint32_t fwt_us;
	} cases[] = {
		{0x21, 0x40, 32U, 4834U},      /* FSCI 2, FWI 4 */
		{0x71, 0x80, 128U, 77329U},    /* FSCI 7, FWI 8 */
		{0x81, 0x00, 256U, 303U},      /* FSCI 8, FWI 0 */
		{0xC1, 0xE0, 256U, 4949032U}, /* FSCI 12 is RFU: 256; FWI 14 */
		{0xF1, 0xF0, 256U, 4834U},     /* FWI 15 is RFU: reads as 4 */
	};

	for (size_t i = 0U; i < ARRAY_SIZE(cases); i++) {
		struct iso14443_4b_data d = sample;

		d.iso14443_3b.proto_info[1] = cases[i].fsci_proto;
		d.iso14443_3b.proto_info[2] = cases[i].fwi;
		zassert_equal(iso14443_4b_fsc(&d), cases[i].fsc, "case %u", (unsigned int)i);
		zassert_equal(iso14443_4b_fwt_us(&d), MIN(cases[i].fwt_us,
				(uint32_t)CONFIG_MIMC_ISO14443_4B_WTX_MAX_MS * 1000U),
			      "case %u: %u", (unsigned int)i, iso14443_4b_fwt_us(&d));
	}
}

static char out[512];
static size_t out_len;

static int sink(void *ctx, const char *part, size_t len, bool eol)
{
	ARG_UNUSED(ctx);
	zassert_true((out_len + len + 1U) < sizeof(out));
	(void)memcpy(&out[out_len], part, len);
	out_len += len;
	if (eol) {
		out[out_len++] = '\n';
	}
	return 0;
}

static int load(const char *text, size_t len, struct iso14443_4b_data *d, struct mimc_file_req *req)
{
	struct mimc_kv_reader r;
	struct mimc_kv_line l;

	mimc_kv_reader_init(&r, text, len);
	while (mimc_kv_next(&r, &l) == 0) {
		const int lr = iso14443_4b_load_line_req(d, &l, req);

		zassert_true((lr == 0) || (lr == -ENOENT), "line: %d", lr);
	}
	return iso14443_4b_load_check(req);
}

/* Fails if the 4B fixture does not load to the documented card, or the card
 * written back (device header + the 4B section) does not load equal. */
ZTEST(iso14443_4b_model, test_file_roundtrip)
{
	const struct proto_fixture *fx = proto_fixture_get("sample4b");
	struct iso14443_4b_data d = {0};
	struct iso14443_4b_data d2 = {0};
	struct mimc_file_req req = {0};
	struct mimc_file_req req2 = {0};

	zassert_not_null(fx);
	zassert_ok(load(fx->text, fx->len, &d, &req));
	zassert_true(iso14443_4b_is_equal(&d, &sample));

	out_len = 0U;
	zassert_ok(mimc_kv_write_str(sink, NULL, "Device type", "ISO14443-4B"));
	zassert_ok(mimc_kv_write_hex(sink, NULL, "UID", MIMC_KV_NO_INDEX, d.iso14443_3b.pupi,
				    sizeof(d.iso14443_3b.pupi)));
	zassert_ok(iso14443_4b_save(&d, sink, NULL));
	out[out_len] = '\0';
	zassert_ok(load(out, out_len, &d2, &req2));
	zassert_true(iso14443_4b_is_equal(&d, &d2));
}

/* Fails if a missing key is accepted or the long-line hook takes a key. */
ZTEST(iso14443_4b_model, test_strict_load)
{
	struct iso14443_4b_data d = {0};
	struct mimc_file_req req = {0};
	struct mimc_kv_line l;
	static const char uid[] = "UID: 3A 41 27 10";

	zassert_ok(mimc_kv_parse_line(uid, strlen(uid), &l));
	zassert_ok(iso14443_4b_load_line_req(&d, &l, &req));
	zassert_equal(iso14443_4b_load_check(&req), -EBADMSG);
	zassert_equal(iso14443_4b_load_hex_begin(&d, &l, NULL, NULL, &req), -ENOENT);
}

ZTEST_SUITE(iso14443_4b_model, NULL, NULL, NULL, NULL, NULL);
