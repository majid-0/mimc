/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* Tier 1: both fixtures through mimc_kv + the 3B line loader and writer; the
 * rewritten text equals the file modulo comments and "Version". */

#include <errno.h>
#include <string.h>

#include <zephyr/ztest.h>

#include "proto_fixtures.h"
#include "protocols/iso14443_3b/iso14443_3b_file.h"
#include "util/mimc_kv.h"

static char out[512];
static size_t out_len;

static int sink(void *ctx, const char *part, size_t len, bool eol)
{
	ARG_UNUSED(ctx);
	zassert_true((out_len + len + 1U) < sizeof(out));
	memcpy(&out[out_len], part, len);
	out_len += len;
	if (eol) {
		out[out_len++] = '\n';
	}
	return 0;
}

/* Parse @p text; the file's own lines go to d (device header lines ignored). */
static int load(const char *text, size_t len, struct iso14443_3b_data *d, struct mimc_file_req *req)
{
	struct mimc_kv_reader r;
	struct mimc_kv_line l;
	int ret;

	mimc_kv_reader_init(&r, text, len);
	while ((ret = mimc_kv_next(&r, &l)) == 0) {
		const int lr = iso14443_3b_load_line_req(d, &l, req);

		zassert_true((lr == 0) || (lr == -ENOENT), "line: %d", lr);
	}
	return iso14443_3b_load_check(req);
}

/* Header lines the device writes, then the UID, then the 3B section. */
static void rewrite(const struct iso14443_3b_data *d)
{
	out_len = 0U;
	zassert_ok(mimc_kv_write_str(sink, NULL, "Filetype", "Flipper NFC device"));
	zassert_ok(mimc_kv_write_str(sink, NULL, "Version", "4"));
	zassert_ok(mimc_kv_write_str(sink, NULL, "Device type", "ISO14443-3B"));
	zassert_ok(
		mimc_kv_write_hex(sink, NULL, "UID", MIMC_KV_NO_INDEX, d->pupi, sizeof(d->pupi)));
	zassert_ok(iso14443_3b_save(d, sink, NULL));
	out[out_len] = '\0';
}

/* The lines of @p t that are neither comments nor "Version". */
static void significant(const char *t, size_t n, char *dst, size_t cap)
{
	size_t o = 0U;
	size_t i = 0U;

	while (i < n) {
		size_t e = i;

		while ((e < n) && (t[e] != '\n')) {
			e++;
		}
		if ((t[i] != '#') && (strncmp(&t[i], "Version", 7) != 0)) {
			zassert_true((o + (e - i) + 2U) < cap);
			memcpy(&dst[o], &t[i], e - i);
			o += e - i;
			dst[o++] = '\n';
		}
		i = e + 1U;
	}
	dst[o] = '\0';
}

static void roundtrip(const char *name, uint8_t t1, uint8_t t2)
{
	const struct proto_fixture *fx = proto_fixture_get(name);
	struct iso14443_3b_data d = {0};
	struct iso14443_3b_data d2 = {0};
	struct mimc_file_req req = {0};
	struct mimc_file_req req2 = {0};
	static char a[512];
	static char b[512];

	zassert_not_null(fx, "%s", name);
	zassert_ok(load(fx->text, fx->len, &d, &req));
	zassert_equal(d.proto_info[1], t1);
	zassert_equal(d.proto_info[2], t2);
	rewrite(&d);
	significant(fx->text, fx->len, a, sizeof(a));
	significant(out, out_len, b, sizeof(b));
	zassert_str_equal(a, b);
	zassert_ok(load(out, out_len, &d2, &req2));
	zassert_true(iso14443_3b_is_equal(&d, &d2));
}

/* Fails if the sample does not load to its documented fields or rewrite equal. */
ZTEST(iso14443_3b_file, test_roundtrip_sample)
{
	roundtrip("sample3b", 0x71U, 0x85U);
}

/* Fails if the no-ISO-DEP card changes on the way. */
ZTEST(iso14443_3b_file, test_roundtrip_nodep)
{
	roundtrip("nodep", 0x70U, 0x00U);
}

/* Fails if a wrong length, a repeated key or a missing key is accepted. */
ZTEST(iso14443_3b_file, test_strict_rules)
{
	struct iso14443_3b_data d = {0};
	struct mimc_file_req req = {0};
	struct mimc_kv_line l;
	static const char bad[] = "Protocol info: 80 71";
	static const char ok[] = "UID: 3A 41 27 10";

	zassert_ok(mimc_kv_parse_line(bad, strlen(bad), &l));
	zassert_equal(iso14443_3b_load_line(&d, &l), -EBADMSG);
	zassert_ok(mimc_kv_parse_line(ok, strlen(ok), &l));
	zassert_ok(iso14443_3b_load_line_req(&d, &l, &req));
	zassert_equal(iso14443_3b_load_line_req(&d, &l, &req), -EBADMSG);
	zassert_equal(iso14443_3b_load_check(&req), -EBADMSG);
}

/* Fails if the long-line hooks accept a key (3B streams nothing). */
ZTEST(iso14443_3b_file, test_load_hex_begin_enoent)
{
	struct iso14443_3b_data d = {0};
	struct mimc_file_req req = {0};
	struct mimc_kv_line l;
	static const char s[] = "UID: 3A 41 27 10";

	zassert_ok(mimc_kv_parse_line(s, strlen(s), &l));
	zassert_equal(iso14443_3b_load_hex_begin(&d, &l, NULL, NULL, &req), -ENOENT);
}

ZTEST_SUITE(iso14443_3b_file, NULL, NULL, NULL, NULL, NULL);
