/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* Backend-agnostic storage suite "storage_api" (R2b §H.1), shared by every
 * storage backend's test app (mimc/tests/storage_ram, mimc/tests/storage_fs):
 * the private byte-stream API (nfc_storage_*) and the public file API on top
 * of it (mimc_card_save, load, list, remove, cat).
 *
 * PLAN audit retirement: #9 (concurrent save + load keep both files intact),
 * #10 (list/cat while another thread overwrites a file sees the old or the
 * new file, never a mix).
 *
 * Big buffers are static, not locals: keeps the ztest stack small (T9).
 */

#include <errno.h>
#include <string.h>

#include <zephyr/device.h>
#include <zephyr/kernel.h>
#include <zephyr/sys/crc.h>
#include <zephyr/sys/printk.h>
#include <zephyr/ztest.h>

#include <nfc_stack/test/card_model.h>

#include <mimc/mimc_detect.h>
#include <mimc/mimc_device.h>
#include <mimc/mimc_radio.h>
#include "device/mimc_device_test.h"

#include "storage/mimc_storage.h"
#include "fixtures.h"
#include "storage_api.h"

#define RADIO_A mimc_radio_get(0)

#define NAME_MAX CONFIG_MIMC_STORAGE_NAME_MAX
#define LINE_MAX CONFIG_MIMC_STORAGE_LINE_MAX

#define ITERATIONS  200U
#define THREAD_PRIO 5

/* ---- shared helpers (storage_api.h) ---- */

struct sa_text sa_txt;
char sa_raw[SA_TEXT_MAX + 64U];

struct mimc_card sa_dev_a;   /* usually Ultralight C */
struct mimc_card sa_dev_b;   /* usually NTAG216 */
struct mimc_card sa_dev_out;

int sa_text_sink(void *ctx, const char *line, size_t len, bool eol)
{
	struct sa_text *t = ctx;
	const size_t nl = eol ? 1U : 0U;

	zassert_true(len <= MIMC_DEVICE_LINE_MAX, "a part over MIMC_DEVICE_LINE_MAX");
	if ((t->len + len + nl) > sizeof(t->buf)) {
		return -ENOSPC;
	}
	(void)memcpy(&t->buf[t->len], line, len);
	t->len += len;
	if (eol) {
		t->buf[t->len] = '\n';
		t->len++;
	}
	return 0;
}

int sa_crc_sink(void *ctx, const char *line, size_t len, bool eol)
{
	uint32_t *crc = ctx;
	const uint8_t nl = (uint8_t)'\n';

	*crc = crc32_ieee_update(*crc, (const uint8_t *)line, len);
	if (eol) {
		*crc = crc32_ieee_update(*crc, &nl, 1U);
	}
	return 0;
}

int sa_count_sink(void *ctx, const char *line, size_t len, bool eol)
{
	uint32_t *n = ctx;

	ARG_UNUSED(line);
	ARG_UNUSED(len);
	if (eol) {
		(*n)++;
	}
	return 0;
}

uint32_t sa_device_crc(const struct mimc_card *dev, size_t *len)
{
	sa_txt.len = 0U;
	zassert_ok(mimc_card_serialize(dev, sa_text_sink, &sa_txt));
	*len = sa_txt.len;
	return crc32_ieee((const uint8_t *)sa_txt.buf, sa_txt.len);
}

size_t sa_device_size(const struct mimc_card *dev)
{
	size_t len = 0U;

	(void)sa_device_crc(dev, &len);
	return len;
}

/* Feed @p t line by line to the push parser (no storage involved). */
static int text_parse(struct mimc_card *dev, const char *t, size_t len)
{
	struct mimc_card_parser p;
	size_t pos = 0U;
	int ret = 0;

	mimc_card_parse_begin(&p, dev);
	while ((ret == 0) && (pos < len)) {
		const char *nl = memchr(&t[pos], '\n', len - pos);
		const ptrdiff_t d = (nl != NULL) ? (nl - &t[pos]) : 0;
		const size_t n = (nl != NULL) ? (size_t)d : (len - pos);

		ret = mimc_card_parse_line(&p, &t[pos], n);
		pos += n + 1U;
	}
	if (ret == 0) {
		ret = mimc_card_parse_end(&p);
	}
	return ret;
}

void sa_fixture_device(enum fixture_id id, struct mimc_card *dev)
{
	zassert_ok(text_parse(dev, fixtures[id].text, fixtures[id].len), "fixture %s",
		   fixtures[id].name);
}

void sa_put_raw(const char *name, const char *data, size_t len)
{
	struct mimc_storage_file f = {0};

	zassert_ok(mimc_storage_open(&f, MIMC_STORAGE_CARD, name, true));
	zassert_equal(mimc_storage_write(&f, (const uint8_t *)data, len), (ssize_t)len);
	zassert_ok(mimc_storage_close(&f, true));
}

int sa_list_cb(const char *name, size_t size, void *ctx)
{
	struct sa_listed *l = ctx;

	if (l->n < SA_MAX_LISTED) {
		(void)strncpy(l->name[l->n], name, NAME_MAX);
		l->name[l->n][NAME_MAX] = '\0';
		l->size[l->n] = size;
	}
	l->n++;
	return ((l->stop_after != 0U) && (l->n >= l->stop_after)) ? 42 : 0;
}

int sa_listed_find(const struct sa_listed *l, const char *name)
{
	for (uint32_t i = 0U; (i < l->n) && (i < SA_MAX_LISTED); i++) {
		if (strcmp(l->name[i], name) == 0) {
			return (int)i;
		}
	}
	return -1;
}

/* Empty the store before every test (copy the names out, then remove). */
void sa_clear_store(void *fixture)
{
	static struct sa_listed l;

	ARG_UNUSED(fixture);
	(void)memset(&l, 0, sizeof(l));
	(void)mimc_card_list(sa_list_cb, &l);
	for (uint32_t i = 0U; (i < l.n) && (i < SA_MAX_LISTED); i++) {
		(void)mimc_card_remove(l.name[i]);
	}
	mimc_card_reset(&sa_dev_out);
}

/* ---- names ---- */

/* Fails if a name outside [A-Za-z0-9_-]{1,NAME_MAX} or "keys" is accepted,
 * or a valid one refused. */
ZTEST(storage_api, test_name_valid)
{
	char longest[NAME_MAX + 2];

	zassert_true(mimc_storage_name_valid("a"));
	zassert_true(mimc_storage_name_valid("Card_01-x"));
	zassert_true(mimc_storage_name_valid("keys2"));
	(void)memset(longest, 'z', sizeof(longest));
	longest[NAME_MAX] = '\0';
	zassert_true(mimc_storage_name_valid(longest));
	longest[NAME_MAX] = 'z';
	longest[NAME_MAX + 1] = '\0';
	zassert_false(mimc_storage_name_valid(longest), "NAME_MAX + 1");

	zassert_false(mimc_storage_name_valid(NULL));
	zassert_false(mimc_storage_name_valid(""));
	zassert_false(mimc_storage_name_valid("keys"), "reserved");
	zassert_false(mimc_storage_name_valid("a.nfc"));
	zassert_false(mimc_storage_name_valid("a/b"));
	zassert_false(mimc_storage_name_valid("../a"));
	zassert_false(mimc_storage_name_valid("a b"));
	zassert_false(mimc_storage_name_valid("caf\xc3\xa9"));
}

/* Fails if the public name check (the app validates before radio work)
 * differs from the rule the file functions apply. */
ZTEST(storage_api, test_device_name_valid_public)
{
	static const char *const names[] = {"a",   "Card_01-x", "keys2", "",    "keys",
					     "a.nfc", "a/b",     "../a",  "a b", "caf\xc3\xa9"};
	char longest[NAME_MAX + 2];

	for (size_t i = 0U; i < ARRAY_SIZE(names); i++) {
		zassert_equal(mimc_card_name_valid(names[i]), mimc_storage_name_valid(names[i]),
			      "%s", names[i]);
	}
	zassert_true(mimc_card_name_valid("Card_01-x"));
	zassert_false(mimc_card_name_valid("keys"));
	zassert_false(mimc_card_name_valid(NULL));
	(void)memset(longest, 'z', sizeof(longest));
	longest[NAME_MAX] = '\0';
	zassert_true(mimc_card_name_valid(longest));
	longest[NAME_MAX] = 'z';
	longest[NAME_MAX + 1] = '\0';
	zassert_false(mimc_card_name_valid(longest), "NAME_MAX + 1");
}

/* Fails if mimc_card_list takes a NULL callback (it asserted before)
 * instead of returning -EINVAL, as mimc_keys_list does. */
ZTEST(storage_api, test_list_null_cb_einval)
{
	zassert_equal(mimc_card_list(NULL, NULL), -EINVAL);
}

/* Fails if a device file function accepts a bad name instead of -EINVAL. */
ZTEST(storage_api, test_bad_name_einval)
{
	uint32_t n = 0U;

	sa_fixture_device(FX_ULC, &sa_dev_a);
	zassert_equal(mimc_card_save(&sa_dev_a, "a.b"), -EINVAL);
	zassert_equal(mimc_card_save(&sa_dev_a, "keys"), -EINVAL);
	zassert_equal(mimc_card_save(&sa_dev_a, ""), -EINVAL);
	zassert_equal(mimc_card_load(&sa_dev_out, "a/b"), -EINVAL);
	zassert_equal(mimc_card_remove("x y"), -EINVAL);
	zassert_equal(mimc_card_cat("keys", sa_count_sink, &n), -EINVAL);
	zassert_equal(n, 0U);
}

/* ---- save / load / list / remove / cat ---- */

/* Fails if a saved fixture does not load back equal (all fixtures). */
ZTEST(storage_api, test_save_load_round_trip)
{
	for (int id = 0; id < (int)FX_COUNT; id++) {
		sa_fixture_device((enum fixture_id)id, &sa_dev_a);
		zassert_ok(mimc_card_save(&sa_dev_a, "rt"), "%s", fixtures[id].name);
		zassert_ok(mimc_card_load(&sa_dev_out, "rt"), "%s", fixtures[id].name);
		zassert_true(mimc_card_is_equal(&sa_dev_a, &sa_dev_out), "%s", fixtures[id].name);
	}
}

/* Fails if a missing card is not -ENOENT, or the device is not reset. */
ZTEST(storage_api, test_load_missing_enoent)
{
	sa_fixture_device(FX_ULC, &sa_dev_out);
	zassert_equal(mimc_card_load(&sa_dev_out, "nope"), -ENOENT);
	zassert_equal(mimc_card_protocol(&sa_dev_out), MIMC_PROTOCOL_INVALID, "reset on error");
	zassert_equal(mimc_card_remove("nope"), -ENOENT);
	zassert_equal(mimc_card_cat("nope", sa_count_sink, &(uint32_t){0U}), -ENOENT);
}

/* Fails if list misses a card, reports a wrong size, lists the keys file, or
 * a non-zero callback return does not stop the walk and come back. */
ZTEST(storage_api, test_list)
{
	static struct sa_listed l;
	size_t len_a = 0U;
	size_t len_b = 0U;
	struct mimc_storage_file f = {0};

	sa_fixture_device(FX_ULC, &sa_dev_a);
	sa_fixture_device(FX_UL11, &sa_dev_b);
	(void)sa_device_crc(&sa_dev_a, &len_a);
	(void)sa_device_crc(&sa_dev_b, &len_b);
	zassert_ok(mimc_card_save(&sa_dev_a, "first"));
	zassert_ok(mimc_card_save(&sa_dev_b, "second"));

	(void)memset(&l, 0, sizeof(l));
	zassert_ok(mimc_card_list(sa_list_cb, &l));
	zassert_equal(l.n, 2U);
	zassert_true(sa_listed_find(&l, "first") >= 0);
	zassert_true(sa_listed_find(&l, "second") >= 0);
	zassert_equal(l.size[sa_listed_find(&l, "first")], len_a);
	zassert_equal(l.size[sa_listed_find(&l, "second")], len_b);

	(void)memset(&l, 0, sizeof(l));
	l.stop_after = 1U;
	zassert_equal(mimc_card_list(sa_list_cb, &l), 42, "callback value comes back");
	zassert_equal(l.n, 1U, "walk stopped");

	/* the keys file is storage, but never listed as a card */
	zassert_ok(mimc_card_remove("second"));
	zassert_ok(mimc_storage_open(&f, MIMC_STORAGE_KEYS, NULL, true));
	zassert_equal(mimc_storage_write(&f, (const uint8_t *)"k\n", 2U), 2);
	zassert_ok(mimc_storage_close(&f, true));
	(void)memset(&l, 0, sizeof(l));
	zassert_ok(mimc_card_list(sa_list_cb, &l));
	zassert_equal(l.n, 1U);
	zassert_equal(strcmp(l.name[0], "first"), 0);

	/* the keys file is there; then empty it (= no keys file) */
	zassert_ok(mimc_storage_open(&f, MIMC_STORAGE_KEYS, NULL, false));
	zassert_ok(mimc_storage_close(&f, false));
	zassert_ok(mimc_storage_open(&f, MIMC_STORAGE_KEYS, NULL, true));
	zassert_ok(mimc_storage_close(&f, true));
}

/* Fails if remove leaves the card loadable or listed. */
ZTEST(storage_api, test_remove)
{
	static struct sa_listed l;

	sa_fixture_device(FX_ULC, &sa_dev_a);
	zassert_ok(mimc_card_save(&sa_dev_a, "gone"));
	zassert_ok(mimc_card_remove("gone"));
	zassert_equal(mimc_card_load(&sa_dev_out, "gone"), -ENOENT);
	(void)memset(&l, 0, sizeof(l));
	zassert_ok(mimc_card_list(sa_list_cb, &l));
	zassert_equal(l.n, 0U);
}

/* Fails if cat does not give the stored file line by line, comments
 * included, or drops a sink error. */
ZTEST(storage_api, test_cat)
{
	size_t expect_len = 0U;

	sa_fixture_device(FX_ULC, &sa_dev_a);
	sa_txt.len = 0U;
	zassert_ok(mimc_card_serialize(&sa_dev_a, sa_text_sink, &sa_txt));
	(void)memcpy(sa_raw, sa_txt.buf, sa_txt.len); /* sa_raw: the expected text */
	expect_len = sa_txt.len;
	zassert_ok(mimc_card_save(&sa_dev_a, "c"));
	sa_txt.len = 0U;
	zassert_ok(mimc_card_cat("c", sa_text_sink, &sa_txt));
	zassert_equal(sa_txt.len, expect_len);
	zassert_mem_equal(sa_txt.buf, sa_raw, expect_len);
	zassert_true(sa_txt.len < sizeof(sa_txt.buf));
	sa_txt.buf[sa_txt.len] = '\0';
	zassert_not_null(strstr(sa_txt.buf, "# Device type can be"), "comments too");

	/* raw text: CRLF endings stripped, a last line without '\n' kept */
	sa_put_raw("rawc", "# hi\r\nA: 1\r\nlast", 16U);
	sa_txt.len = 0U;
	zassert_ok(mimc_card_cat("rawc", sa_text_sink, &sa_txt));
	zassert_equal(sa_txt.len, 15U);
	zassert_mem_equal(sa_txt.buf, "# hi\nA: 1\nlast\n", 15U);
}

/* Fails if a sink error does not stop cat and come back unchanged. */
static int failing_sink(void *ctx, const char *line, size_t len, bool eol)
{
	uint32_t *n = ctx;

	ARG_UNUSED(line);
	ARG_UNUSED(len);
	ARG_UNUSED(eol);
	(*n)++;
	return (*n == 3U) ? -ECANCELED : 0;
}

ZTEST(storage_api, test_cat_sink_error)
{
	uint32_t n = 0U;

	sa_fixture_device(FX_ULC, &sa_dev_a);
	zassert_ok(mimc_card_save(&sa_dev_a, "c"));
	zassert_equal(mimc_card_cat("c", failing_sink, &n), -ECANCELED);
	zassert_equal(n, 3U);
}

/* ---- lines in parts ---- */

static size_t file_with_long_line(size_t content, const char *eol);

/* Records what cat gives: parts, eols, the largest part. */
struct eol_rec {
	uint32_t parts;
	uint32_t eols;
	size_t max_part;
};

static int eol_sink(void *ctx, const char *line, size_t len, bool eol)
{
	struct eol_rec *r = ctx;

	r->parts++;
	r->max_part = MAX(r->max_part, len);
	if (eol) {
		r->eols++;
	}
	return sa_text_sink(&sa_txt, line, len, eol);
}

static uint32_t count_nl(const char *t, size_t n)
{
	uint32_t c = 0U;

	for (size_t i = 0U; i < n; i++) {
		c += (t[i] == '\n') ? 1U : 0U;
	}
	return c;
}

/* Fails if cat gives eol other than exactly once per line (a saved card, and
 * a file with a line far longer than every buffer: 4000 bytes), a part over
 * MIMC_DEVICE_LINE_MAX, or text that differs from the file. */
ZTEST(storage_api, test_cat_emits_eol_once_per_line)
{
	struct eol_rec r = {0};
	size_t n;

	sa_fixture_device(FX_ULC, &sa_dev_a);
	zassert_ok(mimc_card_save(&sa_dev_a, "e1"));
	sa_txt.len = 0U;
	zassert_ok(mimc_card_cat("e1", eol_sink, &r));
	zassert_equal(r.eols, count_nl(sa_txt.buf, sa_txt.len));
	zassert_equal(r.eols, r.parts, "short lines come whole");

	n = file_with_long_line(4000U, "\n");
	BUILD_ASSERT((4000U + 2048U) <= SA_TEXT_MAX, "UL11 text + the long line fit");
	sa_put_raw("e2", sa_raw, n);
	(void)memset(&r, 0, sizeof(r));
	sa_txt.len = 0U;
	zassert_ok(mimc_card_cat("e2", eol_sink, &r));
	zassert_equal(r.eols, count_nl(sa_raw, n));
	zassert_true(r.parts > r.eols, "the long line came in parts");
	zassert_true(r.max_part <= MIMC_DEVICE_LINE_MAX);
	zassert_equal(sa_txt.len, n);
	zassert_mem_equal(sa_txt.buf, sa_raw, n);
}

static void fill_pattern(uint8_t *b, size_t n)
{
	for (size_t i = 0U; i < n; i++) {
		b[i] = (uint8_t)((i * 13U) + 1U);
	}
}

static bool is_pattern(const uint8_t *b, size_t n)
{
	bool ok = true;

	for (size_t i = 0U; ok && (i < n); i++) {
		ok = (b[i] == (uint8_t)((i * 13U) + 1U));
	}
	return ok;
}

/* Fails if a long hex value (1330 bytes: a 3990-byte line, "Test
 * stream") does not go save -> cat -> load: save writes it in parts (the
 * long-part branch of the save sink), cat gives the exact text back with one
 * eol per line and no part over MIMC_DEVICE_LINE_MAX, and load streams it into
 * the test buffer (for_each_part, a part cut inside a hex pair). Also with
 * CRLF endings written raw (a '\r' held back between parts). */
ZTEST(storage_api, test_long_line_round_trip)
{
	static uint8_t value[1330]; /* saved from, then loaded into (RAM) */
	static const uint8_t uid[4] = {0x01, 0x02, 0x03, 0x04};
	struct eol_rec r = {0};
	size_t expect_len;
	size_t n = 0U;

	fill_pattern(value, sizeof(value));
	mimc_card_reset(&sa_dev_a);
	sa_dev_a.protocol = MIMC_PROTOCOL_ISO14443_3A;
	(void)memcpy(sa_dev_a.data.iso14443_3a.uid, uid, sizeof(uid));
	sa_dev_a.data.iso14443_3a.uid_len = (uint8_t)sizeof(uid);
	sa_dev_a.data.iso14443_3a.sak = 0x08U;

	mimc_device_test_stream(NULL, 0U, value, sizeof(value));
	sa_txt.len = 0U;
	zassert_ok(mimc_card_serialize(&sa_dev_a, sa_text_sink, &sa_txt));
	(void)memcpy(sa_raw, sa_txt.buf, sa_txt.len);
	expect_len = sa_txt.len;
	zassert_true(expect_len > 4000U, "%zu B", expect_len);
	zassert_ok(mimc_card_save(&sa_dev_a, "lr"));
	mimc_device_test_stream(NULL, 0U, NULL, 0U);

	sa_txt.len = 0U;
	zassert_ok(mimc_card_cat("lr", eol_sink, &r));
	zassert_equal(sa_txt.len, expect_len);
	zassert_mem_equal(sa_txt.buf, sa_raw, expect_len);
	zassert_equal(r.eols, count_nl(sa_raw, expect_len));
	zassert_true(r.parts > r.eols);
	zassert_true(r.max_part <= MIMC_DEVICE_LINE_MAX);

	(void)memset(value, 0, sizeof(value));
	mimc_device_test_stream(value, sizeof(value), NULL, 0U);
	zassert_ok(mimc_card_load(&sa_dev_out, "lr"));
	zassert_equal(mimc_device_test_stream_loaded(), sizeof(value));
	zassert_true(is_pattern(value, sizeof(value)));
	zassert_true(mimc_card_is_equal(&sa_dev_a, &sa_dev_out));

	/* the same text with CRLF endings */
	for (size_t i = 0U; i < expect_len; i++) {
		if (sa_raw[i] == '\n') {
			sa_txt.buf[n] = '\r';
			n++;
		}
		sa_txt.buf[n] = sa_raw[i];
		n++;
	}
	zassert_true(n <= sizeof(sa_txt.buf));
	sa_put_raw("lr", sa_txt.buf, n);
	(void)memset(value, 0, sizeof(value));
	zassert_ok(mimc_card_load(&sa_dev_out, "lr"));
	zassert_true(is_pattern(value, sizeof(value)));
	mimc_device_test_stream(NULL, 0U, NULL, 0U);
}

/* ---- re-entry from a callback (the lock is held) ---- */

static struct {
	uint32_t calls;
	uint32_t not_edeadlk; /* inner calls that did not return -EDEADLK */
	int last;
} re;

static void re_record(int inner)
{
	re.calls++;
	re.last = inner;
	if (inner != -EDEADLK) {
		re.not_edeadlk++;
	}
}

static int list_cb_loads(const char *name, size_t size, void *ctx)
{
	re_record(mimc_card_load(&sa_dev_out, name));
	return sa_list_cb(name, size, ctx);
}

/* Fails if mimc_card_load from inside a list callback (this thread holds
 * the lock, and k_mutex is recursive) is not refused with -EDEADLK, or the
 * outer list does not complete with every card. */
ZTEST(storage_api, test_list_callback_reentry_edeadlk)
{
	static struct sa_listed l;

	sa_fixture_device(FX_ULC, &sa_dev_a);
	sa_fixture_device(FX_UL11, &sa_dev_b);
	zassert_ok(mimc_card_save(&sa_dev_a, "r1"));
	zassert_ok(mimc_card_save(&sa_dev_b, "r2"));
	(void)memset(&l, 0, sizeof(l));
	(void)memset(&re, 0, sizeof(re));
	zassert_ok(mimc_card_list(list_cb_loads, &l));
	zassert_equal(re.calls, 2U);
	zassert_equal(re.not_edeadlk, 0U, "inner load returned %d", re.last);
	zassert_equal(l.n, 2U);
	zassert_true(sa_listed_find(&l, "r1") >= 0);
	zassert_true(sa_listed_find(&l, "r2") >= 0);
	zassert_equal(l.size[sa_listed_find(&l, "r2")], sa_device_size(&sa_dev_b));
	/* the store and the lock are fine afterwards */
	zassert_ok(mimc_card_load(&sa_dev_out, "r2"));
	zassert_true(mimc_card_is_equal(&sa_dev_b, &sa_dev_out));
}

static int sink_saves(void *ctx, const char *line, size_t len, bool eol)
{
	re_record(mimc_card_save(&sa_dev_b, "victim"));
	return sa_text_sink(ctx, line, len, eol);
}

/* Fails if mimc_card_save from inside a cat sink is not refused with
 * -EDEADLK, or the outer cat does not give the exact file. */
ZTEST(storage_api, test_cat_sink_reentry_edeadlk)
{
	size_t expect_len = 0U;

	sa_fixture_device(FX_ULC, &sa_dev_a);
	sa_fixture_device(FX_UL11, &sa_dev_b);
	sa_txt.len = 0U;
	zassert_ok(mimc_card_serialize(&sa_dev_a, sa_text_sink, &sa_txt));
	(void)memcpy(sa_raw, sa_txt.buf, sa_txt.len); /* sa_raw: the expected text */
	expect_len = sa_txt.len;
	zassert_ok(mimc_card_save(&sa_dev_a, "c"));
	(void)memset(&re, 0, sizeof(re));
	sa_txt.len = 0U;
	zassert_ok(mimc_card_cat("c", sink_saves, &sa_txt));
	zassert_true(re.calls > 0U);
	zassert_equal(re.not_edeadlk, 0U, "inner save returned %d", re.last);
	zassert_equal(sa_txt.len, expect_len);
	zassert_mem_equal(sa_txt.buf, sa_raw, expect_len);
	zassert_equal(mimc_card_load(&sa_dev_out, "victim"), -ENOENT,
		      "the inner save wrote nothing");
	zassert_ok(mimc_card_load(&sa_dev_out, "c"));
	zassert_true(mimc_card_is_equal(&sa_dev_a, &sa_dev_out));
}

/* ---- storage handle state ---- */

/* Fails if a zero-initialised (never opened) handle reads, writes or closes
 * and so acts on a stored file, instead of -EINVAL; or a closed handle does. */
ZTEST(storage_api, test_handle_zero_init_is_closed)
{
	struct mimc_storage_file f = {0};
	uint8_t buf[8];

	sa_put_raw("z", "keep\n", 5U); /* RAM: after before(), the first free slot, slot 0 */
	zassert_equal(mimc_storage_read(&f, buf, sizeof(buf)), -EINVAL);
	zassert_equal(mimc_storage_write(&f, buf, 1U), -EINVAL);
	zassert_equal(mimc_storage_close(&f, true), -EINVAL);
	zassert_equal(mimc_storage_close(&f, false), -EINVAL);
	zassert_ok(mimc_storage_open(&f, MIMC_STORAGE_CARD, "z", false));
	zassert_equal(mimc_storage_read(&f, buf, sizeof(buf)), 5);
	zassert_mem_equal(buf, "keep\n", 5U);
	zassert_ok(mimc_storage_close(&f, false));
	/* closed again: nothing acts on a file */
	zassert_equal(mimc_storage_close(&f, false), -EINVAL);
	zassert_equal(mimc_storage_read(&f, buf, sizeof(buf)), -EINVAL);
	zassert_ok(mimc_storage_open(&f, MIMC_STORAGE_CARD, "z", false), "z intact");
	zassert_ok(mimc_storage_close(&f, false));
}

/* Fails if open on an already-open handle does not return -EBUSY, or
 * disturbs the file it has open. */
ZTEST(storage_api, test_handle_open_twice_ebusy)
{
	struct mimc_storage_file f = {0};
	uint8_t buf[8];

	sa_put_raw("o", "one\n", 4U);
	zassert_ok(mimc_storage_open(&f, MIMC_STORAGE_CARD, "o", true));
	zassert_equal(mimc_storage_write(&f, (const uint8_t *)"two\n", 4U), 4);
	zassert_equal(mimc_storage_open(&f, MIMC_STORAGE_CARD, "o", false), -EBUSY);
	zassert_equal(mimc_storage_open(&f, MIMC_STORAGE_CARD, "p", true), -EBUSY);
	zassert_ok(mimc_storage_close(&f, true), "the first open is intact");
	zassert_ok(mimc_storage_open(&f, MIMC_STORAGE_CARD, "o", false));
	zassert_equal(mimc_storage_read(&f, buf, sizeof(buf)), 4);
	zassert_mem_equal(buf, "two\n", 4U);
	zassert_ok(mimc_storage_close(&f, false));
	zassert_equal(mimc_storage_open(&f, MIMC_STORAGE_CARD, "p", false), -ENOENT);
}

/* ---- full, errors, atomicity ---- */

/* Copy @p k / @p name into a staging write of the same file while it is open
 * for reading, append @p tail, commit. */
static void copy_append(enum mimc_storage_kind k, const char *name, const char *tail)
{
	struct mimc_storage_file r = {0};
	struct mimc_storage_file w = {0};
	uint8_t buf[3]; /* small: several reads and writes */
	ssize_t n = 0;

	zassert_ok(mimc_storage_open(&r, k, name, false));
	zassert_ok(mimc_storage_open(&w, k, name, true), "write while a read is open");
	do {
		n = mimc_storage_read(&r, buf, sizeof(buf));
		zassert_true(n >= 0, "read %d", (int)n);
		if (n > 0) {
			zassert_equal(mimc_storage_write(&w, buf, (size_t)n), n);
		}
	} while (n > 0);
	zassert_equal(mimc_storage_write(&w, (const uint8_t *)tail, strlen(tail)),
		      (ssize_t)strlen(tail));
	zassert_ok(mimc_storage_close(&r, false));
	zassert_ok(mimc_storage_close(&w, true));
}

static void expect_file(enum mimc_storage_kind k, const char *name, const char *want)
{
	struct mimc_storage_file f = {0};
	char buf[32];
	size_t len = 0U;
	ssize_t n = 0;

	zassert_ok(mimc_storage_open(&f, k, name, false));
	do {
		n = mimc_storage_read(&f, (uint8_t *)&buf[len], sizeof(buf) - len);
		zassert_true(n >= 0);
		len += (size_t)n;
	} while ((n > 0) && (len < sizeof(buf)));
	zassert_ok(mimc_storage_close(&f, false));
	zassert_equal(len, strlen(want), "length %u", (unsigned int)len);
	zassert_mem_equal(buf, want, len);
}

/* The keys module's rewrite: fails if a file cannot be open for
 * reading and for a staging write of the same name at once, or the commit
 * is not the old content plus what was appended (card and keys file). */
ZTEST(storage_api, test_read_and_staging_write_same_file)
{
	struct mimc_storage_file f = {0};

	sa_put_raw("cp", "old line\n", 9U);
	copy_append(MIMC_STORAGE_CARD, "cp", "new\n");
	expect_file(MIMC_STORAGE_CARD, "cp", "old line\nnew\n");

	zassert_ok(mimc_storage_open(&f, MIMC_STORAGE_KEYS, NULL, true));
	zassert_equal(mimc_storage_write(&f, (const uint8_t *)"ulc 01\n", 7U), 7);
	zassert_ok(mimc_storage_close(&f, true));
	copy_append(MIMC_STORAGE_KEYS, NULL, "ulc 02\n");
	expect_file(MIMC_STORAGE_KEYS, NULL, "ulc 01\nulc 02\n");

	/* no keys file left for the next test */
	zassert_ok(mimc_storage_open(&f, MIMC_STORAGE_KEYS, NULL, true));
	zassert_ok(mimc_storage_close(&f, true));
}

/* M1: fails if a second write open on a file that already has an open writer
 * is not -EBUSY (card and keys file), or the refusal disturbs the first
 * writer; a writer of another name is not blocked. */
ZTEST(storage_api, test_second_writer_same_name_ebusy)
{
	struct mimc_storage_file w1 = {0};
	struct mimc_storage_file w2 = {0};

	sa_put_raw("w", "old\n", 4U);
	zassert_ok(mimc_storage_open(&w1, MIMC_STORAGE_CARD, "w", true));
	zassert_equal(mimc_storage_write(&w1, (const uint8_t *)"one\n", 4U), 4);
	zassert_equal(mimc_storage_open(&w2, MIMC_STORAGE_CARD, "w", true), -EBUSY);
	zassert_equal(mimc_storage_close(&w2, false), -EINVAL, "the refused handle is closed");
	zassert_ok(mimc_storage_open(&w2, MIMC_STORAGE_CARD, "v", true), "another name");
	zassert_ok(mimc_storage_close(&w2, false));
	zassert_ok(mimc_storage_close(&w1, true));
	expect_file(MIMC_STORAGE_CARD, "w", "one\n");

	zassert_ok(mimc_storage_open(&w1, MIMC_STORAGE_KEYS, NULL, true));
	zassert_equal(mimc_storage_open(&w2, MIMC_STORAGE_KEYS, NULL, true), -EBUSY);
	zassert_ok(mimc_storage_close(&w1, true)); /* empty: no keys file */

	/* the writer is gone: a new one may open */
	zassert_ok(mimc_storage_open(&w2, MIMC_STORAGE_CARD, "w", true));
	zassert_ok(mimc_storage_close(&w2, false));
}

/* M3: fails if close(commit) while a read handle is open on the same file is
 * not -EBUSY, or the refusal closes or commits the writer; the reader still
 * sees the old file. Then the legal order (close the reader, commit) and a
 * discard with the reader open must work. */
ZTEST(storage_api, test_commit_with_reader_open_ebusy)
{
	struct mimc_storage_file r = {0};
	struct mimc_storage_file o = {0};
	struct mimc_storage_file w = {0};
	uint8_t buf[8];

	sa_put_raw("c", "old\n", 4U);
	sa_put_raw("other", "x\n", 2U);
	zassert_ok(mimc_storage_open(&r, MIMC_STORAGE_CARD, "c", false));
	zassert_ok(mimc_storage_open(&w, MIMC_STORAGE_CARD, "c", true));
	zassert_equal(mimc_storage_write(&w, (const uint8_t *)"new\n", 4U), 4);
	zassert_equal(mimc_storage_close(&w, true), -EBUSY, "a reader of c is open");
	zassert_equal(mimc_storage_write(&w, (const uint8_t *)"2\n", 2U), 2, "writer still open");
	zassert_equal(mimc_storage_read(&r, buf, sizeof(buf)), 4);
	zassert_mem_equal(buf, "old\n", 4U);
	/* legal order: close the reader, then commit */
	zassert_ok(mimc_storage_close(&r, false));
	zassert_ok(mimc_storage_close(&w, true));
	expect_file(MIMC_STORAGE_CARD, "c", "new\n2\n");

	/* a reader of another name does not block a commit (two files open:
	 * the fs suite's FS_LITTLEFS_NUM_FILES is 2) */
	zassert_ok(mimc_storage_open(&o, MIMC_STORAGE_CARD, "other", false));
	zassert_ok(mimc_storage_open(&w, MIMC_STORAGE_CARD, "c", true));
	zassert_equal(mimc_storage_write(&w, (const uint8_t *)"new\n2\n", 6U), 6);
	zassert_ok(mimc_storage_close(&w, true));
	zassert_ok(mimc_storage_close(&o, false));
	expect_file(MIMC_STORAGE_CARD, "c", "new\n2\n");

	/* a discard with the reader open is fine and keeps the file */
	zassert_ok(mimc_storage_open(&r, MIMC_STORAGE_CARD, "c", false));
	zassert_ok(mimc_storage_open(&w, MIMC_STORAGE_CARD, "c", true));
	zassert_ok(mimc_storage_close(&w, false));
	zassert_ok(mimc_storage_close(&r, false));
	expect_file(MIMC_STORAGE_CARD, "c", "new\n2\n");
}

/* Fails if close(commit=false) publishes the data, or a reader sees it. */
ZTEST(storage_api, test_discard_keeps_old)
{
	struct mimc_storage_file f = {0};
	uint8_t buf[8];

	sa_put_raw("d", "old\n", 4U);
	zassert_ok(mimc_storage_open(&f, MIMC_STORAGE_CARD, "d", true));
	zassert_equal(mimc_storage_write(&f, (const uint8_t *)"NEW!NEW\n", 8U), 8);
	zassert_ok(mimc_storage_close(&f, false));
	zassert_ok(mimc_storage_open(&f, MIMC_STORAGE_CARD, "d", false));
	zassert_equal(mimc_storage_read(&f, buf, sizeof(buf)), 4);
	zassert_mem_equal(buf, "old\n", 4U);
	zassert_ok(mimc_storage_close(&f, false));

	/* a discarded new name never appears */
	zassert_ok(mimc_storage_open(&f, MIMC_STORAGE_CARD, "never", true));
	zassert_equal(mimc_storage_write(&f, (const uint8_t *)"x\n", 2U), 2);
	zassert_ok(mimc_storage_close(&f, false));
	zassert_equal(mimc_storage_open(&f, MIMC_STORAGE_CARD, "never", false), -ENOENT);
}

/* Fails if a failed save (empty device; a card the serializer
 * refuses after it already emitted lines) leaves anything but the old file. */
ZTEST(storage_api, test_failed_save_keeps_old)
{
	uint32_t lines = 0U;

	sa_fixture_device(FX_ULC, &sa_dev_a);
	zassert_ok(mimc_card_save(&sa_dev_a, "a"));

	mimc_card_reset(&sa_dev_b);
	zassert_equal(mimc_card_save(&sa_dev_b, "a"), -EINVAL, "empty device");
	zassert_ok(mimc_card_load(&sa_dev_out, "a"));
	zassert_true(mimc_card_is_equal(&sa_dev_a, &sa_dev_out));

	/* pages_total above MAX_PAGES -> -EFBIG after the header lines */
	sa_dev_b = sa_dev_a;
	sa_dev_b.data.mf_ultralight.pages_total = (uint16_t)(CONFIG_MIMC_MF_ULTRALIGHT_MAX_PAGES + 1);
	zassert_equal(mimc_card_serialize(&sa_dev_b, sa_count_sink, &lines), -EFBIG);
	zassert_true(lines > 0U, "the serializer emits lines before it fails");
	zassert_equal(mimc_card_save(&sa_dev_b, "a"), -EFBIG);
	zassert_ok(mimc_card_load(&sa_dev_out, "a"));
	zassert_true(mimc_card_is_equal(&sa_dev_a, &sa_dev_out));

	/* and a failed save of a new name leaves no file */
	zassert_equal(mimc_card_save(&sa_dev_b, "b"), -EFBIG);
	zassert_equal(mimc_card_load(&sa_dev_out, "b"), -ENOENT);
}

/* ---- streaming load ---- */

/* Fails if CRLF line endings are not accepted. */
ZTEST(storage_api, test_load_crlf)
{
	const struct fixture *fx = &fixtures[FX_ULC];
	size_t n = 0U;

	for (size_t i = 0U; i < fx->len; i++) {
		if (fx->text[i] == '\n') {
			sa_raw[n] = '\r';
			n++;
		}
		sa_raw[n] = fx->text[i];
		n++;
	}
	zassert_true(n <= (size_t)SA_TEXT_MAX);
	sa_put_raw("crlf", sa_raw, n);
	sa_fixture_device(FX_ULC, &sa_dev_a);
	zassert_ok(mimc_card_load(&sa_dev_out, "crlf"));
	zassert_true(mimc_card_is_equal(&sa_dev_a, &sa_dev_out));
}

/* Fails if a last line without '\n' is dropped (Ultralight_C ends with a
 * required key line). */
ZTEST(storage_api, test_load_no_final_newline)
{
	const struct fixture *fx = &fixtures[FX_ULC];

	zassert_equal(fx->text[fx->len - 1U], '\n');
	sa_put_raw("nofinal", fx->text, fx->len - 1U);
	sa_fixture_device(FX_ULC, &sa_dev_a);
	zassert_ok(mimc_card_load(&sa_dev_out, "nofinal"));
	zassert_true(mimc_card_is_equal(&sa_dev_a, &sa_dev_out));
}

/* Build a valid file + one extra unknown-key line of @p content bytes ending
 * in @p eol. */
static size_t file_with_long_line(size_t content, const char *eol)
{
	size_t n = 0U;

	sa_fixture_device(FX_UL11, &sa_dev_a);
	sa_txt.len = 0U;
	zassert_ok(mimc_card_serialize(&sa_dev_a, sa_text_sink, &sa_txt));
	(void)memcpy(sa_raw, sa_txt.buf, sa_txt.len);
	n = sa_txt.len;
	(void)memcpy(&sa_raw[n], "Xx: ", 4U);
	(void)memset(&sa_raw[n + 4U], 'A', content - 4U);
	n += content;
	(void)memcpy(&sa_raw[n], eol, strlen(eol));
	n += strlen(eol);
	zassert_true(n <= (size_t)SA_TEXT_MAX);
	return n;
}

/* Fails if the longest line (MIMC_DEVICE_LINE_MAX content bytes) is refused
 * with LF, CRLF or no line ending at all. */
ZTEST(storage_api, test_load_longest_line)
{
	static const char *const eols[] = {"\n", "\r\n", ""};

	for (size_t i = 0U; i < ARRAY_SIZE(eols); i++) {
		size_t n = file_with_long_line(MIMC_DEVICE_LINE_MAX, eols[i]);

		sa_put_raw("long", sa_raw, n);
		zassert_ok(mimc_card_load(&sa_dev_out, "long"), "eol %u", i);
		zassert_true(mimc_card_is_equal(&sa_dev_a, &sa_dev_out));
	}
}

/* Fails if a line longer than the chunk buffer with a key Ultralight does
 * not know is not skipped on load (as a short unknown key), with LF,
 * CRLF or no line ending; or if cat does not give that line back whole, in
 * parts.
 */
ZTEST(storage_api, test_load_long_unknown_key_skipped)
{
	static const char *const eols[] = {"\n", "\r\n", ""};

	BUILD_ASSERT(LINE_MAX >= (MIMC_DEVICE_LINE_MAX + 2U));
	for (size_t i = 0U; i < ARRAY_SIZE(eols); i++) {
		size_t n = file_with_long_line(LINE_MAX + 40U, eols[i]);

		sa_put_raw("toolong", sa_raw, n);
		zassert_ok(mimc_card_load(&sa_dev_out, "toolong"), "eol %u", i);
		zassert_true(mimc_card_is_equal(&sa_dev_a, &sa_dev_out));
	}
	/* cat streams it: the last file ("" eol) comes back with a final '\n' */
	sa_txt.len = 0U;
	zassert_ok(mimc_card_cat("toolong", sa_text_sink, &sa_txt));
	zassert_equal(sa_txt.len, file_with_long_line(LINE_MAX + 40U, "\n"));
	zassert_mem_equal(sa_txt.buf, sa_raw, sa_txt.len);
}

/* Fails if a '\r' that is not followed by '\n' is taken as a line ending: a
 * 255-byte line, '\r', then "Z" is one long line (cat gives it back as is;
 * its unknown key is skipped on load). */
ZTEST(storage_api, test_load_cr_then_more_is_content)
{
	const size_t n = file_with_long_line(MIMC_DEVICE_LINE_MAX, "\rZ\n");

	sa_put_raw("crmore", sa_raw, n);
	zassert_ok(mimc_card_load(&sa_dev_out, "crmore"));
	zassert_true(mimc_card_is_equal(&sa_dev_a, &sa_dev_out));
	sa_txt.len = 0U;
	zassert_ok(mimc_card_cat("crmore", sa_text_sink, &sa_txt));
	zassert_equal(sa_txt.len, n);
	zassert_mem_equal(sa_txt.buf, sa_raw, n);
}

/* Fails if a malformed or empty file loads, or leaves the device filled. */
ZTEST(storage_api, test_load_bad_file)
{
	sa_put_raw("bad", "Filetype: Nope\nVersion: 4\n", 26U);
	sa_fixture_device(FX_ULC, &sa_dev_out);
	zassert_equal(mimc_card_load(&sa_dev_out, "bad"), -EBADMSG);
	zassert_equal(mimc_card_protocol(&sa_dev_out), MIMC_PROTOCOL_INVALID);

	sa_put_raw("empty", "", 0U);
	sa_fixture_device(FX_ULC, &sa_dev_out);
	zassert_equal(mimc_card_load(&sa_dev_out, "empty"), -EBADMSG);
	zassert_equal(mimc_card_protocol(&sa_dev_out), MIMC_PROTOCOL_INVALID);

	zassert_ok(mimc_card_remove("bad")); /* RAM: two card slots */
	sa_put_raw("v9", "Filetype: Flipper NFC device\nVersion: 9\n", 40U);
	zassert_equal(mimc_card_load(&sa_dev_out, "v9"), -ENOTSUP);
}

/* ---- concurrency (audit #9, #10) ---- */

static K_THREAD_STACK_DEFINE(stack_1, STORAGE_API_THREAD_STACK);
static K_THREAD_STACK_DEFINE(stack_2, STORAGE_API_THREAD_STACK);
static struct k_thread thread_1;
static struct k_thread thread_2;

static struct {
	uint32_t crc_a;
	uint32_t crc_b;
	size_t len_a;
	size_t len_b;
	atomic_t writer_done;
	uint32_t errors;
	uint32_t bad;
	uint32_t reads;
	int first_err;
} cc;

static void cc_error(int err)
{
	if (cc.first_err == 0) {
		cc.first_err = err;
	}
	cc.errors++;
}

/* thread_1: save sa_dev_a as "A", ITERATIONS times. */
static void saver_a(void *p1, void *p2, void *p3)
{
	ARG_UNUSED(p1);
	ARG_UNUSED(p2);
	ARG_UNUSED(p3);
	for (uint32_t i = 0U; i < ITERATIONS; i++) {
		int ret = mimc_card_save(&sa_dev_a, "A");

		if (ret != 0) {
			cc_error(ret);
		}
		k_yield();
	}
}

/* thread_2: load "B" and "A" in turn into its own device and check each by
 * CRC, ITERATIONS times: B is never written during the run, A is rewritten
 * (with the same card) by thread_1 all along. */
static void loader_ab(void *p1, void *p2, void *p3)
{
	static struct mimc_card mine;

	ARG_UNUSED(p1);
	ARG_UNUSED(p2);
	ARG_UNUSED(p3);
	for (uint32_t i = 0U; i < ITERATIONS; i++) {
		const bool a = ((i & 1U) != 0U);
		int ret = mimc_card_load(&mine, a ? "A" : "B");
		uint32_t crc = 0U;

		if (ret != 0) {
			cc_error(ret);
		} else {
			(void)mimc_card_serialize(&mine, sa_crc_sink, &crc);
			if (crc != (a ? cc.crc_a : cc.crc_b)) {
				cc.bad++;
			} else {
				cc.reads++;
			}
		}
		k_yield();
	}
}

static void run_two(k_thread_entry_t t1, k_thread_entry_t t2)
{
	(void)k_thread_create(&thread_1, stack_1, K_THREAD_STACK_SIZEOF(stack_1), t1, NULL, NULL,
			      NULL, THREAD_PRIO, 0, K_NO_WAIT);
	(void)k_thread_create(&thread_2, stack_2, K_THREAD_STACK_SIZEOF(stack_2), t2, NULL, NULL,
			      NULL, THREAD_PRIO, 0, K_NO_WAIT);
	zassert_ok(k_thread_join(&thread_1, K_SECONDS(120)));
	zassert_ok(k_thread_join(&thread_2, K_SECONDS(120)));
}

/* Audit #9: fails if a save on one thread and a load on another (the static
 * line buffer and file handle are shared) corrupt either file: every load of
 * A (while it is being rewritten) and of B is checked by CRC during the run. */
ZTEST(storage_api, test_concurrent_save_load_intact)
{
	uint32_t crc = 0U;

	(void)memset(&cc, 0, sizeof(cc));
	sa_fixture_device(FX_NTAG216, &sa_dev_a);
	sa_fixture_device(FX_ULC, &sa_dev_b);
	cc.crc_a = sa_device_crc(&sa_dev_a, &cc.len_a);
	cc.crc_b = sa_device_crc(&sa_dev_b, &cc.len_b);
	zassert_ok(mimc_card_save(&sa_dev_b, "B"));
	zassert_ok(mimc_card_save(&sa_dev_a, "A"));

	run_two(saver_a, loader_ab);
	zassert_equal(cc.errors, 0U, "first error %d", cc.first_err);
	zassert_equal(cc.bad, 0U, "%u loads of A or B differ", cc.bad);
	zassert_equal(cc.reads, ITERATIONS, "every load checked");

	zassert_ok(mimc_card_load(&sa_dev_out, "A"));
	(void)mimc_card_serialize(&sa_dev_out, sa_crc_sink, &crc);
	zassert_equal(crc, cc.crc_a, "A intact");
}

/* thread_1: overwrite "x" with A, B, A, ... ITERATIONS times. */
static void overwriter(void *p1, void *p2, void *p3)
{
	ARG_UNUSED(p1);
	ARG_UNUSED(p2);
	ARG_UNUSED(p3);
	for (uint32_t i = 0U; i < ITERATIONS; i++) {
		const struct mimc_card *d = ((i & 1U) == 0U) ? &sa_dev_a : &sa_dev_b;
		int ret = mimc_card_save(d, "x");

		if (ret != 0) {
			cc_error(ret);
		}
		k_yield();
	}
	(void)atomic_set(&cc.writer_done, 1);
}

static int size_of_x(const char *name, size_t size, void *ctx)
{
	if (strcmp(name, "x") == 0) {
		*(size_t *)ctx = size;
	}
	return 0;
}

/* thread_2: list + cat "x" until the writer is done. */
static void reader_x(void *p1, void *p2, void *p3)
{
	ARG_UNUSED(p1);
	ARG_UNUSED(p2);
	ARG_UNUSED(p3);
	while (atomic_get(&cc.writer_done) == 0) {
		size_t size = 0U;
		uint32_t crc = 0U;
		int ret = mimc_card_list(size_of_x, &size);

		if (ret != 0) {
			cc_error(ret);
		} else if ((size != cc.len_a) && (size != cc.len_b)) {
			cc.bad++;
		} else {
			/* the size is one of the two files */
		}
		ret = mimc_card_cat("x", sa_crc_sink, &crc);
		if (ret != 0) {
			cc_error(ret);
		} else if ((crc != cc.crc_a) && (crc != cc.crc_b)) {
			cc.bad++;
		} else {
			cc.reads++;
		}
		k_yield();
	}
}

/* Audit #10: fails if list or cat, while another thread overwrites the file,
 * ever sees something that is neither the old nor the new file. */
ZTEST(storage_api, test_read_while_overwrite)
{
	(void)memset(&cc, 0, sizeof(cc));
	sa_fixture_device(FX_ULC, &sa_dev_a);
	sa_fixture_device(FX_NTAG215, &sa_dev_b);
	cc.crc_a = sa_device_crc(&sa_dev_a, &cc.len_a);
	cc.crc_b = sa_device_crc(&sa_dev_b, &cc.len_b);
	zassert_ok(mimc_card_save(&sa_dev_a, "x"));

	run_two(overwriter, reader_x);
	zassert_equal(cc.errors, 0U, "first error %d", cc.first_err);
	zassert_equal(cc.bad, 0U, "%u mixed reads", cc.bad);
	zassert_true(cc.reads > 0U, "the reader ran");
	TC_PRINT("%u clean reads during %u overwrites\n", cc.reads, ITERATIONS);
}

/* ---- core and workers ---- */

static K_SEM_DEFINE(cb_sem, 0, 1);
static struct {
	int save;
	int load;
	int remove;
	int list;
	int cat;
} wk;

static int noop_list(const char *name, size_t size, void *ctx)
{
	ARG_UNUSED(name);
	ARG_UNUSED(size);
	ARG_UNUSED(ctx);
	return 0;
}

/* The session callback runs on the runner of the stack's emulated radio, where a card model of
 * its test support is on the antenna: a Type 2 tag with an empty NDEF message (capability
 * container E1 10 06 00, then the TLV 03 00 FE).
 */
static const struct device *const antenna = DEVICE_DT_GET(DT_ALIAS(nfc_radio0));
static const struct nfcs_card_model_a wk_id = {
	.sens_res = {0x44, 0x00},
	.sel_res = 0x00,
	.nfcid1 = {[0] = 0x04, [1] = 0x51, [2] = 0x5C, [3] = 0xFA, [4] = 0x6F, [5] = 0x73,
		   [6] = 0x81},
	.nfcid1_len = 7U,
};
static uint8_t wk_mem[64] = {[12] = 0xE1, [13] = 0x10, [14] = 0x06, [15] = 0x00,
			     [16] = 0x03, [17] = 0x00, [18] = 0xFE};
static struct nfcs_card_model wk_card;

static enum mimc_step worker_cb(const struct mimc_detect_event *ev, void *ctx)
{
	ARG_UNUSED(ev);
	ARG_UNUSED(ctx);
	wk.save = mimc_card_save(&sa_dev_a, "w");
	wk.load = mimc_card_load(&sa_dev_b, "w");
	wk.remove = mimc_card_remove("w");
	wk.list = mimc_card_list(noop_list, NULL);
	wk.cat = mimc_card_cat("w", sa_count_sink, &(uint32_t){0U});
	k_sem_give(&cb_sem);
	return MIMC_STEP_STOP;
}

/* Fails if a file function called from a session callback of the stack's runner
 * blocks on the storage lock instead of returning -EDEADLK, or touches the
 * store. */
ZTEST(storage_api, test_worker_edeadlk)
{
	sa_fixture_device(FX_ULC, &sa_dev_a);
	sa_fixture_device(FX_ULC, &sa_dev_b);
	zassert_ok(mimc_card_save(&sa_dev_a, "w"));
	(void)memset(&wk, 0, sizeof(wk));
	k_sem_reset(&cb_sem);
	zassert_ok(nfcs_card_model_init_t2t(&wk_card, &wk_id, wk_mem, sizeof(wk_mem), false));
	zassert_ok(nfcs_card_model_place(antenna, &wk_card));
	zassert_ok(mimc_detect_start(RADIO_A, worker_cb, NULL));
	zassert_ok(k_sem_take(&cb_sem, K_SECONDS(10)), "callback ran");
	zassert_ok(mimc_detect_stop(RADIO_A));
	(void)nfcs_card_model_remove(antenna);
	zassert_equal(wk.save, -EDEADLK);
	zassert_equal(wk.load, -EDEADLK);
	zassert_equal(wk.remove, -EDEADLK);
	zassert_equal(wk.list, -EDEADLK);
	zassert_equal(wk.cat, -EDEADLK);
	/* -EDEADLK does nothing: the worker's load did not reset its device
	 * (it may be the card a listener is emulating). */
	zassert_true(mimc_card_is_equal(&sa_dev_b, &sa_dev_a), "load reset the device");
	zassert_ok(mimc_card_load(&sa_dev_out, "w"), "the store was not touched");
}

/* ---- stack ---- */

static void save_load_ntag216(void *p1, void *p2, void *p3)
{
	ARG_UNUSED(p1);
	ARG_UNUSED(p2);
	ARG_UNUSED(p3);
	cc.first_err = mimc_card_save(&sa_dev_a, "stk");
	if (cc.first_err == 0) {
		cc.first_err = mimc_card_load(&sa_dev_out, "stk");
	}
	if (cc.first_err == 0) {
		uint32_t n = 0U;

		cc.first_err = mimc_card_cat("stk", sa_count_sink, &n);
	}
}

/* Fails if a save + load + cat of the largest fixture (NTAG216) needs more
 * than half of a STORAGE_API_THREAD_STACK thread stack (RAM: 2 KB). Prints
 * the measured worst case. */
ZTEST(storage_api, test_stack_save_load)
{
	size_t unused = 0U;

	(void)memset(&cc, 0, sizeof(cc));
	sa_fixture_device(FX_NTAG216, &sa_dev_a);
	(void)k_thread_create(&thread_1, stack_1, K_THREAD_STACK_SIZEOF(stack_1),
			      save_load_ntag216, NULL, NULL, NULL, THREAD_PRIO, 0, K_NO_WAIT);
	zassert_ok(k_thread_join(&thread_1, K_SECONDS(10)));
	zassert_ok(cc.first_err);
	zassert_true(mimc_card_is_equal(&sa_dev_a, &sa_dev_out));
	zassert_ok(k_thread_stack_space_get(&thread_1, &unused));
	{
		/* Locals, not the macro inside the print arguments: cppcheck cannot
		 * expand K_THREAD_STACK_SIZEOF (an alias of a function-like macro)
		 * there and reports a Mandatory 17.3. */
		const size_t used = K_THREAD_STACK_SIZEOF(stack_1) - unused;
		const size_t total = used + unused;

		TC_PRINT("save+load+cat NTAG216: %u of %u B stack used\n", (unsigned int)used,
			 (unsigned int)total);
		zassert_true(used < (STORAGE_API_THREAD_STACK / 2U));
	}
}

ZTEST_SUITE(storage_api, NULL, NULL, sa_clear_store, NULL, NULL);
