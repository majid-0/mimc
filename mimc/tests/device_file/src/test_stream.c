/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* The hex streaming path of mimc_card_parse_part, through the
 * test-only "Test stream" key (CONFIG_MIMC_DEVICE_TEST_STREAM): no
 * protocol in this build has a streamable key yet. On a 3A card, so it runs
 * in both configurations. */

#include <errno.h>
#include <stdio.h>
#include <string.h>

#include <zephyr/sys/util.h>
#include <zephyr/ztest.h>

#include <mimc/mimc_device.h>
#include <mimc/mimc_protocol.h>

#include "device/mimc_device_test.h"
#include "text.h"

#define VALUE_LEN 300U /* "Test stream: " + 300 * 3 - 1 = 912 B: 4 parts */

static struct mimc_card dev;
static struct mimc_card out_dev;
static struct mimc_card empty;
/* Small text buffers (the suite shares qemu's 64 KB with test_ultralight). */
#define STREAM_TEXT_MAX 1536U
static struct {
	char buf[STREAM_TEXT_MAX];
	size_t len;
} txt;
static char edit[STREAM_TEXT_MAX];

static int small_sink(void *ctx, const char *part, size_t len, bool eol)
{
	ARG_UNUSED(ctx);
	zassert_true(len <= MIMC_DEVICE_LINE_MAX);
	zassert_true((txt.len + len + 1U) <= sizeof(txt.buf));
	(void)memcpy(&txt.buf[txt.len], part, len);
	txt.len += len;
	if (eol) {
		txt.buf[txt.len] = '\n';
		txt.len++;
	}
	return 0;
}

static const char *txt_cstr(void)
{
	zassert_true(txt.len < sizeof(txt.buf));
	txt.buf[txt.len] = '\0';
	return txt.buf;
}
static uint8_t value[VALUE_LEN];
static uint8_t in[VALUE_LEN + 8U];

static void before(void *fixture)
{
	static const uint8_t uid[7] = {0x04, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66};

	ARG_UNUSED(fixture);
	mimc_card_reset(&empty);
	mimc_card_reset(&dev);
	dev.protocol = MIMC_PROTOCOL_ISO14443_3A;
	(void)memcpy(dev.data.iso14443_3a.uid, uid, sizeof(uid));
	dev.data.iso14443_3a.uid_len = (uint8_t)sizeof(uid);
	dev.data.iso14443_3a.atqa[0] = 0x44U;
	dev.data.iso14443_3a.sak = 0x08U;
	for (size_t i = 0U; i < sizeof(value); i++) {
		value[i] = (uint8_t)((i * 7U) + 0xA5U);
	}
	mimc_device_test_stream(NULL, 0U, NULL, 0U);
}

static void after(void *fixture)
{
	ARG_UNUSED(fixture);
	mimc_device_test_stream(NULL, 0U, NULL, 0U);
}

/* Serialize dev with a VALUE_LEN "Test stream" line into txt. */
static void save_with_stream(void)
{
	mimc_device_test_stream(NULL, 0U, value, sizeof(value));
	txt.len = 0U;
	zassert_ok(mimc_card_serialize(&dev, small_sink, NULL));
	mimc_device_test_stream(NULL, 0U, NULL, 0U);
}

/* Load @p t (in parts of @p chunk) with an "in" buffer of @p cap bytes. */
static int load_parts(const char *t, size_t n, size_t chunk, size_t cap, uint32_t *at)
{
	(void)memset(in, 0, sizeof(in));
	mimc_device_test_stream(in, cap, NULL, 0U);
	return text_parse_parts(&out_dev, t, n, chunk, at);
}

/* Fails if the serializer does not write the value as one long line, or if
 * that line, fed as its first 255 bytes and then 1-, 2-, 7- or 255-byte parts
 * (a byte's two digits cut by a part), does not decode the exact bytes. */
ZTEST(device_file_stream, test_stream_round_trip_in_parts)
{
	static const size_t chunks[] = {1U, 2U, 7U, 255U};
	const char *line;
	uint32_t at = 0U;

	save_with_stream();
	line = strstr(txt_cstr(), "Test stream: A5 AC");
	zassert_not_null(line);
	zassert_true(strlen(line) > (MIMC_DEVICE_LINE_MAX + 1U), "a long line");
	for (size_t c = 0U; c < ARRAY_SIZE(chunks); c++) {
		zassert_ok(load_parts(txt.buf, txt.len, chunks[c], sizeof(value), &at),
			   "%zu-byte parts: line %u", chunks[c], at);
		zassert_equal(mimc_device_test_stream_loaded(), sizeof(value));
		zassert_mem_equal(in, value, sizeof(value), "%zu-byte parts", chunks[c]);
		zassert_true(mimc_card_is_equal(&dev, &out_dev));
	}
}

/* Fails if CRLF line endings break the streamed value (the '\r' ends the last
 * part of the line). */
ZTEST(device_file_stream, test_stream_crlf)
{
	size_t n = 0U;
	uint32_t at = 0U;

	save_with_stream();
	for (size_t i = 0U; i < txt.len; i++) {
		if (txt.buf[i] == '\n') {
			edit[n] = '\r';
			n++;
		}
		edit[n] = txt.buf[i];
		n++;
	}
	zassert_ok(load_parts(edit, n, 7U, sizeof(value), &at), "line %u", at);
	zassert_mem_equal(in, value, sizeof(value));
}

/* Replace the last byte's two digits of the stream line (txt) by @p tail and
 * load it in 7-byte parts. */
static int load_with_tail(const char *tail, uint32_t *line, uint32_t *at)
{
	const char *t = txt_cstr();
	const char *l = strstr(t, "Test stream: ");
	const char *nl = strchr(l, '\n');
	const size_t head = (size_t)(nl - t) - 2U;
	const size_t nt = strlen(tail);

	*line = 1U;
	for (const char *c = t; c < l; c++) {
		*line += (*c == '\n') ? 1U : 0U;
	}
	(void)memcpy(edit, t, head);
	(void)memcpy(&edit[head], tail, nt);
	(void)memcpy(&edit[head + nt], nl, txt.len - (size_t)(nl - t));
	return load_parts(edit, head + nt + (txt.len - (size_t)(nl - t)), 7U, sizeof(value),
			  at);
}

/* Fails if a lone last digit, three digits in a row or a non-hex character in
 * a streamed value is not -EBADMSG at its line with the device reset. */
ZTEST(device_file_stream, test_stream_bad_digits_ebadmsg)
{
	static const char *const tails[] = {"7", "7A7", "Zz", "7\tA"};
	uint32_t line = 0U;
	uint32_t at = 0U;

	save_with_stream();
	for (size_t i = 0U; i < ARRAY_SIZE(tails); i++) {
		zassert_equal(load_with_tail(tails[i], &line, &at), -EBADMSG, "'%s'", tails[i]);
		zassert_equal(at, line, "'%s': line %u, want %u", tails[i], at, line);
		zassert_mem_equal(&out_dev, &empty, sizeof(out_dev));
	}
}

/* Fails if a value of exactly cap bytes is refused, or one byte more than cap
 * is not -ENOTSUP (the seam's overflow answer) with the device reset and
 * the first cap bytes in place. */
ZTEST(device_file_stream, test_stream_cap_and_cap_plus_one)
{
	uint32_t at = 0U;

	save_with_stream();
	zassert_ok(load_parts(txt.buf, txt.len, 7U, sizeof(value), &at));
	zassert_equal(mimc_device_test_stream_loaded(), sizeof(value));

	zassert_equal(load_parts(txt.buf, txt.len, 7U, sizeof(value) - 1U, &at), -ENOTSUP);
	zassert_equal(mimc_device_test_stream_loaded(), sizeof(value), "n stops at cap + 1");
	zassert_mem_equal(in, value, sizeof(value) - 1U, "the first cap bytes");
	zassert_equal(in[sizeof(value) - 1U], 0U, "nothing past cap");
	zassert_mem_equal(&out_dev, &empty, sizeof(out_dev));
}

/* Fails if a short "Test stream" line (one whole part) does not load the same
 * way, or parse_end does not finish a long value whose last part had no eol. */
ZTEST(device_file_stream, test_stream_short_line_and_pending_end)
{
	struct mimc_card_parser p;
	uint32_t at = 0U;
	const char *t;
	const char *l;

	mimc_device_test_stream(NULL, 0U, value, 4U);
	txt.len = 0U;
	zassert_ok(mimc_card_serialize(&dev, small_sink, NULL));
	zassert_not_null(strstr(txt_cstr(), "Test stream: A5 AC B3 BA\n"));
	zassert_ok(load_parts(txt.buf, txt.len, 7U, sizeof(value), &at));
	zassert_equal(mimc_device_test_stream_loaded(), 4U);
	zassert_mem_equal(in, value, 4U);

	/* the long line last, its final part without eol, then parse_end */
	save_with_stream();
	t = txt_cstr();
	l = strstr(t, "Test stream: ");
	zassert_equal(t[txt.len - 1U], '\n');
	zassert_equal(strchr(l, '\n'), &t[txt.len - 1U], "the stream line is last");
	(void)memset(in, 0, sizeof(in));
	mimc_device_test_stream(in, sizeof(value), NULL, 0U);
	mimc_card_parse_begin(&p, &out_dev);
	for (const char *c = t; c < l;) {
		const char *nl = strchr(c, '\n');

		zassert_ok(mimc_card_parse_part(&p, c, (size_t)(nl - c), true));
		c = nl + 1;
	}
	for (const char *c = l; c < &t[txt.len - 1U];) {
		const size_t k = MIN((size_t)MIMC_DEVICE_LINE_MAX, (size_t)(&t[txt.len - 1U] - c));

		zassert_ok(mimc_card_parse_part(&p, c, k, false)); /* never eol */
		c += k;
	}
	zassert_ok(mimc_card_parse_end(&p));
	zassert_mem_equal(in, value, sizeof(value));
	zassert_true(mimc_card_is_equal(&dev, &out_dev));
}

/* Fails if a streamed value under a 32-byte key (MIMC_DEVICE_KEY_MAX, the
 * seam takes every "Test stream..." key) does not load, or one under a 33-byte
 * key the protocol would stream is not -EMSGSIZE (its key cannot be kept). */
ZTEST(device_file_stream, test_stream_key_max_boundary)
{
	static const char k32[] = "Test stream 456789012345678901"; /* + ':' below */
	static char line[1024];
	struct mimc_card_parser p;
	size_t n = 0U;

	BUILD_ASSERT((sizeof(k32) - 1U) == (MIMC_DEVICE_KEY_MAX - 2U), "k32 + \"xy\" is 32 B");
	for (size_t extra = 2U; extra <= 3U; extra++) {
		n = (size_t)snprintf(line, sizeof(line), "%s%.*s:", k32, (int)extra, "xyz");
		for (size_t i = 0U; i < sizeof(value); i++) {
			n += (size_t)snprintf(&line[n], sizeof(line) - n, " %02X", value[i]);
		}
		zassert_true(n > MIMC_DEVICE_LINE_MAX);
		(void)memset(in, 0, sizeof(in));
		mimc_device_test_stream(in, sizeof(value), NULL, 0U);
		mimc_card_parse_begin(&p, &out_dev);
		zassert_ok(mimc_card_parse_line(&p, "Filetype: Flipper NFC device", 28U));
		zassert_ok(mimc_card_parse_line(&p, "Version: 4", 10U));
		zassert_ok(mimc_card_parse_line(&p, "Device type: ISO14443-3A", 24U));
		{
			int ret = 0;

			for (size_t off = 0U; (ret == 0) && (off < n);) {
				const size_t k = MIN((size_t)MIMC_DEVICE_LINE_MAX, n - off);

				ret = mimc_card_parse_part(&p, &line[off], k, (off + k) == n);
				off += k;
			}
			if (extra == 2U) {
				zassert_ok(ret, "32 B key");
				zassert_equal(mimc_device_test_stream_loaded(), sizeof(value));
				zassert_mem_equal(in, value, sizeof(value));
			} else {
				zassert_equal(ret, -EMSGSIZE, "33 B key");
				zassert_equal(mimc_card_parse_error_line(&p), 4U);
			}
		}
	}
}

ZTEST_SUITE(device_file_stream, NULL, NULL, before, after, NULL);
