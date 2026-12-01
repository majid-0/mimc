/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#include <errno.h>
#include <stdio.h>
#include <string.h>

#include <zephyr/ztest.h>

#include "util/mimc_kv.h"

/* Real fixture; the trailing 0 only terminates the array (not part of the text). */
static const char ntag215[] = {
#include "Ntag215_nfc.inc"
	0x00
};

#define LIT(s) (s), (sizeof(s) - 1U)

static struct mimc_kv_line kl;

static void expect_line(const char *s, size_t n, const char *key, const char *val)
{
	zassert_equal(mimc_kv_parse_line(s, n, &kl), 0);
	zassert_equal(kl.key_len, strlen(key));
	zassert_mem_equal(kl.key, key, kl.key_len);
	zassert_equal(kl.value_len, strlen(val));
	zassert_mem_equal(kl.value, val, kl.value_len);
}

ZTEST(mimc_kv, test_fixture_line_shapes)
{
	expect_line(LIT("Filetype: Flipper NFC device"), "Filetype", "Flipper NFC device");
	expect_line(LIT("Version: 2"), "Version", "2");
	expect_line(LIT("UID: 04 51 5C FA 6F 73 81"), "UID", "04 51 5C FA 6F 73 81");
	expect_line(LIT("Page 0: 04 51 5C 81"), "Page 0", "04 51 5C 81");
	expect_line(LIT("Counter 2: 00"), "Counter 2", "00");
	zassert_equal(mimc_kv_parse_line(LIT("# comment"), &kl), -ENODATA);
	zassert_equal(mimc_kv_parse_line(LIT(""), &kl), -ENODATA);
	zassert_equal(mimc_kv_parse_line(LIT("   \t "), &kl), -ENODATA);
}

ZTEST(mimc_kv, test_trim_and_empty_value)
{
	expect_line(LIT("  Key  :   a b  \t"), "Key", "a b");
	expect_line(LIT("Key:"), "Key", "");
	expect_line(LIT("A: x:y"), "A", "x:y");
	zassert_equal(mimc_kv_parse_line(LIT("  # indented comment"), &kl), -ENODATA);
}

ZTEST(mimc_kv, test_crlf_and_lf)
{
	expect_line(LIT("UID: 04 51\r\n"), "UID", "04 51");
	expect_line(LIT("UID: 04 51\n"), "UID", "04 51");
	zassert_equal(mimc_kv_parse_line(LIT("\r\n"), &kl), -ENODATA);
}

ZTEST(mimc_kv, test_malformed_lines_rejected)
{
	uint8_t out[10];
	size_t n = 99U;

	zassert_equal(mimc_kv_parse_line(LIT("no colon here"), &kl), -EBADMSG);
	zassert_equal(mimc_kv_parse_line(LIT(": value"), &kl), -EBADMSG);
	zassert_equal(mimc_kv_parse_line(NULL, 0U, &kl), -EINVAL);
	zassert_equal(mimc_kv_parse_line(LIT("A: 1"), NULL), -EINVAL);

	expect_line(LIT("H: 0"), "H", "0");
	zassert_equal(mimc_kv_hex(&kl, out, sizeof(out), &n), -EBADMSG);
	expect_line(LIT("H: ZZ"), "H", "ZZ");
	zassert_equal(mimc_kv_hex(&kl, out, sizeof(out), &n), -EBADMSG);
	expect_line(LIT("H: 04 0"), "H", "04 0");
	zassert_equal(mimc_kv_hex(&kl, out, sizeof(out), &n), -EBADMSG);
	expect_line(LIT("H: 0A0B"), "H", "0A0B");
	zassert_equal(mimc_kv_hex(&kl, out, sizeof(out), &n), -EBADMSG);
	expect_line(LIT("H: 012"), "H", "012");
	zassert_equal(mimc_kv_hex(&kl, out, sizeof(out), &n), -EBADMSG);
	zassert_equal(n, 99U, "n untouched on error");
}

ZTEST(mimc_kv, test_hex_decode)
{
	uint8_t out[10];
	size_t n = 0U;

	(void)memset(out, 0xEE, sizeof(out));
	expect_line(LIT("UID: 04 48 6a"), "UID", "04 48 6a");
	zassert_equal(mimc_kv_hex(&kl, out, sizeof(out), &n), 0);
	zassert_equal(n, 3U);
	zassert_equal(out[0], 0x04U);
	zassert_equal(out[1], 0x48U);
	zassert_equal(out[2], 0x6AU);
	zassert_equal(out[3], 0xEEU);

	expect_line(LIT("E:"), "E", "");
	zassert_equal(mimc_kv_hex(&kl, out, sizeof(out), &n), 0);
	zassert_equal(n, 0U);
}

ZTEST(mimc_kv, test_hex_too_many_leaves_out_untouched)
{
	uint8_t out[12];
	size_t n = 7U;

	(void)memset(out, 0xEE, sizeof(out));
	expect_line(LIT("S: 00 01 02 03 04 05 06 07 08 09 0A"), "S",
		    "00 01 02 03 04 05 06 07 08 09 0A");
	zassert_equal(mimc_kv_hex(&kl, out, 10U, &n), -EBADMSG);
	zassert_equal(n, 7U);
	for (size_t i = 0U; i < sizeof(out); i++) {
		zassert_equal(out[i], 0xEEU, "byte %zu written", i);
	}

	/* Exactly max bytes fits. */
	expect_line(LIT("S: 00 01 02 03 04 05 06 07 08 09"), "S", "00 01 02 03 04 05 06 07 08 09");
	zassert_equal(mimc_kv_hex(&kl, out, 10U, &n), 0);
	zassert_equal(n, 10U);
	zassert_equal(out[10], 0xEEU);
}

ZTEST(mimc_kv, test_u32)
{
	uint32_t v = 123U;

	expect_line(LIT("C: 0"), "C", "0");
	zassert_equal(mimc_kv_u32(&kl, &v), 0);
	zassert_equal(v, 0U);
	expect_line(LIT("C: 00"), "C", "00");
	zassert_equal(mimc_kv_u32(&kl, &v), 0);
	zassert_equal(v, 0U);
	expect_line(LIT("C: 4294967295"), "C", "4294967295");
	zassert_equal(mimc_kv_u32(&kl, &v), 0);
	zassert_equal(v, UINT32_MAX);

	v = 5U;
	expect_line(LIT("C: 4294967296"), "C", "4294967296");
	zassert_equal(mimc_kv_u32(&kl, &v), -EBADMSG);
	expect_line(LIT("C: 99999999999"), "C", "99999999999");
	zassert_equal(mimc_kv_u32(&kl, &v), -EBADMSG);
	expect_line(LIT("C: -1"), "C", "-1");
	zassert_equal(mimc_kv_u32(&kl, &v), -EBADMSG);
	expect_line(LIT("C: +1"), "C", "+1");
	zassert_equal(mimc_kv_u32(&kl, &v), -EBADMSG);
	expect_line(LIT("C: 1x"), "C", "1x");
	zassert_equal(mimc_kv_u32(&kl, &v), -EBADMSG);
	expect_line(LIT("C:"), "C", "");
	zassert_equal(mimc_kv_u32(&kl, &v), -EBADMSG);
	zassert_equal(v, 5U, "untouched on error");
}

ZTEST(mimc_kv, test_key_is)
{
	expect_line(LIT("Page 0: 00"), "Page 0", "00");
	zassert_true(mimc_kv_key_is(&kl, "Page 0"));
	zassert_false(mimc_kv_key_is(&kl, "page 0"));
	zassert_false(mimc_kv_key_is(&kl, "Page"));
	zassert_false(mimc_kv_key_is(&kl, "Page 00"));
	zassert_false(mimc_kv_key_is(&kl, NULL));
}

ZTEST(mimc_kv, test_reader_skips_and_propagates)
{
	static const char text[] = "# c\n\nA: 1\r\nbad line\n  \nB: 2";
	struct mimc_kv_reader r;

	mimc_kv_reader_init(&r, text, sizeof(text) - 1U);
	zassert_equal(mimc_kv_next(&r, &kl), 0);
	zassert_true(mimc_kv_key_is(&kl, "A"));
	zassert_equal(mimc_kv_next(&r, &kl), -EBADMSG);
	zassert_equal(mimc_kv_next(&r, &kl), 0, "continues past bad line");
	zassert_true(mimc_kv_key_is(&kl, "B"));
	zassert_equal(mimc_kv_next(&r, &kl), -ENOENT, "last line has no newline");
	zassert_equal(mimc_kv_next(&r, &kl), -ENOENT);

	mimc_kv_reader_init(&r, "", 0U);
	zassert_equal(mimc_kv_next(&r, &kl), -ENOENT);
}

ZTEST(mimc_kv, test_reader_whole_fixture)
{
	struct mimc_kv_reader r;
	size_t keys = 0U;
	size_t pages = 0U;
	int ret;

	mimc_kv_reader_init(&r, ntag215, sizeof(ntag215) - 1U);
	while ((ret = mimc_kv_next(&r, &kl)) == 0) {
		keys++;
		if ((kl.key_len > 5U) && (memcmp(kl.key, "Page ", 5U) == 0)) {
			uint8_t b[4];
			size_t n = 0U;

			zassert_equal(mimc_kv_hex(&kl, b, sizeof(b), &n), 0);
			zassert_equal(n, 4U);
			pages++;
		}
	}
	zassert_equal(ret, -ENOENT);
	zassert_equal(keys, 153U, "key lines in Ntag215.nfc");
	zassert_equal(pages, 135U);
}

/* Fails if a value matches by prefix, by case, or across a length mismatch. */
ZTEST(mimc_kv, test_value_is)
{
	expect_line(LIT("Device type: NTAG/Ultralight"), "Device type", "NTAG/Ultralight");
	zassert_true(mimc_kv_value_is(&kl, "NTAG/Ultralight"));
	zassert_false(mimc_kv_value_is(&kl, "NTAG/Ultralight C"));
	zassert_false(mimc_kv_value_is(&kl, "NTAG"));
	zassert_false(mimc_kv_value_is(&kl, "ntag/ultralight"));
	zassert_false(mimc_kv_value_is(NULL, "x"));
	expect_line(LIT("E:"), "E", "");
	zassert_true(mimc_kv_value_is(&kl, ""));
}

/* ---- writers ---- */

static char wline[MIMC_KV_LINE_MAX + 8U];
static size_t wlen;
static uint32_t wcalls;

static int capture(void *ctx, const char *line, size_t len, bool eol)
{
	int *ret = ctx;

	zassert_true(eol, "a one-line writer gives the whole line with eol");
	zassert_true(len <= MIMC_KV_LINE_MAX);
	(void)memcpy(wline, line, len);
	wlen = len;
	wcalls++;
	return (ret != NULL) ? *ret : 0;
}

static void expect_written(const char *want)
{
	zassert_equal(wlen, strlen(want), "'%.*s' != '%s'", (int)wlen, wline, want);
	zassert_mem_equal(wline, want, wlen, "'%.*s' != '%s'", (int)wlen, wline, want);
}

/* Fails if a writer deviates from the Flipper Zero firmware's spelling: uppercase two-digit
 * hex separated by single spaces, decimal without padding, "Key: value",
 * "Key n: ..." for an index, "# " comments, no line ending. */
ZTEST(mimc_kv, test_write_formats)
{
	static const uint8_t b[3] = {0x04, 0xBA, 0x0F};
	static const char *const parts[3] = {"Device type can be ", "A", ", B"};

	zassert_ok(mimc_kv_write_hex(capture, NULL, "UID", MIMC_KV_NO_INDEX, b, 3U));
	expect_written("UID: 04 BA 0F");
	zassert_ok(mimc_kv_write_hex(capture, NULL, "Page", 230U, b, 1U));
	expect_written("Page 230: 04");
	zassert_ok(mimc_kv_write_hex(capture, NULL, "Empty", MIMC_KV_NO_INDEX, b, 0U));
	expect_written("Empty: ");
	zassert_ok(mimc_kv_write_u32(capture, NULL, "Counter", 0U, 0U));
	expect_written("Counter 0: 0");
	zassert_ok(mimc_kv_write_u32(capture, NULL, "Max", MIMC_KV_NO_INDEX, UINT32_MAX));
	expect_written("Max: 4294967295");
	zassert_ok(mimc_kv_write_str(capture, NULL, "Device type", "NTAG/Ultralight"));
	expect_written("Device type: NTAG/Ultralight");
	zassert_ok(mimc_kv_write_comment(capture, NULL, parts, 3U));
	expect_written("# Device type can be A, B");
}

/* Fails if a line longer than MIMC_KV_LINE_MAX reaches the sink, or if the
 * sink's error is not returned. */
ZTEST(mimc_kv, test_write_limits_and_sink_error)
{
	static uint8_t big[100];
	int eio = -EIO;

	wcalls = 0U;
	/* "K: " + 84 * 3 - 1 = 254; 85 bytes = 257 > 255. */
	zassert_ok(mimc_kv_write_hex(capture, NULL, "K", MIMC_KV_NO_INDEX, big, 84U));
	zassert_equal(wlen, 254U);
	zassert_equal(mimc_kv_write_hex(capture, NULL, "K", MIMC_KV_NO_INDEX, big, 85U), -EMSGSIZE);
	zassert_equal(wcalls, 1U, "sink called for an over-long line");
	zassert_equal(mimc_kv_write_u32(capture, &eio, "K", MIMC_KV_NO_INDEX, 1U), -EIO);
}

/* Fails if the contiguous hex decoder (keys file: "11223344") accepts an odd
 * count, a non-hex digit, a blank or more than @p limit bytes, or writes
 * anything on a failure. */
ZTEST(mimc_kv, test_hex_contig)
{
	uint8_t out[4];

	(void)memset(out, 0xEE, sizeof(out));
	zassert_ok(mimc_kv_hex_contig("0aB1fF", 6U, out, sizeof(out)));
	zassert_mem_equal(out, "\x0a\xb1\xff\xee", 4U);
	zassert_ok(mimc_kv_hex_contig("", 0U, out, sizeof(out)), "empty: 0 bytes");
	zassert_ok(mimc_kv_hex_contig("1122334455", 8U, out, 4U), "len bounds the read");

	(void)memset(out, 0xEE, sizeof(out));
	zassert_equal(mimc_kv_hex_contig("123", 3U, out, sizeof(out)), -EBADMSG, "odd");
	zassert_equal(mimc_kv_hex_contig("12zz", 4U, out, sizeof(out)), -EBADMSG, "non-hex");
	zassert_equal(mimc_kv_hex_contig("12 3", 4U, out, sizeof(out)), -EBADMSG, "blank");
	zassert_equal(mimc_kv_hex_contig("1122334455", 10U, out, 4U), -EBADMSG, "> limit");
	zassert_mem_equal(out, "\xee\xee\xee\xee", 4U, "written on failure");
	zassert_equal(mimc_kv_hex_contig(NULL, 2U, out, 4U), -EINVAL);
	zassert_equal(mimc_kv_hex_contig("12", 2U, NULL, 4U), -EINVAL);
}

/* Fails if a hex digit of either case is not its value, or anything else is
 * not -1. */
ZTEST(mimc_kv, test_hex_digit)
{
	zassert_equal(mimc_kv_hex_digit('0'), 0);
	zassert_equal(mimc_kv_hex_digit('9'), 9);
	zassert_equal(mimc_kv_hex_digit('a'), 10);
	zassert_equal(mimc_kv_hex_digit('F'), 15);
	zassert_equal(mimc_kv_hex_digit('g'), -1);
	zassert_equal(mimc_kv_hex_digit(' '), -1);
	zassert_equal(mimc_kv_hex_digit('/'), -1);
	zassert_equal(mimc_kv_hex_digit(':'), -1);
	zassert_equal(mimc_kv_hex_digit('@'), -1);
	zassert_equal(mimc_kv_hex_digit('G'), -1);
}

/* ---- parts ---- */

#define PARTS_MAX 16U

static struct {
	char text[2048];
	size_t len;
	uint32_t n;
	size_t part_len[PARTS_MAX];
	bool eol[PARTS_MAX];
} pc;

static int capture_parts(void *ctx, const char *part, size_t len, bool eol)
{
	ARG_UNUSED(ctx);
	zassert_true(pc.n < PARTS_MAX);
	zassert_true((pc.len + len) <= sizeof(pc.text));
	(void)memcpy(&pc.text[pc.len], part, len);
	pc.len += len;
	pc.part_len[pc.n] = len;
	pc.eol[pc.n] = eol;
	pc.n++;
	return 0;
}

static bool is_hex(char c)
{
	return ((c >= '0') && (c <= '9')) || ((c >= 'A') && (c <= 'F'));
}

/* Fails if a long hex value is not cut into parts of <= MIMC_KV_LINE_MAX
 * bytes, a part ends inside a byte's two digits, eol is not on the last part
 * only, or the parts joined differ from the one-line form. 199 bytes give a
 * 602-byte line ("Data: " + 199 * 3 - 1): 3 parts. */
ZTEST(mimc_kv, test_write_hex_parts_splits_on_pairs)
{
	static uint8_t data[199];
	static char want[700];
	size_t wl = 0U;
	size_t pos = 0U;

	for (size_t i = 0U; i < sizeof(data); i++) {
		data[i] = (uint8_t)((i * 37U) + 5U);
	}
	wl = (size_t)snprintf(want, sizeof(want), "Data: ");
	for (size_t i = 0U; i < sizeof(data); i++) {
		wl += (size_t)snprintf(&want[wl], sizeof(want) - wl, (i == 0U) ? "%02X" : " %02X",
				       data[i]);
	}
	zassert_equal(wl, 602U);

	(void)memset(&pc, 0, sizeof(pc));
	zassert_ok(mimc_kv_write_hex_parts(capture_parts, NULL, "Data", data, sizeof(data)));
	zassert_equal(pc.n, 3U, "%u parts", pc.n);
	for (uint32_t i = 0U; i < pc.n; i++) {
		zassert_true(pc.part_len[i] <= MIMC_KV_LINE_MAX, "part %u: %zu B", i,
			     pc.part_len[i]);
		zassert_equal(pc.eol[i], (i == (pc.n - 1U)), "eol on part %u", i);
		pos += pc.part_len[i];
		/* the cut: after a complete pair (two digits, then a blank or the end) */
		zassert_true(is_hex(pc.text[pos - 1U]) && is_hex(pc.text[pos - 2U]),
			     "part %u ends mid-pair", i);
		zassert_true((pos == pc.len) || (pc.text[pos] == ' '), "part %u ends mid-pair", i);
	}
	zassert_equal(pc.len, wl);
	zassert_mem_equal(pc.text, want, wl);

	/* no data: one part "Data: " with eol; a short value: one part */
	(void)memset(&pc, 0, sizeof(pc));
	zassert_ok(mimc_kv_write_hex_parts(capture_parts, NULL, "Data", data, 0U));
	zassert_equal(pc.n, 1U);
	zassert_true(pc.eol[0]);
	zassert_mem_equal(pc.text, "Data: ", 6U);
	(void)memset(&pc, 0, sizeof(pc));
	zassert_ok(mimc_kv_write_hex_parts(capture_parts, NULL, "K", data, 2U));
	zassert_equal(pc.n, 1U);
	zassert_mem_equal(pc.text, "K: 05 2A", 8U);
}

/* Fails if a sink error does not stop the parts and come back unchanged. */
static int fail_second(void *ctx, const char *part, size_t len, bool eol)
{
	uint32_t *calls = ctx;

	ARG_UNUSED(part);
	ARG_UNUSED(len);
	ARG_UNUSED(eol);
	(*calls)++;
	return (*calls == 2U) ? -EIO : 0;
}

ZTEST(mimc_kv, test_write_hex_parts_sink_error)
{
	static uint8_t data[300];
	uint32_t calls = 0U;

	zassert_equal(mimc_kv_write_hex_parts(fail_second, &calls, "D", data, sizeof(data)), -EIO);
	zassert_equal(calls, 2U);
}

ZTEST_SUITE(mimc_kv, NULL, NULL, NULL, NULL, NULL);
