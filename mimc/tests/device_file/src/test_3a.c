/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* Tier 1: ".nfc" text of an ISO14443-3A device, and the header state machine
 * and error rules of the push parser. Runs in
 * both builds (with and without Ultralight). */

#include <errno.h>
#include <string.h>

#include <zephyr/ztest.h>

#include <mimc/mimc_device.h>
#include <mimc/mimc_protocol.h>

#include "text.h"

#define LIT(s) (s), (sizeof(s) - 1U)

#define COMMENT_TYPES TEXT_COMMENT_TYPES "\n"

static struct mimc_card dev;
static struct mimc_card dev2;
static struct mimc_card empty;
#define out text_buf_a /* shared (text.h) */
static char edit[512];

/* A minimal valid 3A file (Version 4). */
static const char t3a[] = "Filetype: Flipper NFC device\n"
			  "Version: 4\n"
			  "Device type: ISO14443-3A\n"
			  "UID: 04 11 22 33\n"
			  "ATQA: 00 44\n"
			  "SAK: 08\n";

static void before(void *fixture)
{
	ARG_UNUSED(fixture);
	mimc_card_reset(&empty);
	/* A loaded card, so a failed parse visibly resets it. */
	mimc_card_reset(&dev);
	dev.protocol = MIMC_PROTOCOL_ISO14443_3A;
	dev.dirty = true;
	dev.data.iso14443_3a.uid_len = 4U;
	dev.data.iso14443_3a.sak = 0x20U;
}

static void as_3a(struct mimc_card *d, const uint8_t *uid, uint8_t n)
{
	mimc_card_reset(d);
	d->protocol = MIMC_PROTOCOL_ISO14443_3A;
	(void)memcpy(d->data.iso14443_3a.uid, uid, n);
	d->data.iso14443_3a.uid_len = n;
	d->data.iso14443_3a.atqa[0] = 0x44U; /* on-air order */
	d->data.iso14443_3a.atqa[1] = 0x00U;
	d->data.iso14443_3a.sak = 0x08U;
}

/* Parse @p text into dev; expect @p want at @p line and dev reset on error. */
static void expect_parse(const char *text, size_t len, int want, uint32_t line)
{
	uint32_t at = 99U;
	const int ret = text_parse(&dev, text, len, &at);

	zassert_equal(ret, want, "got %d want %d", ret, want);
	if (want != 0) {
		zassert_equal(at, line, "error line %u want %u", at, line);
		zassert_equal(dev.protocol, MIMC_PROTOCOL_INVALID, "dev not reset");
		zassert_false(dev.dirty);
		zassert_mem_equal(&dev, &empty, sizeof(dev), "dev not reset");
	} else {
		zassert_equal(at, 0U);
	}
}

/* Edit one line of t3a, then expect @p want at @p line. */
static void expect_edited(const char *prefix, const char *repl, int want, uint32_t line)
{
	const size_t n = text_edit(edit, sizeof(edit), LIT(t3a), prefix, repl);

	zassert_true(n > 0U, "edit '%s' failed", prefix);
	expect_parse(edit, n, want, line);
}

/* Fails if the saved text differs from the Flipper Zero firmware's layout in any byte: header,
 * comment listing this build's protocols, UID in the device header, ATQA
 * MSB first, LF endings, no blank lines; or if it does not load back equal.
 * 4, 7 and 10-byte UIDs. */
ZTEST(device_file_3a, test_round_trip_uid_lengths)
{
	static const uint8_t uid[10] = {0x04, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
					0xA9};
	static const char *const uid_line[3] = {
		"UID: 04 11 22 33\n",
		"UID: 04 11 22 33 44 55 66\n",
		"UID: 04 11 22 33 44 55 66 77 88 A9\n",
	};
	static const uint8_t lens[3] = {4U, 7U, 10U};
	uint32_t at = 0U;

	for (size_t i = 0U; i < 3U; i++) {
		char want[400];

		(void)snprintk(want, sizeof(want),
			       "Filetype: Flipper NFC device\n"
			       "Version: 4\n" COMMENT_TYPES "Device type: ISO14443-3A\n"
			       "# UID is common for all formats\n"
			       "%s"
			       "# ISO14443-3A specific data\n"
			       "ATQA: 00 44\n"
			       "SAK: 08\n",
			       uid_line[i]);
		as_3a(&dev2, uid, lens[i]);
		zassert_ok(text_save(&dev2, &out), "uid %u", lens[i]);
		zassert_equal(out.len, strlen(want), "uid %u: len %zu\n%.*s", lens[i], out.len,
			      (int)out.len, out.buf);
		zassert_mem_equal(out.buf, want, out.len, "uid %u:\n%.*s", lens[i], (int)out.len,
				  out.buf);
		zassert_ok(text_parse(&dev, out.buf, out.len, &at), "uid %u line %u", lens[i], at);
		zassert_true(mimc_card_is_equal(&dev, &dev2), "uid %u", lens[i]);
		zassert_false(dev.dirty, "load clears dirty");
	}
}

/* Fails if "Device type" is not mimc_protocol_name() of the device. */
ZTEST(device_file_3a, test_device_type_is_protocol_name)
{
	static const uint8_t uid[4] = {1, 2, 3, 4};
	char want[64];

	as_3a(&dev2, uid, 4U);
	zassert_ok(text_save(&dev2, &out));
	(void)snprintk(want, sizeof(want), "\nDevice type: %s\n",
		       mimc_protocol_name(MIMC_PROTOCOL_ISO14443_3A));
	zassert_not_null(strstr(text_cstr(&out), want));
}

/* a repeated 3A key is -EBADMSG at its line (no last-wins). */
ZTEST(device_file_3a, test_duplicate_keys)
{
	expect_edited("UID", "UID: 04 11 22 33\nUID: 04 11 22 34", -EBADMSG, 5U);
	expect_edited("ATQA", "ATQA: 00 44\nATQA: 00 44", -EBADMSG, 6U);
	expect_edited("SAK", "SAK: 08\nSAK: 08", -EBADMSG, 7U);
}

/* Fails if an empty device (or a protocol not in this build) is saved. */
ZTEST(device_file_3a, test_serialize_empty_refused)
{
	mimc_card_reset(&dev2);
	zassert_equal(text_save(&dev2, &out), -EINVAL);
	dev2.protocol = MIMC_PROTOCOL_COUNT;
	zassert_equal(text_save(&dev2, &out), -EINVAL);
}

/* Fails if a sink error is not passed back unchanged. */
static int failing_sink(void *ctx, const char *line, size_t len, bool eol)
{
	uint32_t *calls = ctx;

	ARG_UNUSED(line);
	ARG_UNUSED(len);
	ARG_UNUSED(eol);
	(*calls)++;
	return (*calls == 6U) ? -EIO : 0;
}

ZTEST(device_file_3a, test_sink_error_returned)
{
	static const uint8_t uid[4] = {1, 2, 3, 4};
	uint32_t calls = 0U;

	as_3a(&dev2, uid, 4U);
	zassert_equal(mimc_card_serialize(&dev2, failing_sink, &calls), -EIO);
	zassert_equal(calls, 6U, "stopped at the failing line");
}

/* Fails if a valid 3A file does not load, or CRLF endings are refused. */
ZTEST(device_file_3a, test_load_minimal_and_crlf)
{
	static const char crlf[] = "Filetype: Flipper NFC device\r\n"
				   "Version: 4\r\n"
				   "Device type: ISO14443-3A\r\n"
				   "UID: 04 11 22 33\r\n"
				   "ATQA: 00 44\r\n"
				   "SAK: 08\r\n";
	static const uint8_t uid[4] = {0x04, 0x11, 0x22, 0x33};

	as_3a(&dev2, uid, 4U);
	expect_parse(LIT(t3a), 0, 0U);
	zassert_true(mimc_card_is_equal(&dev, &dev2));
	expect_parse(LIT(crlf), 0, 0U);
	zassert_true(mimc_card_is_equal(&dev, &dev2));
}

/* Fails if the legacy names (Version 2-3: "Device type: UID") or the
 * Version 2 on-air ATQA order are not handled, or if the legacy name is
 * accepted in Version 4. */
ZTEST(device_file_3a, test_legacy_device_type)
{
	static const char v2[] = "Filetype: Flipper NFC device\n"
				 "Version: 2\n"
				 "# Nfc device type can be UID, Mifare Ultralight\n"
				 "Device type: UID\n"
				 "UID: 04 11 22 33\n"
				 "ATQA: 44 00\n"
				 "SAK: 08\n";
	static const char v3[] = "Filetype: Flipper NFC device\n"
				 "Version: 3\n"
				 "Device type: UID\n"
				 "UID: 04 11 22 33\n"
				 "ATQA: 00 44\n"
				 "SAK: 08\n";
	static const uint8_t uid[4] = {0x04, 0x11, 0x22, 0x33};

	as_3a(&dev2, uid, 4U);
	expect_parse(LIT(v2), 0, 0U);
	zassert_true(mimc_card_is_equal(&dev, &dev2), "v2");
	expect_parse(LIT(v3), 0, 0U);
	zassert_true(mimc_card_is_equal(&dev, &dev2), "v3");
	expect_edited("Device type", "Device type: UID", -ENOTSUP, 3U);
	/* v4 names are not legacy names. */
	{
		const size_t n = text_edit(edit, sizeof(edit), LIT(v3), "Device type",
					   "Device type: ISO14443-3A");

		zassert_true(n > 0U);
		expect_parse(edit, n, -ENOTSUP, 3U);
	}
}

/* Version 1 (and 5) is refused at its line, dev reset. */
ZTEST(device_file_3a, test_version_unsupported)
{
	expect_edited("Version", "Version: 1", -ENOTSUP, 2U);
	expect_edited("Version", "Version: 5", -ENOTSUP, 2U);
	expect_edited("Version", "Version: x", -EBADMSG, 2U);
}

/* Fails if a wrong file type, or a missing header, is accepted. */
ZTEST(device_file_3a, test_bad_header)
{
	expect_edited("Filetype", "Filetype: Flipper RFID key", -EBADMSG, 1U);
	expect_edited("Filetype", NULL, -EBADMSG, 1U); /* "Version" first */
	expect_edited("Version", NULL, -EBADMSG, 2U);  /* "Device type" second */
	expect_parse("", 0U, -EBADMSG, 0U);            /* nothing at all */
	expect_parse(LIT("Filetype: Flipper NFC device\nVersion: 4\n"), -EBADMSG, 2U);
}

/* An unknown device type is refused at its line. */
ZTEST(device_file_3a, test_unknown_device_type)
{
	expect_edited("Device type", "Device type: Mifare Plus", -ENOTSUP, 3U);
	expect_edited("Device type", "Device type: iso14443-3a", -ENOTSUP, 3U);
}

/* Without Ultralight in the build its files are refused. */
ZTEST(device_file_3a, test_ultralight_not_in_build)
{
	Z_TEST_SKIP_IFDEF(CONFIG_MIMC_MF_ULTRALIGHT);
	expect_edited("Device type", "Device type: NTAG/Ultralight", -ENOTSUP, 3U);
}

/* A protocol key before "Device type" is -EBADMSG at its
 * line; so is a repeated header key after it. */
ZTEST(device_file_3a, test_keys_before_device_type)
{
	static const char early[] = "Filetype: Flipper NFC device\n"
				    "Version: 4\n"
				    "UID: 04 11 22 33\n"
				    "Device type: ISO14443-3A\n"
				    "ATQA: 00 44\n"
				    "SAK: 08\n";
	static const char twice[] = "Filetype: Flipper NFC device\n"
				    "Version: 4\n"
				    "Device type: ISO14443-3A\n"
				    "UID: 04 11 22 33\n"
				    "Device type: ISO14443-3A\n"
				    "ATQA: 00 44\n"
				    "SAK: 08\n";

	expect_parse(LIT(early), -EBADMSG, 3U);
	expect_parse(LIT(twice), -EBADMSG, 5U);
	expect_edited("SAK", "Version: 4", -EBADMSG, 6U);
}

/* Fails if a missing required 3A key is not -EBADMSG at the end
 * (error line = the last line given). */
ZTEST(device_file_3a, test_missing_required_key)
{
	expect_edited("SAK", NULL, -EBADMSG, 5U);
	expect_edited("UID", NULL, -EBADMSG, 5U);
	expect_edited("ATQA", NULL, -EBADMSG, 5U);
}

/* Fails if a bad value or a line without ':' is accepted. */
ZTEST(device_file_3a, test_bad_values)
{
	expect_edited("SAK", "SAK: ZZ", -EBADMSG, 6U);
	expect_edited("UID", "UID: 04 11 22", -EBADMSG, 4U);
	expect_edited("ATQA", "ATQA 00 44", -EBADMSG, 5U);
}

/* Unknown keys after "Device type" are skipped, as Flipper does. */
ZTEST(device_file_3a, test_unknown_key_skipped)
{
	expect_edited("SAK", "SAK: 08\nSomething new: 1", 0, 0U);
}

/* A line over MIMC_DEVICE_LINE_MAX is -EMSGSIZE at its line;
 * exactly MIMC_DEVICE_LINE_MAX (and its "\r\n") is fine. */
ZTEST(device_file_3a, test_line_too_long)
{
	static char line[302];
	struct mimc_card_parser p;

	(void)memset(line, 'x', sizeof(line));
	line[0] = '#';

	mimc_card_parse_begin(&p, &dev);
	zassert_ok(mimc_card_parse_line(&p, line, MIMC_DEVICE_LINE_MAX));
	line[MIMC_DEVICE_LINE_MAX] = '\r';
	line[MIMC_DEVICE_LINE_MAX + 1U] = '\n';
	zassert_ok(mimc_card_parse_line(&p, line, MIMC_DEVICE_LINE_MAX + 2U));
	line[MIMC_DEVICE_LINE_MAX] = 'x';
	line[MIMC_DEVICE_LINE_MAX + 1U] = 'x';
	zassert_equal(mimc_card_parse_line(&p, line, 300U), -EMSGSIZE);
	zassert_equal(mimc_card_parse_error_line(&p), 3U);
	zassert_equal(mimc_card_parse_end(&p), -EMSGSIZE);
	zassert_mem_equal(&dev, &empty, sizeof(dev));

	mimc_card_parse_begin(&p, &dev);
	zassert_equal(mimc_card_parse_line(&p, line, MIMC_DEVICE_LINE_MAX + 1U), -EMSGSIZE);
}

/* Fails if the first error is not sticky: later lines and parse_end return
 * it, and the error line stays the first one. */
ZTEST(device_file_3a, test_error_is_sticky)
{
	struct mimc_card_parser p;

	mimc_card_parse_begin(&p, &dev);
	zassert_ok(mimc_card_parse_line(&p, LIT("Filetype: Flipper NFC device")));
	zassert_equal(mimc_card_parse_line(&p, LIT("Version: 1")), -ENOTSUP);
	zassert_equal(mimc_card_parse_line(&p, LIT("Version: 4")), -ENOTSUP);
	zassert_equal(mimc_card_parse_line(&p, LIT("Device type: ISO14443-3A")), -ENOTSUP);
	zassert_equal(mimc_card_parse_end(&p), -ENOTSUP);
	zassert_equal(mimc_card_parse_error_line(&p), 2U);
	zassert_mem_equal(&dev, &empty, sizeof(dev));
}

/* parse_begin resets the device at once (P2b: "resets dev"). */
ZTEST(device_file_3a, test_begin_resets)
{
	struct mimc_card_parser p;

	mimc_card_parse_begin(&p, &dev);
	zassert_mem_equal(&dev, &empty, sizeof(dev));
	zassert_equal(mimc_card_parse_error_line(&p), 0U);
}

ZTEST_SUITE(device_file_3a, NULL, NULL, before, NULL, NULL);
