/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* Tier 1: ".nfc" text of NTAG/Ultralight devices (R2b §B.3): the six real
 * Flipper fixtures through the push parser and the serializer, model round
 * trip, text idempotence, Ultralight_C byte-exact, and the strict-load rules
 * and the -EFBIG save rule.
 */

#include <errno.h>
#include <string.h>

#include <zephyr/ztest.h>

#include <mimc/mimc_device.h>
#include <mimc/mimc_protocol.h>

#include "fixtures.h"
#include "protocols/mf_ultralight/mf_ultralight_file.h"
#include "text.h"
#include "util/mimc_kv.h"

#define LIT(s) (s), (sizeof(s) - 1U)

static struct mimc_card dev1;
static struct mimc_card dev2;
static struct mimc_card empty;
static struct mf_ultralight_data model;
#define out1 text_buf_a /* shared (text.h) */
#define out2 text_buf_b
static char edit[TEXT_MAX];

static void before(void *fixture)
{
	ARG_UNUSED(fixture);
	mimc_card_reset(&empty);
	mimc_card_reset(&dev1);
	mimc_card_reset(&dev2);
}

/* Parse fixture @p id with one line edited; expect @p want at @p line and
 * the device reset on error. */
static void expect_fx_edited(enum fixture_id id, const char *prefix, const char *repl, int want,
			     uint32_t line)
{
	const size_t n =
		text_edit(edit, sizeof(edit), fixtures[id].text, fixtures[id].len, prefix, repl);
	uint32_t at = 99U;
	int ret;

	zassert_true(n > 0U, "edit '%s' failed", prefix);
	dev1.protocol = MIMC_PROTOCOL_MF_ULTRALIGHT; /* a stale card */
	dev1.dirty = true;
	ret = text_parse(&dev1, edit, n, &at);
	zassert_equal(ret, want, "%s '%s': got %d want %d", fixtures[id].name, prefix, ret, want);
	if (want != 0) {
		zassert_equal(at, line, "%s '%s': line %u want %u", fixtures[id].name, prefix, at,
			      line);
		zassert_mem_equal(&dev1, &empty, sizeof(dev1), "dev not reset");
	}
}

/* Fails if any fixture does not load through the device parser into the
 * same model as the protocol loader, does not survive parse -> serialize
 * -> parse (mimc_card_is_equal), or if save is not idempotent
 * (save(load(save(load(fx)))) == save(load(fx)), '#' lines ignored). */
ZTEST(device_file_ul, test_fixture_round_trips)
{
	for (int i = 0; i < (int)FX_COUNT; i++) {
		const struct fixture *fx = &fixtures[i];
		uint32_t at = 0U;

		zassert_ok(text_parse(&dev1, fx->text, fx->len, &at), "%s: line %u", fx->name, at);
		zassert_equal(dev1.protocol, MIMC_PROTOCOL_MF_ULTRALIGHT, "%s", fx->name);
		zassert_false(dev1.dirty);
		zassert_ok(fixture_load((enum fixture_id)i, &model), "%s", fx->name);
		zassert_true(mf_ultralight_is_equal(&dev1.data.mf_ultralight, &model), "%s",
			     fx->name);

		zassert_ok(text_save(&dev1, &out1), "%s", fx->name);
		zassert_ok(text_parse(&dev2, out1.buf, out1.len, &at), "%s: saved line %u",
			   fx->name, at);
		zassert_true(mimc_card_is_equal(&dev1, &dev2), "%s: model round trip", fx->name);

		zassert_ok(text_save(&dev2, &out2), "%s", fx->name);
		zassert_true(text_same_ignoring_comments(out1.buf, out1.len, out2.buf, out2.len),
			     "%s: not idempotent", fx->name);
		zassert_equal(out1.len, out2.len, "%s", fx->name);
		zassert_mem_equal(out1.buf, out2.buf, out1.len, "%s", fx->name);
	}
}

/* Fails if save(load(Ultralight_C.nfc)) differs from the Version 4 fixture
 * in any data line (order, spelling, case, spacing), or if the comment lines
 * differ from the Flipper Zero firmware's other than the "Device type can be" list, which names
 * this build's protocols. */
ZTEST(device_file_ul, test_ultralight_c_exact_text)
{
	const struct fixture *fx = &fixtures[FX_ULC];
	size_t n;
	uint32_t at = 0U;

	zassert_ok(text_parse(&dev1, fx->text, fx->len, &at), "line %u", at);
	zassert_ok(text_save(&dev1, &out1));
	zassert_true(text_same_ignoring_comments(out1.buf, out1.len, fx->text, fx->len));

	n = text_edit(edit, sizeof(edit), fx->text, fx->len, "# Device type can be",
		      TEXT_COMMENT_TYPES);
	zassert_true(n > 0U);
	zassert_equal(out1.len, n, "len %zu want %zu", out1.len, n);
	zassert_mem_equal(out1.buf, edit, n, "\n%.*s", (int)out1.len, out1.buf);
	zassert_equal(out1.lines, 71U);
}

/* Legacy fixtures save as Version 4: ATQA MSB first even from a Version 2
 * file (on-air "44 00"), "Counter 2: 00" as "Counter 2: 0", the type line
 * added, "Device type" the protocol name. */
ZTEST(device_file_ul, test_legacy_saved_as_v4)
{
	uint32_t at = 0U;

	zassert_ok(text_parse(&dev1, fixtures[FX_NTAG216].text, fixtures[FX_NTAG216].len, &at));
	zassert_ok(text_save(&dev1, &out1));
	zassert_not_null(strstr(text_cstr(&out1), "\nVersion: 4\n"));
	zassert_not_null(strstr(text_cstr(&out1), "\nDevice type: NTAG/Ultralight\n"));
	zassert_not_null(strstr(text_cstr(&out1), "\nATQA: 00 44\nSAK: 00\n"));
	zassert_not_null(strstr(text_cstr(&out1),
				"\nData format version: 2\nNTAG/Ultralight type: NTAG216\n"));
	zassert_not_null(strstr(text_cstr(&out1), "\nPage 230: "));
	zassert_is_null(strstr(text_cstr(&out1), "\nPage 231: "));

	zassert_ok(text_parse(&dev1, fixtures[FX_NTAG215].text, fixtures[FX_NTAG215].len, &at));
	zassert_ok(text_save(&dev1, &out1));
	zassert_not_null(strstr(text_cstr(&out1), "\nCounter 2: 0\nTearing 2: 00\n"));
}

/* The name the Ultralight loader accepts as a Version 4 "Device
 * type" is mimc_protocol_name(MIMC_PROTOCOL_MF_ULTRALIGHT), and the saved file
 * uses that name for "Device type" and the section comment. */
ZTEST(device_file_ul, test_protocol_name_matches_loader)
{
	const char *name = mimc_protocol_name(MIMC_PROTOCOL_MF_ULTRALIGHT);
	char line[64];
	struct mimc_kv_line l;
	uint32_t at = 0U;

	zassert_not_null(name);
	zassert_str_equal(name, "NTAG/Ultralight");
	(void)snprintk(line, sizeof(line), "Device type: %s", name);
	zassert_ok(mimc_kv_parse_line(line, strlen(line), &l));
	mf_ultralight_reset(&model);
	model.type = MF_UL_TYPE_NTAG215;
	zassert_ok(mf_ultralight_load_line(&model, &l, 4U), "loader refuses '%s'", line);
	zassert_equal(model.type, MF_UL_TYPE_NTAG215, "protocol name changed the type");

	zassert_ok(text_parse(&dev1, fixtures[FX_ULC].text, fixtures[FX_ULC].len, &at));
	zassert_ok(text_save(&dev1, &out1));
	(void)snprintk(line, sizeof(line), "\nDevice type: %s\n", name);
	zassert_not_null(strstr(text_cstr(&out1), line));
	(void)snprintk(line, sizeof(line), "\n# %s specific data\n", name);
	zassert_not_null(strstr(text_cstr(&out1), line));
}

/* a missing required key is -EBADMSG at the end
 * (error line = last line given), and the device is reset. Ultralight_C has
 * 71 lines, so 70 after a deletion. */
ZTEST(device_file_ul, test_missing_required_keys)
{
	/* A missing middle page shows at the next one ("Page 8" where 7 is due,
	 * line 30); a missing last page at the end. */
	expect_fx_edited(FX_ULC, "Page 7:", NULL, -EBADMSG, 30U);
	expect_fx_edited(FX_ULC, "Page 47:", NULL, -EBADMSG, 70U);
	expect_fx_edited(FX_ULC, "Signature", NULL, -EBADMSG, 70U);
	expect_fx_edited(FX_ULC, "Mifare version", NULL, -EBADMSG, 70U);
	expect_fx_edited(FX_ULC, "Counter 1", NULL, -EBADMSG, 70U);
	expect_fx_edited(FX_ULC, "Tearing 2", NULL, -EBADMSG, 70U);
	/* Without "Pages total", "Pages read" (now line 21) comes before it. */
	expect_fx_edited(FX_ULC, "Pages total", NULL, -EBADMSG, 21U);
	expect_fx_edited(FX_ULC, "UID", NULL, -EBADMSG, 70U);
	expect_fx_edited(FX_ULC, "ATQA", NULL, -EBADMSG, 70U);
	expect_fx_edited(FX_ULC, "SAK", NULL, -EBADMSG, 70U);
	/* Data format version 2 needs the type and "Pages read". */
	expect_fx_edited(FX_ULC, "NTAG/Ultralight type", NULL, -EBADMSG, 70U);
	expect_fx_edited(FX_ULC, "Pages read", NULL, -EBADMSG, 70U);
	/* Legacy (Ntag215, 156 lines): missing Signature fails too. */
	expect_fx_edited(FX_NTAG215, "Signature", NULL, -EBADMSG, 155U);
}

/* Optional keys, as Flipper: "Failed authentication attempts" (any format)
 * and "Pages read" with data format version 1 (pages_read = pages_total). */
ZTEST(device_file_ul, test_optional_keys)
{
	expect_fx_edited(FX_ULC, "Failed authentication attempts", NULL, 0, 0U);
	expect_fx_edited(FX_NTAG215, "Pages read", NULL, 0, 0U);
	zassert_equal(dev1.data.mf_ultralight.pages_read, 135U);
	expect_fx_edited(FX_NTAG215, "Data format version", NULL, 0, 0U);
}

/* "Page n" must come in order from 0 (as Flipper reads them): a gap or a
 * repeat is -EBADMSG at that line (Ultralight_C: Page 7 is line 30). */
ZTEST(device_file_ul, test_pages_in_order)
{
	expect_fx_edited(FX_ULC, "Page 7:", "Page 8: 00 00 00 00", -EBADMSG, 30U);
	expect_fx_edited(FX_ULC, "Page 7:", "Page 6: 00 00 00 00", -EBADMSG, 30U);
}

/* Bad values are -EBADMSG at their line; a Version 4 file must use the
 * protocol name and a legacy file a type name (-ENOTSUP otherwise); an
 * "NTAG/Ultralight type" this build does not know is -ENOTSUP, as an unknown
 * "Device type" (the same errno).
 */
ZTEST(device_file_ul, test_bad_type_values)
{
	expect_fx_edited(FX_ULC, "NTAG/Ultralight type", "NTAG/Ultralight type: NTAG424",
			 -ENOTSUP, 12U);
	expect_fx_edited(FX_ULC, "NTAG/Ultralight type", "NTAG/Ultralight type:", -EBADMSG, 12U);
	expect_fx_edited(FX_ULC, "Device type", "Device type: NTAG215", -ENOTSUP, 4U);
	expect_fx_edited(FX_NTAG215, "Device type", "Device type: NTAG/Ultralight", -ENOTSUP,
			 4U);
	expect_fx_edited(FX_NTAG215, "Device type", "Device type: NTAG424", -ENOTSUP, 4U);
	expect_fx_edited(FX_ULC, "Signature", "Signature: 00 11", -EBADMSG, 13U);
}

/* a card larger than this build's page array is refused on save
 * (Flipper requires every page below "Pages total"). */
ZTEST(device_file_ul, test_serialize_too_many_pages)
{
	uint32_t at = 0U;

	zassert_ok(text_parse(&dev1, fixtures[FX_ULC].text, fixtures[FX_ULC].len, &at));
	dev1.data.mf_ultralight.pages_total = CONFIG_MIMC_MF_ULTRALIGHT_MAX_PAGES + 1U;
	zassert_equal(text_save(&dev1, &out1), -EFBIG);
	dev1.data.mf_ultralight.pages_total = CONFIG_MIMC_MF_ULTRALIGHT_MAX_PAGES;
	zassert_ok(text_save(&dev1, &out1));
	dev1.data.mf_ultralight.type = MF_UL_TYPE_COUNT;
	zassert_equal(text_save(&dev1, &out1), -EINVAL);
}

/* ---- Regression cases ---- */

/* Parse @p n bytes of @p text; expect @p want at @p line, dev reset on error. */
static void expect_text(const char *what, const char *text, size_t n, int want, uint32_t line)
{
	uint32_t at = 99U;
	int ret;

	dev1.protocol = MIMC_PROTOCOL_MF_ULTRALIGHT; /* a stale card */
	dev1.dirty = true;
	ret = text_parse(&dev1, text, n, &at);
	zassert_equal(ret, want, "%s: got %d want %d", what, ret, want);
	if (want != 0) {
		zassert_equal(at, line, "%s: line %u want %u", what, at, line);
		zassert_mem_equal(&dev1, &empty, sizeof(dev1), "%s: dev not reset", what);
	}
}

/* Review IMPORTANT: "Pages read" above "Pages total" would make readers walk
 * past the loaded pages (pages 0..pages_read-1 are valid); -EBADMSG at the
 * end (Ultralight_C: last line 71). */
ZTEST(device_file_ul, test_pages_read_above_total)
{
	expect_fx_edited(FX_ULC, "Pages read", "Pages read: 49", -EBADMSG, 71U);
	expect_fx_edited(FX_ULC, "Pages read", "Pages read: 510", -EBADMSG, 71U);
	expect_fx_edited(FX_ULC, "Pages read", "Pages read: 47", 0, 0U);
	zassert_equal(dev1.data.mf_ultralight.pages_read, 47U);
}

/* A repeated key is -EBADMSG at the repeat (no last-wins), for every
 * scalar key and for "Page n". Ultralight_C line numbers. */
ZTEST(device_file_ul, test_duplicate_keys)
{
	expect_fx_edited(FX_ULC, "UID", "UID: 04 BA FF CA 4D 5D 80\nUID: 04 BA FF CA 4D 5D 81",
			 -EBADMSG, 7U);
	expect_fx_edited(FX_ULC, "Data format version",
			 "Data format version: 2\nData format version: 2", -EBADMSG, 12U);
	expect_fx_edited(FX_ULC, "NTAG/Ultralight type",
			 "NTAG/Ultralight type: Mifare Ultralight C\n"
			 "NTAG/Ultralight type: NTAG215",
			 -EBADMSG, 13U);
	expect_fx_edited(FX_ULC, "Mifare version",
			 "Mifare version: 00 00 00 00 00 00 00 00\n"
			 "Mifare version: 00 00 00 00 00 00 00 01",
			 -EBADMSG, 15U);
	expect_fx_edited(FX_ULC, "Counter 1", "Counter 1: 0\nCounter 1: 5", -EBADMSG, 18U);
	expect_fx_edited(FX_ULC, "Tearing 1", "Tearing 1: 00\nTearing 1: BD", -EBADMSG, 19U);
	expect_fx_edited(FX_ULC, "Pages total", "Pages total: 48\nPages total: 48", -EBADMSG,
			 22U);
	expect_fx_edited(FX_ULC, "Pages read", "Pages read: 48\nPages read: 47", -EBADMSG, 23U);
	expect_fx_edited(FX_ULC, "Page 7:", "Page 7: 00 00 00 00\nPage 7: 00 00 00 00",
			 -EBADMSG, 31U);
	expect_fx_edited(FX_ULC, "Failed authentication attempts",
			 "Failed authentication attempts: 0\nFailed authentication attempts: 1",
			 -EBADMSG, 72U);
}

/* Ruling: "Pages read" before "Pages total" is refused (Flipper reads Pages
 * total first and seeks forward, so it fails such a file too); without it
 * the format-1 default (pages_read = pages_total) would overwrite it. */
ZTEST(device_file_ul, test_pages_read_before_total)
{
	const struct fixture *fx = &fixtures[FX_ULC];
	size_t n = text_edit(out2.buf, sizeof(out2.buf), fx->text, fx->len, "Pages read", NULL);

	zassert_true(n > 0U);
	n = text_edit(edit, sizeof(edit), out2.buf, n, "Pages total",
		      "Pages read: 40\nPages total: 48");
	zassert_true(n > 0U);
	expect_text("read before total", edit, n, -EBADMSG, 21U);
}

/* Ruling: indexed keys match the Flipper Zero firmware's "%s %d" exactly: no leading zeros. */
ZTEST(device_file_ul, test_leading_zero_index)
{
	expect_fx_edited(FX_ULC, "Page 7:", "Page 07: 00 00 00 00", -EBADMSG, 30U);
	expect_fx_edited(FX_ULC, "Counter 0", "Counter 00: 0", -EBADMSG, 15U);
	expect_fx_edited(FX_ULC, "Tearing 0", "Tearing 00: 00", -EBADMSG, 16U);
}

/* Bad values end to end: counter above 24 bits and above u32, Pages total
 * above 510, an odd hex digit count, too many bytes for a fixed-size key. */
ZTEST(device_file_ul, test_value_limits)
{
	expect_fx_edited(FX_ULC, "Counter 0", "Counter 0: 16777216", -EBADMSG, 15U);
	expect_fx_edited(FX_ULC, "Counter 0", "Counter 0: 16777215", 0, 0U);
	expect_fx_edited(FX_ULC, "Counter 0", "Counter 0: 4294967296", -EBADMSG, 15U);
	expect_fx_edited(FX_ULC, "Pages total", "Pages total: 511", -EBADMSG, 21U);
	expect_fx_edited(FX_ULC, "Mifare version", "Mifare version: 00 00 00 00 00 00 00 0",
			 -EBADMSG, 14U);
	expect_fx_edited(FX_ULC, "Mifare version", "Mifare version: 00 00 00 00 00 00 00 00 00",
			 -EBADMSG, 14U);
	expect_fx_edited(FX_ULC, "Page 3:", "Page 3: E1 10 12 00 00", -EBADMSG, 26U);
	expect_fx_edited(FX_ULC, "Tearing 2", "Tearing 2: 00 00", -EBADMSG, 20U);
}

/* Append @p s and '\n' to edit[] at *pos. */
static void app(size_t *pos, const char *s)
{
	const size_t n = strlen(s);

	zassert_true((*pos + n + 1U) <= sizeof(edit), "test buffer too small");
	(void)memcpy(&edit[*pos], s, n);
	*pos += n;
	edit[*pos] = '\n';
	(*pos)++;
}

/* A page beyond this build's page array (a card larger than MAX_PAGES):
 * -ENOTSUP at that "Page n" line. Page k is on line 19 + k. */
ZTEST(device_file_ul, test_page_beyond_build)
{
	const uint32_t max = CONFIG_MIMC_MF_ULTRALIGHT_MAX_PAGES;
	char line[64];
	size_t pos = 0U;

	app(&pos, "Filetype: Flipper NFC device");
	app(&pos, "Version: 4");
	app(&pos, "Device type: NTAG/Ultralight");
	app(&pos, "UID: 04 BA FF CA 4D 5D 80");
	app(&pos, "ATQA: 00 44");
	app(&pos, "SAK: 00");
	app(&pos, "Data format version: 2");
	app(&pos, "NTAG/Ultralight type: NTAG216");
	app(&pos, "Signature: 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 "
		  "00 00 00 00 00 00 00 00 00 00");
	app(&pos, "Mifare version: 00 04 04 02 01 00 13 03");
	for (uint32_t i = 0U; i < 3U; i++) {
		(void)snprintk(line, sizeof(line), "Counter %u: 0", i);
		app(&pos, line);
		(void)snprintk(line, sizeof(line), "Tearing %u: 00", i);
		app(&pos, line);
	}
	(void)snprintk(line, sizeof(line), "Pages total: %u", max + 1U);
	app(&pos, line);
	(void)snprintk(line, sizeof(line), "Pages read: %u", max + 1U);
	app(&pos, line);
	for (uint32_t i = 0U; i <= max; i++) {
		(void)snprintk(line, sizeof(line), "Page %u: 00 00 00 00", i);
		app(&pos, line);
	}
	expect_text("page beyond MAX_PAGES", edit, pos, -ENOTSUP, 19U + max);
}

/* A final line without '\n' still loads (positive). */
ZTEST(device_file_ul, test_final_line_without_lf)
{
	const struct fixture *fx = &fixtures[FX_ULC];
	const size_t n = text_edit(edit, sizeof(edit), fx->text, fx->len,
				   "Failed authentication attempts",
				   "Failed authentication attempts: 7");
	uint32_t at = 0U;

	zassert_true(n > 0U);
	zassert_equal(edit[n - 1U], '\n', "the edit ends the file with LF");
	zassert_ok(text_parse(&dev2, edit, n, &at));
	expect_text("no final LF", edit, n - 1U, 0, 0U);
	zassert_true(mimc_card_is_equal(&dev1, &dev2));
	zassert_equal(dev1.data.mf_ultralight.auth_attempts, 7U, "last line lost");
}

/* ---- lines in parts ---- */

/* Insert @p line (no '\n') before the first line starting with @p before.
 * @return the new length in edit (asserts it fits). */
static size_t insert_line(const struct fixture *fx, const char *before, const char *line)
{
	const size_t nl = strlen(line);
	const size_t nb = strlen(before);
	size_t pos = 0U;

	while (pos < fx->len) {
		if (((fx->len - pos) >= nb) && (memcmp(&fx->text[pos], before, nb) == 0)) {
			break;
		}
		const char *n = memchr(&fx->text[pos], '\n', fx->len - pos);

		zassert_not_null(n);
		pos = (size_t)(n - fx->text) + 1U;
	}
	zassert_true(pos < fx->len, "no line '%s'", before);
	zassert_true((fx->len + nl + 1U) <= sizeof(edit));
	(void)memcpy(edit, fx->text, pos);
	(void)memcpy(&edit[pos], line, nl);
	edit[pos + nl] = '\n';
	(void)memcpy(&edit[pos + nl + 1U], &fx->text[pos], fx->len - pos);
	return fx->len + nl + 1U;
}

static uint32_t line_of(const char *text, size_t n, const char *what)
{
	uint32_t line = 1U;
	const char *hit;

	zassert_true(n < sizeof(edit));
	edit[n] = '\0';
	hit = strstr(text, what);
	zassert_not_null(hit);
	for (const char *c = text; c < hit; c++) {
		line += (*c == '\n') ? 1U : 0U;
	}
	return line;
}

static char longl[4001];

/* Fails if a 300-byte "Page 4:" line (an Ultralight key that is never long)
 * is not -EMSGSIZE at that line, given whole (parse_line) or as its first
 * 255 bytes and then 7-byte parts, or the device is not reset. */
ZTEST(device_file_ul, test_long_line_on_ultralight_is_emsgsize)
{
	const struct fixture *fx = &fixtures[FX_UL11];
	size_t pos = 10U;
	size_t n;
	uint32_t line;
	uint32_t at = 0U;

	(void)memcpy(longl, "Page 4: 00", 10U);
	while ((pos + 3U) <= 300U) {
		(void)memcpy(&longl[pos], " 00", 3U);
		pos += 3U;
	}
	longl[pos] = '\0';
	n = text_edit(edit, sizeof(edit), fx->text, fx->len, "Page 4:", longl);
	zassert_true(n > 0U);
	line = line_of(edit, n, "Page 4:");

	zassert_equal(text_parse_parts(&dev2, edit, n, 7U, &at), -EMSGSIZE);
	zassert_equal(at, line, "error at line %u, want %u", at, line);
	zassert_mem_equal(&dev2, &empty, sizeof(dev2));
	zassert_equal(text_parse(&dev2, edit, n, &at), -EMSGSIZE, "whole line");
	zassert_equal(at, line);
}

/* Fails if a long line of a key Ultralight does not know (4000 bytes, in the
 * body) or a long comment (1000 bytes, before "Device type" and in the body)
 * is not skipped as a short one is.
 */
ZTEST(device_file_ul, test_long_unknown_key_and_comment_skipped)
{
	const struct fixture *fx = &fixtures[FX_UL11];
	uint32_t at = 0U;
	size_t n;

	zassert_ok(text_parse(&dev1, fx->text, fx->len, &at));

	(void)memset(longl, 'A', 4000U);
	(void)memcpy(longl, "Unknown: ", 9U);
	longl[4000] = '\0';
	n = insert_line(fx, "Page 0:", longl);
	zassert_ok(text_parse_parts(&dev2, edit, n, 7U, &at), "at line %u", at);
	zassert_true(mimc_card_is_equal(&dev1, &dev2));

	(void)memset(longl, 'c', 1000U);
	longl[0] = '#';
	longl[1000] = '\0';
	n = insert_line(fx, "Version:", longl);
	zassert_ok(text_parse_parts(&dev2, edit, n, 64U, &at), "at line %u", at);
	zassert_true(mimc_card_is_equal(&dev1, &dev2));
	n = insert_line(fx, "Page 3:", longl);
	zassert_ok(text_parse_parts(&dev2, edit, n, 255U, &at), "at line %u", at);
	zassert_true(mimc_card_is_equal(&dev1, &dev2));
}

/* Fails if a long line before "Device type" (a header line) loads, or a long
 * body line whose first part holds no "Key:", or a key over
 * MIMC_DEVICE_KEY_MAX, is not -EMSGSIZE. */
ZTEST(device_file_ul, test_long_header_or_keyless_line_is_emsgsize)
{
	struct mimc_card_parser p;
	const struct fixture *fx = &fixtures[FX_UL11];
	uint32_t at = 0U;
	size_t n;

	(void)memset(longl, 'A', 400U);
	(void)memcpy(longl, "Filetype: ", 10U);
	mimc_card_parse_begin(&p, &dev2);
	zassert_equal(mimc_card_parse_part(&p, longl, MIMC_DEVICE_LINE_MAX, false), -EMSGSIZE);
	zassert_equal(mimc_card_parse_error_line(&p), 1U);

	/* no ':' in the first part */
	(void)memset(longl, 'A', 400U);
	longl[300] = ':';
	longl[400] = '\0';
	n = insert_line(fx, "Page 0:", longl);
	zassert_equal(text_parse_parts(&dev2, edit, n, 7U, &at), -EMSGSIZE);
	zassert_equal(at, line_of(edit, n, "AAAA"));

}

/* Fails if a long line whose key is longer than MIMC_DEVICE_KEY_MAX (33 B and
 * 254 B) but unknown to Ultralight is not skipped, as the same key on a short
 * line is (N1: the key is looked up in the part, copied only to stream). */
ZTEST(device_file_ul, test_long_unknown_key_over_key_max_skipped)
{
	static const size_t keys[] = {MIMC_DEVICE_KEY_MAX + 1U, MIMC_DEVICE_LINE_MAX - 1U};
	const struct fixture *fx = &fixtures[FX_UL11];
	uint32_t at = 0U;
	size_t n;

	zassert_ok(text_parse(&dev1, fx->text, fx->len, &at));
	for (size_t i = 0U; i < ARRAY_SIZE(keys); i++) {
		(void)memset(longl, 'K', 400U);
		longl[keys[i]] = ':';
		longl[400] = '\0';
		n = insert_line(fx, "Page 0:", longl);
		zassert_ok(text_parse_parts(&dev2, edit, n, 7U, &at), "key %zu B: line %u",
			   keys[i], at);
		zassert_true(mimc_card_is_equal(&dev1, &dev2));
	}
}

/* Fails if a whole 255-byte line of a key Ultralight does not know (the
 * longest one-part line, as the Flipper Zero firmware's "Application IDs" at 27 apps) is not
 * skipped, with LF or CRLF. Through storage: storage_api
 * test_load_longest_line (255 B + LF, CRLF, none). */
ZTEST(device_file_ul, test_255_byte_unknown_key_line_skipped)
{
	static const char *const eols[] = {"", "\r"};
	const struct fixture *fx = &fixtures[FX_UL11];
	uint32_t at = 0U;
	size_t n;

	zassert_ok(text_parse(&dev1, fx->text, fx->len, &at));
	for (size_t i = 0U; i < ARRAY_SIZE(eols); i++) {
		(void)memset(longl, 'A', MIMC_DEVICE_LINE_MAX);
		(void)memcpy(longl, "Application IDs: ", 17U);
		(void)strcpy(&longl[MIMC_DEVICE_LINE_MAX], eols[i]);
		zassert_equal(strlen(longl), MIMC_DEVICE_LINE_MAX + strlen(eols[i]));
		n = insert_line(fx, "Page 0:", longl);
		zassert_ok(text_parse(&dev2, edit, n, &at), "eol %zu: line %u", i, at);
		zassert_true(mimc_card_is_equal(&dev1, &dev2));
	}
}

ZTEST_SUITE(device_file_ul, NULL, NULL, before, NULL, NULL);
