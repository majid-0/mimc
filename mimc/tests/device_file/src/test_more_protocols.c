/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* ".nfc" text of the Classic, 15693, SLIX, FeliCa and 3B/4B protocols through
 * struct mimc_card: every such fixture is loaded through mimc_card_parse_part,
 * saved with mimc_card_serialize, compared with the file it came from (the
 * "#" lines and the Version line aside), loaded again and is_equal. Legacy
 * names, the FeliCa "Directory Tree" text lines and the text bound the RAM
 * storage slot is asserted against are checked here too. */

#include <errno.h>
#include <string.h>

#include <zephyr/sys/util.h>
#include <zephyr/ztest.h>

#include <mimc/mimc_device.h>

#include "device/mimc_device_text_max.h"
#include "proto_fixtures.h"
#include "text.h"

/* Parts of this many bytes after a long line's first part. */
#define PART_CHUNK 61U

#define LIT(s) (s), (sizeof(s) - 1U)

struct proto_case {
	const char *fixture;
	uint8_t protocol;
	size_t text_max; /* the protocol's bound inside mimc_device_text_max.h */
	bool exact;      /* the saved text equals the file (the "#" lines and Version aside) */
};

static const struct proto_case cases[] = {
	{"mfc_1k_4b", MIMC_PROTOCOL_MF_CLASSIC, MIMC_DEVICE_TEXT_MAX_CLASSIC, true},
	{"mfc_1k_7b", MIMC_PROTOCOL_MF_CLASSIC, MIMC_DEVICE_TEXT_MAX_CLASSIC, true},
	{"mfc_mini_4b", MIMC_PROTOCOL_MF_CLASSIC, MIMC_DEVICE_TEXT_MAX_CLASSIC, true},
	{"mfc_1k_partial", MIMC_PROTOCOL_MF_CLASSIC, MIMC_DEVICE_TEXT_MAX_CLASSIC, true},
#if CONFIG_MIMC_MF_CLASSIC_MAX_BLOCKS >= 256
	{"mfc_4k_4b", MIMC_PROTOCOL_MF_CLASSIC, MIMC_DEVICE_TEXT_MAX_CLASSIC, true},
#endif
	{"b3_sample", MIMC_PROTOCOL_ISO14443_3B, MIMC_DEVICE_TEXT_MAX_BASE, true},
	{"b3_nodep", MIMC_PROTOCOL_ISO14443_3B, MIMC_DEVICE_TEXT_MAX_BASE, true},
	{"b4_sample", MIMC_PROTOCOL_ISO14443_4B, MIMC_DEVICE_TEXT_MAX_BASE, true},
	{"felica_lite", MIMC_PROTOCOL_FELICA, MIMC_DEVICE_TEXT_MAX_FELICA, true},
	{"felica_standard", MIMC_PROTOCOL_FELICA, MIMC_DEVICE_TEXT_MAX_FELICA, true},
	/* Data format version 1: saved in the current format */
	{"felica_v1", MIMC_PROTOCOL_FELICA, MIMC_DEVICE_TEXT_MAX_FELICA, false},
	{"v_sample", MIMC_PROTOCOL_ISO15693_3, MIMC_DEVICE_TEXT_MAX_15693, true},
	{"v_64x8", MIMC_PROTOCOL_ISO15693_3, MIMC_DEVICE_TEXT_MAX_15693, true},
	{"slix_protected", MIMC_PROTOCOL_SLIX, MIMC_DEVICE_TEXT_MAX_SLIX, true},
	{"slix2_privacy", MIMC_PROTOCOL_SLIX, MIMC_DEVICE_TEXT_MAX_SLIX, true},
	{"slix_cap_default", MIMC_PROTOCOL_SLIX, MIMC_DEVICE_TEXT_MAX_SLIX, true},
};

static struct mimc_card dev_a;
static struct mimc_card dev_b;
#define t1 text_buf_a /* shared (text.h) */
#define t2 text_buf_b

static const struct proto_fixture *fx(const char *name)
{
	const struct proto_fixture *f = proto_fixture_get(name);

	zassert_not_null(f, "fixture %s not embedded", name);
	return f;
}

static int load_fixture_err(struct mimc_card *dev, const char *name, uint32_t *line)
{
	const struct proto_fixture *f = fx(name);

	return text_parse_parts(dev, f->text, f->len, PART_CHUNK, line);
}

static void load_fixture(struct mimc_card *dev, const char *name)
{
	uint32_t line = 0U;
	const int ret = load_fixture_err(dev, name, &line);

	zassert_ok(ret, "%s: %d at line %u", name, ret, line);
}

/* Fails unless every fixture survives load -> save -> compare with the
 * file -> load -> is_equal -> save, with the second text equal to the first. */
ZTEST(device_file_more_protocols, test_more_protocols_fixtures_round_trip)
{
	for (size_t i = 0U; i < ARRAY_SIZE(cases); i++) {
		const struct proto_case *c = &cases[i];
		const struct proto_fixture *f = fx(c->fixture);
		uint32_t line = 0U;

		load_fixture(&dev_a, c->fixture);
		zassert_equal(mimc_card_protocol(&dev_a), c->protocol, "%s", c->fixture);
		zassert_ok(text_save(&dev_a, &t1), "%s save", c->fixture);
		zassert_true(t1.len <= c->text_max, "%s: %u B over the protocol bound %u B",
			     c->fixture, (unsigned int)t1.len, (unsigned int)c->text_max);
		if (c->exact) {
			zassert_true(text_same_ignoring_comments(f->text, f->len, t1.buf, t1.len),
				     "%s: the saved text differs from the file", c->fixture);
		}
		zassert_ok(text_parse_parts(&dev_b, t1.buf, t1.len, PART_CHUNK, &line),
			   "%s reload at line %u", c->fixture, line);
		zassert_true(mimc_card_is_equal(&dev_a, &dev_b), "%s", c->fixture);
		zassert_ok(text_save(&dev_b, &t2), "%s save 2", c->fixture);
		zassert_equal(t1.len, t2.len, "%s", c->fixture);
		zassert_mem_equal(t1.buf, t2.buf, t1.len, "%s", c->fixture);
		TC_PRINT("%s: %u B of text\n", c->fixture, (unsigned int)t1.len);
	}
}

/* Fails if the text bound behind the RAM slot assert (mimc_device_file.c) is
 * not the largest bound of every protocol of this build, or
 * the 15693 / Classic bound drops the card that fits this build. */
ZTEST(device_file_more_protocols, test_ram_slot_holds_largest_text_of_each_protocol)
{
	size_t largest = MIMC_DEVICE_TEXT_MAX_BASE;

	largest = MAX(largest, (size_t)MIMC_DEVICE_TEXT_MAX_UL);
	largest = MAX(largest, (size_t)MIMC_DEVICE_TEXT_MAX_T4);
	largest = MAX(largest, (size_t)MIMC_DEVICE_TEXT_MAX_DF);
	largest = MAX(largest, (size_t)MIMC_DEVICE_TEXT_MAX_EMV);
	largest = MAX(largest, (size_t)MIMC_DEVICE_TEXT_MAX_ALIRO);
	largest = MAX(largest, (size_t)MIMC_DEVICE_TEXT_MAX_CLASSIC);
	largest = MAX(largest, (size_t)MIMC_DEVICE_TEXT_MAX_FELICA);
	largest = MAX(largest, (size_t)MIMC_DEVICE_TEXT_MAX_15693);
	largest = MAX(largest, (size_t)MIMC_DEVICE_TEXT_MAX_SLIX);
	zassert_equal(largest, (size_t)MIMC_DEVICE_FILE_TEXT_MAX);
	zassert_true((size_t)MIMC_DEVICE_TEXT_MAX_15693 >= (size_t)ISO15693_3_FILE_TEXT_MAX);
	zassert_true((size_t)MIMC_DEVICE_TEXT_MAX_SLIX >= (size_t)SLIX_FILE_TEXT_MAX);
	zassert_true((size_t)MIMC_DEVICE_TEXT_MAX_FELICA >= (size_t)FELICA_FILE_TEXT_MAX);
	zassert_true((size_t)MIMC_DEVICE_TEXT_MAX_CLASSIC >=
		     ((size_t)CONFIG_MIMC_MF_CLASSIC_MAX_BLOCKS * 59U));
	/* the comment of this build is counted. */
	zassert_equal((size_t)MIMC_PROTOCOL_TYPES_LEN,
		      (size_t)MIMC_PROTOCOL_TYPES_ISODEP_LEN + (size_t)MIMC_PROTOCOL_TYPES_P5_LEN);
#if defined(CONFIG_MIMC_STORAGE_RAM)
	zassert_true((size_t)CONFIG_MIMC_STORAGE_RAM_SLOT_SIZE >= largest);
#endif
}

/* Fails unless the comment line lists the six names once built:
 * in NFC_PROTOCOL_* order, after the ISO-DEP family names.
 */
ZTEST(device_file_more_protocols, test_types_comment_lists_the_six_names)
{
	load_fixture(&dev_a, "b3_sample");
	zassert_ok(text_save(&dev_a, &t1));
	zassert_not_null(strstr(text_cstr(&t1), TEXT_COMMENT_TYPES "\n"), "%s", t1.buf);
	zassert_not_null(strstr(t1.buf, ", Mifare Classic, ISO14443-3B, ISO14443-4B, FeliCa, "
					"ISO15693-3, SLIX\n"));
}

/* Carry-in 3: the 3B section comment is "<protocol name> specific data". */
ZTEST(device_file_more_protocols, test_3b_section_comment_uses_the_protocol_name)
{
	load_fixture(&dev_a, "b3_sample");
	zassert_ok(text_save(&dev_a, &t1));
	zassert_not_null(strstr(text_cstr(&t1), "\n# " MIMC_PROTOCOL_NAME_ISO14443_3B
						 " specific data\n"));
}

/* Fails unless the Flipper Zero firmware's pre-Version 4 names load: "ISO15693" is the 15693
 * device, "Mifare Classic" in a Version 3 file is Classic. */
ZTEST(device_file_more_protocols, test_legacy_device_type_names)
{
	static char v3[2048];
	static char v3b[2048];
	size_t n;
	uint32_t line = 0U;

	load_fixture(&dev_a, "v_sample");
	zassert_ok(text_save(&dev_a, &t1));
	n = text_edit(v3, sizeof(v3), t1.buf, t1.len, "Version:", "Version: 3");
	zassert_true(n > 0U);
	n = text_edit(v3b, sizeof(v3b), v3, n, "Device type:", "Device type: ISO15693");
	zassert_true(n > 0U);
	{
		const int r = text_parse_parts(&dev_b, v3b, n, PART_CHUNK, &line);

		zassert_ok(r, "ISO15693 v3: %d at line %u", r, line);
	}
	zassert_equal(mimc_card_protocol(&dev_b), MIMC_PROTOCOL_ISO15693_3);
	zassert_true(mimc_card_is_equal(&dev_a, &dev_b));
	/* The legacy name is not a Version 4 name. */
	n = text_edit(v3, sizeof(v3), t1.buf, t1.len, "Device type:", "Device type: ISO15693");
	zassert_true(n > 0U);
	zassert_equal(text_parse_parts(&dev_b, v3, n, PART_CHUNK, &line), -ENOTSUP);

	load_fixture(&dev_a, "mfc_mini_4b");
	zassert_ok(text_save(&dev_a, &t1));
	n = text_edit(v3, sizeof(v3), t1.buf, t1.len, "Version:", "Version: 3");
	zassert_true(n > 0U);
	zassert_ok(text_parse_parts(&dev_b, v3, n, PART_CHUNK, &line), "Classic v3 at line %u", line);
	zassert_equal(mimc_card_protocol(&dev_b), MIMC_PROTOCOL_MF_CLASSIC);
	zassert_true(mimc_card_is_equal(&dev_a, &dev_b));
}

/* Carry-in 5: a real Flipper-format FeliCa file with a "Directory Tree" value
 * loads: the tree's text lines have no "Key:" and are skipped, as a long tree
 * in parts too; the card equals the same card without the tree text. */
ZTEST(device_file_more_protocols, test_felica_directory_tree_real_file)
{
	uint32_t line = 0U;
	const struct proto_fixture *f = fx("felica_standard_tree");

	zassert_not_null(strstr(f->text, "\nDirectory Tree:"), "the fixture has a tree");
	zassert_ok(text_parse(&dev_a, f->text, f->len, &line), "whole lines, line %u", line);
	zassert_equal(mimc_card_protocol(&dev_a), MIMC_PROTOCOL_FELICA);
	zassert_ok(text_parse_parts(&dev_b, f->text, f->len, PART_CHUNK, &line),
		   "in parts, line %u", line);
	zassert_true(mimc_card_is_equal(&dev_a, &dev_b));
	/* the tree is not kept: the saved text has no tree lines, and reloads equal */
	zassert_ok(text_save(&dev_a, &t1));
	zassert_ok(text_parse(&dev_b, t1.buf, t1.len, &line), "reload line %u", line);
	zassert_true(mimc_card_is_equal(&dev_a, &dev_b));
}

/* Carry-in 5: the skip is only inside a Directory Tree value. Tree lines
 * without the key, and a tree line after a line that parses as a key, are
 * -EBADMSG at their line; so is a no-colon line in a header or in another
 * protocol's body. */
ZTEST(device_file_more_protocols, test_felica_tree_lines_only_inside_the_tree)
{
	static char edit[4096];
	const struct proto_fixture *f = fx("felica_standard_tree");
	uint32_t line = 0U;
	size_t n;

	/* the key removed: its tree lines are stray text */
	n = text_edit(edit, sizeof(edit), f->text, f->len, "Directory Tree:", "Zzz");
	zassert_true(n > 0U);
	zassert_equal(text_parse(&dev_a, edit, n, &line), -EBADMSG);
	zassert_equal(mimc_card_protocol(&dev_a), MIMC_PROTOCOL_INVALID);

	/* a key line inside the tree ends it: the next tree line is refused */
	n = text_edit(edit, sizeof(edit), f->text, f->len, "|- AREA_0000/", "Public blocks read: 3");
	zassert_true(n > 0U);
	zassert_equal(text_parse(&dev_a, edit, n, &line), -EBADMSG);

	/* another protocol's body: a no-colon line is still -EBADMSG */
	load_fixture(&dev_a, "b3_sample");
	zassert_ok(text_save(&dev_a, &t1));
	n = text_edit(edit, sizeof(edit), t1.buf, t1.len, "Application data:", "+++ stray");
	zassert_true(n > 0U);
	zassert_equal(text_parse(&dev_b, edit, n, &line), -EBADMSG);
	/* and in the header */
	n = text_edit(edit, sizeof(edit), t1.buf, t1.len, "Version:", "+++ stray");
	zassert_true(n > 0U);
	zassert_equal(text_parse(&dev_b, edit, n, &line), -EBADMSG);
}

static void before(void *fixture)
{
	ARG_UNUSED(fixture);
	mimc_card_reset(&dev_a);
	mimc_card_reset(&dev_b);
}

ZTEST_SUITE(device_file_more_protocols, NULL, NULL, before, NULL, NULL);
