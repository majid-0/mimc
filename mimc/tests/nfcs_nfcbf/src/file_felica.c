/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* Tier 1: the ".nfc" file (Flipper data format versions 1..4). */

#include <errno.h>
#include <stdio.h>
#include <string.h>

#include <zephyr/ztest.h>

#include "proto_fixtures.h"
#include "protocols/felica/felica_file.h"
#include "loader.h"

static struct felica_data a;
static struct felica_data b;
static char text1[FELICA_FILE_TEXT_MAX + 512U];

/* The v1 file (all Lite, no IC Type) loads to the same model as the v4 copy
 * of the same card. */
ZTEST(felica_file, test_v1_fixture_loads_equal_to_v4)
{
	zassert_ok(fx_load(&a, "felica_v1"));
	zassert_ok(fx_load(&b, "felica_lite_v4"));
	zassert_true(felica_is_equal(&a, &b));
	zassert_equal(a.workflow, FELICA_WORKFLOW_LITE);
	zassert_equal(a.blocks_total, 28U);
	zassert_equal(a.blocks_read, 28U);
	zassert_equal(a.lite[1].data[0], 0x00U);
	zassert_equal(a.lite[1].data[1], 0x11U);
	zassert_equal(a.lite[27].sf1, 0U);
}

/* Save then load is the identity, and the v4 fixtures are exactly what save
 * writes (the "Directory Tree" is not written). */
ZTEST(felica_file, test_lite_round_trip_and_text_is_the_fixture)
{
	const struct proto_fixture *fx = proto_fixture_get("felica_lite_v4");
	int n;

	zassert_not_null(fx);
	zassert_ok(fx_load(&a, "felica_v1"));
	n = fx_save(&a, text1, sizeof(text1));
	zassert_true(n > 0);
	zassert_equal((size_t)n, fx->len);
	zassert_mem_equal(text1, fx->text, fx->len);
	zassert_ok(fx_load_text(&b, text1, (size_t)n));
	zassert_true(felica_is_equal(&a, &b));
	zassert_true((size_t)n <= FELICA_FILE_TEXT_MAX + 320U, "bound %u", (unsigned int)n);
}

ZTEST(felica_file, test_standard_round_trip_and_text_is_the_fixture)
{
	const struct proto_fixture *fx = proto_fixture_get("felica_standard");
	int n;

	zassert_not_null(fx);
	zassert_ok(fx_load(&a, "felica_standard"));
	zassert_equal(a.workflow, FELICA_WORKFLOW_STANDARD);
	zassert_equal(a.system_count, 1U);
	zassert_equal(a.system[0].code, 0x0003U);
	zassert_equal(a.system[0].key_version, 0x0000U);
	zassert_equal(a.system[0].area_count, 1U);
	zassert_equal(a.system[0].area[0].end, 0x07FFU);
	zassert_equal(a.system[0].service_count, 2U);
	zassert_equal(a.system[0].service[0].code, 0x090FU);
	zassert_equal(a.system[0].service[0].attr & FELICA_ATTR_PUBLIC, FELICA_ATTR_PUBLIC);
	zassert_equal(a.system[0].service[1].code, 0x1008U);
	zassert_equal(a.system[0].service[1].attr & FELICA_ATTR_PUBLIC, 0U);
	zassert_equal(a.public_count, 3U);
	zassert_equal(a.system[0].public_count, 3U);
	zassert_equal(a.pub[2].service_code, 0x090FU);
	zassert_equal(a.pub[2].index, 2U);
	zassert_equal(a.pub[2].block.data[0], 0xA0U);
	n = fx_save(&a, text1, sizeof(text1));
	zassert_true(n > 0);
	zassert_equal((size_t)n, fx->len);
	zassert_mem_equal(text1, fx->text, fx->len);
	zassert_ok(fx_load_text(&b, text1, (size_t)n));
	zassert_true(felica_is_equal(&a, &b));
}

/* A Flipper-saved Standard file carries a "Directory Tree" whose lines have no
 * ':' ; they are skipped until the next key, and the card loads equal. */
ZTEST(felica_file, test_directory_tree_lines_skipped_on_load)
{
	zassert_ok(fx_load(&a, "felica_standard"));
	zassert_ok(fx_load(&b, "felica_standard_tree"));
	zassert_true(felica_is_equal(&a, &b));
	/* saving drops the tree */
	zassert_true(fx_save(&b, text1, sizeof(text1)) > 0);
	zassert_is_null(strstr(text1, "Directory Tree"));
}

ZTEST(felica_file, test_stray_line_outside_a_tree_is_refused)
{
	static const char bad[] =
		"Filetype: Flipper NFC device\nVersion: 4\nDevice type: FeliCa\n"
		"Data format version: 4\nthis line has no colon\n";

	zassert_equal(fx_load_text(&a, bad, sizeof(bad) - 1U), -EBADMSG);
}

/* Versions 2 and 3 predate the key versions: the loader keeps FFFF. */
ZTEST(felica_file, test_older_versions_load_with_unknown_key_versions)
{
	const struct proto_fixture *fx = proto_fixture_get("felica_standard");
	static char v2[1024];
	static const char *const find = "Data format version: 4";
	const char *at = strstr(fx->text, find);
	size_t head;
	size_t o = 0U;

	zassert_not_null(at);
	head = (size_t)(at - fx->text);
	/* a v2 file: "System 00: 0003 |", areas and services without key versions */
	(void)memcpy(v2, fx->text, head);
	o = head;
	o += (size_t)snprintf(&v2[o], sizeof(v2) - o,
			      "Data format version: 2\n"
			      "Manufacture id: 01 2E 4A 3B 5C 6D 7E 8F\n"
			      "Manufacture parameter: 05 01 00 10 00 00 4B 4B\n"
			      "System found: 1\n"
			      "System 00: 0003\n"
			      "Area found: 1\n"
			      "Area 000: | Code 0000 | Services #000-#001 |\n"
			      "Service found: 1\n"
			      "Service 000: | Code 090F | Attrib. 0F |\n"
			      "Public blocks read: 1\n"
			      "Block 0000: | Service code 090F | Block index 00 | Data: "
			      "00 01 02 03 04 05 06 07 08 09 0A 0B 0C 0D 0E 0F |\n");
	zassert_ok(fx_load_text(&a, v2, o));
	zassert_equal(a.system[0].key_version, FELICA_KEY_VERSION_UNKNOWN);
	zassert_equal(a.system[0].area[0].end, FELICA_KEY_VERSION_UNKNOWN);
	zassert_equal(a.system[0].area[0].key_version, FELICA_KEY_VERSION_UNKNOWN);
	zassert_equal(a.system[0].service[0].key_version, FELICA_KEY_VERSION_UNKNOWN);
	zassert_equal(a.public_count, 1U);
}

ZTEST(felica_file, test_missing_or_out_of_order_keys_are_refused)
{
	static const char no_pmm[] = "Device type: FeliCa\nData format version: 4\n"
				     "Manufacture id: 01 02 03 04 05 06 07 08\n";
	static const char v5[] = "Data format version: 5\n";
	static const char order[] =
		"Data format version: 4\nManufacture id: 01 02 03 04 05 06 07 08\n"
		"Manufacture parameter: 00 F1 00 00 00 00 00 00\n"
		"Blocks total: 2\nBlocks read: 2\n"
		"Block 1: 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00\n";
	const struct proto_fixture *fx = proto_fixture_get("felica_lite_v4");
	const char *blk2 = strstr(fx->text, "Block 2:");

	zassert_not_null(blk2);
	/* truncated before Block 2: Block n < total missing */
	zassert_equal(fx_load_text(&a, fx->text, (size_t)(blk2 - fx->text)), -EBADMSG);
	zassert_equal(fx_load_text(&a, no_pmm, sizeof(no_pmm) - 1U), -EBADMSG);
	zassert_equal(fx_load_text(&a, v5, sizeof(v5) - 1U), -EBADMSG);
	zassert_equal(fx_load_text(&a, order, sizeof(order) - 1U), -EBADMSG);
}

ZTEST(felica_file, test_save_refuses_a_model_over_the_ceilings)
{
	zassert_ok(fx_load(&a, "felica_standard"));
	a.public_count = (uint16_t)(CONFIG_MIMC_FELICA_MAX_PUBLIC_BLOCKS + 1);
	zassert_equal(fx_save(&a, text1, sizeof(text1)), -EFBIG);
}

ZTEST_SUITE(felica_file, NULL, NULL, NULL, NULL, NULL);
