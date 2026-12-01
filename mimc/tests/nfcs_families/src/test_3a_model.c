/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* Tier 1: the 3A card model and its ".nfc" line loader. Pure functions. */

#include <errno.h>
#include <string.h>

#include <zephyr/ztest.h>

#include <mimc/protocols/iso14443_3a.h>

#include "protocols/iso14443_3a/iso14443_3a_file.h"
#include "util/mimc_kv.h"

static const struct iso14443_3a_data uid7_card = {
	.uid = {0x04U, 0x11U, 0x22U, 0x33U, 0x44U, 0x55U, 0x66U},
	.uid_len = 7U,
	.atqa = {0x44U, 0x00U},
	.sak = 0x00U,
};

static struct mimc_kv_line line(const char *text)
{
	struct mimc_kv_line l;

	zassert_ok(mimc_kv_parse_line(text, strlen(text), &l), "bad test line '%s'", text);
	return l;
}

/* Fails if reset leaves any byte set. */
ZTEST(nfcs_3a_model, test_reset_zeroes_everything)
{
	struct iso14443_3a_data d;
	static const struct iso14443_3a_data zero;

	(void)memset(&d, 0xA5, sizeof(d));
	iso14443_3a_reset(&d);
	zassert_mem_equal(&d, &zero, sizeof(d));
}

/* Fails if copy drops a field. */
ZTEST(nfcs_3a_model, test_copy_copies_all_fields)
{
	struct iso14443_3a_data d;

	iso14443_3a_reset(&d);
	iso14443_3a_copy(&d, &uid7_card);
	zassert_mem_equal(&d, &uid7_card, sizeof(d));
}

/* Fails if is_equal ignores a field, or compares UID bytes past uid_len. */
ZTEST(nfcs_3a_model, test_is_equal_fields_and_uid_len)
{
	struct iso14443_3a_data d = uid7_card;

	zassert_true(iso14443_3a_is_equal(&d, &uid7_card));
	d.uid[9] = 0xEEU; /* past uid_len: not part of the identity */
	zassert_true(iso14443_3a_is_equal(&d, &uid7_card));

	d = uid7_card;
	d.uid[6] ^= 1U;
	zassert_false(iso14443_3a_is_equal(&d, &uid7_card), "uid byte");
	d = uid7_card;
	d.uid_len = 4U;
	zassert_false(iso14443_3a_is_equal(&d, &uid7_card), "uid_len");
	d = uid7_card;
	d.atqa[1] = 0x01U;
	zassert_false(iso14443_3a_is_equal(&d, &uid7_card), "atqa");
	d = uid7_card;
	d.sak = 0x08U;
	zassert_false(iso14443_3a_is_equal(&d, &uid7_card), "sak");
}

/* Fails if a UID line of 4, 7 or 10 bytes is not loaded. */
ZTEST(nfcs_3a_model, test_load_uid_lengths)
{
	struct iso14443_3a_data d;
	struct mimc_kv_line l;
	static const uint8_t uid10[10] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10};

	iso14443_3a_reset(&d);
	l = line("UID: 04 AC 6B 72 BA 6C 80");
	zassert_ok(iso14443_3a_load_line(&d, &l, 3U));
	zassert_equal(d.uid_len, 7U);
	zassert_equal(d.uid[0], 0x04U);
	zassert_equal(d.uid[6], 0x80U);

	l = line("UID: DE AD BE EF");
	zassert_ok(iso14443_3a_load_line(&d, &l, 3U));
	zassert_equal(d.uid_len, 4U);
	zassert_equal(d.uid[3], 0xEFU);

	l = line("UID: 01 02 03 04 05 06 07 08 09 0A");
	zassert_ok(iso14443_3a_load_line(&d, &l, 3U));
	zassert_equal(d.uid_len, 10U);
	zassert_mem_equal(d.uid, uid10, sizeof(uid10));
}

/* Fails if a bad value is accepted or partly written. */
ZTEST(nfcs_3a_model, test_load_bad_values_leave_data_unchanged)
{
	static const char *const bad[] = {
		"UID: 01 02 03 04 05",          /* 5 bytes: no cascade level fits */
		"UID: 01 02 03 04 05 06 07 08 09 0A 0B",
		"UID: ",
		"UID: 0x 02 03 04",
		"ATQA: 44",
		"ATQA: 44 00 00",
		"ATQA: 4",
		"SAK: 00 00",
		"SAK: ",
	};
	struct iso14443_3a_data d = uid7_card;

	for (size_t i = 0U; i < ARRAY_SIZE(bad); i++) {
		const struct mimc_kv_line l = line(bad[i]);

		zassert_equal(iso14443_3a_load_line(&d, &l, 3U), -EBADMSG, "'%s'", bad[i]);
		zassert_mem_equal(&d, &uid7_card, sizeof(d), "'%s' wrote data", bad[i]);
	}
}

/* Fails if a key that is not UID/ATQA/SAK is consumed. */
ZTEST(nfcs_3a_model, test_load_other_keys_not_mine)
{
	static const char *const others[] = {
		"Version: 3", "Device type: NTAG215", "Pages total: 135", "uid: 04 11 22 33",
		"ATQA2: 00 44",
	};
	struct iso14443_3a_data d = uid7_card;

	for (size_t i = 0U; i < ARRAY_SIZE(others); i++) {
		const struct mimc_kv_line l = line(others[i]);

		zassert_equal(iso14443_3a_load_line(&d, &l, 3U), -ENOENT, "'%s'", others[i]);
	}
	zassert_mem_equal(&d, &uid7_card, sizeof(d));
}

/* Fails if the ATQA byte order does not follow the format version: on-air
 * order up to version 2, swapped from version 3. The six Ultralight fixtures
 * (versions 2, 3 and 4) all load as {0x44, 0x00}.
 */
ZTEST(nfcs_3a_model, test_load_atqa_version_rule)
{
	static const struct {
		uint32_t version;
		const char *text;
	} fixtures[] = {
		{2U, "ATQA: 44 00"}, /* Ntag216 */
		{3U, "ATQA: 00 44"}, /* Ntag213_locked, Ntag215, Ultralight_11, Ultralight_21 */
		{4U, "ATQA: 00 44"}, /* Ultralight_C */
	};
	struct iso14443_3a_data d;

	for (size_t i = 0U; i < ARRAY_SIZE(fixtures); i++) {
		const struct mimc_kv_line l = line(fixtures[i].text);

		iso14443_3a_reset(&d);
		zassert_ok(iso14443_3a_load_line(&d, &l, fixtures[i].version));
		zassert_equal(d.atqa[0], 0x44U, "v%u", fixtures[i].version);
		zassert_equal(d.atqa[1], 0x00U, "v%u", fixtures[i].version);
	}

	const struct mimc_kv_line l = line("ATQA: 04 00");

	zassert_ok(iso14443_3a_load_line(&d, &l, 1U));
	zassert_equal(d.atqa[0], 0x04U, "v1 is on-air order");
	zassert_ok(iso14443_3a_load_line(&d, &l, 3U));
	zassert_equal(d.atqa[0], 0x00U, "v3 is swapped");
	zassert_equal(d.atqa[1], 0x04U, "v3 is swapped");
}

/* Fails if SAK is not loaded. */
ZTEST(nfcs_3a_model, test_load_sak)
{
	struct iso14443_3a_data d;
	const struct mimc_kv_line l = line("SAK: 08");

	iso14443_3a_reset(&d);
	zassert_ok(iso14443_3a_load_line(&d, &l, 3U));
	zassert_equal(d.sak, 0x08U);
}

ZTEST_SUITE(nfcs_3a_model, NULL, NULL, NULL, NULL, NULL);
