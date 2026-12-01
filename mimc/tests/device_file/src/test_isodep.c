/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* ".nfc" text of the ISO-DEP family through struct mimc_card: every
 * fixture is loaded through mimc_card_parse_part, saved
 * with mimc_card_serialize, loaded again and saved again; the two texts are
 * equal byte for byte and the devices are equal. The legacy one-line "ATS"
 * fixtures load to the same card as their current-key twins. The text bound
 * the RAM storage slot is asserted against is the largest of the protocols
 * of this build. */

#include <errno.h>
#include <string.h>

#include <zephyr/sys/util.h>
#include <zephyr/ztest.h>

#include <mimc/mimc_device.h>

#include "device/mimc_device_text_max.h"
#include "isodep_fixtures.h"
#include "text.h"

/* Parts of this many bytes after a long line's first part. */
#define PART_CHUNK 61U

struct isodep_case {
	const char *fixture;
	uint8_t protocol;
	size_t text_max; /* the protocol's <P>_FILE_TEXT_MAX */
};

static const struct isodep_case cases[] = {
	{"iso4a_sample", MIMC_PROTOCOL_ISO14443_4A, MIMC_DEVICE_TEXT_MAX_BASE},
	{"type4_uri", MIMC_PROTOCOL_TYPE4, TYPE4_FILE_TEXT_MAX(CONFIG_MIMC_TYPE4_NDEF_MAX)},
	{"type4_empty", MIMC_PROTOCOL_TYPE4, TYPE4_FILE_TEXT_MAX(CONFIG_MIMC_TYPE4_NDEF_MAX)},
	{"desfire_ev1", MIMC_PROTOCOL_MF_DESFIRE, MF_DESFIRE_FILE_TEXT_MAX},
	{"desfire_2app", MIMC_PROTOCOL_MF_DESFIRE, MF_DESFIRE_FILE_TEXT_MAX},
	{"emv_visa", MIMC_PROTOCOL_EMV, EMV_FILE_TEXT_MAX},
	{"aliro_sample", MIMC_PROTOCOL_ALIRO, ALIRO_FILE_TEXT_MAX},
};

static struct mimc_card dev_a;
static struct mimc_card dev_b;
#define t1 text_buf_a /* shared (text.h) */
#define t2 text_buf_b

static const struct isodep_fixture *fx(const char *name)
{
	const struct isodep_fixture *f = isodep_fixture_get(name);

	zassert_not_null(f, "fixture %s not embedded", name);
	return f;
}

static void load_fixture(struct mimc_card *dev, const char *name)
{
	const struct isodep_fixture *f = fx(name);
	uint32_t line = 0U;
	const int ret = text_parse_parts(dev, f->text, f->len, PART_CHUNK, &line);

	zassert_ok(ret, "%s: %d at line %u", name, ret, line);
}

/* Fails unless every fixture survives load -> save -> load -> save
 * unchanged: the device is equal and the second text is the first. */
ZTEST(device_file_isodep, test_isodep_fixtures_round_trip)
{
	for (size_t i = 0U; i < ARRAY_SIZE(cases); i++) {
		const struct isodep_case *c = &cases[i];
		uint32_t line = 0U;

		load_fixture(&dev_a, c->fixture);
		zassert_equal(mimc_card_protocol(&dev_a), c->protocol, "%s", c->fixture);
		zassert_ok(text_save(&dev_a, &t1), "%s save", c->fixture);
		zassert_true(t1.len <= c->text_max, "%s: %u B over the protocol bound %u B",
			     c->fixture, (unsigned int)t1.len, (unsigned int)c->text_max);
		zassert_ok(text_parse_parts(&dev_b, t1.buf, t1.len, PART_CHUNK, &line),
			   "%s reload at line %u", c->fixture, line);
		zassert_true(mimc_card_is_equal(&dev_a, &dev_b), "%s", c->fixture);
		zassert_ok(text_save(&dev_b, &t2), "%s save 2", c->fixture);
		zassert_equal(t1.len, t2.len, "%s", c->fixture);
		zassert_mem_equal(t1.buf, t2.buf, t1.len, "%s", c->fixture);
		TC_PRINT("%s: %u B of text\n", c->fixture, (unsigned int)t1.len);
	}
}

/* Fails unless the legacy one-line "ATS" files load to the same card as
 * their current-key twins and are saved in the current keys.
 */
ZTEST(device_file_isodep, test_isodep_legacy_ats_fixtures_equal_current)
{
	static const char *const pairs[][2] = {
		{"iso4a_legacy", "iso4a_sample"},
		{"desfire_legacy", "desfire_ev1"},
	};

	for (size_t i = 0U; i < ARRAY_SIZE(pairs); i++) {
		load_fixture(&dev_a, pairs[i][0]);
		load_fixture(&dev_b, pairs[i][1]);
		zassert_true(mimc_card_is_equal(&dev_a, &dev_b), "%s", pairs[i][0]);
		zassert_ok(text_save(&dev_a, &t1));
		zassert_is_null(strstr(text_cstr(&t1), "\nATS:"), "%s saved legacy", pairs[i][0]);
		zassert_not_null(strstr(text_cstr(&t1), "\nT0: 75\n"), "%s", pairs[i][0]);
	}
}

/* Fails unless a Type 4 file declaring more than NDEF_MAX bytes is refused as
 * a card larger than this build (the size limit applies to reads, not to files).
 */
ZTEST(device_file_isodep, test_type4_file_over_ndef_max_enotsup)
{
	const struct isodep_fixture *f = fx("type4_1200");
	uint32_t line = 0U;
	const int ret = text_parse_parts(&dev_a, f->text, f->len, PART_CHUNK, &line);

	if (CONFIG_MIMC_TYPE4_NDEF_MAX >= 1200) {
		zassert_ok(ret);
	} else {
		zassert_equal(ret, -ENOTSUP, "%d at line %u", ret, line);
		zassert_equal(mimc_card_protocol(&dev_a), MIMC_PROTOCOL_INVALID);
	}
}

/* Fails if the text bound behind the RAM slot assert (mimc_device_file.c) is
 * below the largest <P>_FILE_TEXT_MAX of this build's UL and ISO-DEP protocols (the
 * other protocols' bounds may raise it: test_more_protocols.c asserts the equality), or the slot is
 * below it. */
ZTEST(device_file_isodep, test_ram_slot_holds_largest_text_of_each_protocol)
{
	size_t largest = MIMC_DEVICE_TEXT_MAX_BASE;

#if defined(CONFIG_MIMC_MF_ULTRALIGHT)
	largest = MAX(largest, (size_t)MF_UL_FILE_TEXT_MAX(MF_UL_FILE_TEXT_PAGES));
#endif
#if defined(CONFIG_MIMC_TYPE4)
	largest = MAX(largest, (size_t)TYPE4_FILE_TEXT_MAX(CONFIG_MIMC_TYPE4_NDEF_MAX));
#endif
#if defined(CONFIG_MIMC_MF_DESFIRE)
	largest = MAX(largest, (size_t)MF_DESFIRE_FILE_TEXT_MAX);
#endif
#if defined(CONFIG_MIMC_EMV)
	largest = MAX(largest, (size_t)EMV_FILE_TEXT_MAX);
#endif
#if defined(CONFIG_MIMC_ALIRO)
	largest = MAX(largest, (size_t)ALIRO_FILE_TEXT_MAX);
#endif
	TC_PRINT("largest .nfc text of this build: %u B\n", (unsigned int)largest);
	zassert_true((size_t)MIMC_DEVICE_FILE_TEXT_MAX >= largest);
#if defined(CONFIG_MIMC_STORAGE_RAM)
	zassert_true((size_t)CONFIG_MIMC_STORAGE_RAM_SLOT_SIZE >= largest);
#endif
}

ZTEST_SUITE(device_file_isodep, NULL, NULL, NULL, NULL, NULL);
