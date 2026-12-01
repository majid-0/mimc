/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* Tier 1: ".nfc" loading into the Ultralight model (R2a §E.3):
 * the fixtures through mimc_kv + mf_ultralight_load_line, and the
 * line rules one key at a time. */

#include <errno.h>
#include <string.h>

#include <zephyr/ztest.h>

#include <mimc/protocols/mf_ultralight.h>

#include "fixtures.h"
#include "protocols/mf_ultralight/mf_ultralight_file.h"
#include "util/mimc_kv.h"

static struct mf_ultralight_data d;
static struct mf_ultralight_data before;

static int load(const char *text)
{
	struct mimc_kv_line l;

	zassert_ok(mimc_kv_parse_line(text, strlen(text), &l), "%s", text);
	return mf_ultralight_load_line(&d, &l, 4U);
}

/* Fails if any fixture does not load, or if the ATQA byte order is not
 * handled for both format versions (Ntag216 is Version 2, on-air order; the
 * others are 3/4, byte-swapped): all must end up {0x44, 0x00}.
 */
ZTEST(mf_ultralight_file, test_all_fixtures_load)
{
	static const uint8_t want_type[FX_COUNT] = {
		[FX_NTAG213_LOCKED] = MF_UL_TYPE_NTAG213, [FX_NTAG215] = MF_UL_TYPE_NTAG215,
		[FX_NTAG216] = MF_UL_TYPE_NTAG216,        [FX_UL11] = MF_UL_TYPE_UL11,
		[FX_UL21] = MF_UL_TYPE_UL21,              [FX_ULC] = MF_UL_TYPE_ULC,
		[FX_UL_AES] = MF_UL_TYPE_UL_AES,          [FX_UL_I2C_1K] = MF_UL_TYPE_NTAG_I2C_1K,
		[FX_NTAG210] = MF_UL_TYPE_NTAG210,        [FX_NTAG212] = MF_UL_TYPE_NTAG212,
		[FX_NANO] = MF_UL_TYPE_NANO,
#if defined(CONFIG_MIMC_MF_ULTRALIGHT_I2C_2K)
		[FX_UL_I2C_PLUS_2K] = MF_UL_TYPE_NTAG_I2C_PLUS_2K,
#endif
	};

	for (int i = 0; i < (int)FX_COUNT; i++) {
		const char *nm = fixtures[i].name;

		zassert_ok(fixture_load((enum fixture_id)i, &d), "%s", nm);
		zassert_equal(d.iso14443_3a.atqa[0], 0x44U, "%s", nm);
		zassert_equal(d.iso14443_3a.atqa[1], 0x00U, "%s", nm);
		zassert_equal(d.iso14443_3a.uid_len, 7U, "%s", nm);
		zassert_equal(d.iso14443_3a.sak, 0x00U, "%s", nm);
		zassert_equal(d.type, want_type[i], "%s: type %u", nm, d.type);
		zassert_equal(d.pages_total, mf_ultralight_pages_total(d.type), "%s", nm);
		zassert_equal(d.pages_read, d.pages_total, "%s", nm);
		zassert_equal(d.auth_attempts, 0U, "%s", nm);
	}
}

/* Fails if a value lands in the wrong field (spot checks on Ntag215, a
 * legacy "Device type" file with "Data format version: 1" and "Counter 2: 00").
 */
ZTEST(mf_ultralight_file, test_ntag215_values)
{
	static const uint8_t uid[7] = {0x04, 0x51, 0x5C, 0xFA, 0x6F, 0x73, 0x81};
	static const uint8_t ver[8] = {0x00, 0x04, 0x04, 0x02, 0x01, 0x00, 0x11, 0x03};
	static const uint8_t p131[4] = {0x00, 0x00, 0x00, 0x04};
	static const uint8_t p132[4] = {0x5F, 0x00, 0x00, 0x00};

	zassert_ok(fixture_load(FX_NTAG215, &d));
	zassert_mem_equal(d.iso14443_3a.uid, uid, sizeof(uid));
	zassert_mem_equal(d.version, ver, sizeof(ver));
	zassert_equal(d.signature[0], 0x42U);
	zassert_equal(d.signature[31], 0x6BU);
	zassert_mem_equal(d.page[131], p131, 4);
	zassert_mem_equal(d.page[132], p132, 4);
	zassert_equal(d.counter[2], 0U);
	zassert_equal(d.pages_total, 135U);
}

/* Fails if the v4 type key or the UL11 tearing flags are not read. */
ZTEST(mf_ultralight_file, test_ulc_and_ul11_values)
{
	zassert_ok(fixture_load(FX_ULC, &d));
	zassert_equal(d.type, MF_UL_TYPE_ULC);
	zassert_equal(d.pages_read, 48U);

	zassert_ok(fixture_load(FX_UL11, &d));
	for (size_t i = 0U; i < MF_UL_TEARING_NUM; i++) {
		zassert_equal(d.tearing[i], 0xBDU);
	}
}

/* Fails if counters are not 24-bit decimal values or the index is not checked. */
ZTEST(mf_ultralight_file, test_counter_lines)
{
	mf_ultralight_reset(&d);
	zassert_ok(load("Counter 1: 1193046"));
	zassert_equal(d.counter[1], 0x123456U);
	zassert_ok(load("Counter 0: 16777215"));
	zassert_equal(d.counter[0], 0xFFFFFFU);
	before = d;
	zassert_equal(load("Counter 0: 16777216"), -EBADMSG);
	zassert_equal(load("Counter 3: 1"), -EBADMSG);
	zassert_equal(load("Counter x: 1"), -EBADMSG);
	zassert_equal(load("Tearing 3: 00"), -EBADMSG);
	zassert_equal(load("Tearing 0: 00 01"), -EBADMSG);
	zassert_mem_equal(&d, &before, sizeof(d), "failed lines changed the model");
}

/* Fails if page lines are not range- and size-checked. */
ZTEST(mf_ultralight_file, test_page_lines)
{
	static const uint8_t p5[4] = {0x01, 0x02, 0x03, 0x04};
	char line[32];

	mf_ultralight_reset(&d);
	zassert_ok(load("Page 5: 01 02 03 04"));
	zassert_mem_equal(d.page[5], p5, 4);
	before = d;
	zassert_equal(load("Page 6: 01 02 03"), -EBADMSG);
	zassert_equal(load("Page 6: 01 02 03 04 05"), -EBADMSG);
	zassert_equal(load("Page x: 01 02 03 04"), -EBADMSG);
	zassert_equal(load("Page 5x: 01 02 03 04"), -EBADMSG);
	zassert_equal(load("Page 510: 01 02 03 04"), -EBADMSG);
	(void)snprintk(line, sizeof(line), "Page %u: 01 02 03 04",
		       (unsigned int)CONFIG_MIMC_MF_ULTRALIGHT_MAX_PAGES);
	zassert_equal(load(line), -ENOSPC);
	zassert_mem_equal(&d, &before, sizeof(d), "failed lines changed the model");
}

/* Fails if the page counts, versions, signature and type keys are not
 * checked, or if a non-Ultralight key is consumed.
 */
ZTEST(mf_ultralight_file, test_header_lines)
{
	mf_ultralight_reset(&d);
	zassert_ok(load("Pages total: 135"));
	zassert_equal(d.pages_total, 135U);
	zassert_equal(d.pages_read, 135U, "format v1 default: pages_read = total");
	zassert_ok(load("Pages read: 4"));
	zassert_equal(d.pages_read, 4U);
	zassert_ok(load("NTAG/Ultralight type: NTAG216"));
	zassert_equal(d.type, MF_UL_TYPE_NTAG216);
	zassert_ok(load("Device type: Mifare Ultralight 21"));
	zassert_equal(d.type, MF_UL_TYPE_UL21);
	zassert_ok(load("Device type: NTAG/Ultralight"));
	zassert_equal(d.type, MF_UL_TYPE_UL21, "the v4 protocol name keeps the type");
	zassert_ok(load("Data format version: 2"));
	zassert_ok(load("Failed authentication attempts: 3"));
	zassert_equal(d.auth_attempts, 3U);
	zassert_ok(load("UID: 04 11 22 33"), "3A keys are delegated");
	zassert_equal(d.iso14443_3a.uid_len, 4U);

	before = d;
	zassert_equal(load("Pages total: 511"), -EBADMSG);
	zassert_equal(load("Pages read: 511"), -EBADMSG);
	/* A well-formed type this build does not know is unsupported, not
	 * malformed (as an unknown "Device type"); an empty one is malformed. */
	zassert_equal(load("NTAG/Ultralight type: Mifare Classic 1K"), -ENOTSUP);
	zassert_equal(load("Device type: Mifare Classic"), -ENOTSUP);
	zassert_equal(load("NTAG/Ultralight type:"), -EBADMSG);
	zassert_equal(load("Mifare version: 00 04 04 02 01 00 11"), -EBADMSG);
	zassert_equal(load("Signature: 00"), -EBADMSG);
	zassert_equal(load("Data format version: x"), -EBADMSG);
	zassert_equal(load("SAK: 00 00"), -EBADMSG, "3A errors are passed up");
	zassert_mem_equal(&d, &before, sizeof(d), "failed lines changed the model");

	zassert_equal(load("Filetype: Flipper NFC device"), -ENOENT);
	zassert_equal(load("Pages: 1"), -ENOENT);
}

/* Without CONFIG_MIMC_MF_ULTRALIGHT_I2C_2K a 2K .nfc type is not known (the
 * card still reads as Origin); with it, the type is accepted.
 */
ZTEST(mf_ultralight_file, test_i2c_2k_type_line)
{
	mf_ultralight_reset(&d);
#if defined(CONFIG_MIMC_MF_ULTRALIGHT_I2C_2K)
	zassert_ok(load("NTAG/Ultralight type: NTAG I2C 2K"));
	zassert_equal(d.type, MF_UL_TYPE_NTAG_I2C_2K);
	zassert_ok(load("NTAG/Ultralight type: NTAG I2C Plus 2K"));
	zassert_equal(d.type, MF_UL_TYPE_NTAG_I2C_PLUS_2K);
#else
	zassert_equal(load("NTAG/Ultralight type: NTAG I2C 2K"), -ENOTSUP);
	zassert_equal(load("NTAG/Ultralight type: NTAG I2C Plus 2K"), -ENOTSUP);
	zassert_equal(d.type, MF_UL_TYPE_ORIGIN, "the unknown type left the model");
#endif
}

#if defined(CONFIG_MIMC_MF_ULTRALIGHT_I2C_2K)
/* Fails if the 492-page Plus 2K fixture does not load whole: the type, every
 * page (sector 1 pages included), the configuration page and the version.
 */
ZTEST(mf_ultralight_file, test_i2c_plus_2k_fixture)
{
	static const uint8_t ver[MF_UL_VERSION_SIZE] = {0x00, 0x04, 0x04, 0x05,
							0x02, 0x02, 0x15, 0x03};
	static const uint8_t p480[4] = {0xE0, 0x01, 0xBA, 0x3C};
	static const uint8_t p491[4] = {0xEB, 0x01, 0xB1, 0x3C};

	zassert_ok(fixture_load(FX_UL_I2C_PLUS_2K, &d));
	zassert_equal(d.type, MF_UL_TYPE_NTAG_I2C_PLUS_2K);
	zassert_equal(d.pages_total, 492U);
	zassert_equal(d.pages_read, 492U);
	zassert_mem_equal(d.version, ver, sizeof(ver));
	zassert_mem_equal(d.page[480], p480, MF_UL_PAGE_SIZE);
	zassert_mem_equal(d.page[491], p491, MF_UL_PAGE_SIZE);
	zassert_equal(d.page[227][MF_UL_CFG0_AUTH0], 0xFFU);
	zassert_equal(d.page[229][0], 0xFFU, "default password");
	zassert_equal(d.page[230][0], 0xA5U, "PACK");
}
#endif

ZTEST_SUITE(mf_ultralight_file, NULL, NULL, NULL, NULL, NULL);
