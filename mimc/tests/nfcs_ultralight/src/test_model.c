/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* Tier 1: the Ultralight card model (R2a §E.1-8). Pure functions, no radio. */

#include <errno.h>
#include <string.h>

#include <zephyr/ztest.h>

#include <mimc/protocols/mf_ultralight.h>

#include "fixtures.h"
#include "protocols/mimc_protocols_test_support.h"

static struct mf_ultralight_data ma;
static struct mf_ultralight_data mb;

/* Fails if the Flipper Zero firmware's storage-size rule is not followed for a fixture's
 * GET_VERSION bytes (UL11, UL21, NTAG213/215/216).
 */
ZTEST(mf_ultralight_model, test_type_by_version_fixtures)
{
	static const struct {
		uint8_t v[MF_UL_VERSION_SIZE];
		uint8_t type;
	} cases[] = {
		{{0x00, 0x04, 0x03, 0x01, 0x01, 0x00, 0x0B, 0x03}, MF_UL_TYPE_UL11},
		{{0x00, 0x34, 0x21, 0x01, 0x01, 0x00, 0x0E, 0x03}, MF_UL_TYPE_UL21},
		{{0x00, 0x04, 0x04, 0x02, 0x01, 0x00, 0x0F, 0x03}, MF_UL_TYPE_NTAG213},
		{{0x00, 0x04, 0x04, 0x02, 0x01, 0x00, 0x11, 0x03}, MF_UL_TYPE_NTAG215},
		{{0x00, 0x04, 0x04, 0x02, 0x01, 0x00, 0x13, 0x03}, MF_UL_TYPE_NTAG216},
		{{0x00, 0x04, 0x03, 0x01, 0x02, 0x00, 0x0B, 0x03}, MF_UL_TYPE_NANO},
		{{0x00, 0x04, 0x03, 0x01, 0x04, 0x00, 0x0F, 0x03}, MF_UL_TYPE_UL_AES},
		{{0x00, 0x04, 0x04, 0x01, 0x01, 0x00, 0x0B, 0x03}, MF_UL_TYPE_NTAG210},
		{{0x00, 0x04, 0x04, 0x01, 0x01, 0x00, 0x0E, 0x03}, MF_UL_TYPE_NTAG212},
		{{0x00, 0x04, 0x04, 0x04, 0x01, 0x00, 0x0F, 0x03}, MF_UL_TYPE_NTAG213F},
		{{0x00, 0x04, 0x04, 0x04, 0x01, 0x00, 0x11, 0x03}, MF_UL_TYPE_NTAG215F},
		{{0x00, 0x04, 0x04, 0x04, 0x01, 0x00, 0x13, 0x03}, MF_UL_TYPE_NTAG216F},
		{{0x00, 0x04, 0x04, 0x05, 0x02, 0x02, 0x13, 0x03}, MF_UL_TYPE_NTAG_I2C_PLUS_1K},
#if defined(CONFIG_MIMC_MF_ULTRALIGHT_I2C_2K)
		{{0x00, 0x04, 0x04, 0x05, 0x02, 0x01, 0x15, 0x03}, MF_UL_TYPE_NTAG_I2C_2K},
		{{0x00, 0x04, 0x04, 0x05, 0x02, 0x02, 0x15, 0x03},
		 MF_UL_TYPE_NTAG_I2C_PLUS_2K},
#endif
	};

	for (size_t i = 0U; i < ARRAY_SIZE(cases); i++) {
		zassert_equal(mf_ultralight_type_by_version(cases[i].v), cases[i].type,
			      "case %u", (unsigned int)i);
	}
}

/* Fails if the corner cases of the rule drift from Flipper: storage 0x00 is
 * UL11, an unknown size is Origin, and NTAG I2C 2K maps to its row only with
 * CONFIG_MIMC_MF_ULTRALIGHT_I2C_2K (otherwise Origin, as before); Plus 512
 * has no page map and is always Origin.
 */
ZTEST(mf_ultralight_model, test_type_by_version_edges)
{
	const uint8_t zero_storage[MF_UL_VERSION_SIZE] = {0x00, 0x04, 0x03, 0x01,
							  0x01, 0x00, 0x00, 0x03};
	const uint8_t unknown[MF_UL_VERSION_SIZE] = {0x00, 0x04, 0x04, 0x02,
						     0x01, 0x00, 0x99, 0x03};
	const uint8_t i2c_1k[MF_UL_VERSION_SIZE] = {0x00, 0x04, 0x04, 0x05,
						    0x02, 0x01, 0x13, 0x03};
	const uint8_t i2c_2k[MF_UL_VERSION_SIZE] = {0x00, 0x04, 0x04, 0x05,
						    0x02, 0x01, 0x15, 0x03};
	const uint8_t i2c_plus_2k[MF_UL_VERSION_SIZE] = {0x00, 0x04, 0x04, 0x05,
							 0x02, 0x02, 0x15, 0x03};
	const uint8_t i2c_plus_512[MF_UL_VERSION_SIZE] = {0x00, 0x04, 0x04, 0x05,
							  0x02, 0x02, 0x12, 0x03};
	const uint8_t nano_wrong_storage[MF_UL_VERSION_SIZE] = {0x00, 0x04, 0x03, 0x01,
							       0x02, 0x00, 0x0F, 0x03};
	const uint8_t aes_wrong_major[MF_UL_VERSION_SIZE] = {0x00, 0x04, 0x03, 0x01,
							    0x03, 0x00, 0x0F, 0x03};

	zassert_equal(mf_ultralight_type_by_version(zero_storage), MF_UL_TYPE_UL11);
	zassert_equal(mf_ultralight_type_by_version(unknown), MF_UL_TYPE_ORIGIN);
	zassert_equal(mf_ultralight_type_by_version(i2c_1k), MF_UL_TYPE_NTAG_I2C_1K);
#if defined(CONFIG_MIMC_MF_ULTRALIGHT_I2C_2K)
	zassert_equal(mf_ultralight_type_by_version(i2c_2k), MF_UL_TYPE_NTAG_I2C_2K);
	zassert_equal(mf_ultralight_type_by_version(i2c_plus_2k),
		      MF_UL_TYPE_NTAG_I2C_PLUS_2K);
#else
	zassert_equal(mf_ultralight_type_by_version(i2c_2k), MF_UL_TYPE_ORIGIN);
	zassert_equal(mf_ultralight_type_by_version(i2c_plus_2k), MF_UL_TYPE_ORIGIN);
#endif
	zassert_equal(mf_ultralight_type_by_version(i2c_plus_512), MF_UL_TYPE_ORIGIN);
	zassert_equal(mf_ultralight_type_by_version(nano_wrong_storage), MF_UL_TYPE_ORIGIN);
	zassert_equal(mf_ultralight_type_by_version(aes_wrong_major), MF_UL_TYPE_ORIGIN);
}

/* Fails if a page count differs from the Flipper Zero firmware's feature table. */
ZTEST(mf_ultralight_model, test_pages_total_table)
{
	static const uint16_t want[MF_UL_TYPE_COUNT] = {
		[MF_UL_TYPE_ORIGIN] = 16U,  [MF_UL_TYPE_NTAG203] = 42U,
		[MF_UL_TYPE_ULC] = 48U,     [MF_UL_TYPE_UL11] = 20U,
		[MF_UL_TYPE_UL21] = 41U,    [MF_UL_TYPE_NTAG213] = 45U,
		[MF_UL_TYPE_NTAG215] = 135U, [MF_UL_TYPE_NTAG216] = 231U,
		[MF_UL_TYPE_NANO] = 14U, [MF_UL_TYPE_UL_AES] = 60U,
		[MF_UL_TYPE_NTAG210] = 20U, [MF_UL_TYPE_NTAG212] = 41U,
		[MF_UL_TYPE_NTAG213F] = 45U, [MF_UL_TYPE_NTAG215F] = 135U,
		[MF_UL_TYPE_NTAG216F] = 231U, [MF_UL_TYPE_NTAG_I2C_1K] = 231U,
		[MF_UL_TYPE_NTAG_I2C_PLUS_1K] = 236U,
#if defined(CONFIG_MIMC_MF_ULTRALIGHT_I2C_2K)
		[MF_UL_TYPE_NTAG_I2C_2K] = 485U,
		[MF_UL_TYPE_NTAG_I2C_PLUS_2K] = 492U,
#endif
	};

	for (uint8_t t = 0U; t < MF_UL_TYPE_COUNT; t++) {
		zassert_equal(mf_ultralight_pages_total(t), want[t], "type %u", t);
	}
	zassert_equal(mf_ultralight_pages_total(MF_UL_TYPE_COUNT), 0U);
}

/* Fails if a type name differs from the Flipper Zero firmware's device_name (the .nfc
 * "NTAG/Ultralight type" value and the shell's card type), or an unknown type
 * gets one. */
ZTEST(mf_ultralight_model, test_type_name)
{
	static const char *const want[MF_UL_TYPE_COUNT] = {
		[MF_UL_TYPE_ORIGIN] = "Mifare Ultralight",
		[MF_UL_TYPE_NTAG203] = "NTAG203",
		[MF_UL_TYPE_ULC] = "Mifare Ultralight C",
		[MF_UL_TYPE_UL11] = "Mifare Ultralight 11",
		[MF_UL_TYPE_UL21] = "Mifare Ultralight 21",
		[MF_UL_TYPE_NTAG213] = "NTAG213",
		[MF_UL_TYPE_NTAG215] = "NTAG215",
		[MF_UL_TYPE_NTAG216] = "NTAG216",
		[MF_UL_TYPE_NANO] = "Mifare Ultralight Nano",
		[MF_UL_TYPE_UL_AES] = "Mifare Ultralight AES",
		[MF_UL_TYPE_NTAG210] = "NTAG210",
		[MF_UL_TYPE_NTAG212] = "NTAG212",
		[MF_UL_TYPE_NTAG213F] = "NTAG213F",
		[MF_UL_TYPE_NTAG215F] = "NTAG215F",
		[MF_UL_TYPE_NTAG216F] = "NTAG216F",
		[MF_UL_TYPE_NTAG_I2C_1K] = "NTAG I2C 1K",
		[MF_UL_TYPE_NTAG_I2C_PLUS_1K] = "NTAG I2C Plus 1K",
#if defined(CONFIG_MIMC_MF_ULTRALIGHT_I2C_2K)
		[MF_UL_TYPE_NTAG_I2C_2K] = "NTAG I2C 2K",
		[MF_UL_TYPE_NTAG_I2C_PLUS_2K] = "NTAG I2C Plus 2K",
#endif
	};

	for (uint8_t t = 0U; t < MF_UL_TYPE_COUNT; t++) {
		zassert_str_equal(mf_ultralight_type_name(t), want[t], "type %u", t);
	}
	zassert_is_null(mf_ultralight_type_name(MF_UL_TYPE_COUNT));
	zassert_is_null(mf_ultralight_type_name(0xFFU));
}

/* Fails if a feature set or a config page differs from the Flipper Zero firmware's table. */
ZTEST(mf_ultralight_model, test_features_and_config_page)
{
	zassert_equal(mf_ultralight_features(MF_UL_TYPE_ORIGIN), MF_UL_F_COMPAT_WRITE);
	zassert_equal(mf_ultralight_features(MF_UL_TYPE_ULC),
		      MF_UL_F_COMPAT_WRITE | MF_UL_F_AUTHENTICATE);
	zassert_equal(mf_ultralight_features(MF_UL_TYPE_NTAG203),
		      MF_UL_F_COMPAT_WRITE | MF_UL_F_COUNTER_IN_MEM);
	zassert_equal(mf_ultralight_features(MF_UL_TYPE_UL11),
		      MF_UL_F_READ_VERSION | MF_UL_F_READ_SIGNATURE | MF_UL_F_READ_COUNTER |
			      MF_UL_F_CHECK_TEARING | MF_UL_F_FAST_READ | MF_UL_F_INC_COUNTER |
			      MF_UL_F_COMPAT_WRITE | MF_UL_F_PWD_AUTH | MF_UL_F_VCSL);
	zassert_equal(mf_ultralight_features(MF_UL_TYPE_UL21),
		      mf_ultralight_features(MF_UL_TYPE_UL11) | MF_UL_F_DYNAMIC_LOCK);
	for (uint8_t t = MF_UL_TYPE_NTAG213; t <= MF_UL_TYPE_NTAG216; t++) {
		zassert_equal(mf_ultralight_features(t),
			      MF_UL_F_READ_VERSION | MF_UL_F_READ_SIGNATURE |
				      MF_UL_F_READ_COUNTER | MF_UL_F_FAST_READ |
				      MF_UL_F_COMPAT_WRITE | MF_UL_F_PWD_AUTH |
				      MF_UL_F_SINGLE_COUNTER | MF_UL_F_ASCII_MIRROR |
				      MF_UL_F_DYNAMIC_LOCK,
			      "type %u", t);
	}
	zassert_equal(mf_ultralight_features(MF_UL_TYPE_COUNT), 0U);

	zassert_equal(mf_ultralight_config_page(MF_UL_TYPE_UL11), 16);
	zassert_equal(mf_ultralight_config_page(MF_UL_TYPE_UL21), 37);
	zassert_equal(mf_ultralight_config_page(MF_UL_TYPE_NTAG213), 41);
	zassert_equal(mf_ultralight_config_page(MF_UL_TYPE_NTAG215), 131);
	zassert_equal(mf_ultralight_config_page(MF_UL_TYPE_NTAG216), 227);
	zassert_equal(mf_ultralight_config_page(MF_UL_TYPE_UL_AES), 41);
	zassert_equal(mf_ultralight_config_page(MF_UL_TYPE_NTAG210), 16);
	zassert_equal(mf_ultralight_config_page(MF_UL_TYPE_NTAG212), 37);
	zassert_equal(mf_ultralight_config_page(MF_UL_TYPE_NTAG_I2C_1K), -ENOTSUP);
	zassert_equal(mf_ultralight_config_page(MF_UL_TYPE_NTAG_I2C_PLUS_1K), 227);
#if defined(CONFIG_MIMC_MF_ULTRALIGHT_I2C_2K)
	zassert_equal(mf_ultralight_features(MF_UL_TYPE_NTAG_I2C_2K),
		      MF_UL_F_READ_VERSION | MF_UL_F_FAST_READ | MF_UL_F_SECTOR_SELECT |
			      MF_UL_F_DYNAMIC_LOCK);
	zassert_equal(mf_ultralight_features(MF_UL_TYPE_NTAG_I2C_PLUS_2K),
		      MF_UL_F_READ_VERSION | MF_UL_F_READ_SIGNATURE | MF_UL_F_FAST_READ |
			      MF_UL_F_PWD_AUTH | MF_UL_F_SECTOR_SELECT | MF_UL_F_FAST_WRITE |
			      MF_UL_F_DYNAMIC_LOCK);
	zassert_equal(mf_ultralight_config_page(MF_UL_TYPE_NTAG_I2C_2K), -ENOTSUP);
	zassert_equal(mf_ultralight_config_page(MF_UL_TYPE_NTAG_I2C_PLUS_2K), 227);
#endif
	zassert_equal(mf_ultralight_config_page(MF_UL_TYPE_ORIGIN), -ENOTSUP);
	zassert_equal(mf_ultralight_config_page(MF_UL_TYPE_ULC), -ENOTSUP);
	zassert_equal(mf_ultralight_config_page(MF_UL_TYPE_NTAG203), -ENOTSUP);
	zassert_equal(mf_ultralight_config_page(MF_UL_TYPE_COUNT), -EINVAL);
}

/* Fails if the byte accessors read the wrong config byte or bit
 * (R2a §E.1-8: Ntag213_locked AUTH0=4 PROT=1; Ntag215 AUTH0=4 PROT=0
 * AUTHLIM=7; UL11 AUTH0=0xFF).
 */
ZTEST(mf_ultralight_model, test_config_accessors_on_fixtures)
{
	zassert_ok(fixture_load(FX_NTAG213_LOCKED, &ma));
	zassert_equal(mf_ultralight_auth0(&ma), 4U);
	zassert_true(mf_ultralight_prot(&ma));
	zassert_equal(mf_ultralight_authlim(&ma), 0U);

	zassert_ok(fixture_load(FX_NTAG215, &ma));
	zassert_equal(mf_ultralight_auth0(&ma), 4U);
	zassert_false(mf_ultralight_prot(&ma));
	zassert_equal(mf_ultralight_authlim(&ma), 7U);

	zassert_ok(fixture_load(FX_UL11, &ma));
	zassert_equal(mf_ultralight_auth0(&ma), 0xFFU);
	zassert_false(mf_ultralight_prot(&ma));
	zassert_equal(mf_ultralight_authlim(&ma), 0U);
}

/* Fails if a type without config pages reports protection. */
ZTEST(mf_ultralight_model, test_config_accessors_without_config_page)
{
	mf_ultralight_reset(&ma);
	ma.type = MF_UL_TYPE_ULC;
	(void)memset(ma.page, 0xFF, sizeof(ma.page));
	zassert_equal(mf_ultralight_auth0(&ma), 0xFFU);
	zassert_false(mf_ultralight_prot(&ma));
	zassert_equal(mf_ultralight_authlim(&ma), 0U);
}

/* Fails if reset leaves any field set. */
ZTEST(mf_ultralight_model, test_reset_zeroes_everything)
{
	static const struct mf_ultralight_data zero;

	(void)memset(&ma, 0xA5, sizeof(ma));
	mf_ultralight_reset(&ma);
	zassert_mem_equal(&ma, &zero, sizeof(ma));
	zassert_equal(ma.type, MF_UL_TYPE_ORIGIN);
}

/* Fails if is_equal ignores any of the compared fields. */
ZTEST(mf_ultralight_model, test_is_equal)
{
	zassert_ok(fixture_load(FX_UL11, &ma));
	zassert_ok(fixture_load(FX_UL11, &mb));
	zassert_true(mf_ultralight_is_equal(&ma, &mb));

	mb.page[CONFIG_MIMC_MF_ULTRALIGHT_MAX_PAGES - 1][3] ^= 0x01U;
	zassert_false(mf_ultralight_is_equal(&ma, &mb), "last page");
	zassert_ok(fixture_load(FX_UL11, &mb));
	mb.counter[2] = 1U;
	zassert_false(mf_ultralight_is_equal(&ma, &mb), "counter");
	zassert_ok(fixture_load(FX_UL11, &mb));
	mb.tearing[0] = 0U;
	zassert_false(mf_ultralight_is_equal(&ma, &mb), "tearing");
	zassert_ok(fixture_load(FX_UL11, &mb));
	mb.pages_read--;
	zassert_false(mf_ultralight_is_equal(&ma, &mb), "pages_read");
	zassert_ok(fixture_load(FX_UL11, &mb));
	mb.auth_attempts = 1U;
	zassert_false(mf_ultralight_is_equal(&ma, &mb), "auth_attempts");
	zassert_ok(fixture_load(FX_UL11, &mb));
	mb.iso14443_3a.uid[6] ^= 0x01U;
	zassert_false(mf_ultralight_is_equal(&ma, &mb), "uid");
	zassert_ok(fixture_load(FX_UL11, &mb));
	mb.signature[31] ^= 0x01U;
	zassert_false(mf_ultralight_is_equal(&ma, &mb), "signature");
	zassert_ok(fixture_load(FX_UL11, &mb));
	mb.version[7] ^= 0x01U;
	zassert_false(mf_ultralight_is_equal(&ma, &mb), "version");
	zassert_ok(fixture_load(FX_UL11, &mb));
	mb.type = MF_UL_TYPE_UL21;
	zassert_false(mf_ultralight_is_equal(&ma, &mb), "type");
}

ZTEST_SUITE(mf_ultralight_model, NULL, NULL, NULL, NULL, NULL);
