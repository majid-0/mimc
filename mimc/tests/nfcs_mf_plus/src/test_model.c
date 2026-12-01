/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* MIFARE Plus model: reset/copy/equal, geometry and GET_VERSION
 * classification. */

#include <errno.h>
#include <string.h>

#include <zephyr/ztest.h>

#include <mimc/protocols/mf_plus.h>
#include <mimc/protocols/mf_ultralight.h>
#include "protocols/mf_plus/mf_plus_rules.h"
#include "protocols/mimc_protocols_test_support.h"

static struct mf_plus_data a;
static struct mf_plus_data b;

static const uint8_t plus_ev1_2k[MF_PLUS_VERSION_SIZE] = {
	0x04U, 0x02U, 0x02U, 0x11U, 0x00U, 0x16U, 0x05U,
	0x04U, 0x02U, 0x02U, 0x11U, 0x00U, 0x16U, 0x05U,
	0x04U, 0x11U, 0x22U, 0x33U, 0x44U, 0x55U, 0x66U,
	0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x1AU, 0x26U,
};

ZTEST(mf_plus_model, test_reset_unknown)
{
	mf_plus_reset(&a);
	zassert_equal(a.type, MF_PLUS_TYPE_UNKNOWN);
	zassert_equal(a.size, MF_PLUS_SIZE_UNKNOWN);
	zassert_equal(a.sl, MF_PLUS_SL_UNKNOWN);
	zassert_equal(a.blocks_total, 0U);
	zassert_equal(a.blocks_read, 0U);
}

ZTEST(mf_plus_model, test_geometry)
{
	zassert_equal(mf_plus_blocks_total(MF_PLUS_SIZE_1K), 64U);
	zassert_equal(mf_plus_blocks_total(MF_PLUS_SIZE_2K), 128U);
	zassert_equal(mf_plus_blocks_total(MF_PLUS_SIZE_4K), 256U);
	zassert_equal(mf_plus_blocks_total(MF_PLUS_SIZE_UNKNOWN), 0U);
	zassert_equal(mf_plus_blocks_total(0xFFU), 0U);
}

ZTEST(mf_plus_model, test_version_is_plus)
{
	zassert_true(mf_plus_version_is_plus(plus_ev1_2k));
	(void)memcpy(a.version, plus_ev1_2k, sizeof(a.version));
	a.version[1] = 0x01U; /* DESFire hardware type */
	zassert_false(mf_plus_version_is_plus(a.version));
	a.version[1] = 0x02U;
	a.version[0] = 0x03U; /* not NXP */
	zassert_false(mf_plus_version_is_plus(a.version));
}

ZTEST(mf_plus_model, test_copy_equal)
{
	mf_plus_reset(&a);
	mf_plus_reset(&b);
	zassert_true(mf_plus_is_equal(&a, &b));
	(void)memcpy(a.version, plus_ev1_2k, sizeof(a.version));
	a.type = MF_PLUS_TYPE_EV1;
	a.size = MF_PLUS_SIZE_2K;
	a.sl = MF_PLUS_SL3;
	a.blocks_total = 128U;
	zassert_false(mf_plus_is_equal(&a, &b));
	mf_plus_copy(&b, &a);
	zassert_true(mf_plus_is_equal(&a, &b));
	b.read_bitmap[0] = 0x01U;
	b.blocks_read = 1U;
	zassert_false(mf_plus_is_equal(&a, &b));
	mf_plus_reset(&b);
	zassert_equal(b.type, MF_PLUS_TYPE_UNKNOWN);
}

ZTEST(mf_plus_model, test_size_fits_union)
{
	static const size_t ul = sizeof(struct mf_ultralight_data);

	TC_PRINT("sizeof(struct mf_plus_data) = %u B (UL union member %u B)\n",
		 (unsigned int)sizeof(struct mf_plus_data), (unsigned int)ul);
#if defined(CONFIG_MIMC_MF_PLUS_EMULATION)
	zassert_true(sizeof(struct mf_plus_data) >=
			     ((size_t)MF_PLUS_BLOCKS_4K * MF_PLUS_BLOCK_BYTES),
		     "the block store is not in the model");
	zassert_true(sizeof(struct mf_plus_data) > ul);
#else
	zassert_true(sizeof(struct mf_plus_data) <= ul);
#endif
}

/* The model is a store of its own size, bounded by the build. */
ZTEST(mf_plus_model, test_data_size_bound)
{
#if defined(CONFIG_MIMC_MF_PLUS_EMULATION)
	zassert_true(sizeof(struct mf_plus_data) >=
		     ((size_t)MF_PLUS_BLOCKS_4K * MF_PLUS_BLOCK_BYTES));
#else
	zassert_true(sizeof(struct mf_plus_data) <= 256U);
#endif
}

/* The write pre-flight: a range with a sector that has no saved key is refused before any
 * exchange.
 */
ZTEST(mf_plus_model, test_write_keys_check)
{
	struct mimc_mfp_key k;

	(void)memset(&k, 0, sizeof(k));
	k.block = 0x4000U;
	mf_plus_reset(&a);
	a.blocks_total = 128U;
	a.size = (uint8_t)MF_PLUS_SIZE_2K;
	zassert_equal(mf_plus_write_keys_check(&a, 1U, 3U, &k, 1U), 0);
	zassert_equal(mf_plus_write_keys_check(&a, 1U, 7U, &k, 1U), -EACCES);
	zassert_equal(mf_plus_write_keys_check(&a, 1U, 7U, NULL, 0U), -EACCES);
	k.block = 0x4002U;
	zassert_equal(mf_plus_write_keys_check(&a, 1U, 7U, &k, 1U), -EACCES);
	zassert_equal(mf_plus_write_keys_check(&a, 0U, 3U, &k, 1U), -EINVAL);
	zassert_equal(mf_plus_write_keys_check(&a, 1U, 0U, &k, 1U), -EINVAL);
	zassert_equal(mf_plus_write_keys_check(&a, 127U, 2U, &k, 1U), -EINVAL);
	zassert_equal(mf_plus_write_keys_check(&a, 3U, 1U, &k, 1U), -ENOTSUP);
}

ZTEST_SUITE(mf_plus_model, NULL, NULL, NULL, NULL, NULL);
