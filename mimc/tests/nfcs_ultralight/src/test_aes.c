/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* Ultralight AES authentication KAT: MF0AES(H)20 Rev. 3.3 §8.6.2/Table 17.
 * The default key is all zero; RndA and RndB are the document's values. */

#include <errno.h>
#include <string.h>

#include <zephyr/ztest.h>

#include "protocols/mf_ultralight/mf_ultralight_aes.h"
#include "util/mimc_aes.h"

static const uint8_t key[16] = {0U};
static const uint8_t rnd_b[16] = {0x1AU, 0xE4U, 0x17U, 0x4CU, 0xA1U, 0x73U, 0xEBU, 0xBCU,
				  0x59U, 0x16U, 0x5CU, 0xEBU, 0xE2U, 0xF2U, 0x08U, 0x21U};
static const uint8_t rnd_a[16] = {0xF2U, 0x9BU, 0x01U, 0x23U, 0xF5U, 0xC0U, 0x0DU, 0xF6U,
				  0x12U, 0x48U, 0x7BU, 0xBFU, 0x42U, 0x46U, 0x8CU, 0x7EU};
static const uint8_t ek_rnd_b[16] = {0xD5U, 0xA8U, 0x47U, 0xB8U, 0x48U, 0x62U, 0xFFU, 0x38U,
				     0x74U, 0xA7U, 0xF0U, 0x7BU, 0x8DU, 0xDFU, 0x35U, 0x1BU};
static const uint8_t token[32] = {
	0xCDU, 0xF2U, 0x2CU, 0x5FU, 0x7AU, 0x92U, 0xF0U, 0xAFU, 0x01U, 0x55U, 0x61U,
	0x2BU, 0x9BU, 0x23U, 0x6AU, 0xC7U, 0xA4U, 0x24U, 0xBCU, 0x52U, 0x38U, 0xD4U,
	0x1AU, 0xD0U, 0x41U, 0xB8U, 0x16U, 0x5BU, 0x7DU, 0x99U, 0xE5U, 0x24U,
};
static const uint8_t ek_rnd_a[16] = {0x2CU, 0x74U, 0x3DU, 0x6BU, 0x1EU, 0x12U, 0x8FU, 0x80U,
				     0x76U, 0xBDU, 0x19U, 0x7BU, 0x76U, 0x01U, 0x2CU, 0xE8U};

ZTEST(mf_ultralight_aes, test_table17_part2_token)
{
	struct mimc_aes_ctx ctx;
	uint8_t out[32];

	mimc_aes128_init(&ctx, key);
	zassert_ok(mf_ul_aes_token(&ctx, rnd_a, rnd_b, out));
	zassert_equal(memcmp(out, token, sizeof(token)), 0, "Table 17 token");
}

ZTEST(mf_ultralight_aes, test_table17_rnda_proof)
{
	struct mimc_aes_ctx ctx;
	uint8_t bad[16];

	mimc_aes128_init(&ctx, key);
	zassert_ok(mf_ul_aes_check_rnda(&ctx, rnd_a, ek_rnd_a));

	(void)memcpy(bad, ek_rnd_a, sizeof(bad));
	bad[0] ^= 0x01U;
	zassert_equal(mf_ul_aes_check_rnda(&ctx, rnd_a, bad), -EACCES);
}

ZTEST(mf_ultralight_aes, test_table17_rndb_encrypts_to_document)
{
	struct mimc_aes_ctx ctx;
	uint8_t iv[16] = {0U};
	uint8_t out[16];

	mimc_aes128_init(&ctx, key);
	zassert_ok(mimc_aes128_cbc_encrypt(&ctx, iv, rnd_b, out, sizeof(out)));
	zassert_equal(memcmp(out, ek_rnd_b, sizeof(out)), 0, "Table 17 ek(RndB)");
}

ZTEST_SUITE(mf_ultralight_aes, NULL, NULL, NULL, NULL, NULL);
