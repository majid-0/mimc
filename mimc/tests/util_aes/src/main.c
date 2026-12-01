/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Known-answer tests: FIPS 197 Appendix C.1/C.2 (ECB), NIST SP 800-38A
 * F.2.1/F.2.2 (CBC-AES128), RFC 4493 section 4 (CMAC, 0/16/40/64 B).
 */

#include <errno.h>
#include <string.h>

#include <zephyr/ztest.h>

#include "util/mimc_aes.h"

/* FIPS 197 C.1/C.2 */
static const uint8_t fips_key[16] = {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
				     0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F};
static const uint8_t fips_pt[16] = {0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
				    0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF};
static const uint8_t fips_ct[16] = {0x69, 0xC4, 0xE0, 0xD8, 0x6A, 0x7B, 0x04, 0x30,
				    0xD8, 0xCD, 0xB7, 0x80, 0x70, 0xB4, 0xC5, 0x5A};

/* SP 800-38A F.2 */
static const uint8_t cbc_key[16] = {0x2B, 0x7E, 0x15, 0x16, 0x28, 0xAE, 0xD2, 0xA6,
				    0xAB, 0xF7, 0x15, 0x88, 0x09, 0xCF, 0x4F, 0x3C};
static const uint8_t cbc_iv[16] = {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
				   0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F};
static const uint8_t cbc_pt[64] = {
	0x6B, 0xC1, 0xBE, 0xE2, 0x2E, 0x40, 0x9F, 0x96, 0xE9, 0x3D, 0x7E, 0x11, 0x73,
	0x93, 0x17, 0x2A, 0xAE, 0x2D, 0x8A, 0x57, 0x1E, 0x03, 0xAC, 0x9C, 0x9E, 0xB7,
	0x6F, 0xAC, 0x45, 0xAF, 0x8E, 0x51, 0x30, 0xC8, 0x1C, 0x46, 0xA3, 0x5C, 0xE4,
	0x11, 0xE5, 0xFB, 0xC1, 0x19, 0x1A, 0x0A, 0x52, 0xEF, 0xF6, 0x9F, 0x24, 0x45,
	0xDF, 0x4F, 0x9B, 0x17, 0xAD, 0x2B, 0x41, 0x7B, 0xE6, 0x6C, 0x37, 0x10
};
static const uint8_t cbc_ct[64] = {
	0x76, 0x49, 0xAB, 0xAC, 0x81, 0x19, 0xB2, 0x46, 0xCE, 0xE9, 0x8E, 0x9B, 0x12,
	0xE9, 0x19, 0x7D, 0x50, 0x86, 0xCB, 0x9B, 0x50, 0x72, 0x19, 0xEE, 0x95, 0xDB,
	0x11, 0x3A, 0x91, 0x76, 0x78, 0xB2, 0x73, 0xBE, 0xD6, 0xB8, 0xE3, 0xC1, 0x74,
	0x3B, 0x71, 0x16, 0xE6, 0x9E, 0x22, 0x22, 0x95, 0x16, 0x3F, 0xF1, 0xCA, 0xA1,
	0x68, 0x1F, 0xAC, 0x09, 0x12, 0x0E, 0xCA, 0x30, 0x75, 0x86, 0xE1, 0xA7
};

/* RFC 4493 uses the same key as SP 800-38A. */
static const uint8_t cmac_key[16] = {0x2B, 0x7E, 0x15, 0x16, 0x28, 0xAE, 0xD2, 0xA6,
				     0xAB, 0xF7, 0x15, 0x88, 0x09, 0xCF, 0x4F, 0x3C};
static const uint8_t cmac_msg[64] = {
	0x6B, 0xC1, 0xBE, 0xE2, 0x2E, 0x40, 0x9F, 0x96, 0xE9, 0x3D, 0x7E, 0x11, 0x73,
	0x93, 0x17, 0x2A, 0xAE, 0x2D, 0x8A, 0x57, 0x1E, 0x03, 0xAC, 0x9C, 0x9E, 0xB7,
	0x6F, 0xAC, 0x45, 0xAF, 0x8E, 0x51, 0x30, 0xC8, 0x1C, 0x46, 0xA3, 0x5C, 0xE4,
	0x11, 0xE5, 0xFB, 0xC1, 0x19, 0x1A, 0x0A, 0x52, 0xEF, 0xF6, 0x9F, 0x24, 0x45,
	0xDF, 0x4F, 0x9B, 0x17, 0xAD, 0x2B, 0x41, 0x7B, 0xE6, 0x6C, 0x37, 0x10
};
static const uint8_t cmac_tag_0[16] = {0xBB, 0x1D, 0x69, 0x29, 0xE9, 0x59, 0x37, 0x28,
				       0x7F, 0xA3, 0x7D, 0x12, 0x9B, 0x75, 0x67, 0x46};
static const uint8_t cmac_tag_16[16] = {0x07, 0x0A, 0x16, 0xB4, 0x6B, 0x4D, 0x41, 0x44,
					0xF7, 0x9B, 0xDD, 0x9D, 0xD0, 0x4A, 0x28, 0x7C};
static const uint8_t cmac_tag_40[16] = {0xDF, 0xA6, 0x67, 0x47, 0xDE, 0x9A, 0xE6, 0x30,
					0x30, 0xCA, 0x32, 0x61, 0x14, 0x97, 0xC8, 0x27};
static const uint8_t cmac_tag_64[16] = {0x51, 0xF0, 0xBE, 0xBF, 0x7E, 0x3B, 0x9D, 0x92,
					0xFC, 0x49, 0x74, 0x17, 0x79, 0x36, 0x3C, 0xFE};

ZTEST_SUITE(mimc_aes, NULL, NULL, NULL, NULL, NULL);

ZTEST(mimc_aes, test_ecb_encrypt_fips197_c1)
{
	struct mimc_aes_ctx ctx;
	uint8_t out[16];

	mimc_aes128_init(&ctx, fips_key);
	mimc_aes128_ecb_encrypt(&ctx, fips_pt, out);
	zassert_mem_equal(out, fips_ct, sizeof(out));
}

ZTEST(mimc_aes, test_ecb_decrypt_fips197_c2)
{
	struct mimc_aes_ctx ctx;
	uint8_t out[16];

	mimc_aes128_init(&ctx, fips_key);
	mimc_aes128_ecb_decrypt(&ctx, fips_ct, out);
	zassert_mem_equal(out, fips_pt, sizeof(out));
}

ZTEST(mimc_aes, test_ecb_in_place)
{
	struct mimc_aes_ctx ctx;
	uint8_t buf[16];

	mimc_aes128_init(&ctx, fips_key);
	(void)memcpy(buf, fips_pt, sizeof(buf));
	mimc_aes128_ecb_encrypt(&ctx, buf, buf);
	zassert_mem_equal(buf, fips_ct, sizeof(buf));
	mimc_aes128_ecb_decrypt(&ctx, buf, buf);
	zassert_mem_equal(buf, fips_pt, sizeof(buf));
}

ZTEST(mimc_aes, test_cbc_encrypt_sp800_38a)
{
	struct mimc_aes_ctx ctx;
	uint8_t iv[16];
	uint8_t out[64];

	(void)memcpy(iv, cbc_iv, sizeof(iv));
	mimc_aes128_init(&ctx, cbc_key);
	zassert_equal(mimc_aes128_cbc_encrypt(&ctx, iv, cbc_pt, out, sizeof(out)), 0);
	zassert_mem_equal(out, cbc_ct, sizeof(out));
	zassert_mem_equal(iv, &cbc_ct[48], sizeof(iv), "iv is the last ciphertext block");
}

ZTEST(mimc_aes, test_cbc_decrypt_sp800_38a)
{
	struct mimc_aes_ctx ctx;
	uint8_t iv[16];
	uint8_t out[64];

	(void)memcpy(iv, cbc_iv, sizeof(iv));
	mimc_aes128_init(&ctx, cbc_key);
	zassert_equal(mimc_aes128_cbc_decrypt(&ctx, iv, cbc_ct, out, sizeof(out)), 0);
	zassert_mem_equal(out, cbc_pt, sizeof(out));
	zassert_mem_equal(iv, &cbc_ct[48], sizeof(iv), "iv is the last ciphertext block");
}

ZTEST(mimc_aes, test_cbc_in_place)
{
	struct mimc_aes_ctx ctx;
	uint8_t iv[16];
	uint8_t buf[64];

	mimc_aes128_init(&ctx, cbc_key);

	(void)memcpy(iv, cbc_iv, sizeof(iv));
	(void)memcpy(buf, cbc_pt, sizeof(buf));
	zassert_equal(mimc_aes128_cbc_encrypt(&ctx, iv, buf, buf, sizeof(buf)), 0);
	zassert_mem_equal(buf, cbc_ct, sizeof(buf));
	zassert_mem_equal(iv, &cbc_ct[48], sizeof(iv));

	(void)memcpy(iv, cbc_iv, sizeof(iv));
	zassert_equal(mimc_aes128_cbc_decrypt(&ctx, iv, buf, buf, sizeof(buf)), 0);
	zassert_mem_equal(buf, cbc_pt, sizeof(buf));
	zassert_mem_equal(iv, &cbc_ct[48], sizeof(iv));
}

ZTEST(mimc_aes, test_cbc_bad_args)
{
	struct mimc_aes_ctx ctx;
	uint8_t buf[32] = {0};
	uint8_t iv[16] = {0};

	mimc_aes128_init(&ctx, cbc_key);

	zassert_equal(mimc_aes128_cbc_encrypt(&ctx, iv, buf, buf, 15U), -EINVAL);
	zassert_equal(mimc_aes128_cbc_decrypt(&ctx, iv, buf, buf, 17U), -EINVAL);
	zassert_equal(mimc_aes128_cbc_encrypt(NULL, iv, buf, buf, 16U), -EINVAL);
	zassert_equal(mimc_aes128_cbc_decrypt(NULL, iv, buf, buf, 16U), -EINVAL);
	zassert_equal(mimc_aes128_cbc_encrypt(&ctx, NULL, buf, buf, 16U), -EINVAL);
	zassert_equal(mimc_aes128_cbc_decrypt(&ctx, iv, NULL, buf, 16U), -EINVAL);
	zassert_equal(mimc_aes128_cbc_encrypt(&ctx, iv, buf, NULL, 16U), -EINVAL);

	(void)memset(buf, 0xA5, sizeof(buf));
	zassert_equal(mimc_aes128_cbc_encrypt(&ctx, iv, buf, buf, 15U), -EINVAL);
	for (size_t i = 0U; i < sizeof(buf); i++) {
		zassert_equal(buf[i], 0xA5U);
	}
	zassert_equal(mimc_aes128_cbc_decrypt(&ctx, iv, buf, buf, 17U), -EINVAL);
	for (size_t i = 0U; i < sizeof(buf); i++) {
		zassert_equal(buf[i], 0xA5U);
	}
}

ZTEST(mimc_aes, test_cbc_zero_len)
{
	struct mimc_aes_ctx ctx;
	uint8_t iv[16] = {0};
	uint8_t out = 0x5A;

	mimc_aes128_init(&ctx, cbc_key);

	zassert_equal(mimc_aes128_cbc_encrypt(&ctx, NULL, NULL, NULL, 0U), 0);
	zassert_equal(mimc_aes128_cbc_decrypt(&ctx, NULL, NULL, NULL, 0U), 0);
	zassert_equal(mimc_aes128_cbc_encrypt(&ctx, iv, &out, &out, 0U), 0);
	zassert_equal(out, 0x5A);
	zassert_equal(iv[0], 0U, "iv is untouched with nothing to do");
}

ZTEST(mimc_aes, test_cmac_rfc4493_empty)
{
	struct mimc_aes_ctx ctx;
	uint8_t tag[16];

	mimc_aes128_init(&ctx, cmac_key);
	zassert_equal(mimc_aes128_cmac(&ctx, NULL, 0U, tag), 0);
	zassert_mem_equal(tag, cmac_tag_0, sizeof(tag));
}

ZTEST(mimc_aes, test_cmac_rfc4493_16)
{
	struct mimc_aes_ctx ctx;
	uint8_t tag[16];

	mimc_aes128_init(&ctx, cmac_key);
	zassert_equal(mimc_aes128_cmac(&ctx, cmac_msg, 16U, tag), 0);
	zassert_mem_equal(tag, cmac_tag_16, sizeof(tag));
}

ZTEST(mimc_aes, test_cmac_rfc4493_40)
{
	struct mimc_aes_ctx ctx;
	uint8_t tag[16];

	mimc_aes128_init(&ctx, cmac_key);
	zassert_equal(mimc_aes128_cmac(&ctx, cmac_msg, 40U, tag), 0);
	zassert_mem_equal(tag, cmac_tag_40, sizeof(tag));
}

ZTEST(mimc_aes, test_cmac_rfc4493_64)
{
	struct mimc_aes_ctx ctx;
	uint8_t tag[16];

	mimc_aes128_init(&ctx, cmac_key);
	zassert_equal(mimc_aes128_cmac(&ctx, cmac_msg, 64U, tag), 0);
	zassert_mem_equal(tag, cmac_tag_64, sizeof(tag));
}

ZTEST(mimc_aes, test_cmac_bad_args)
{
	struct mimc_aes_ctx ctx;
	uint8_t tag[16];

	mimc_aes128_init(&ctx, cmac_key);
	zassert_equal(mimc_aes128_cmac(NULL, cmac_msg, 16U, tag), -EINVAL);
	zassert_equal(mimc_aes128_cmac(&ctx, cmac_msg, 16U, NULL), -EINVAL);
	zassert_equal(mimc_aes128_cmac(&ctx, NULL, 1U, tag), -EINVAL);

	(void)memset(tag, 0xA5, sizeof(tag));
	zassert_equal(mimc_aes128_cmac(NULL, cmac_msg, 16U, tag), -EINVAL);
	for (size_t i = 0U; i < sizeof(tag); i++) {
		zassert_equal(tag[i], 0xA5U);
	}
}
