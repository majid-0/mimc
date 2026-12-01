/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* MIFARE Plus SL3 secure-messaging KAT. The expected values are computed
 * independently with OpenSSL/AES-ECB-CBC and the RFC 4493 CMAC construction
 * from the KDF/MAC/IV inputs of Proxmark3 client/src/mifare/mifare4.c; no
 * value comes from the code under test. */

#include <errno.h>
#include <string.h>

#include <zephyr/ztest.h>

#include "protocols/mf_plus/mf_plus_cmd.h"

static const uint8_t key[MF_PLUS_KEY_SIZE] = {
	0x00U, 0x01U, 0x02U, 0x03U, 0x04U, 0x05U, 0x06U, 0x07U,
	0x08U, 0x09U, 0x0AU, 0x0BU, 0x0CU, 0x0DU, 0x0EU, 0x0FU,
};
static const uint8_t rnd_b[16] = {
	0x00U, 0x11U, 0x22U, 0x33U, 0x44U, 0x55U, 0x66U, 0x77U,
	0x88U, 0x99U, 0xAAU, 0xBBU, 0xCCU, 0xDDU, 0xEEU, 0xFFU,
};
static const uint8_t rnd_a[16] = {
	0x01U, 0x02U, 0x03U, 0x04U, 0x05U, 0x06U, 0x07U, 0x08U,
	0x09U, 0x0AU, 0x0BU, 0x0CU, 0x0DU, 0x0EU, 0x0FU, 0x10U,
};
static const uint8_t ti[4] = {0x11U, 0x22U, 0x33U, 0x44U};
static const uint8_t block0[16] = {
	0x00U, 0x01U, 0x02U, 0x03U, 0x04U, 0x05U, 0x06U, 0x07U,
	0x08U, 0x09U, 0x0AU, 0x0BU, 0x0CU, 0x0DU, 0x0EU, 0x0FU,
};
static const uint8_t token[32] = {
	0x08U, 0x92U, 0x08U, 0x56U, 0x05U, 0xBEU, 0x8FU, 0x34U, 0x9FU, 0x58U, 0x4AU,
	0xF9U, 0x93U, 0xDFU, 0x11U, 0xF8U, 0x9CU, 0xA0U, 0xD0U, 0x2FU, 0x4EU, 0x7EU,
	0xA8U, 0x16U, 0xE2U, 0xDAU, 0xA3U, 0x0FU, 0xECU, 0x7EU, 0x3EU, 0x0FU,
};
static const uint8_t auth_rsp[32] = {
	0xC5U, 0xF8U, 0x31U, 0xBCU, 0x8EU, 0xF3U, 0x81U, 0x15U, 0xD6U, 0xA2U, 0x25U,
	0x6BU, 0xAEU, 0x24U, 0x06U, 0xD9U, 0x81U, 0xDBU, 0xC5U, 0x99U, 0x4BU, 0xFCU,
	0x77U, 0x4CU, 0x3BU, 0x7DU, 0xAEU, 0xF2U, 0x23U, 0x8BU, 0xFBU, 0x9DU,
};
static const uint8_t read_cmd_mac[8] = {0x6DU, 0xB0U, 0xE5U, 0xFBU,
					0xB7U, 0xAFU, 0x9BU, 0x75U};
static const uint8_t read_iv[16] = {0x01U, 0x00U, 0x00U, 0x00U, 0x01U, 0x00U,
				    0x00U, 0x00U, 0x01U, 0x00U, 0x00U, 0x00U,
				    0x11U, 0x22U, 0x33U, 0x44U};
static const uint8_t read_ct[16] = {0x0DU, 0x5AU, 0x34U, 0xD4U, 0x11U, 0x59U,
				    0x8BU, 0x9FU, 0x28U, 0x83U, 0xA2U, 0xE5U,
				    0x1EU, 0xAFU, 0x4BU, 0x85U};
static const uint8_t read_rsp_mac[8] = {0x57U, 0x12U, 0x86U, 0x58U,
					0xF6U, 0xBEU, 0xD2U, 0x2CU};
/* Write command KAT: Kenc/Kmac from the same KDF, Wctr 0, block 1,
 * header 0, block0 enciphered with IV TI || 0^12. OpenSSL AES-CBC; the
 * MAC is RFC 4493 over A1 || Wctr || TI || block || hdr || ciphertext,
 * odd bytes. */
static const uint8_t write_iv[16] = {0x11U, 0x22U, 0x33U, 0x44U, 0x01U, 0x00U,
				     0x02U, 0x00U, 0x01U, 0x00U, 0x02U, 0x00U,
				     0x01U, 0x00U, 0x02U, 0x00U};
static const uint8_t write_ct[16] = {0x9EU, 0xD1U, 0xC0U, 0x9BU, 0xDFU, 0xE8U,
				     0xDAU, 0xE0U, 0xEEU, 0xEEU, 0xCCU, 0xF3U,
				     0x51U, 0x2CU, 0x98U, 0x39U};
static const uint8_t write_cmd_mac[8] = {0x3FU, 0xB8U, 0x7DU, 0xA6U,
					 0xC3U, 0xA0U, 0xC0U, 0x92U};
static const uint8_t write_rsp_mac[8] = {0xFDU, 0x91U, 0xF3U, 0xE8U,
					 0xA6U, 0xECU, 0x33U, 0xDCU};

ZTEST(mf_plus_cmd, test_auth_first_bytes)
{
	static const uint8_t first[4] = {0x70U, 0x00U, 0x40U, 0x00U};
	static const uint8_t follow[3] = {0x76U, 0x04U, 0x40U};
	uint8_t out[4];

	zassert_equal(mf_plus_cmd_auth_first(MF_PLUS_CMD_AUTH_FIRST, 0x4000U, out), 4U);
	zassert_mem_equal(out, first, 4U);
	zassert_equal(mf_plus_cmd_auth_first(MF_PLUS_CMD_AUTH_FOLLOW, 0x4004U, out), 3U);
	zassert_mem_equal(out, follow, 3U);
}

ZTEST(mf_plus_cmd, test_auth_part2_token)
{
	struct mimc_aes_ctx ctx;
	uint8_t out[MF_PLUS_AUTH_MAX];

	mimc_aes128_init(&ctx, key);
	zassert_ok(mf_plus_cmd_auth_part2(&ctx, rnd_a, rnd_b, out));
	zassert_equal(out[0], MF_PLUS_CMD_AUTH_PART2);
	zassert_mem_equal(&out[1], token, sizeof(token));
}

ZTEST(mf_plus_cmd, test_auth_check_and_kdf_read_kat)
{
	struct mimc_aes_ctx kx;
	struct mimc_aes_ctx k_enc;
	struct mimc_aes_ctx k_mac;
	uint8_t got_ti[4];
	uint8_t mac[8];
	uint8_t data[3] = {0U, 0U, 1U};
	uint8_t iv[16];
	uint8_t plain[16];
	uint8_t mdata[3U + 16U];
	uint16_t ctr = 1U;

	mimc_aes128_init(&kx, key);
	zassert_ok(mf_plus_cmd_auth_check(&kx, rnd_a, MF_PLUS_ST_OK, auth_rsp, got_ti));
	zassert_mem_equal(got_ti, ti, sizeof(ti));

	mf_plus_session_keys(&kx, rnd_a, rnd_b, &k_enc, &k_mac);

	zassert_ok(mf_plus_mac(&k_mac, MF_PLUS_CMD_READ_ENC_MAC, 0U, ti, data, sizeof(data),
			       mac));
	zassert_mem_equal(mac, read_cmd_mac, sizeof(mac));

	mf_plus_read_iv(ti, ctr, 0U, iv);
	zassert_mem_equal(iv, read_iv, sizeof(iv));
	zassert_ok(mimc_aes128_cbc_decrypt(&k_enc, iv, read_ct, plain, sizeof(plain)));
	zassert_mem_equal(plain, block0, sizeof(block0));

	(void)memcpy(mdata, data, sizeof(data));
	(void)memcpy(&mdata[3], read_ct, sizeof(read_ct));
	zassert_ok(mf_plus_mac(&k_mac, MF_PLUS_ST_OK, ctr, ti, mdata, sizeof(mdata), mac));
	zassert_mem_equal(mac, read_rsp_mac, sizeof(mac));
}

ZTEST(mf_plus_cmd, test_write_iv_and_mac_kat)
{
	struct mimc_aes_ctx kx;
	struct mimc_aes_ctx k_enc;
	struct mimc_aes_ctx k_mac;
	uint8_t iv[16];
	uint8_t ct[16];
	uint8_t mac[8];
	uint8_t mdata[18];

	mimc_aes128_init(&kx, key);
	mf_plus_session_keys(&kx, rnd_a, rnd_b, &k_enc, &k_mac);

	mf_plus_write_iv(ti, 1U, 2U, iv);
	zassert_mem_equal(iv, write_iv, sizeof(iv));

	mf_plus_write_iv(ti, 0U, 0U, iv);
	zassert_ok(mimc_aes128_cbc_encrypt(&k_enc, iv, block0, ct, sizeof(ct)));
	zassert_mem_equal(ct, write_ct, sizeof(ct));

	mdata[0] = 0x01U; /* block */
	mdata[1] = 0x00U; /* header */
	(void)memcpy(&mdata[2], ct, sizeof(ct));
	zassert_ok(mf_plus_mac(&k_mac, MF_PLUS_CMD_WRITE_ENC_MAC, 0U, ti, mdata, sizeof(mdata),
			       mac));
	zassert_mem_equal(mac, write_cmd_mac, sizeof(mac));

	/* The card's write reply: status 90h at Wctr 1. */
	zassert_ok(mf_plus_mac(&k_mac, MF_PLUS_ST_OK, 1U, ti, NULL, 0U, mac));
	zassert_mem_equal(mac, write_rsp_mac, sizeof(mac));
}

ZTEST(mf_plus_cmd, test_auth_check_rejects_wrong_rnda)
{
	struct mimc_aes_ctx kx;
	uint8_t rsp[32];
	uint8_t got_ti[4];

	(void)memcpy(rsp, auth_rsp, sizeof(rsp));
	rsp[4] ^= 0x01U;
	mimc_aes128_init(&kx, key);
	zassert_equal(mf_plus_cmd_auth_check(&kx, rnd_a, MF_PLUS_ST_OK, rsp, got_ti),
		      -EACCES);
}

ZTEST(mf_plus_cmd, test_auth_check_rejects_status)
{
	struct mimc_aes_ctx kx;
	uint8_t got_ti[4];

	mimc_aes128_init(&kx, key);
	zassert_equal(mf_plus_cmd_auth_check(&kx, rnd_a, MF_PLUS_ST_AUTH, auth_rsp, got_ti),
		      -EBADMSG);
}

ZTEST(mf_plus_cmd, test_mac_compare)
{
	const uint8_t a[8] = {1U, 2U, 3U, 4U, 5U, 6U, 7U, 8U};
	uint8_t b[8];

	(void)memcpy(b, a, sizeof(b));
	zassert_true(mf_plus_mac_equal(a, b));
	b[7] ^= 0x80U;
	zassert_false(mf_plus_mac_equal(a, b));
}

ZTEST_SUITE(mf_plus_cmd, NULL, NULL, NULL, NULL, NULL);
