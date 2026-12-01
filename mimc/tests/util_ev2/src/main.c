/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Known-answer tests for EV2 secure messaging. Values are published test
 * vectors from the NXP application notes:
 * K1/K4 AN12196 auth and IV, K2/K5/K6 AN12343, K3 AN12196 4.3,
 * GetCardUID response AN12196 6.3.
 */

#include <errno.h>
#include <string.h>

#include <zephyr/ztest.h>

#include "util/mimc_aes.h"
#include "util/mimc_ev2.h"

static const uint8_t zero_key[MIMC_EV2_KEY_LEN];

/* K1: AN12196 authentication with an all-zero key. */
static const uint8_t k1_rnda[16] = {0x13, 0xC5, 0xDB, 0x8A, 0x59, 0x30, 0x43, 0x9F,
				    0xC3, 0xDE, 0xF9, 0xA4, 0xC6, 0x75, 0x36, 0x0F};
static const uint8_t k1_rndb[16] = {0xB9, 0xE2, 0xFC, 0x78, 0x9B, 0x64, 0xBF, 0x23,
				    0x7C, 0xCC, 0xAA, 0x20, 0xEC, 0x7E, 0x6E, 0x48};
static const uint8_t k1_p1[16] = {0xA0, 0x4C, 0x12, 0x42, 0x13, 0xC1, 0x86, 0xF2,
				  0x23, 0x99, 0xD3, 0x3A, 0xC2, 0xA3, 0x02, 0x15};
static const uint8_t k1_p2[32] = {
	0x35, 0xC3, 0xE0, 0x5A, 0x75, 0x2E, 0x01, 0x44, 0xBA, 0xC0, 0xDE,
	0x51, 0xC1, 0xF2, 0x2C, 0x56, 0xB3, 0x44, 0x08, 0xA2, 0x3D, 0x8A,
	0xEA, 0x26, 0x6C, 0xAB, 0x94, 0x7E, 0xA8, 0xE0, 0x11, 0x8D
};
static const uint8_t k1_resp[32] = {
	0x3F, 0xA6, 0x4D, 0xB5, 0x44, 0x6D, 0x1F, 0x34, 0xCD, 0x6E, 0xA3,
	0x11, 0x16, 0x7F, 0x5E, 0x49, 0x85, 0xB8, 0x96, 0x90, 0xC0, 0x4A,
	0x05, 0xF1, 0x7F, 0xA7, 0xAB, 0x2F, 0x08, 0x12, 0x06, 0x63
};
static const uint8_t k1_plain[32] = {
	0x9D, 0x00, 0xC4, 0xDF, 0xC5, 0xDB, 0x8A, 0x59, 0x30, 0x43, 0x9F,
	0xC3, 0xDE, 0xF9, 0xA4, 0xC6, 0x75, 0x36, 0x0F, 0x13, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
};
static const uint8_t k1_ti[4] = {0x9D, 0x00, 0xC4, 0xDF};
static const uint8_t k1_kenc[16] = {0x13, 0x09, 0xC8, 0x77, 0x50, 0x9E, 0x5A, 0x21,
				    0x50, 0x07, 0xFF, 0x0E, 0xD1, 0x9C, 0xA5, 0x64};
static const uint8_t k1_kmac[16] = {0x4C, 0x66, 0x26, 0xF5, 0xE7, 0x2E, 0xA6, 0x94,
				    0x20, 0x21, 0x39, 0x29, 0x5C, 0x7A, 0x7F, 0xC7};
/* K4: AN12196 5.8.2 command IV, same session as K1. */
static const uint8_t k4_ivc[16] = {0xD2, 0xCB, 0x72, 0x77, 0xA1, 0x78, 0x41, 0xA0,
				   0x66, 0x54, 0xA4, 0x81, 0x88, 0xC1, 0xF8, 0xF5};

/* K2: AN12343 authentication. */
static const uint8_t k2_rnda[16] = {0xB0, 0x4D, 0x07, 0x87, 0xC9, 0x3E, 0xE0, 0xCC,
				    0x8C, 0xAC, 0xC8, 0xE8, 0x6F, 0x16, 0xC6, 0xFE};
static const uint8_t k2_rndb[16] = {0xFA, 0x65, 0x9A, 0xD0, 0xDC, 0xA7, 0x38, 0xDD,
				    0x65, 0xDC, 0x7D, 0xC3, 0x86, 0x12, 0xAD, 0x81};
static const uint8_t k2_kenc[16] = {0x63, 0xDC, 0x07, 0x28, 0x62, 0x89, 0xA7, 0xA6,
				    0xC0, 0x33, 0x4C, 0xA3, 0x1C, 0x31, 0x4A, 0x04};
static const uint8_t k2_kmac[16] = {0x77, 0x4F, 0x26, 0x74, 0x3E, 0xCE, 0x6A, 0xF5,
				    0x03, 0x3B, 0x6A, 0xE8, 0x52, 0x29, 0x46, 0xF6};

/* K3: AN12196 4.3 command and response MAC. */
static const uint8_t k3_kmac[16] = {0x82, 0x48, 0x13, 0x4A, 0x38, 0x6E, 0x86, 0xEB,
				    0x7F, 0xAF, 0x54, 0xA5, 0x2E, 0x53, 0x6C, 0xB6};
static const uint8_t k3_ti[4] = {0x7A, 0x21, 0x08, 0x5E};
static const uint8_t k3_hdr[1] = {0x02};
static const uint8_t k3_cmd_cmac[16] = {0xB5, 0x65, 0xAC, 0x97, 0x8F, 0xA4, 0x6D, 0x57,
					0x84, 0xC8, 0x45, 0xCD, 0x14, 0x44, 0x10, 0x2C};
static const uint8_t k3_cmd_mact[8] = {0x65, 0x97, 0xA4, 0x57, 0xC8, 0xCD, 0x44, 0x2C};
static const uint8_t k3_rsp_data[25] = {
	0x00, 0x40, 0xEE, 0xEE, 0x00, 0x01, 0x00, 0xD1, 0xFE,
	0x00, 0x1F, 0x00, 0x00, 0x44, 0x00, 0x00, 0x44, 0x00,
	0x00, 0x20, 0x00, 0x00, 0x6A, 0x00, 0x00
};
static const uint8_t k3_rsp_cmac[16] = {0xDC, 0x2A, 0x9C, 0x47, 0x36, 0x42, 0xF3, 0x82,
					0x6A, 0xE7, 0x9D, 0xA4, 0x96, 0x79, 0x20, 0x86};
static const uint8_t k3_rsp_mact[8] = {0x2A, 0x47, 0x42, 0x82, 0xE7, 0xA4, 0x79, 0x86};

/* K5: AN12343 IV at CmdCtr 0000. */
static const uint8_t k5_kenc[16] = {0x66, 0xA8, 0xCB, 0x93, 0x26, 0x9D, 0xC9, 0xBC,
				    0x28, 0x85, 0xB7, 0xA9, 0x1B, 0x9C, 0x69, 0x7B};
static const uint8_t k5_ti[4] = {0xED, 0x56, 0xF6, 0xE6};
static const uint8_t k5_ivc[16] = {0xDA, 0x0F, 0x64, 0x4A, 0x49, 0x86, 0x27, 0x59,
				   0x57, 0xCF, 0x1E, 0xC3, 0xAF, 0x4C, 0xCE, 0x53};

/* K6: AN12343 table 23. */
static const uint8_t k6_kmac[16] = {0x93, 0x66, 0xFA, 0x19, 0x5E, 0xB5, 0x66, 0xF5,
				    0xBD, 0x2B, 0xAD, 0x40, 0x20, 0xB8, 0x30, 0x02};
static const uint8_t k6_ti[4] = {0xE2, 0xD3, 0xAF, 0x69};
static const uint8_t k6_hdr[7] = {0x00, 0x00, 0x00, 0x00, 0x19, 0x00, 0x00};
static const uint8_t k6_cmd_cmac[16] = {0x67, 0x68, 0xF2, 0xF2, 0xD4, 0xC2, 0x5B, 0x8C,
					0x71, 0x57, 0xD2, 0x5A, 0x2F, 0x16, 0x4B, 0x28};
static const uint8_t k6_cmd_mact[8] = {0x68, 0xF2, 0xC2, 0x8C, 0x57, 0x5A, 0x16, 0x28};
static const uint8_t k6_rsp_cmac[16] = {0x0B, 0x08, 0x7A, 0x20, 0x42, 0xF6, 0x96, 0x88,
					0x9E, 0x98, 0x52, 0xC2, 0x7E, 0xA7, 0xE9, 0xF1};
static const uint8_t k6_rsp_mact[8] = {0x08, 0x20, 0xF6, 0x88, 0x98, 0xC2, 0xA7, 0xF1};

/* AN12196 6.3: GetCardUID response in a different session from K1. */
static const uint8_t gc_kmac[16] = {0x37, 0x9D, 0x32, 0x13, 0x0C, 0xE6, 0x17, 0x05,
				    0xDD, 0x5F, 0xD8, 0xC3, 0x6B, 0x95, 0xD7, 0x64};
static const uint8_t gc_kenc[16] = {0x2B, 0x4D, 0x96, 0x3C, 0x01, 0x4D, 0xC3, 0x6F,
				    0x24, 0xF6, 0x9A, 0x50, 0xA3, 0x94, 0xF8, 0x75};
static const uint8_t gc_ti[4] = {0xDF, 0x05, 0x55, 0x22};
static const uint8_t gc_cmd_mact[8] = {0x8E, 0x2C, 0x15, 0x5A, 0xDD, 0xA9, 0x9B, 0xE3};
static const uint8_t gc_c1[16] = {0x70, 0x75, 0x60, 0x55, 0x68, 0x85, 0x05, 0xB5,
				  0x2A, 0x5E, 0x26, 0xE5, 0x9E, 0x32, 0x9C, 0xD6};
static const uint8_t gc_rsp_mact[8] = {0x59, 0x5F, 0x67, 0x22, 0x98, 0xEA, 0x41, 0xB7};
static const uint8_t gc_ivr[16] = {0x7F, 0x6B, 0xB0, 0xB2, 0x78, 0xEA, 0x05, 0x4C,
				   0xBD, 0x23, 0x8C, 0x5D, 0x9E, 0x9E, 0x34, 0x2B};
static const uint8_t gc_padded[16] = {0x04, 0x95, 0x8C, 0xAA, 0x5C, 0x5E, 0x80, 0x80,
				      0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00};
static const uint8_t gc_uid[7] = {0x04, 0x95, 0x8C, 0xAA, 0x5C, 0x5E, 0x80};

/* The session keeps expanded keys; compare the schedule with the published
 * raw key to assert the derivation byte for byte. */
static void assert_schedule(const struct mimc_aes_ctx *got, const uint8_t key[16])
{
	struct mimc_aes_ctx expected;

	mimc_aes128_init(&expected, key);
	zassert_mem_equal(got->rk, expected.rk, sizeof(expected.rk));
}

static void session_raw(struct mimc_ev2_session *s, const uint8_t kenc[16],
			const uint8_t kmac[16], const uint8_t ti[4])
{
	mimc_aes128_init(&s->k_enc, kenc);
	mimc_aes128_init(&s->k_mac, kmac);
	(void)memcpy(s->ti, ti, MIMC_EV2_TI_LEN);
	s->valid = true;
}

ZTEST_SUITE(mimc_ev2, NULL, NULL, NULL, NULL, NULL);

ZTEST(mimc_ev2, test_k1_auth_frames_and_keys)
{
	struct mimc_aes_ctx master;
	struct mimc_ev2_session s;
	uint8_t iv[16] = {0};
	uint8_t block[16];
	uint8_t rol[16];
	uint8_t plain[32];
	uint8_t ivc[16];

	mimc_aes128_init(&master, zero_key);

	/* p1 is E(Kx, RndB); p2 is E(Kx, RndA || rol1(RndB)). */
	zassert_equal(mimc_aes128_cbc_decrypt(&master, iv, k1_p1, block, sizeof(block)), 0);
	zassert_mem_equal(block, k1_rndb, sizeof(block));

	(void)memset(iv, 0, sizeof(iv));
	zassert_equal(mimc_aes128_cbc_decrypt(&master, iv, k1_p2, plain, sizeof(plain)), 0);
	zassert_mem_equal(plain, k1_rnda, sizeof(k1_rnda));
	(void)memcpy(rol, &k1_rndb[1], sizeof(rol) - 1U);
	rol[sizeof(rol) - 1U] = k1_rndb[0];
	zassert_mem_equal(&plain[16], rol, sizeof(rol));

	/* The published response decrypts to TI || rol1(RndA) || PDcap2. */
	(void)memset(iv, 0, sizeof(iv));
	zassert_equal(mimc_aes128_cbc_decrypt(&master, iv, k1_resp, plain, sizeof(plain)), 0);
	zassert_mem_equal(plain, k1_plain, sizeof(plain));
	zassert_mem_equal(plain, k1_ti, MIMC_EV2_TI_LEN);

	zassert_equal(mimc_ev2_keys_derive(&s, zero_key, k1_rnda, k1_rndb), 0);
	zassert_true(s.valid);
	assert_schedule(&s.k_enc, k1_kenc);
	assert_schedule(&s.k_mac, k1_kmac);

	mimc_ev2_session_set_ti(&s, k1_ti);
	zassert_equal(mimc_ev2_cmd_iv(&s, 0, ivc), 0);
	zassert_mem_equal(ivc, k4_ivc, sizeof(ivc));

	mimc_ev2_session_wipe(&s);
}

ZTEST(mimc_ev2, test_k2_keys_derive)
{
	struct mimc_ev2_session s;
	uint8_t ti[4];

	(void)memset(&s, 0, sizeof(s));
	(void)memcpy(ti, k3_ti, sizeof(ti));
	mimc_ev2_session_set_ti(&s, ti);

	zassert_equal(mimc_ev2_keys_derive(&s, zero_key, k2_rnda, k2_rndb), 0);
	assert_schedule(&s.k_enc, k2_kenc);
	assert_schedule(&s.k_mac, k2_kmac);
	zassert_mem_equal(s.ti, ti, sizeof(ti), "TI is set separately");

	mimc_ev2_session_wipe(&s);
}

ZTEST(mimc_ev2, test_k3_cmd_mac)
{
	struct mimc_ev2_session s;
	uint8_t mac[16];
	uint8_t mact[8];

	session_raw(&s, zero_key, k3_kmac, k3_ti);
	zassert_equal(mimc_ev2_cmd_mac(&s, 0, 0xF5, k3_hdr, sizeof(k3_hdr), NULL, 0, mac), 0);
	zassert_mem_equal(mac, k3_cmd_cmac, sizeof(mac));
	mimc_ev2_mac_truncate_odd8(mac, mact);
	zassert_mem_equal(mact, k3_cmd_mact, sizeof(mact));
	mimc_ev2_session_wipe(&s);
}

ZTEST(mimc_ev2, test_k3_rsp_mac)
{
	struct mimc_ev2_session s;
	uint8_t mac[16];
	uint8_t mact[8];

	session_raw(&s, zero_key, k3_kmac, k3_ti);
	/* The command's counter is 0; the response MAC uses 1. */
	zassert_equal(mimc_ev2_rsp_mac(&s, 0, 0x00, k3_rsp_data, sizeof(k3_rsp_data), mac), 0);
	zassert_mem_equal(mac, k3_rsp_cmac, sizeof(mac));
	mimc_ev2_mac_truncate_odd8(mac, mact);
	zassert_mem_equal(mact, k3_rsp_mact, sizeof(mact));
	mimc_ev2_session_wipe(&s);
}

ZTEST(mimc_ev2, test_k5_cmd_iv_without_chain)
{
	struct mimc_ev2_session s;
	uint8_t iv[16];
	uint8_t again[16];

	session_raw(&s, k5_kenc, zero_key, k5_ti);
	zassert_equal(mimc_ev2_cmd_iv(&s, 0, iv), 0);
	zassert_mem_equal(iv, k5_ivc, sizeof(iv));
	zassert_equal(mimc_ev2_cmd_iv(&s, 0, again), 0);
	zassert_mem_equal(again, iv, sizeof(again), "IVs are derived, never chained");
	mimc_ev2_session_wipe(&s);
}

ZTEST(mimc_ev2, test_k6_cmd_mac)
{
	struct mimc_ev2_session s;
	uint8_t data[25];
	uint8_t mac[16];
	uint8_t mact[8];

	(void)memset(data, 0x22, sizeof(data));
	session_raw(&s, zero_key, k6_kmac, k6_ti);
	zassert_equal(mimc_ev2_cmd_mac(&s, 0, 0x8D, k6_hdr, sizeof(k6_hdr), data, sizeof(data),
				      mac),
		      0);
	zassert_mem_equal(mac, k6_cmd_cmac, sizeof(mac));
	mimc_ev2_mac_truncate_odd8(mac, mact);
	zassert_mem_equal(mact, k6_cmd_mact, sizeof(mact));
	mimc_ev2_session_wipe(&s);
}

ZTEST(mimc_ev2, test_k6_rsp_mac_empty_data)
{
	struct mimc_ev2_session s;
	uint8_t mac[16];
	uint8_t mact[8];

	session_raw(&s, zero_key, k6_kmac, k6_ti);
	zassert_equal(mimc_ev2_rsp_mac(&s, 0, 0x00, NULL, 0, mac), 0);
	zassert_mem_equal(mac, k6_rsp_cmac, sizeof(mac));
	mimc_ev2_mac_truncate_odd8(mac, mact);
	zassert_mem_equal(mact, k6_rsp_mact, sizeof(mact));
	mimc_ev2_session_wipe(&s);
}

ZTEST(mimc_ev2, test_getcarduid_mac_and_rsp_iv)
{
	struct mimc_ev2_session s;
	uint8_t mac[16];
	uint8_t mact[8];
	uint8_t iv[16];

	session_raw(&s, gc_kenc, gc_kmac, gc_ti);
	zassert_equal(mimc_ev2_cmd_mac(&s, 0, 0x51, NULL, 0, NULL, 0, mac), 0);
	mimc_ev2_mac_truncate_odd8(mac, mact);
	zassert_mem_equal(mact, gc_cmd_mact, sizeof(mact));

	zassert_equal(mimc_ev2_rsp_iv(&s, 0, iv), 0);
	zassert_mem_equal(iv, gc_ivr, sizeof(iv));

	/* Full-mode response MAC input is the ciphertext. */
	zassert_equal(mimc_ev2_rsp_mac(&s, 0, 0x00, gc_c1, sizeof(gc_c1), mac), 0);
	mimc_ev2_mac_truncate_odd8(mac, mact);
	zassert_mem_equal(mact, gc_rsp_mact, sizeof(mact));
	mimc_ev2_session_wipe(&s);
}

ZTEST(mimc_ev2, test_getcarduid_decrypt_unpad)
{
	struct mimc_ev2_session s;
	uint8_t iv[16];
	uint8_t plain[16];
	uint8_t uid[16];
	size_t uid_len = 0U;

	session_raw(&s, gc_kenc, gc_kmac, gc_ti);
	(void)memcpy(iv, gc_ivr, sizeof(iv));
	zassert_equal(mimc_aes128_cbc_decrypt(&s.k_enc, iv, gc_c1, plain, sizeof(plain)), 0);
	zassert_mem_equal(plain, gc_padded, sizeof(plain));

	zassert_equal(mimc_ev2_unpad(plain, sizeof(plain), uid, sizeof(uid), &uid_len), 0);
	zassert_equal(uid_len, sizeof(gc_uid));
	zassert_mem_equal(uid, gc_uid, sizeof(gc_uid));
	mimc_ev2_session_wipe(&s);
}

ZTEST(mimc_ev2, test_pad_unpad_round_trip)
{
	uint8_t padded[16];
	uint8_t plain[16];
	size_t padded_len = 0U;
	size_t plain_len = 0U;

	zassert_equal(mimc_ev2_pad(gc_uid, sizeof(gc_uid), padded, sizeof(padded), &padded_len),
		      0);
	zassert_equal(padded_len, sizeof(padded));
	zassert_mem_equal(padded, gc_padded, sizeof(padded));

	zassert_equal(mimc_ev2_unpad(padded, padded_len, plain, sizeof(plain), &plain_len), 0);
	zassert_equal(plain_len, sizeof(gc_uid));
	zassert_mem_equal(plain, gc_uid, sizeof(gc_uid));
}

ZTEST(mimc_ev2, test_pad_complete_block_gains_a_block)
{
	uint8_t in[16];
	uint8_t out[32];
	size_t out_len = 0U;

	(void)memset(in, 0x11, sizeof(in));
	zassert_equal(mimc_ev2_pad(in, sizeof(in), out, sizeof(out), &out_len), 0);
	zassert_equal(out_len, sizeof(out));
	zassert_mem_equal(out, in, sizeof(in));
	zassert_equal(out[16], 0x80U);
	for (size_t i = 17U; i < sizeof(out); i++) {
		zassert_equal(out[i], 0x00U);
	}
}

ZTEST(mimc_ev2, test_pad_empty)
{
	uint8_t out[16];
	size_t out_len = 0U;
	size_t plain_len = 1U;

	zassert_equal(mimc_ev2_pad(NULL, 0, out, sizeof(out), &out_len), 0);
	zassert_equal(out_len, sizeof(out));
	zassert_equal(out[0], 0x80U);
	for (size_t i = 1U; i < sizeof(out); i++) {
		zassert_equal(out[i], 0x00U);
	}

	/* An empty result is valid for a block that is only padding. */
	zassert_equal(mimc_ev2_unpad(out, sizeof(out), NULL, 0, &plain_len), 0);
	zassert_equal(plain_len, 0U);
}

ZTEST(mimc_ev2, test_unpad_rejects_bad_padding)
{
	uint8_t block[16];
	uint8_t out[16];
	size_t out_len = 0U;

	(void)memset(block, 0, sizeof(block));
	zassert_equal(mimc_ev2_unpad(block, sizeof(block), out, sizeof(out), &out_len),
		      -EBADMSG);

	(void)memcpy(block, gc_padded, sizeof(block));
	block[15] = 0x01U;
	zassert_equal(mimc_ev2_unpad(block, sizeof(block), out, sizeof(out), &out_len),
		      -EBADMSG);
}

ZTEST(mimc_ev2, test_wiped_session_rejected)
{
	struct mimc_ev2_session s;
	uint8_t mac[16];
	uint8_t iv[16];

	session_raw(&s, zero_key, k3_kmac, k3_ti);
	mimc_ev2_session_wipe(&s);
	zassert_equal(mimc_ev2_cmd_mac(&s, 0, 0xF5, NULL, 0, NULL, 0, mac), -EINVAL);
	zassert_equal(mimc_ev2_rsp_mac(&s, 0, 0, NULL, 0, mac), -EINVAL);
	zassert_equal(mimc_ev2_cmd_iv(&s, 0, iv), -EINVAL);
	zassert_equal(mimc_ev2_rsp_iv(&s, 0, iv), -EINVAL);
}

ZTEST(mimc_ev2, test_unpad_rejects_overlong_padding)
{
	uint8_t block[32];
	uint8_t out[32];
	size_t out_len = 0U;

	(void)memset(block, 0, sizeof(block));
	block[0] = 0x80U;
	zassert_equal(mimc_ev2_unpad(block, sizeof(block), out, sizeof(out), &out_len),
		      -EBADMSG);
}

ZTEST(mimc_ev2, test_unpad_rejects_bad_length_and_capacity)
{
	uint8_t out[16];
	size_t out_len = 123U;

	zassert_equal(mimc_ev2_unpad(gc_padded, 15U, out, sizeof(out), &out_len), -EINVAL);
	zassert_equal(out_len, 123U);
	zassert_equal(mimc_ev2_unpad(gc_padded, 0U, out, sizeof(out), &out_len), -EINVAL);
	zassert_equal(out_len, 123U);

	zassert_equal(mimc_ev2_unpad(gc_padded, sizeof(gc_padded), out, 6U, &out_len),
		      -EMSGSIZE);
	zassert_equal(out_len, 123U);
	zassert_equal(mimc_ev2_unpad(gc_padded, sizeof(gc_padded), NULL, sizeof(out), &out_len),
		      -EINVAL);
	zassert_equal(out_len, 123U);
}

ZTEST(mimc_ev2, test_pad_rejects_bad_args)
{
	uint8_t out[32];
	size_t out_len = 123U;

	zassert_equal(mimc_ev2_pad(gc_uid, sizeof(gc_uid), out, 15U, &out_len), -EMSGSIZE);
	zassert_equal(out_len, 123U);
	zassert_equal(mimc_ev2_pad(NULL, 1U, out, sizeof(out), &out_len), -EINVAL);
	zassert_equal(out_len, 123U);
	zassert_equal(mimc_ev2_pad(gc_uid, sizeof(gc_uid), NULL, sizeof(out), &out_len),
		      -EINVAL);
	zassert_equal(mimc_ev2_pad(gc_uid, sizeof(gc_uid), out, sizeof(out), NULL), -EINVAL);
}

ZTEST(mimc_ev2, test_mac_verify)
{
	uint8_t got[8];

	(void)memcpy(got, k3_cmd_mact, sizeof(got));
	zassert_equal(mimc_ev2_mac_verify(got, k3_cmd_mact, sizeof(got)), 0);
	zassert_equal(mimc_ev2_mac_verify(NULL, NULL, 0), 0);

	got[3] ^= 0x01U;
	zassert_equal(mimc_ev2_mac_verify(got, k3_cmd_mact, sizeof(got)), -EBADMSG);
	zassert_equal(mimc_ev2_mac_verify(NULL, k3_cmd_mact, sizeof(got)), -EINVAL);
	zassert_equal(mimc_ev2_mac_verify(got, NULL, sizeof(got)), -EINVAL);
}

ZTEST(mimc_ev2, test_truncate_odd_indices)
{
	uint8_t mact[8];

	mimc_ev2_mac_truncate_odd8(k3_cmd_cmac, mact);
	zassert_equal(mact[0], k3_cmd_cmac[1]);
	zassert_equal(mact[1], k3_cmd_cmac[3]);
	zassert_equal(mact[2], k3_cmd_cmac[5]);
	zassert_equal(mact[3], k3_cmd_cmac[7]);
	zassert_equal(mact[4], k3_cmd_cmac[9]);
	zassert_equal(mact[5], k3_cmd_cmac[11]);
	zassert_equal(mact[6], k3_cmd_cmac[13]);
	zassert_equal(mact[7], k3_cmd_cmac[15]);
	zassert_mem_equal(mact, k3_cmd_mact, sizeof(mact));
}

ZTEST(mimc_ev2, test_session_set_ti_and_wipe)
{
	struct mimc_ev2_session s;
	uint8_t kenc_before;

	session_raw(&s, k1_kenc, k1_kmac, k3_ti);
	kenc_before = s.k_enc.rk[0];
	mimc_ev2_session_set_ti(&s, k1_ti);
	zassert_mem_equal(s.ti, k1_ti, sizeof(k1_ti));
	zassert_equal(s.k_enc.rk[0], kenc_before, "set_ti changes TI only");
	zassert_true(s.valid);

	mimc_ev2_session_wipe(&s);
	zassert_false(s.valid);
	for (size_t i = 0U; i < sizeof(s); i++) {
		zassert_equal(((const uint8_t *)&s)[i], 0x00U);
	}
}

ZTEST(mimc_ev2, test_null_args)
{
	struct mimc_ev2_session s;
	uint8_t mac[16];
	uint8_t iv[16];
	uint8_t out[16];
	size_t out_len = 0U;

	(void)memset(&s, 0, sizeof(s));
	session_raw(&s, zero_key, k3_kmac, k3_ti);

	zassert_equal(mimc_ev2_keys_derive(NULL, zero_key, k1_rnda, k1_rndb), -EINVAL);
	zassert_equal(mimc_ev2_keys_derive(&s, NULL, k1_rnda, k1_rndb), -EINVAL);
	zassert_equal(mimc_ev2_keys_derive(&s, zero_key, NULL, k1_rndb), -EINVAL);
	zassert_equal(mimc_ev2_keys_derive(&s, zero_key, k1_rnda, NULL), -EINVAL);

	mimc_ev2_session_set_ti(NULL, k1_ti);
	mimc_ev2_session_set_ti(&s, NULL);
	mimc_ev2_session_wipe(NULL);
	mimc_ev2_mac_truncate_odd8(NULL, iv);
	mimc_ev2_mac_truncate_odd8(mac, NULL);

	zassert_equal(mimc_ev2_cmd_mac(NULL, 0, 0x51, NULL, 0, NULL, 0, mac), -EINVAL);
	zassert_equal(mimc_ev2_cmd_mac(&s, 0, 0x51, NULL, 1, NULL, 0, mac), -EINVAL);
	zassert_equal(mimc_ev2_cmd_mac(&s, 0, 0x51, NULL, 0, NULL, 1, mac), -EINVAL);
	zassert_equal(mimc_ev2_cmd_mac(&s, 0, 0x51, NULL, 0, NULL, 0, NULL), -EINVAL);

	zassert_equal(mimc_ev2_rsp_mac(NULL, 0, 0, NULL, 0, mac), -EINVAL);
	zassert_equal(mimc_ev2_rsp_mac(&s, 0, 0, NULL, 1, mac), -EINVAL);
	zassert_equal(mimc_ev2_rsp_mac(&s, 0, 0, NULL, 0, NULL), -EINVAL);

	zassert_equal(mimc_ev2_cmd_iv(NULL, 0, iv), -EINVAL);
	zassert_equal(mimc_ev2_cmd_iv(&s, 0, NULL), -EINVAL);
	zassert_equal(mimc_ev2_rsp_iv(NULL, 0, iv), -EINVAL);
	zassert_equal(mimc_ev2_rsp_iv(&s, 0, NULL), -EINVAL);

	zassert_equal(mimc_ev2_unpad(NULL, 16U, out, sizeof(out), &out_len), -EINVAL);
	zassert_equal(mimc_ev2_unpad(gc_padded, 16U, out, sizeof(out), NULL), -EINVAL);

	mimc_ev2_session_wipe(&s);
}

ZTEST(mimc_ev2, test_type_gate_documented)
{
	/* 0x71 EV2First is the only AES authentication routed here; 2K3DES and
	 * 3K3DES use 0xAA, which stays in mf_desfire. The codec has no type
	 * argument, so a wrong command choice burns an AUTHLIM attempt. */
	zassert_equal(MIMC_EV2_KEY_LEN, MIMC_AES_KEY_LEN);
}
