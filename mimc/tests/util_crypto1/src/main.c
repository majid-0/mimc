/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#include <errno.h>
#include <stdbool.h>
#include <string.h>

#include <zephyr/ztest.h>

#include "util/mimc_buf.h"
#include "util/mimc_crc.h"
#include "util/mimc_crypto1.h"

#include "vectors.h"

/* Known answers: scripts/tests/crypto1_ref.py (a bit-per-element model written from Garcia et al.
 * 2008 s3 and Nohl et al. 2008) and mimc/tests/fixtures/classic/crypto1_kat.md.
 */

MIMC_BUF_DEFINE(frame, 32);
MIMC_BUF_DEFINE(peer, 32);
MIMC_BUF_DEFINE(small, 2);

static const uint8_t ff_key[6] = { 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF };

/* The inputs of a Classic 1K 4-byte-UID exchange (see crypto1_kat.md). */
#define FX_UID 0x04DEADBEU
#define FX_NT 0x10000000U
#define FX_NR 0x01020304U

static void load_frame(struct mimc_buf *b, const uint8_t *data, size_t n, uint8_t par_bits)
{
	zassert_equal(mimc_buf_set(b, data, n), 0);
	for (size_t i = 0U; i < n; i++) {
		zassert_equal(mimc_buf_set_parity(b, (uint16_t)i, ((par_bits >> i) & 1U) != 0U), 0);
	}
}

static uint8_t parity_bits(const struct mimc_buf *b)
{
	uint8_t v = 0U;

	for (uint16_t i = 0U; i < mimc_buf_size_bytes(b); i++) {
		if (mimc_buf_parity(b, i)) {
			v |= (uint8_t)(1U << i);
		}
	}
	return v;
}

ZTEST(util_crypto1, test_reader_auth_fixture_inputs)
{
	static const uint8_t nr_ar[8] = { 0xB7, 0xB3, 0x80, 0xB8, 0xFF, 0xC6, 0xC7, 0xDD };
	static const uint8_t at[4] = { 0x54, 0x49, 0xF2, 0xC3 };
	static const uint8_t read0[2] = { 0x30, 0x00 };
	static const uint8_t enc_read[4] = { 0x88, 0xAD, 0x2D, 0x75 };
	struct mimc_crypto1 c;
	uint8_t plain[4];

	mimc_buf_reset(&frame);
	zassert_equal(mimc_crypto1_reader_auth(&c, ff_key, FX_UID, FX_NT, FX_NR, &frame), 0);
	zassert_equal(mimc_buf_size_bytes(&frame), 8U);
	zassert_mem_equal(mimc_buf_cdata(&frame), nr_ar, sizeof(nr_ar));
	zassert_equal(parity_bits(&frame), 0x9FU);

	load_frame(&peer, at, sizeof(at), 0x0AU);
	zassert_true(mimc_crypto1_reader_check_at(&c, FX_NT, &peer));

	/* READ block 0: 30 00 + CRC_A (02 A8), encrypted with parity. */
	zassert_equal(mimc_crc_a(read0, sizeof(read0)), 0xA802U);
	(void)memcpy(plain, read0, sizeof(read0));
	plain[2] = 0x02U;
	plain[3] = 0xA8U;
	mimc_buf_reset(&frame);
	zassert_equal(mimc_crypto1_encrypt(&c, plain, sizeof(plain), &frame), 0);
	zassert_mem_equal(mimc_buf_cdata(&frame), enc_read, sizeof(enc_read));
	zassert_equal(parity_bits(&frame), 0x0CU);
}

ZTEST(util_crypto1, test_vectors_match_python_reference)
{
	for (size_t i = 0U; i < ARRAY_SIZE(c1_vectors); i++) {
		const struct c1_vector *v = &c1_vectors[i];
		struct mimc_crypto1 c;

		mimc_buf_reset(&frame);
		zassert_equal(mimc_crypto1_reader_auth(&c, v->key, v->uid, v->nt, v->nr, &frame),
			      0);
		zassert_mem_equal(mimc_buf_cdata(&frame), v->nr_ar, 8U, "vector %zu nr_ar", i);
		zassert_equal(parity_bits(&frame), v->nr_ar_par, "vector %zu nr_ar parity", i);

		load_frame(&peer, v->at, sizeof(v->at), v->at_par);
		zassert_true(mimc_crypto1_reader_check_at(&c, v->nt, &peer), "vector %zu at", i);

		mimc_buf_reset(&frame);
		zassert_equal(mimc_crypto1_encrypt(&c, v->read, sizeof(v->read), &frame), 0);
		zassert_mem_equal(mimc_buf_cdata(&frame), v->enc, sizeof(v->enc), "vector %zu enc",
				  i);
		zassert_equal(parity_bits(&frame), v->enc_par, "vector %zu enc parity", i);
	}
}

ZTEST(util_crypto1, test_reader_and_card_agree)
{
	struct mimc_crypto1 reader;
	struct mimc_crypto1 card;
	struct mimc_crypto1 other;
	static const uint8_t wrong_key[6] = { 0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5 };
	static const uint8_t cmd[4] = { 0x30, 0x04, 0x26, 0xEE };
	uint8_t plain[4];

	for (size_t i = 0U; i < ARRAY_SIZE(c1_vectors); i++) {
		const struct c1_vector *v = &c1_vectors[i];

		mimc_buf_reset(&frame);
		zassert_equal(
			mimc_crypto1_reader_auth(&reader, v->key, v->uid, v->nt, v->nr, &frame), 0);
		mimc_crypto1_card_start(&card, v->key, v->uid, v->nt);
		zassert_true(mimc_crypto1_card_check_ar(&card, v->nt, &frame), "card checks ar %zu",
			     i);

		mimc_buf_reset(&peer);
		zassert_equal(mimc_crypto1_card_at(&card, v->nt, &peer), 0);
		zassert_true(mimc_crypto1_reader_check_at(&reader, v->nt, &peer),
			     "reader checks at %zu", i);

		/* both ends are now in step: reader -> card, card -> reader */
		mimc_buf_reset(&frame);
		zassert_equal(mimc_crypto1_encrypt(&reader, cmd, sizeof(cmd), &frame), 0);
		(void)memset(plain, 0, sizeof(plain));
		mimc_crypto1_decrypt(&card, &frame, plain, sizeof(plain));
		zassert_mem_equal(plain, cmd, sizeof(cmd));

		mimc_buf_reset(&peer);
		zassert_equal(mimc_crypto1_encrypt(&card, cmd, sizeof(cmd), &peer), 0);
		(void)memset(plain, 0, sizeof(plain));
		mimc_crypto1_decrypt(&reader, &peer, plain, sizeof(plain));
		zassert_mem_equal(plain, cmd, sizeof(cmd));
	}

	/* a card holding another key rejects the reader's ar */
	mimc_buf_reset(&frame);
	zassert_equal(mimc_crypto1_reader_auth(&reader, ff_key, FX_UID, FX_NT, FX_NR, &frame), 0);
	mimc_crypto1_card_start(&other, wrong_key, FX_UID, FX_NT);
	zassert_false(mimc_crypto1_card_check_ar(&other, FX_NT, &frame));

	/* a corrupted ar is rejected by the right key; a short frame too */
	mimc_crypto1_card_start(&card, ff_key, FX_UID, FX_NT);
	mimc_buf_data(&frame)[7] ^= 0x01U;
	zassert_false(mimc_crypto1_card_check_ar(&card, FX_NT, &frame));
	mimc_crypto1_card_start(&card, ff_key, FX_UID, FX_NT);
	zassert_equal(mimc_buf_set_size_bits(&frame, 56U), 0);
	zassert_false(mimc_crypto1_card_check_ar(&card, FX_NT, &frame));

	/* a wrong at is rejected by the reader */
	mimc_buf_reset(&frame);
	zassert_equal(mimc_crypto1_reader_auth(&reader, ff_key, FX_UID, FX_NT, FX_NR, &frame), 0);
	load_frame(&peer, (const uint8_t[]){ 0x54, 0x49, 0xF2, 0xC4 }, 4U, 0x0AU);
	zassert_false(mimc_crypto1_reader_check_at(&reader, FX_NT, &peer));
}

ZTEST(util_crypto1, test_encrypted_parity_bits)
{
	/* parity of byte i = odd_parity(plain[i]) ^ the keystream bit that follows it: with
	 * everything else equal, flipping the key changes the parity pattern but the plain-side
	 * parity (odd parity of the byte) is recoverable by decrypting it with the same peek. */
	struct mimc_crypto1 a;
	struct mimc_crypto1 b;
	static const uint8_t plain[6] = { 0x30, 0x00, 0x02, 0xA8, 0xFF, 0x7E };
	uint8_t plain_out[6];

	mimc_crypto1_init(&a, ff_key);
	mimc_crypto1_init(&b, ff_key);
	mimc_buf_reset(&frame);
	zassert_equal(mimc_crypto1_encrypt(&a, plain, sizeof(plain), &frame), 0);
	zassert_equal(mimc_buf_size_bytes(&frame), 6U);

	for (uint16_t i = 0U; i < 6U; i++) {
		uint8_t ks = mimc_crypto1_byte(&b, 0U, false);
		uint8_t peek = mimc_crypto1_filter_peek(&b);
		uint8_t ones = 0U;

		zassert_equal(mimc_buf_cdata(&frame)[i], (uint8_t)(plain[i] ^ ks));
		for (uint8_t k = 0U; k < 8U; k++) {
			ones ^= (uint8_t)((plain[i] >> k) & 1U);
		}
		zassert_equal(mimc_buf_parity(&frame, i) ? 1U : 0U, (uint8_t)((ones ^ 1U) ^ peek),
			      "parity of byte %u", i);
	}

	mimc_crypto1_init(&b, ff_key);
	mimc_crypto1_decrypt(&b, &frame, plain_out, sizeof(plain_out));
	zassert_mem_equal(plain_out, plain, sizeof(plain));
}

ZTEST(util_crypto1, test_encrypt_into_too_small_buffer_leaves_it_empty)
{
	struct mimc_crypto1 c;
	static const uint8_t plain[3] = { 1, 2, 3 };

	mimc_crypto1_init(&c, ff_key);
	mimc_buf_reset(&small);
	zassert_equal(mimc_crypto1_encrypt(&c, plain, sizeof(plain), &small), -EMSGSIZE);
	zassert_equal(mimc_buf_size_bits(&small), 0U);
}

ZTEST(util_crypto1, test_nibble_ack_round_trip)
{
	struct mimc_crypto1 reader;
	struct mimc_crypto1 card;
	const struct c1_vector *v = &c1_vectors[0];

	mimc_buf_reset(&frame);
	zassert_equal(mimc_crypto1_reader_auth(&reader, v->key, v->uid, v->nt, v->nr, &frame), 0);
	mimc_crypto1_card_start(&card, v->key, v->uid, v->nt);
	zassert_true(mimc_crypto1_card_check_ar(&card, v->nt, &frame));
	mimc_buf_reset(&peer);
	zassert_equal(mimc_crypto1_card_at(&card, v->nt, &peer), 0);
	zassert_true(mimc_crypto1_reader_check_at(&reader, v->nt, &peer));

	for (uint8_t i = 0U; i < 4U; i++) {
		uint8_t nib = (i % 2U == 0U) ? 0x0AU : 0x05U; /* ACK and NAK */
		uint8_t on_air = mimc_crypto1_nibble(&card, nib);

		zassert_true(on_air <= 0x0FU);
		zassert_equal(mimc_crypto1_nibble(&reader, on_air), nib, "round %u", i);
	}
}

ZTEST(util_crypto1, test_7byte_uid_uses_bytes_3_to_6)
{
	static const uint8_t uid7[7] = { 0x04, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66 };
	static const uint8_t uid4[4] = { 0x33, 0x44, 0x55, 0x66 };
	static const uint8_t uid4b[4] = { 0xDE, 0xAD, 0xBE, 0xEF };
	uint32_t c7 = 0U;
	uint32_t c4 = 0U;
	uint32_t other = 0U;

	zassert_equal(mimc_crypto1_cuid(uid7, sizeof(uid7), &c7), 0);
	zassert_equal(c7, 0x33445566U);
	zassert_equal(mimc_crypto1_cuid(uid4, sizeof(uid4), &c4), 0);
	zassert_equal(c4, 0x33445566U);
	zassert_equal(mimc_crypto1_cuid(uid4b, sizeof(uid4b), &other), 0);
	zassert_equal(other, 0xDEADBEEFU);
	zassert_equal(mimc_crypto1_cuid(uid4, 5U, &other), -EINVAL);
	zassert_equal(mimc_crypto1_cuid(NULL, 4U, &other), -EINVAL);
}

ZTEST(util_crypto1, test_prng_successor)
{
	/* from crypto1_ref.py suc(); 0x10000000 is the degenerate nonce of crypto1_kat.md */
	zassert_equal(mimc_crypto1_prng_successor(0x01200145U, 0U), 0x01200145U);
	zassert_equal(mimc_crypto1_prng_successor(0x01200145U, 1U), 0x009080A2U);
	zassert_equal(mimc_crypto1_prng_successor(0x01200145U, 16U), 0x0145C976U);
	zassert_equal(mimc_crypto1_prng_successor(0x01200145U, 32U), 0xC9761446U);
	zassert_equal(mimc_crypto1_prng_successor(0x01200145U, 64U), 0x63E5BCA7U);
	zassert_equal(mimc_crypto1_prng_successor(0x01200145U, 96U), 0x993730BDU);
	zassert_equal(mimc_crypto1_prng_successor(0xDEADBEEFU, 64U), 0x40BF8252U);
	zassert_equal(mimc_crypto1_prng_successor(FX_NT, 64U), 0U);
	zassert_equal(
		mimc_crypto1_prng_successor(mimc_crypto1_prng_successor(0x01200145U, 16U), 16U),
		mimc_crypto1_prng_successor(0x01200145U, 32U));
}

ZTEST(util_crypto1, test_word_is_four_bytes_msb_first_and_peek_does_not_clock)
{
	struct mimc_crypto1 a;
	struct mimc_crypto1 b;
	uint32_t w;
	uint32_t from_bytes = 0U;

	mimc_crypto1_init(&a, ff_key);
	mimc_crypto1_init(&b, ff_key);
	w = mimc_crypto1_word(&a, 0x0A0B0C0DU, false);
	for (uint8_t i = 0U; i < 4U; i++) {
		from_bytes = (from_bytes << 8U) | mimc_crypto1_byte(&b, (uint8_t)(0x0A + i), false);
	}
	zassert_equal(w, from_bytes);
	zassert_equal(a.odd, b.odd);
	zassert_equal(a.even, b.even);

	uint32_t odd = a.odd;
	uint32_t even = a.even;
	uint8_t p1 = mimc_crypto1_filter_peek(&a);

	zassert_equal(mimc_crypto1_filter_peek(&a), p1);
	zassert_equal(a.odd, odd);
	zassert_equal(a.even, even);
	zassert_equal(mimc_crypto1_bit(&a, 0U, false), p1);
}

ZTEST(util_crypto1, test_encrypted_feed_equals_plain_feed)
{
	/* feeding ciphertext with is_encrypted = true clocks the same state as feeding the plain
	 * bits */
	struct mimc_crypto1 a;
	struct mimc_crypto1 b;
	uint8_t ks = 0U;
	uint8_t enc;

	mimc_crypto1_init(&a, ff_key);
	mimc_crypto1_init(&b, ff_key);
	ks = mimc_crypto1_byte(&a, 0x5AU, false);
	enc = (uint8_t)(0x5AU ^ ks);
	zassert_equal(mimc_crypto1_byte(&b, enc, true), ks);
	zassert_equal(a.odd, b.odd);
	zassert_equal(a.even, b.even);
}

ZTEST(util_crypto1, test_external_authentication_trace)
{
	/* Public reader/card authentication trace; cross-checked by an independent second model
	 * (review 2026-11-06). key FF*6, uid 9c599b32, nt 82a4166c; on the wire {nr} a1e458ce,
	 * {ar} 6eea41e0, {at} 5cadf439; ar = suc^64(nt) = 8d65734b, at = suc^96(nt) = 9a427b20.
	 * The plain nr efea1cda is what the wire value decrypts to. */
	static const uint8_t wire[8] = { 0xA1, 0xE4, 0x58, 0xCE, 0x6E, 0xEA, 0x41, 0xE0 };
	static const uint8_t at_wire[4] = { 0x5C, 0xAD, 0xF4, 0x39 };
	const uint32_t uid = 0x9C599B32U;
	const uint32_t nt = 0x82A4166CU;
	struct mimc_crypto1 reader;
	struct mimc_crypto1 card;

	zassert_equal(mimc_crypto1_prng_successor(nt, 64U), 0x8D65734BU);
	zassert_equal(mimc_crypto1_prng_successor(nt, 96U), 0x9A427B20U);

	zassert_equal(mimc_crypto1_reader_auth(&reader, ff_key, uid, nt, 0xEFEA1CDAU, &frame), 0);
	zassert_mem_equal(mimc_buf_cdata(&frame), wire, sizeof(wire));
	load_frame(&peer, at_wire, sizeof(at_wire), 0U);
	zassert_true(mimc_crypto1_reader_check_at(&reader, nt, &peer));

	/* the card side takes the same wire bytes */
	mimc_crypto1_card_start(&card, ff_key, uid, nt);
	zassert_true(mimc_crypto1_card_check_ar(&card, nt, &frame));
	zassert_equal(mimc_crypto1_card_at(&card, nt, &peer), 0);
	zassert_mem_equal(mimc_buf_cdata(&peer), at_wire, sizeof(at_wire));
}

ZTEST(util_crypto1, test_int_returns_reject_bad_arguments)
{
	struct mimc_crypto1 c;
	static const uint8_t p[1] = { 0 };

	mimc_crypto1_init(&c, ff_key);
	zassert_equal(mimc_crypto1_encrypt(&c, p, 1U, NULL), -EINVAL);
	zassert_equal(mimc_crypto1_encrypt(&c, NULL, 1U, &frame), -EINVAL);
	zassert_equal(mimc_crypto1_encrypt(&c, p, 1U, &small), 0);
	zassert_equal(mimc_crypto1_encrypt(&c, p, 3U, &small), -EMSGSIZE);
	zassert_equal(mimc_crypto1_reader_auth(&c, ff_key, 1U, 2U, 3U, &small), -EMSGSIZE);
	zassert_equal(mimc_crypto1_reader_auth(&c, NULL, 1U, 2U, 3U, &frame), -EINVAL);
	zassert_equal(mimc_crypto1_card_at(&c, 2U, &small), -EMSGSIZE);
	zassert_equal(mimc_crypto1_card_at(&c, 2U, NULL), -EINVAL);
}

ZTEST_SUITE(util_crypto1, NULL, NULL, NULL, NULL, NULL);
