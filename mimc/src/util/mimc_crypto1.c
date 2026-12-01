/*
 * Derived from Flipper Zero firmware (GPL-3.0-only; its file has no copyright line):
 * lib/nfc/helpers/crypto1.c
 * and from crapto1 as in Proxmark3 (GPL-3.0-or-later), common/crapto1/crypto1.c:
 * Copyright (C) 2008-2014 bla <blapost@gmail.com>
 * Copyright (C) Proxmark3 contributors. See AUTHORS.md for details.
 * Modified by Majid Ahmed, 2026: ported to Zephyr and zephyr-nfc-stack.
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "util/mimc_crypto1.h"

#include <errno.h>

#define STATE_BITS 24U
#define STATE_MASK 0x00FFFFFFU
/* Feedback taps (x_i, see the header) as masks over the two halves: x_(47-2k) is odd bit k,
 * x_(46-2k) is even bit k. Taps: 0 5 9 10 12 14 15 17 19 24 25 27 29 35 39 41 42 43. */
#define TAPS_ODD 0x0029CE5CU
#define TAPS_EVEN 0x00870804U
/* PRNG feedback offsets inside the 32-bit window of x^16+x^14+x^13+x^11+1. */
#define PRNG_TAP_A 16U
#define PRNG_TAP_B 18U
#define PRNG_TAP_C 19U
#define PRNG_TAP_D 21U
#define NR_AR_SIZE 8U
#define AT_SIZE 4U

static uint32_t bit_of(uint32_t v, uint32_t k)
{
	return (v >> k) & 1U;
}

/* The two-layer filter: five 4-input / 5-input boolean functions over the odd half. */
static uint32_t f_a(uint32_t a, uint32_t b, uint32_t c, uint32_t d)
{
	return ((a | b) ^ (a & d)) ^ (c & ((a ^ b) | d));
}

static uint32_t f_b(uint32_t a, uint32_t b, uint32_t c, uint32_t d)
{
	return ((a & b) | c) ^ ((a ^ b) & (c | d));
}

static uint32_t f_c(uint32_t a, uint32_t b, uint32_t c, uint32_t d, uint32_t e)
{
	return (a | ((b | e) & (d ^ e))) ^ ((a ^ (b & d)) & ((c ^ d) | (b & e)));
}

static uint32_t filter(uint32_t odd)
{
	/* group k..k+3 of the odd half holds x_(47-2k) .. x_(41-2k): the oldest tap is the high bit */
	uint32_t g0 = f_b(bit_of(odd, 3U), bit_of(odd, 2U), bit_of(odd, 1U), bit_of(odd, 0U));
	uint32_t g1 = f_a(bit_of(odd, 7U), bit_of(odd, 6U), bit_of(odd, 5U), bit_of(odd, 4U));
	uint32_t g2 = f_b(bit_of(odd, 11U), bit_of(odd, 10U), bit_of(odd, 9U), bit_of(odd, 8U));
	uint32_t g3 = f_b(bit_of(odd, 15U), bit_of(odd, 14U), bit_of(odd, 13U), bit_of(odd, 12U));
	uint32_t g4 = f_a(bit_of(odd, 19U), bit_of(odd, 18U), bit_of(odd, 17U), bit_of(odd, 16U));

	return f_c(g4, g3, g2, g1, g0);
}

static uint32_t parity24(uint32_t value)
{
	uint32_t v = value;

	v ^= v >> 16U;
	v ^= v >> 8U;
	v ^= v >> 4U;
	v ^= v >> 2U;
	v ^= v >> 1U;
	return v & 1U;
}

static uint8_t odd_parity8(uint8_t v)
{
	uint32_t ones = parity24((uint32_t)v);

	return (uint8_t)(ones ^ 1U);
}

void mimc_crypto1_init(struct mimc_crypto1 *c, const uint8_t key[6])
{
	uint32_t odd = 0U;
	uint32_t even = 0U;

	for (uint32_t k = 0U; k < STATE_BITS; k++) {
		uint32_t p_odd = 47U - (2U * k);
		uint32_t p_even = 46U - (2U * k);

		odd |= (((uint32_t)key[p_odd / 8U] >> (p_odd % 8U)) & 1U) << k;
		even |= (((uint32_t)key[p_even / 8U] >> (p_even % 8U)) & 1U) << k;
	}

	c->odd = odd;
	c->even = even;
}

uint8_t mimc_crypto1_filter_peek(const struct mimc_crypto1 *c)
{
	return (uint8_t)filter(c->odd);
}

uint8_t mimc_crypto1_bit(struct mimc_crypto1 *c, uint8_t in, bool is_encrypted)
{
	uint32_t ks = filter(c->odd);
	uint32_t fb = ks & (is_encrypted ? 1U : 0U);

	fb ^= ((uint32_t)in) & 1U;
	fb ^= parity24(c->odd & TAPS_ODD);
	fb ^= parity24(c->even & TAPS_EVEN);

	/* shift: every x_i moves to x_(i-1), fb becomes x_47; in the split that is
	 * new_odd = (even << 1) | fb and new_even = odd */
	uint32_t next_odd = ((c->even << 1U) | (fb & 1U)) & STATE_MASK;

	c->even = c->odd;
	c->odd = next_odd;

	return (uint8_t)ks;
}

uint8_t mimc_crypto1_byte(struct mimc_crypto1 *c, uint8_t in, bool is_encrypted)
{
	uint8_t out = 0U;

	for (uint8_t i = 0U; i < 8U; i++) {
		uint8_t ks = mimc_crypto1_bit(c, (uint8_t)((in >> i) & 1U), is_encrypted);

		out |= (uint8_t)(ks << i);
	}

	return out;
}

uint32_t mimc_crypto1_word(struct mimc_crypto1 *c, uint32_t in, bool is_encrypted)
{
	uint32_t out = 0U;

	for (uint32_t sh = 32U; sh > 0U; sh -= 8U) {
		uint8_t b = (uint8_t)((in >> (sh - 8U)) & 0xFFU);

		out = (out << 8U) | (uint32_t)mimc_crypto1_byte(c, b, is_encrypted);
	}

	return out;
}

uint32_t mimc_crypto1_prng_successor(uint32_t x, uint32_t n)
{
	/* the register holds the air-order bit stream, bit t of the stream at bit t */
	uint32_t r = ((x & 0x000000FFU) << 24U) | ((x & 0x0000FF00U) << 8U) |
		     ((x & 0x00FF0000U) >> 8U) | ((x & 0xFF000000U) >> 24U);

	for (uint32_t i = 0U; i < n; i++) {
		uint32_t fb = bit_of(r, PRNG_TAP_A) ^ bit_of(r, PRNG_TAP_B) ^ bit_of(r, PRNG_TAP_C) ^
			      bit_of(r, PRNG_TAP_D);

		r = (r >> 1U) | (fb << 31U);
	}

	return ((r & 0x000000FFU) << 24U) | ((r & 0x0000FF00U) << 8U) | ((r & 0x00FF0000U) >> 8U) |
	       ((r & 0xFF000000U) >> 24U);
}

int mimc_crypto1_cuid(const uint8_t *uid, size_t len, uint32_t *out)
{
	if ((uid == NULL) || (out == NULL) || ((len != 4U) && (len != 7U))) {
		return -EINVAL;
	}

	const uint8_t *p = &uid[len - 4U];

	*out = ((uint32_t)p[0] << 24U) | ((uint32_t)p[1] << 16U) | ((uint32_t)p[2] << 8U) |
	       (uint32_t)p[3];
	return 0;
}

/* Append one frame byte: plain ^ ks on the wire, parity = odd_parity(plain) ^ the next keystream bit. */
static int put_byte(struct mimc_crypto1 *c, struct mimc_buf *out, uint8_t plain, uint8_t ks)
{
	uint16_t idx = mimc_buf_size_bytes(out);
	int ret = mimc_buf_append_byte(out, (uint8_t)(plain ^ ks));

	if (ret != 0) {
		return ret;
	}

	return mimc_buf_set_parity(out, idx, (odd_parity8(plain) ^ mimc_crypto1_filter_peek(c)) != 0U);
}

/* Emit @p n bytes of @p plain with keystream, no feed-in. Empties @p out on failure. */
static int put_stream(struct mimc_crypto1 *c, struct mimc_buf *out, const uint8_t *plain, size_t n)
{
	int ret = 0;

	for (size_t i = 0U; (i < n) && (ret == 0); i++) {
		uint8_t ks = mimc_crypto1_byte(c, 0U, false);

		ret = put_byte(c, out, plain[i], ks);
	}
	if (ret != 0) {
		mimc_buf_reset(out);
	}
	return ret;
}

static void word_to_bytes(uint32_t w, uint8_t b[4])
{
	b[0] = (uint8_t)(w >> 24U);
	b[1] = (uint8_t)(w >> 16U);
	b[2] = (uint8_t)(w >> 8U);
	b[3] = (uint8_t)w;
}

int mimc_crypto1_encrypt(struct mimc_crypto1 *c, const uint8_t *plain, size_t n,
			 struct mimc_buf *out)
{
	if ((c == NULL) || (out == NULL) || ((plain == NULL) && (n > 0U))) {
		return -EINVAL;
	}

	mimc_buf_reset(out);
	if (n > (size_t)out->capacity) {
		return -EMSGSIZE;
	}

	return put_stream(c, out, plain, n);
}

void mimc_crypto1_decrypt(struct mimc_crypto1 *c, const struct mimc_buf *in, uint8_t *plain,
			  size_t n)
{
	size_t have = mimc_buf_size_bytes(in);
	size_t m = (n < have) ? n : have;
	const uint8_t *d = mimc_buf_cdata(in);

	for (size_t i = 0U; i < m; i++) {
		plain[i] = (uint8_t)(d[i] ^ mimc_crypto1_byte(c, 0U, false));
	}
}

uint8_t mimc_crypto1_nibble(struct mimc_crypto1 *c, uint8_t nib)
{
	uint8_t ks = 0U;

	for (uint8_t i = 0U; i < 4U; i++) {
		ks |= (uint8_t)(mimc_crypto1_bit(c, 0U, false) << i);
	}

	return (uint8_t)((nib & 0x0FU) ^ ks);
}

int mimc_crypto1_reader_auth(struct mimc_crypto1 *c, const uint8_t key[6], uint32_t uid,
			     uint32_t nt, uint32_t nr, struct mimc_buf *out_nr_ar)
{
	uint8_t nrb[4];
	uint8_t arb[4];
	int ret = 0;

	if ((c == NULL) || (key == NULL) || (out_nr_ar == NULL)) {
		return -EINVAL;
	}

	mimc_crypto1_init(c, key);
	(void)mimc_crypto1_word(c, uid ^ nt, false);

	mimc_buf_reset(out_nr_ar);
	if (out_nr_ar->capacity < NR_AR_SIZE) {
		return -EMSGSIZE;
	}

	word_to_bytes(nr, nrb);
	for (size_t i = 0U; (i < sizeof(nrb)) && (ret == 0); i++) {
		/* nr goes into the LFSR as plain bits; on the wire it is nr ^ keystream */
		uint8_t ks = mimc_crypto1_byte(c, nrb[i], false);

		ret = put_byte(c, out_nr_ar, nrb[i], ks);
	}
	if (ret == 0) {
		word_to_bytes(mimc_crypto1_prng_successor(nt, 64U), arb);
		ret = put_stream(c, out_nr_ar, arb, sizeof(arb));
	}
	if (ret != 0) {
		mimc_buf_reset(out_nr_ar);
	}
	return ret;
}

bool mimc_crypto1_reader_check_at(struct mimc_crypto1 *c, uint32_t nt, const struct mimc_buf *at)
{
	uint8_t expect[4];
	const uint8_t *d = mimc_buf_cdata(at);
	uint8_t diff = 0U;

	if (((at->size_bits % 8U) != 0U) || (mimc_buf_size_bytes(at) != AT_SIZE)) {
		return false;
	}

	word_to_bytes(mimc_crypto1_prng_successor(nt, 96U), expect);
	for (size_t i = 0U; i < sizeof(expect); i++) {
		uint8_t ks = mimc_crypto1_byte(c, 0U, false);

		diff |= (uint8_t)((d[i] ^ ks) ^ expect[i]);
	}

	return diff == 0U;
}

void mimc_crypto1_card_start(struct mimc_crypto1 *c, const uint8_t key[6], uint32_t uid,
			     uint32_t nt)
{
	mimc_crypto1_init(c, key);
	(void)mimc_crypto1_word(c, uid ^ nt, false);
}

bool mimc_crypto1_card_check_ar(struct mimc_crypto1 *c, uint32_t nt, const struct mimc_buf *nr_ar)
{
	uint8_t expect[4];
	const uint8_t *d = mimc_buf_cdata(nr_ar);
	uint8_t diff = 0U;

	if (((nr_ar->size_bits % 8U) != 0U) || (mimc_buf_size_bytes(nr_ar) != NR_AR_SIZE)) {
		return false;
	}

	/* {nr} arrives encrypted: feed the plain bits it decrypts to */
	for (size_t i = 0U; i < 4U; i++) {
		(void)mimc_crypto1_byte(c, d[i], true);
	}

	word_to_bytes(mimc_crypto1_prng_successor(nt, 64U), expect);
	for (size_t i = 0U; i < sizeof(expect); i++) {
		uint8_t ks = mimc_crypto1_byte(c, 0U, false);

		diff |= (uint8_t)((d[4U + i] ^ ks) ^ expect[i]);
	}

	return diff == 0U;
}

int mimc_crypto1_card_at(struct mimc_crypto1 *c, uint32_t nt, struct mimc_buf *out_at)
{
	uint8_t atb[4];

	if ((c == NULL) || (out_at == NULL)) {
		return -EINVAL;
	}

	mimc_buf_reset(out_at);
	if (out_at->capacity < AT_SIZE) {
		return -EMSGSIZE;
	}

	word_to_bytes(mimc_crypto1_prng_successor(nt, 96U), atb);
	return put_stream(c, out_at, atb, sizeof(atb));
}
