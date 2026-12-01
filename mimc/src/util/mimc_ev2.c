/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * DESFire EV2/EV3/Light secure messaging: key derivation, MACs and Full-mode
 * IVs. The session is caller-owned; no heap, no mutable statics.
 */

#include "util/mimc_ev2.h"

#include <errno.h>
#include <string.h>

#include "util/mimc_buf.h"

#define EV2_SV_LEN       32U
#define EV2_IV_CMD_LABEL 0xA55AU
#define EV2_IV_RSP_LABEL 0x5AA5U

struct ev2_seg {
	const uint8_t *data;
	size_t len;
};

struct ev2_cursor {
	const struct ev2_seg *seg;
	size_t nseg;
	size_t idx;
	size_t off;
};

static void ev2_cursor_read(struct ev2_cursor *c, uint8_t *out, size_t n)
{
	while (n > 0U) {
		size_t avail = c->seg[c->idx].len - c->off;
		size_t take;

		if (avail == 0U) {
			c->idx++;
			c->off = 0U;
			continue;
		}
		take = MIN(n, avail);
		(void)memcpy(out, &c->seg[c->idx].data[c->off], take);
		out = &out[take];
		c->off += take;
		n -= take;
	}
}

/* CMAC subkey step: left shift one bit, xor Rb if the bit shifted out was set. */
static void ev2_cmac_dbl(const uint8_t in[MIMC_AES_BLOCK], uint8_t out[MIMC_AES_BLOCK])
{
	uint8_t carry = (uint8_t)((in[0] & 0x80U) != 0U ? 0x87U : 0x00U);

	for (size_t i = 0U; i < (MIMC_AES_BLOCK - 1U); i++) {
		out[i] = (uint8_t)((uint8_t)(in[i] << 1) | (uint8_t)(in[i + 1U] >> 7));
	}
	out[MIMC_AES_BLOCK - 1U] = (uint8_t)(in[MIMC_AES_BLOCK - 1U] << 1);
	out[MIMC_AES_BLOCK - 1U] ^= carry;
}

/* CMAC over several segments without joining them: an EV2 MAC adds a header
 * to caller data of any length, and no fixed staging buffer is allowed. */
static void ev2_cmac_segments(const struct mimc_aes_ctx *ctx, const struct ev2_seg *seg,
			      size_t nseg, uint8_t tag[MIMC_AES_BLOCK])
{
	uint8_t x[MIMC_AES_BLOCK] = {0};
	uint8_t blk[MIMC_AES_BLOCK];
	uint8_t l[MIMC_AES_BLOCK] = {0};
	uint8_t k1[MIMC_AES_BLOCK];
	uint8_t k2[MIMC_AES_BLOCK];
	struct ev2_cursor cur = {seg, nseg, 0U, 0U};
	size_t total = 0U;
	size_t nfull;
	size_t rem;
	size_t before;

	for (size_t i = 0U; i < nseg; i++) {
		total += seg[i].len;
	}

	/* L = AES(K, 0^128), K1 = dbl(L), K2 = dbl(K1). */
	mimc_aes128_ecb_encrypt(ctx, l, l);
	ev2_cmac_dbl(l, k1);
	ev2_cmac_dbl(k1, k2);

	nfull = total / MIMC_AES_BLOCK;
	rem = total % MIMC_AES_BLOCK;
	before = ((total > 0U) && (rem == 0U)) ? (nfull - 1U) : nfull;

	for (size_t b = 0U; b < before; b++) {
		ev2_cursor_read(&cur, blk, MIMC_AES_BLOCK);
		for (size_t i = 0U; i < MIMC_AES_BLOCK; i++) {
			x[i] ^= blk[i];
		}
		mimc_aes128_ecb_encrypt(ctx, x, x);
	}

	(void)memset(blk, 0, sizeof(blk));
	if ((total > 0U) && (rem == 0U)) {
		ev2_cursor_read(&cur, blk, MIMC_AES_BLOCK);
		for (size_t i = 0U; i < MIMC_AES_BLOCK; i++) {
			blk[i] ^= k1[i];
		}
	} else {
		if (rem > 0U) {
			ev2_cursor_read(&cur, blk, rem);
		}
		blk[rem] = 0x80U;
		for (size_t i = 0U; i < MIMC_AES_BLOCK; i++) {
			blk[i] ^= k2[i];
		}
	}

	for (size_t i = 0U; i < MIMC_AES_BLOCK; i++) {
		x[i] ^= blk[i];
	}
	mimc_aes128_ecb_encrypt(ctx, x, tag);

	mimc_wipe(x, sizeof(x));
	mimc_wipe(blk, sizeof(blk));
	mimc_wipe(l, sizeof(l));
	mimc_wipe(k1, sizeof(k1));
	mimc_wipe(k2, sizeof(k2));
}

static void ev2_sv_build(uint8_t sv[EV2_SV_LEN], uint16_t label,
			 const uint8_t rnd_a[MIMC_EV2_RND_LEN],
			 const uint8_t rnd_b[MIMC_EV2_RND_LEN])
{
	sv[0] = (uint8_t)(label >> 8);
	sv[1] = (uint8_t)label;
	sv[2] = 0x00U;
	sv[3] = 0x01U;
	sv[4] = 0x00U;
	sv[5] = 0x80U;

	for (size_t i = 0U; i < 8U; i++) {
		uint8_t b = (i < 2U) ? 0x00U : rnd_b[i - 2U];

		sv[6U + i] = (uint8_t)(rnd_a[i] ^ b);
	}
	(void)memcpy(&sv[14], &rnd_b[6], 10U);
	(void)memcpy(&sv[24], &rnd_a[8], 8U);
}

int mimc_ev2_keys_derive(struct mimc_ev2_session *s, const uint8_t key[MIMC_EV2_KEY_LEN],
			const uint8_t rnd_a[MIMC_EV2_RND_LEN],
			const uint8_t rnd_b[MIMC_EV2_RND_LEN])
{
	uint8_t kenc[MIMC_EV2_KEY_LEN] = {0};
	uint8_t kmac[MIMC_EV2_KEY_LEN] = {0};
	uint8_t *sv;
	int ret;

	if ((s == NULL) || (key == NULL) || (rnd_a == NULL) || (rnd_b == NULL)) {
		return -EINVAL;
	}

	/* SV in k_enc and the master schedule in k_mac, until both tags are
	 * known: local buffers would exceed the 192-byte frame limit. */
	sv = s->k_enc.rk;
	ev2_sv_build(sv, MIMC_EV2_SV1_LABEL, rnd_a, rnd_b);
	mimc_aes128_init(&s->k_mac, key);
	ret = mimc_aes128_cmac(&s->k_mac, sv, EV2_SV_LEN, kenc);
	if (ret == 0) {
		ev2_sv_build(sv, MIMC_EV2_SV2_LABEL, rnd_a, rnd_b);
		ret = mimc_aes128_cmac(&s->k_mac, sv, EV2_SV_LEN, kmac);
	}
	if (ret != 0) {
		mimc_ev2_session_wipe(s);
	} else {
		mimc_wipe(sv, EV2_SV_LEN);
		mimc_aes128_init(&s->k_enc, kenc);
		mimc_aes128_init(&s->k_mac, kmac);
		s->valid = true;
	}

	mimc_wipe(kenc, sizeof(kenc));
	mimc_wipe(kmac, sizeof(kmac));
	return ret;
}

void mimc_ev2_session_set_ti(struct mimc_ev2_session *s, const uint8_t ti[MIMC_EV2_TI_LEN])
{
	if ((s == NULL) || (ti == NULL)) {
		return;
	}
	(void)memcpy(s->ti, ti, MIMC_EV2_TI_LEN);
}

void mimc_ev2_session_wipe(struct mimc_ev2_session *s)
{
	if (s != NULL) {
		mimc_wipe(s, sizeof(*s));
	}
}

int mimc_ev2_cmd_mac(const struct mimc_ev2_session *s, uint16_t ctr, uint8_t cmd,
		    const uint8_t *hdr, size_t hdr_len, const uint8_t *data, size_t len,
		    uint8_t mac[MIMC_EV2_CMAC_LEN])
{
	uint8_t pre[7];
	struct ev2_seg seg[3];

	if ((s == NULL) || !s->valid || (mac == NULL) ||
	    ((hdr == NULL) && (hdr_len > 0U)) || ((data == NULL) && (len > 0U))) {
		return -EINVAL;
	}

	pre[0] = cmd;
	pre[1] = (uint8_t)ctr;
	pre[2] = (uint8_t)(ctr >> 8);
	(void)memcpy(&pre[3], s->ti, MIMC_EV2_TI_LEN);

	seg[0].data = pre;
	seg[0].len = sizeof(pre);
	seg[1].data = hdr;
	seg[1].len = hdr_len;
	seg[2].data = data;
	seg[2].len = len;

	ev2_cmac_segments(&s->k_mac, seg, ARRAY_SIZE(seg), mac);
	return 0;
}

int mimc_ev2_rsp_mac(const struct mimc_ev2_session *s, uint16_t ctr, uint8_t rc,
		    const uint8_t *data, size_t len, uint8_t mac[MIMC_EV2_CMAC_LEN])
{
	uint8_t pre[7];
	uint16_t next;
	struct ev2_seg seg[2];

	if ((s == NULL) || !s->valid || (mac == NULL) ||
	    ((data == NULL) && (len > 0U))) {
		return -EINVAL;
	}

	next = (uint16_t)(ctr + 1U);
	pre[0] = rc;
	pre[1] = (uint8_t)next;
	pre[2] = (uint8_t)(next >> 8);
	(void)memcpy(&pre[3], s->ti, MIMC_EV2_TI_LEN);

	seg[0].data = pre;
	seg[0].len = sizeof(pre);
	seg[1].data = data;
	seg[1].len = len;

	ev2_cmac_segments(&s->k_mac, seg, ARRAY_SIZE(seg), mac);
	return 0;
}

static void ev2_iv_build(const struct mimc_ev2_session *s, uint16_t label, uint16_t ctr,
			 uint8_t iv[MIMC_EV2_IV_LEN])
{
	uint8_t block[MIMC_AES_BLOCK];

	block[0] = (uint8_t)(label >> 8);
	block[1] = (uint8_t)label;
	(void)memcpy(&block[2], s->ti, MIMC_EV2_TI_LEN);
	block[6] = (uint8_t)ctr;
	block[7] = (uint8_t)(ctr >> 8);
	(void)memset(&block[8], 0, 8U);

	mimc_aes128_ecb_encrypt(&s->k_enc, block, iv);
	mimc_wipe(block, sizeof(block));
}

int mimc_ev2_cmd_iv(const struct mimc_ev2_session *s, uint16_t ctr, uint8_t iv[MIMC_EV2_IV_LEN])
{
	if ((s == NULL) || !s->valid || (iv == NULL)) {
		return -EINVAL;
	}
	ev2_iv_build(s, EV2_IV_CMD_LABEL, ctr, iv);
	return 0;
}

int mimc_ev2_rsp_iv(const struct mimc_ev2_session *s, uint16_t ctr, uint8_t iv[MIMC_EV2_IV_LEN])
{
	if ((s == NULL) || !s->valid || (iv == NULL)) {
		return -EINVAL;
	}
	ev2_iv_build(s, EV2_IV_RSP_LABEL, (uint16_t)(ctr + 1U), iv);
	return 0;
}

void mimc_ev2_mac_truncate_odd8(const uint8_t mac[MIMC_EV2_CMAC_LEN],
			       uint8_t out[MIMC_EV2_MAC_TRUNC_LEN])
{
	if ((mac == NULL) || (out == NULL)) {
		return;
	}
	for (size_t i = 0U; i < MIMC_EV2_MAC_TRUNC_LEN; i++) {
		out[i] = mac[(2U * i) + 1U];
	}
}

int mimc_ev2_pad(const uint8_t *in, size_t len, uint8_t *out, size_t cap, size_t *out_len)
{
	size_t padded;

	if (((in == NULL) && (len > 0U)) || (out == NULL) || (out_len == NULL)) {
		return -EINVAL;
	}
	if (len > (SIZE_MAX - MIMC_AES_BLOCK)) {
		return -EMSGSIZE;
	}

	padded = ((len / MIMC_AES_BLOCK) + 1U) * MIMC_AES_BLOCK;
	if (cap < padded) {
		return -EMSGSIZE;
	}

	if (len > 0U) {
		(void)memmove(out, in, len);
	}
	out[len] = 0x80U;
	(void)memset(&out[len + 1U], 0, padded - len - 1U);
	*out_len = padded;
	return 0;
}

int mimc_ev2_unpad(const uint8_t *in, size_t len, uint8_t *out, size_t cap, size_t *out_len)
{
	size_t i;

	if ((in == NULL) || (out_len == NULL) || (len == 0U) ||
	    ((len % MIMC_AES_BLOCK) != 0U)) {
		return -EINVAL;
	}

	i = len - 1U;
	while (in[i] == 0x00U) {
		if (i == 0U) {
			return -EBADMSG;
		}
		i--;
	}
	if ((in[i] != 0x80U) || ((len - i) > MIMC_AES_BLOCK)) {
		return -EBADMSG;
	}
	if (cap < i) {
		return -EMSGSIZE;
	}
	if ((out == NULL) && (i > 0U)) {
		return -EINVAL;
	}

	if (i > 0U) {
		(void)memmove(out, in, i);
	}
	*out_len = i;
	return 0;
}

int mimc_ev2_mac_verify(const uint8_t *got, const uint8_t *want, size_t n)
{
	if (((got == NULL) || (want == NULL)) && (n > 0U)) {
		return -EINVAL;
	}
	return mimc_mem_equal_ct(got, want, n) ? 0 : -EBADMSG;
}
