/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#include <errno.h>
#include <string.h>

#include <zephyr/sys/util.h>
#include <zephyr/ztest.h>

#include "protocols/mf_plus/mf_plus_cmd.h"
#include "util/mimc_aes.h"
#include "util/mimc_buf.h"
#include "card.h"

#define VERSION_FRAME 7U
#define FRAMES        4U
#define TI0           0x11U
#define TI1           0x22U
#define TI2           0x33U
#define TI3           0x44U

static struct mimc_aes_ctx *kx(struct mf_plus_card *c)
{
	return (struct mimc_aes_ctx *)c->sess.kx;
}

static struct mimc_aes_ctx *k_enc(struct mf_plus_card *c)
{
	return (struct mimc_aes_ctx *)c->sess.k_enc;
}

static struct mimc_aes_ctx *k_mac(struct mf_plus_card *c)
{
	return (struct mimc_aes_ctx *)c->sess.k_mac;
}

static void rotl(uint8_t b[16])
{
	const uint8_t first = b[0];

	(void)memmove(b, &b[1], 15U);
	b[15] = first;
}

static int send_bytes(struct mf_plus_card *c, const uint8_t *b, size_t n)
{
	uint8_t data[64];
	uint8_t parity[DIV_ROUND_UP(64, 8)];
	struct mimc_buf buf = {.data = data, .parity = parity, .capacity = sizeof(data),
			      .size_bits = 0U};
	int ret = mimc_buf_set(&buf, b, n);

	if (ret == 0) {
		ret = iso14443_4a_listener_send(&c->l, &buf);
	}
	return ret;
}

static int reply(struct mf_plus_card *c, uint8_t status, const uint8_t *data, size_t n)
{
	uint8_t out[64];

	__ASSERT_NO_MSG(n <= (sizeof(out) - 1U));
	out[0] = status;
	if (n > 0U) {
		(void)memcpy(&out[1], data, n);
	}
	return send_bytes(c, out, n + 1U);
}

void mf_plus_card_begin(struct mf_plus_card *c, const uint8_t key[16], uint16_t key_block,
			uint16_t blocks_total, uint8_t level)
{
	(void)memset(c, 0, sizeof(*c));
	c->key = key;
	c->key_block = key_block;
	c->blocks_total = blocks_total;
	c->version[0] = 0x04U;
	c->version[1] = 0x02U;
	c->version[2] = 0x02U;
	c->version[3] = 0x11U; /* Plus EV1 */
	c->version[4] = 0x00U;
	c->version[5] = (blocks_total > MF_PLUS_BLOCKS_2K) ? 0x18U : 0x16U;
	c->version[6] = 0x05U;
	for (uint16_t i = 0U; i < blocks_total; i++) {
		for (uint8_t j = 0U; j < MF_PLUS_BLOCK_SIZE; j++) {
			c->blocks[i][j] = (uint8_t)(i + j);
		}
	}
	iso14443_4a_reset(&c->id);
	c->id.iso14443_3a.uid_len = 4U;
	c->id.iso14443_3a.uid[0] = 0x04U;
	c->id.iso14443_3a.uid[1] = 0x11U;
	c->id.iso14443_3a.uid[2] = 0x22U;
	c->id.iso14443_3a.uid[3] = 0x33U;
	c->id.iso14443_3a.atqa[0] = 0x04U;
	c->id.iso14443_3a.atqa[1] = 0x00U;
	c->id.iso14443_3a.sak = 0x20U;
	c->id.ats[0] = 0x05U;
	c->id.ats[1] = 0x78U;
	c->id.ats[2] = 0x80U;
	c->id.ats[3] = 0x70U;
	c->id.ats[4] = 0x02U;
	c->id.ats_len = 5U;
	zassert_ok(iso14443_4a_listener_begin(&c->l, &c->id, level, &c->params));
}

void mf_plus_card_ats(struct mf_plus_card *c, const uint8_t *ats, size_t n)
{
	zassert_true(n <= sizeof(c->id.ats));
	(void)memcpy(c->id.ats, ats, n);
	c->id.ats_len = (uint8_t)n;
	zassert_ok(iso14443_4a_listener_begin(&c->l, &c->id, c->l.level, &c->params));
}

void mf_plus_card_key2(struct mf_plus_card *c, const uint8_t key[16], uint16_t block)
{
	c->key2 = key;
	c->key_block2 = block;
}

static void forget_auth(struct mf_plus_card *c)
{
	c->auth1 = false;
	c->authed = false;
	c->cur_key = NULL;
	c->r_ctr = 0U;
	c->w_ctr = 0U;
	memset(c->sess.kx, 0, sizeof(c->sess.kx));
	memset(c->sess.k_enc, 0, sizeof(c->sess.k_enc));
	memset(c->sess.k_mac, 0, sizeof(c->sess.k_mac));
}

static void on_version(struct mf_plus_card *c, uint8_t cmd)
{
	uint8_t status;

	if (cmd == MF_PLUS_CMD_GET_VERSION) {
		c->version_frames = 0U;
	}
	if (c->refuse_version) {
		(void)reply(c, MF_PLUS_ST_COMMAND, NULL, 0U);
		return;
	}
	if (c->version_frames >= FRAMES) {
		(void)reply(c, MF_PLUS_ST_COMMAND, NULL, 0U);
		return;
	}
	status = (c->version_frames + 1U < FRAMES) ? MF_PLUS_ST_ADDITIONAL : MF_PLUS_ST_OK;
	(void)reply(c, status, &c->version[c->version_frames * VERSION_FRAME], VERSION_FRAME);
	c->version_frames++;
}

static void on_auth1(struct mf_plus_card *c, uint8_t cmd, const uint8_t *f, size_t n)
{
	uint8_t ek[16];
	const uint16_t block = (uint16_t)(f[1] | ((uint16_t)f[2] << 8));

	if (n != 4U) {
		(void)reply(c, MF_PLUS_ST_BLOCK, NULL, 0U);
		return;
	}
	if (block == c->key_block) {
		c->cur_key = c->key;
	} else if ((c->key2 != NULL) && (block == c->key_block2)) {
		c->cur_key = c->key2;
	} else {
		(void)reply(c, MF_PLUS_ST_BLOCK, NULL, 0U);
		return;
	}
	ARG_UNUSED(cmd);
	c->auth1 = true;
	for (uint8_t i = 0U; i < sizeof(c->rnd_b); i++) {
		c->rnd_b[i] = (uint8_t)((i * 0x11U) & 0xFFU);
	}
	mimc_aes128_init(kx(c), c->cur_key);
	mimc_aes128_ecb_encrypt(kx(c), c->rnd_b, ek);
	c->ti[0] = TI0;
	c->ti[1] = TI1;
	c->ti[2] = TI2;
	c->ti[3] = TI3;
	(void)reply(c, MF_PLUS_ST_OK, ek, sizeof(ek));
}

static void on_auth2(struct mf_plus_card *c, const uint8_t *f, size_t n)
{
	uint8_t plain[32];
	uint8_t iv[16] = {0U};
	uint8_t want_b[16];
	uint8_t resp_plain[32];
	uint8_t resp[32];

	if ((n != 33U) || !c->auth1) {
		(void)reply(c, MF_PLUS_ST_AUTH, NULL, 0U);
		return;
	}
	(void)mimc_aes128_cbc_decrypt(kx(c), iv, &f[1], plain, sizeof(plain));
	(void)memcpy(want_b, c->rnd_b, sizeof(want_b));
	rotl(want_b);
	if (memcmp(&plain[16], want_b, sizeof(want_b)) != 0) {
		c->auth_bad++;
		c->auth1 = false;
		(void)reply(c, MF_PLUS_ST_AUTH, NULL, 0U);
		return;
	}
	(void)memcpy(c->rnd_a, plain, sizeof(c->rnd_a));
	mf_plus_session_keys(kx(c), c->rnd_a, c->rnd_b, k_enc(c), k_mac(c));
	(void)memcpy(resp_plain, c->ti, 4U);
	(void)memcpy(&resp_plain[4], c->rnd_a, 16U);
	rotl(&resp_plain[4]);
	(void)memset(&resp_plain[20], 0, 12U);
	(void)memset(iv, 0, sizeof(iv)); /* the response starts at IV 0 too */
	(void)mimc_aes128_cbc_encrypt(kx(c), iv, resp_plain, resp, sizeof(resp));
	if (c->bad_rnd_a) {
		resp[4] ^= 0x01U;
	}
	c->auth_ok++;
	c->auth1 = false;
	c->authed = true;
	c->r_ctr = 0U;
	c->w_ctr = 0U;
	(void)reply(c, MF_PLUS_ST_OK, resp, sizeof(resp));
}

static void on_read(struct mf_plus_card *c, const uint8_t *f, size_t n)
{
	uint8_t data[3];
	uint8_t mac[MF_PLUS_MAC_SIZE];
	uint8_t iv[16];
	uint8_t enc[16];
	uint8_t resp[16 + MF_PLUS_MAC_SIZE];
	uint8_t md[3 + 16];
	uint16_t ctr;

	if ((n != 12U) || !c->authed) {
		(void)reply(c, MF_PLUS_ST_AUTH, NULL, 0U);
		return;
	}
	(void)memcpy(data, &f[1], 3U);
	if (data[0] >= c->blocks_total) {
		(void)reply(c, MF_PLUS_ST_BLOCK, NULL, 0U);
		return;
	}
	if ((c->deny_after != 0U) && (c->reads >= c->deny_after)) {
		(void)reply(c, MF_PLUS_ST_LENGTH, NULL, 0U); /* access denied in the test card */
		return;
	}
	if (mf_plus_mac(k_mac(c), MF_PLUS_CMD_READ_ENC_MAC, c->r_ctr, c->ti, data, 3U, mac) != 0) {
		(void)reply(c, MF_PLUS_ST_MAC, NULL, 0U);
		return;
	}
	if (memcmp(mac, &f[4], sizeof(mac)) != 0) {
		c->mac_bad++;
		(void)reply(c, MF_PLUS_ST_MAC, NULL, 0U);
		return;
	}
	c->r_ctr++;
	ctr = c->r_ctr;
	mf_plus_read_iv(c->ti, ctr, c->w_ctr, iv);
	(void)mimc_aes128_cbc_encrypt(k_enc(c), iv, c->blocks[data[0]], enc, sizeof(enc));
	(void)memcpy(md, data, 3U);
	(void)memcpy(&md[3], enc, sizeof(enc));
	if (mf_plus_mac(k_mac(c), MF_PLUS_ST_OK, ctr, c->ti, md, sizeof(md), mac) != 0) {
		(void)reply(c, MF_PLUS_ST_MAC, NULL, 0U);
		return;
	}
	(void)memcpy(resp, enc, sizeof(enc));
	(void)memcpy(&resp[16], mac, sizeof(mac));
	if (c->bad_read_mac) {
		resp[16] ^= 0x01U;
	}
	c->reads++;
	(void)reply(c, MF_PLUS_ST_OK, resp, sizeof(resp));
}

static void on_write(struct mf_plus_card *c, const uint8_t *f, size_t n)
{
	uint8_t iv[16];
	uint8_t plain[16];
	uint8_t md[2 + 16];
	uint8_t mac[MF_PLUS_MAC_SIZE];
	uint8_t rsp[MF_PLUS_MAC_SIZE];
	uint16_t ctr;

	if ((n != 27U) || !c->authed) {
		(void)reply(c, MF_PLUS_ST_AUTH, NULL, 0U);
		return;
	}
	if (f[1] >= c->blocks_total) {
		(void)reply(c, MF_PLUS_ST_BLOCK, NULL, 0U);
		return;
	}
	mf_plus_write_iv(c->ti, c->r_ctr, c->w_ctr, iv);
	(void)mimc_aes128_cbc_decrypt(k_enc(c), iv, &f[3], plain, sizeof(plain));
	md[0] = f[1];
	md[1] = f[2];
	(void)memcpy(&md[2], &f[3], sizeof(plain));
	if (mf_plus_mac(k_mac(c), MF_PLUS_CMD_WRITE_ENC_MAC, c->w_ctr, c->ti, md, sizeof(md),
			mac) != 0) {
		(void)reply(c, MF_PLUS_ST_MAC, NULL, 0U);
		return;
	}
	if (memcmp(mac, &f[19], sizeof(mac)) != 0) {
		c->write_mac_bad++;
		(void)reply(c, MF_PLUS_ST_MAC, NULL, 0U);
		return;
	}
	c->w_ctr++;
	(void)memcpy(c->blocks[f[1]], plain, sizeof(plain));
	if (c->corrupt_write) {
		c->blocks[f[1]][0] ^= 0x01U;
	}
	c->writes++;
	ctr = c->w_ctr;
	if (c->short_write_reply) {
		(void)reply(c, MF_PLUS_ST_OK, NULL, 0U);
		return;
	}
	if (mf_plus_mac(k_mac(c), MF_PLUS_ST_OK, ctr, c->ti, NULL, 0U, rsp) != 0) {
		(void)reply(c, MF_PLUS_ST_MAC, NULL, 0U);
		return;
	}
	if (c->bad_write_mac) {
		rsp[0] ^= 0x01U;
	}
	(void)reply(c, MF_PLUS_ST_OK, rsp, sizeof(rsp));
}

static void answer(struct mf_plus_card *c, const uint8_t *f, size_t n)
{
	if ((n == 1U) && (f[0] == MF_PLUS_CMD_GET_VERSION)) {
		on_version(c, f[0]);
	} else if ((n == 1U) && (f[0] == MF_PLUS_CMD_ADDITIONAL)) {
		on_version(c, f[0]);
	} else if ((n == 4U) && ((f[0] == MF_PLUS_CMD_AUTH_FIRST) ||
				 (f[0] == MF_PLUS_CMD_AUTH_FOLLOW))) {
		on_auth1(c, f[0], f, n);
	} else if ((n == 33U) && (f[0] == MF_PLUS_CMD_AUTH_PART2)) {
		on_auth2(c, f, n);
	} else if ((n == 12U) && (f[0] == MF_PLUS_CMD_READ_ENC_MAC)) {
		on_read(c, f, n);
	} else if ((n == 27U) && (f[0] == MF_PLUS_CMD_WRITE_ENC_MAC)) {
		on_write(c, f, n);
	} else {
		(void)reply(c, MF_PLUS_ST_COMMAND, NULL, 0U);
	}
}

enum mimc_step mf_plus_card_cb(const struct mimc_emul_event *ev, void *ctx)
{
	struct mf_plus_card *c = ctx;
	const struct mimc_buf *capdu = NULL;
	enum mimc_step cmd = MIMC_STEP_CONTINUE;
	const int r = iso14443_4a_listener_rx(&c->l, ev, &capdu, &cmd);

	if (r == 1) {
		c->frames++;
		answer(c, mimc_buf_cdata(capdu), mimc_buf_size_bytes(capdu));
	} else if ((r == 0) &&
		   ((ev->type == MIMC_EMUL_EV_ACTIVATED) || (ev->type == MIMC_EMUL_EV_FIELD_OFF))) {
		forget_auth(c);
	} else {
		/* handled by the 4A listener */
	}
	return cmd;
}
