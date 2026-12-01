/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * MIFARE Plus SL3 card. Behavioural reference (facts, no code copied):
 * AN12706 §2.4 (0x70 first / 0x76 following / 0x72 part 2, PCDCap2 length 0)
 * and Flipper lib/nfc/protocols/mf_plus (model only). The secure messaging
 * mirrors this tree's reader (mf_plus_nfcs.c, mf_plus_cmd.c): MFP KDF,
 * CMAC-8, 16-bit counters and the read/write IVs. Diffs: no heap, no mutable
 * static, one block per READ/WRITE, a caller-owned key array and no SL1/SL2
 * path. A bad key proof, MAC, length or block ends the session.
 */

#include <errno.h>
#include <string.h>

#include <zephyr/random/random.h>
#include <zephyr/sys/util.h>

#include "protocols/mf_plus/mf_plus_listener.h"
#include "protocols/mimc_protocol_listen.h"

#if defined(CONFIG_MIMC_MF_PLUS_EMULATION)

#define AUTH_IDLE   0U
#define AUTH_FIRST  1U
#define AUTH_FOLLOW 2U

#define KEY_BASE  0x4000U
#define KEY_LAST  0x404FU
#define SECTOR_4K 32U
#define VER_FRAMES 4U

static void bind(struct mf_plus_listener *l)
{
	l->rsp.data = l->rsp_data;
	l->rsp.parity = l->rsp_parity;
	l->rsp.capacity = (uint16_t)sizeof(l->rsp_data);
	l->rsp.size_bits = 0U;
}

static void put(struct mf_plus_listener *l, uint8_t status, const uint8_t *data, size_t n)
{
	__ASSERT_NO_MSG((n + 1U) <= sizeof(l->rsp_data));

	l->rsp_data[0] = status;
	if ((data != NULL) && (n > 0U)) {
		(void)memcpy(&l->rsp_data[1], data, n);
	}
	(void)mimc_buf_set_size_bits(&l->rsp, (uint16_t)((n + 1U) * 8U));
}

static void session_reset(struct mf_plus_listener *l)
{
	mimc_wipe(&l->kx, sizeof(l->kx));
	mimc_wipe(&l->k_enc, sizeof(l->k_enc));
	mimc_wipe(&l->k_mac, sizeof(l->k_mac));
	mimc_wipe(l->rnd_a, sizeof(l->rnd_a));
	mimc_wipe(l->rnd_b, sizeof(l->rnd_b));
	mimc_wipe(l->ti, sizeof(l->ti));
	l->r_ctr = 0U;
	l->w_ctr = 0U;
	l->auth_step = AUTH_IDLE;
	l->authed = false;
}

void mf_plus_listener_wipe(struct mf_plus_listener *l)
{
	if (l != NULL) {
		session_reset(l);
	}
}

/* An error status ends the session; the model and the listener stay usable. */
static void fail(struct mf_plus_listener *l, uint8_t status)
{
	session_reset(l);
	put(l, status, NULL, 0U);
}

/* A row the card uses: a sector key block (4000h..404Fh), unscoped or scoped to the model's UID. */
static bool row_usable(const struct mf_plus_data *card, const struct mimc_mfp_key *k)
{
	const struct iso14443_3a_data *id = &card->iso14443_4a.iso14443_3a;

	return (k->block >= KEY_BASE) && (k->block <= KEY_LAST) &&
	       ((k->uid_len == 0U) ||
		((k->uid_len == id->uid_len) && (k->uid_len <= sizeof(k->uid)) &&
		 (memcmp(k->uid, id->uid, k->uid_len) == 0)));
}

/* The first usable row for @p block (the order mimc_keys_lookup_mfp() gives: the card's rows first). */
static const struct mimc_mfp_key *key_at(const struct mf_plus_listener *l, uint16_t block)
{
	const struct mimc_mfp_key *key = NULL;

	for (uint8_t i = 0U; (key == NULL) && (l->keys != NULL) && (i < l->key_count); i++) {
		if ((l->keys[i].block == block) && row_usable(l->card, &l->keys[i])) {
			key = &l->keys[i];
		}
	}
	return key;
}

static int draw_rnd_b(struct mf_plus_listener *l)
{
	if (l->rnd_b_fill != NULL) {
		l->rnd_b_fill(l->rnd_b);
		return 0;
	}
	return sys_csrand_get(l->rnd_b, sizeof(l->rnd_b));
}

static int draw_ti(struct mf_plus_listener *l)
{
	if (l->ti_fill != NULL) {
		l->ti_fill(l->ti);
		return 0;
	}
	return sys_csrand_get(l->ti, sizeof(l->ti));
}

static void rotl(uint8_t b[MIMC_AES_BLOCK])
{
	const uint8_t first = b[0];

	(void)memmove(b, &b[1], MIMC_AES_BLOCK - 1U);
	b[MIMC_AES_BLOCK - 1U] = first;
}

/* One key byte proves nothing; the reader's RndB' does. */
static bool rnd_b_proof_ok(const struct mf_plus_listener *l, const uint8_t *got)
{
	uint8_t want[MIMC_AES_BLOCK];

	(void)memcpy(want, l->rnd_b, sizeof(want));
	rotl(want);
	return mimc_mem_equal_ct(got, want, sizeof(want));
}

static bool block_is_trailer(uint16_t block)
{
	return (block < (SECTOR_4K * 4U)) ? ((block % 4U) == 3U) : ((block % 16U) == 15U);
}

/* 0x60/0xAF: four frames of seven bytes. */
static void on_version(struct mf_plus_listener *l, uint8_t cmd)
{
	uint8_t status;
	size_t off;

	if (cmd == MF_PLUS_CMD_GET_VERSION) {
		l->version_frame = 0U;
	}
	if (l->version_frame >= VER_FRAMES) {
		fail(l, MF_PLUS_ST_COMMAND);
		return;
	}
	off = (size_t)l->version_frame * 7U;
	status = ((l->version_frame + 1U) < VER_FRAMES) ? MF_PLUS_ST_ADDITIONAL : MF_PLUS_ST_OK;
	l->version_frame++;
	put(l, status, &l->card->version[off], 7U);
}

static void on_auth_first(struct mf_plus_listener *l, const uint8_t *c, size_t n)
{
	const struct mimc_mfp_key *key;
	uint16_t block;
	uint8_t ek[MIMC_AES_BLOCK];

	if (n < 4U) {
		fail(l, MF_PLUS_ST_LENGTH);
		return;
	}
	if (n != (4U + (size_t)c[3])) {
		fail(l, MF_PLUS_ST_LENGTH);
		return;
	}
	block = (uint16_t)(c[1] | ((uint16_t)c[2] << 8U));
	key = key_at(l, block);
	if (key == NULL) {
		fail(l, MF_PLUS_ST_BLOCK);
		return;
	}
	session_reset(l);
	mimc_aes128_init(&l->kx, key->key);
	if (draw_rnd_b(l) != 0) {
		fail(l, MF_PLUS_ST_AUTH);
		return;
	}
	mimc_aes128_ecb_encrypt(&l->kx, l->rnd_b, ek);
	l->auth_step = AUTH_FIRST;
	put(l, MF_PLUS_ST_OK, ek, sizeof(ek));
}

/* 0x76: following authentication in an established session. The card
 * answers E(Kx, RndB) under the read IV; TI and counters stay.
 */
static void on_auth_follow(struct mf_plus_listener *l, const uint8_t *c, size_t n)
{
	const struct mimc_mfp_key *key;
	uint16_t block;
	uint8_t iv[MIMC_AES_BLOCK];
	uint8_t ek[MIMC_AES_BLOCK];

	if ((n != 3U) && ((n != 4U) || (c[3] != 0U))) {
		fail(l, MF_PLUS_ST_LENGTH);
		return;
	}
	if (!l->authed) {
		fail(l, MF_PLUS_ST_AUTH);
		return;
	}
	block = (uint16_t)(c[1] | ((uint16_t)c[2] << 8U));
	key = key_at(l, block);
	if (key == NULL) {
		fail(l, MF_PLUS_ST_BLOCK);
		return;
	}
	/* Keep TI and the counters: the next authentication continues them. */
	mimc_wipe(&l->kx, sizeof(l->kx));
	mimc_wipe(&l->k_enc, sizeof(l->k_enc));
	mimc_wipe(&l->k_mac, sizeof(l->k_mac));
	mimc_wipe(l->rnd_a, sizeof(l->rnd_a));
	l->authed = false;
	mimc_aes128_init(&l->kx, key->key);
	if (draw_rnd_b(l) != 0) {
		fail(l, MF_PLUS_ST_AUTH);
		return;
	}
	mf_plus_read_iv(l->ti, l->r_ctr, l->w_ctr, iv);
	(void)mimc_aes128_cbc_encrypt(&l->kx, iv, l->rnd_b, ek, sizeof(ek));
	l->auth_step = AUTH_FOLLOW;
	put(l, MF_PLUS_ST_OK, ek, sizeof(ek));
}

static void first_part2(struct mf_plus_listener *l, const uint8_t *c)
{
	uint8_t iv[MIMC_AES_BLOCK] = {0U};
	uint8_t plain[2U * MIMC_AES_BLOCK];
	uint8_t rsp_plain[2U * MIMC_AES_BLOCK];
	uint8_t rsp[2U * MIMC_AES_BLOCK];

	if (mimc_aes128_cbc_decrypt(&l->kx, iv, &c[1], plain, sizeof(plain)) != 0) {
		mimc_wipe(plain, sizeof(plain));
		fail(l, MF_PLUS_ST_AUTH);
		return;
	}
	if (!rnd_b_proof_ok(l, &plain[MIMC_AES_BLOCK])) {
		mimc_wipe(plain, sizeof(plain));
		fail(l, MF_PLUS_ST_AUTH);
		return;
	}
	(void)memcpy(l->rnd_a, plain, MIMC_AES_BLOCK);
	mf_plus_session_keys(&l->kx, l->rnd_a, l->rnd_b, &l->k_enc, &l->k_mac);
	if (draw_ti(l) != 0) {
		mimc_wipe(plain, sizeof(plain));
		fail(l, MF_PLUS_ST_AUTH);
		return;
	}
	(void)memset(rsp_plain, 0, sizeof(rsp_plain));
	(void)memcpy(rsp_plain, l->ti, MF_PLUS_TI_SIZE);
	(void)memcpy(&rsp_plain[MF_PLUS_TI_SIZE], l->rnd_a, MIMC_AES_BLOCK);
	rotl(&rsp_plain[MF_PLUS_TI_SIZE]);
	/* The first-auth response starts at IV 0, not the command's last block. */
	(void)memset(iv, 0, sizeof(iv));
	(void)mimc_aes128_cbc_encrypt(&l->kx, iv, rsp_plain, rsp, sizeof(rsp));
	mimc_wipe(&l->kx, sizeof(l->kx));
	mimc_wipe(l->rnd_a, sizeof(l->rnd_a));
	mimc_wipe(l->rnd_b, sizeof(l->rnd_b));
	l->r_ctr = 0U;
	l->w_ctr = 0U;
	l->auth_step = AUTH_IDLE;
	l->authed = true;
	put(l, MF_PLUS_ST_OK, rsp, sizeof(rsp));
	mimc_wipe(plain, sizeof(plain));
	mimc_wipe(rsp_plain, sizeof(rsp_plain));
}

static void follow_part2(struct mf_plus_listener *l, const uint8_t *c)
{
	uint8_t iv[MIMC_AES_BLOCK];
	uint8_t plain[2U * MIMC_AES_BLOCK];
	uint8_t rsp_plain[MIMC_AES_BLOCK];
	uint8_t rsp[MIMC_AES_BLOCK];

	mf_plus_write_iv(l->ti, l->r_ctr, l->w_ctr, iv);
	if (mimc_aes128_cbc_decrypt(&l->kx, iv, &c[1], plain, sizeof(plain)) != 0) {
		mimc_wipe(plain, sizeof(plain));
		fail(l, MF_PLUS_ST_AUTH);
		return;
	}
	if (!rnd_b_proof_ok(l, &plain[MIMC_AES_BLOCK])) {
		mimc_wipe(plain, sizeof(plain));
		fail(l, MF_PLUS_ST_AUTH);
		return;
	}
	(void)memcpy(l->rnd_a, plain, MIMC_AES_BLOCK);
	mf_plus_session_keys(&l->kx, l->rnd_a, l->rnd_b, &l->k_enc, &l->k_mac);
	(void)memcpy(rsp_plain, l->rnd_a, sizeof(rsp_plain));
	rotl(rsp_plain);
	mf_plus_read_iv(l->ti, l->r_ctr, l->w_ctr, iv);
	(void)mimc_aes128_cbc_encrypt(&l->kx, iv, rsp_plain, rsp, sizeof(rsp));
	mimc_wipe(&l->kx, sizeof(l->kx));
	mimc_wipe(l->rnd_a, sizeof(l->rnd_a));
	mimc_wipe(l->rnd_b, sizeof(l->rnd_b));
	l->auth_step = AUTH_IDLE;
	l->authed = true;
	put(l, MF_PLUS_ST_OK, rsp, sizeof(rsp));
	mimc_wipe(plain, sizeof(plain));
	mimc_wipe(rsp_plain, sizeof(rsp_plain));
}

static void on_auth_part2(struct mf_plus_listener *l, const uint8_t *c, size_t n)
{
	if (n != (1U + (2U * MIMC_AES_BLOCK))) {
		fail(l, MF_PLUS_ST_LENGTH);
	} else if (l->auth_step == AUTH_FIRST) {
		first_part2(l, c);
	} else if (l->auth_step == AUTH_FOLLOW) {
		follow_part2(l, c);
	} else {
		fail(l, MF_PLUS_ST_AUTH);
	}
}

/* 0x31: one encrypted block, command/response MAC. */
static void on_read(struct mf_plus_listener *l, const uint8_t *c, size_t n)
{
	uint8_t iv[MIMC_AES_BLOCK];
	uint8_t ct[MIMC_AES_BLOCK];
	uint8_t mac[MF_PLUS_MAC_SIZE];
	uint8_t rsp[MIMC_AES_BLOCK + MF_PLUS_MAC_SIZE];
	uint8_t mdata[3U + MIMC_AES_BLOCK];
	uint16_t ctr;

	if (n != (1U + 3U + MF_PLUS_MAC_SIZE)) {
		fail(l, MF_PLUS_ST_LENGTH);
		return;
	}
	if (!l->authed) {
		fail(l, MF_PLUS_ST_AUTH);
		return;
	}
	if ((c[2] != 0U) || (c[3] != 1U)) {
		fail(l, MF_PLUS_ST_LENGTH); /* one block per command */
		return;
	}
	if (c[1] >= l->card->blocks_total) {
		fail(l, MF_PLUS_ST_BLOCK);
		return;
	}
	if ((mf_plus_mac(&l->k_mac, MF_PLUS_CMD_READ_ENC_MAC, l->r_ctr, l->ti, &c[1], 3U, mac) !=
	     0) ||
	    !mf_plus_mac_equal(&c[4], mac)) {
		fail(l, MF_PLUS_ST_MAC);
		return;
	}
	ctr = (uint16_t)(l->r_ctr + 1U);
	mf_plus_read_iv(l->ti, ctr, l->w_ctr, iv);
	(void)mimc_aes128_cbc_encrypt(&l->k_enc, iv, l->card->blocks[c[1]], ct, sizeof(ct));
	(void)memcpy(mdata, &c[1], 3U);
	(void)memcpy(&mdata[3], ct, sizeof(ct));
	if (mf_plus_mac(&l->k_mac, MF_PLUS_ST_OK, ctr, l->ti, mdata, sizeof(mdata), mac) != 0) {
		mimc_wipe(ct, sizeof(ct));
		fail(l, MF_PLUS_ST_MAC);
		return;
	}
	(void)memcpy(rsp, ct, sizeof(ct));
	(void)memcpy(&rsp[MIMC_AES_BLOCK], mac, sizeof(mac));
	mimc_wipe(ct, sizeof(ct));
	l->r_ctr = ctr;
	put(l, MF_PLUS_ST_OK, rsp, sizeof(rsp));
}

/* 0xA1: one encrypted block, command/response MAC. Block 0 and sector
 * trailers are refused: this model has no manufacturer or key area.
 */
static void on_write(struct mf_plus_listener *l, const uint8_t *c, size_t n)
{
	uint8_t iv[MIMC_AES_BLOCK];
	uint8_t plain[MIMC_AES_BLOCK];
	uint8_t mac[MF_PLUS_MAC_SIZE];
	uint8_t rsp[MF_PLUS_MAC_SIZE];
	uint16_t ctr;

	if (n != (1U + 2U + MIMC_AES_BLOCK + MF_PLUS_MAC_SIZE)) {
		fail(l, MF_PLUS_ST_LENGTH);
		return;
	}
	if (!l->authed) {
		fail(l, MF_PLUS_ST_AUTH);
		return;
	}
	if (c[1] >= l->card->blocks_total) {
		fail(l, MF_PLUS_ST_BLOCK);
		return;
	}
	if ((c[1] == 0U) || (c[2] != 0U) || block_is_trailer(c[1])) {
		fail(l, MF_PLUS_ST_MANIP);
		return;
	}
	if ((mf_plus_mac(&l->k_mac, MF_PLUS_CMD_WRITE_ENC_MAC, l->w_ctr, l->ti, &c[1], 18U, mac) !=
	     0) ||
	    !mf_plus_mac_equal(&c[19], mac)) {
		fail(l, MF_PLUS_ST_MAC);
		return;
	}
	mf_plus_write_iv(l->ti, l->r_ctr, l->w_ctr, iv);
	if (mimc_aes128_cbc_decrypt(&l->k_enc, iv, &c[3], plain, sizeof(plain)) != 0) {
		mimc_wipe(plain, sizeof(plain));
		fail(l, MF_PLUS_ST_MAC);
		return;
	}
	(void)memcpy(l->card->blocks[c[1]], plain, sizeof(plain));
	ctr = (uint16_t)(l->w_ctr + 1U);
	if (mf_plus_mac(&l->k_mac, MF_PLUS_ST_OK, ctr, l->ti, NULL, 0U, rsp) != 0) {
		mimc_wipe(plain, sizeof(plain));
		fail(l, MF_PLUS_ST_MAC);
		return;
	}
	l->w_ctr = ctr;
	l->dirty = true;
	put(l, MF_PLUS_ST_OK, rsp, sizeof(rsp));
	mimc_wipe(plain, sizeof(plain));
}

static void answer(struct mf_plus_listener *l, const uint8_t *c, size_t n)
{
	if (n == 0U) {
		fail(l, MF_PLUS_ST_LENGTH);
		return;
	}
	switch (c[0]) {
	case MF_PLUS_CMD_GET_VERSION:
	case MF_PLUS_CMD_ADDITIONAL:
		on_version(l, c[0]);
		break;
	case MF_PLUS_CMD_AUTH_FIRST:
		on_auth_first(l, c, n);
		break;
	case MF_PLUS_CMD_AUTH_FOLLOW:
		on_auth_follow(l, c, n);
		break;
	case MF_PLUS_CMD_AUTH_PART2:
		on_auth_part2(l, c, n);
		break;
	case MF_PLUS_CMD_READ_ENC_MAC:
		on_read(l, c, n);
		break;
	case MF_PLUS_CMD_WRITE_ENC_MAC:
		on_write(l, c, n);
		break;
	default:
		fail(l, MF_PLUS_ST_COMMAND);
		break;
	}
}

int mf_plus_listener_begin_auth(struct mf_plus_listener *l, struct mf_plus_data *card,
				const struct mimc_mfp_key *keys, uint8_t key_count,
				uint8_t level, struct mimc_emul_params *params_out)
{
	bool usable = false;
	int ret;

	__ASSERT_NO_MSG((l != NULL) && (card != NULL) && (params_out != NULL));
	__ASSERT_NO_MSG((keys != NULL) || (key_count == 0U));

	for (uint8_t i = 0U; (keys != NULL) && (i < key_count) && !usable; i++) {
		usable = row_usable(card, &keys[i]);
	}
	if (!usable) {
		return -ENOTSUP; /* no usable key: the unkeyed card answers nothing */
	}
	if (card->sl != MF_PLUS_SL3) {
		return -ENOTSUP; /* no SL1 plain or SL2 Crypto1 path is emulated */
	}
	if ((card->blocks_total == 0U) || (card->blocks_total > MF_PLUS_BLOCKS_4K)) {
		return -EINVAL;
	}
	mimc_wipe(l, sizeof(*l));
	l->card = card;
	l->keys = keys;
	l->key_count = key_count;
	bind(l);
	ret = iso14443_4a_listener_begin(&l->iso, &card->iso14443_4a, level, params_out);
	if (ret != 0) {
		mimc_wipe(l, sizeof(*l));
	}
	return ret;
}

int mf_plus_listener_begin(struct mf_plus_listener *l, struct mf_plus_data *card, uint8_t level,
			   struct mimc_emul_params *params_out)
{
	return mf_plus_listener_begin_auth(l, card, NULL, 0U, level, params_out);
}

enum mimc_step mf_plus_listener_step(struct mf_plus_listener *l,
				       const struct mimc_emul_event *ev)
{
	const struct mimc_buf *capdu = NULL;
	enum mimc_step cmd = MIMC_STEP_CONTINUE;
	int ret;

	__ASSERT_NO_MSG((l != NULL) && (ev != NULL));

	bind(l);
	if ((ev->type == MIMC_EMUL_EV_ACTIVATED) || (ev->type == MIMC_EMUL_EV_FIELD_OFF)) {
		session_reset(l); /* a new selection or a field loss starts clean */
	}
	ret = iso14443_4a_listener_rx(&l->iso, ev, &capdu, &cmd);
	if (ret == 1) {
		answer(l, mimc_buf_cdata(capdu), mimc_buf_size_bytes(capdu));
		if (iso14443_4a_listener_send(&l->iso, &l->rsp) != 0) {
			session_reset(l);
			cmd = MIMC_STEP_RESET;
		} else {
			cmd = MIMC_STEP_CONTINUE;
		}
	} else if ((ret < 0) || (cmd == MIMC_STEP_SLEEP)) {
		session_reset(l); /* S(DESELECT), HLTA, field off, a dropped frame */
	} else {
		/* handled by the 4A filter */
	}
	return cmd;
}

#else /* !CONFIG_MIMC_MF_PLUS_EMULATION */

/* No key source in this build: the session is refused before it starts. */
int mf_plus_listener_begin_auth(struct mf_plus_listener *l, struct mf_plus_data *card,
				const struct mimc_mfp_key *keys, uint8_t key_count,
				uint8_t level, struct mimc_emul_params *params_out)
{
	ARG_UNUSED(l);
	ARG_UNUSED(card);
	ARG_UNUSED(keys);
	ARG_UNUSED(key_count);
	ARG_UNUSED(level);
	ARG_UNUSED(params_out);

	return -ENOTSUP;
}

int mf_plus_listener_begin(struct mf_plus_listener *l, struct mf_plus_data *card, uint8_t level,
			   struct mimc_emul_params *params_out)
{
	return mf_plus_listener_begin_auth(l, card, NULL, 0U, level, params_out);
}

enum mimc_step mf_plus_listener_step(struct mf_plus_listener *l,
				       const struct mimc_emul_event *ev)
{
	ARG_UNUSED(l);
	ARG_UNUSED(ev);

	return MIMC_STEP_RESET;
}

#endif /* CONFIG_MIMC_MF_PLUS_EMULATION */

/* The listen hooks L3 reads through protocols/mimc_protocol_listen.h. */
static int mf_plus_listen_begin(void *ctx, struct mimc_card *dev, uint8_t level,
				struct mimc_emul_params *params)
{
	return mf_plus_listener_begin(ctx, &dev->data.mf_plus, level, params);
}

static enum mimc_step mf_plus_listen_step(void *ctx, const struct mimc_emul_event *ev)
{
	return mf_plus_listener_step(ctx, ev);
}

#if defined(CONFIG_MIMC_MF_PLUS_EMULATION)
static bool mf_plus_listen_dirty(const void *ctx)
{
	const struct mf_plus_listener *l = ctx;

	return l->dirty;
}

/* The session keys must not outlive the join. */
static void mf_plus_listen_wipe(void *ctx)
{
	mf_plus_listener_wipe(ctx);
}
#endif

const struct mimc_protocol_listen_ops mf_plus_listen_ops = {
	.begin = mf_plus_listen_begin,
	.step = mf_plus_listen_step,
#if defined(CONFIG_MIMC_MF_PLUS_EMULATION)
	.dirty = mf_plus_listen_dirty,
	.wipe = mf_plus_listen_wipe,
#endif
};
