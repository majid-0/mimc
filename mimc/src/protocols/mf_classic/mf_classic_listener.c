/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* MIFARE Classic card emulation. Frame order and access conditions from
 * the MF1S50 / MF1S70 data sheets (behaviour reference only: Flipper
 * mf_classic_listener.c:55-650). The card answers from the caller's model:
 * a key that is "??" in the model never authenticates; a block the model does not
 * hold reads as zeros. After the first authentication every frame is encrypted with
 * encrypted parity (listen custom parity); a frame whose parity does not match is
 * ignored without advancing the cipher. */

#include <errno.h>
#include <string.h>

#include <zephyr/random/random.h>
#include <zephyr/sys/__assert.h>
#include <zephyr/sys/util.h>

#include <mimc/mimc_types.h>

#include "util/mimc_crc.h"
#include "protocols/mf_classic/mf_classic_listener.h"
#include "util/mimc_buf.h"
#include "protocols/mimc_protocol_listen.h"

#define NAK_DENIED MF_CLASSIC_LISTENER_NAK_DENIED
#define NAK_CRC    MF_CLASSIC_LISTENER_NAK_CRC
#define NIBBLE_BITS 4U
#define FRAME_MAX   18U
#define NR_AR_LEN   8U
#define AUTH_FRAME  4U /* cmd, block, CRC_A */
#define VALUE_OPERAND_FRAME 6U /* 4 operand bytes, CRC_A */

#if defined(CONFIG_MIMC_MF_CLASSIC_TEST_FIXED_NONCE)
#define FRESH_NONCE(prev) mimc_crypto1_prng_successor((prev), 32U)
#else
#define FRESH_NONCE(prev) mimc_crypto1_prng_successor(sys_rand32_get() ^ (prev), 32U)
#endif

/* An nt that was sent and never answered is not sent again. */
static void drop_pending_nt(struct mf_classic_listener *l)
{
	if (l->state == MF_CLASSIC_LISTENER_AUTH_NT_SENT) {
		l->nt = FRESH_NONCE(l->nt);
	}
}

static void bind(struct mf_classic_listener *l)
{
	l->tx.data = l->tx_data;
	l->tx.parity = l->tx_par;
	l->tx.capacity = (uint16_t)sizeof(l->tx_data);
}

static void reset_session(struct mf_classic_listener *l)
{
	mimc_wipe(&l->c, sizeof(l->c));
	l->state = MF_CLASSIC_LISTENER_IDLE;
	l->value_valid = false;
	l->key_known = false;
	l->pending_cmd = 0U;
}

int mf_classic_listener_begin(struct mf_classic_listener *l, struct mf_classic_data *card,
			      uint8_t level, struct mimc_emul_params *params_out)
{
	__ASSERT_NO_MSG((l != NULL) && (card != NULL) && (params_out != NULL));

	if ((level != MIMC_LEVEL_RAW) ||
	    ((card->iso14443_3a.uid_len != 4U) && (card->iso14443_3a.uid_len != 7U))) {
		return -EINVAL;
	}
	(void)memset(l, 0, sizeof(*l));
	iso14443_3a_listener_begin(&l->iso, &card->iso14443_3a, MIMC_LEVEL_RAW, params_out);
	params_out->custom_parity = true;
	l->card = card;
	l->nt = FRESH_NONCE(0x5A5AA5A5U);
	bind(l);
	return 0;
}

#if defined(CONFIG_ZTEST)
void mf_classic_listener_set_nt(struct mf_classic_listener *l, uint32_t nt)
{
	l->nt = nt;
}
#endif

/* ---- helpers ---- */

static uint32_t le32(const uint8_t *b)
{
	return (uint32_t)b[0] | ((uint32_t)b[1] << 8U) | ((uint32_t)b[2] << 16U) |
	       ((uint32_t)b[3] << 24U);
}

static void put_le32(uint8_t *b, uint32_t v)
{
	b[0] = (uint8_t)v;
	b[1] = (uint8_t)(v >> 8U);
	b[2] = (uint8_t)(v >> 16U);
	b[3] = (uint8_t)(v >> 24U);
}

static bool value_format_ok(const uint8_t b[16])
{
	return (le32(&b[0]) == (uint32_t)~le32(&b[4])) && (le32(&b[0]) == le32(&b[8])) &&
	       (b[12] == b[14]) && (b[13] == b[15]) && (b[12] == (uint8_t)~b[13]);
}

static bool crc_ok(const uint8_t *f, size_t n)
{
	return (n >= 3U) && (mimc_crc_a(f, n - 2U) == (uint16_t)(f[n - 2U] | ((uint16_t)f[n - 1U] << 8U)));
}

static bool odd_parity(uint8_t b)
{
	uint8_t x = b;

	x ^= (uint8_t)(x >> 4U);
	x ^= (uint8_t)(x >> 2U);
	x ^= (uint8_t)(x >> 1U);
	return (x & 1U) == 0U;
}

/* The nt in the clear with standard odd parity (custom parity listen: as given). */
static int send_plain_nt(struct mf_classic_listener *l, uint32_t nt)
{
	const uint8_t b[4] = {(uint8_t)(nt >> 24U), (uint8_t)(nt >> 16U), (uint8_t)(nt >> 8U),
			      (uint8_t)nt};
	int ret = mimc_buf_set(&l->tx, b, sizeof(b));

	for (uint16_t i = 0U; (ret == 0) && (i < sizeof(b)); i++) {
		ret = mimc_buf_set_parity(&l->tx, i, odd_parity(b[i]));
	}
	return (ret == 0) ? mimc_emul_send(&l->tx) : ret;
}

static int send_enc(struct mf_classic_listener *l, const uint8_t *plain, size_t n)
{
	const int ret = mimc_crypto1_encrypt(&l->c, plain, n, &l->tx);

	return (ret == 0) ? mimc_emul_send(&l->tx) : ret;
}

/* Reply data + CRC_A, encrypted. */
static int send_data(struct mf_classic_listener *l, const uint8_t *d, size_t n)
{
	uint8_t f[FRAME_MAX];
	uint16_t crc;

	if (n > (FRAME_MAX - MIMC_CRC_A_SIZE)) {
		return -EMSGSIZE;
	}
	(void)memcpy(f, d, n);
	crc = mimc_crc_a(f, n);
	f[n] = (uint8_t)(crc & 0xFFU);
	f[n + 1U] = (uint8_t)(crc >> 8U);
	{
		const int r = send_enc(l, f, n + MIMC_CRC_A_SIZE);

		mimc_wipe(f, sizeof(f));
		return r;
	}
}

static int send_nibble(struct mf_classic_listener *l, uint8_t nib)
{
	const uint8_t v = mimc_crypto1_nibble(&l->c, nib);
	int ret = mimc_buf_set(&l->tx, &v, 1U);

	if (ret == 0) {
		ret = mimc_buf_set_size_bits(&l->tx, NIBBLE_BITS);
	}
	return (ret == 0) ? mimc_emul_send(&l->tx) : ret;
}

/* A NAK: the card is back to IDLE. */
static enum mimc_step nak(struct mf_classic_listener *l, uint8_t nib)
{
	(void)send_nibble(l, nib);
	reset_session(l);
	return MIMC_STEP_RESET;
}

static enum mimc_step ack(struct mf_classic_listener *l)
{
	return (send_nibble(l, MF_CLASSIC_ACK) == 0) ? MIMC_STEP_CONTINUE : nak(l, NAK_DENIED);
}

static const uint8_t *trailer_bytes(const struct mf_classic_listener *l, uint16_t blk)
{
	const uint16_t tr = (uint16_t)(mf_classic_first_block(mf_classic_sector_of(blk)) +
				       mf_classic_blocks_in(mf_classic_sector_of(blk)) - 1U);
	static const uint8_t none[MF_CLASSIC_BLOCK_LEN] = {0};

	return (mf_classic_block_is_read(l->card, tr)) ? l->card->block[tr] : none;
}

static bool in_session_sector(const struct mf_classic_listener *l, uint16_t blk)
{
	const uint8_t sec = mf_classic_sector_of(blk); /* MISRA 13.5: pure, so before the && */
	const uint8_t auth_sec = mf_classic_sector_of(l->auth_block);

	return (blk < l->card->blocks_total) && (sec == auth_sec);
}

static bool op_allowed(const struct mf_classic_listener *l, uint16_t blk, enum mf_classic_op op)
{
	return mf_classic_access_allows(trailer_bytes(l, blk), mf_classic_access_group(blk),
					l->auth_key_type, op);
}

/* ---- authentication ---- */

/* nt of an authentication inside a session (ISO 14443-3 / MF1S50): {nt} = nt ^ keystream of
 * the NEW key's cipher while uid ^ nt is fed in plain mode; parity bit i = odd(nt[i]) ^ the
 * filter bit that follows byte i. Not encrypted with the running session cipher. */
static int send_inner_nt(struct mf_classic_listener *l, const uint8_t key[MF_CLASSIC_KEY_LEN],
			 uint32_t cuid, uint32_t nt)
{
	struct mimc_crypto1 t;
	uint8_t enc[4];
	bool par[4];
	int ret;

	mimc_crypto1_init(&t, key);
	for (uint8_t i = 0U; i < 4U; i++) {
		const uint32_t shift = 24U - (8U * (uint32_t)i);
		const uint8_t nb = (uint8_t)(nt >> shift);
		const uint8_t ub = (uint8_t)(cuid >> shift);
		const uint8_t ks = mimc_crypto1_byte(&t, (uint8_t)(ub ^ nb), false);

		enc[i] = (uint8_t)(nb ^ ks);
		par[i] = (odd_parity(nb) != (mimc_crypto1_filter_peek(&t) != 0U));
	}
	mimc_wipe(&t, sizeof(t));
	ret = mimc_buf_set(&l->tx, enc, sizeof(enc));
	for (uint16_t i = 0U; (ret == 0) && (i < sizeof(enc)); i++) {
		ret = mimc_buf_set_parity(&l->tx, i, par[i]);
	}
	return (ret == 0) ? mimc_emul_send(&l->tx) : ret;
}

static enum mimc_step start_auth(struct mf_classic_listener *l, uint8_t cmd, uint16_t blk,
				   bool inner)
{
	const uint8_t type = (cmd == MF_CLASSIC_CMD_AUTH_B) ? MF_CLASSIC_KEY_B : MF_CLASSIC_KEY_A;
	uint8_t key[MF_CLASSIC_KEY_LEN] = {0};
	uint32_t cuid = 0U;
	uint32_t nt = l->nt;
	bool known = false;
	int ret = 0;

	if (blk >= l->card->blocks_total) {
		/* No such block: silence (a plain card ignores it; an encrypted session is over) */
		if (inner) {
			return nak(l, NAK_DENIED);
		}
		return MIMC_STEP_CONTINUE;
	}
	{
		const uint8_t s = mf_classic_sector_of(blk);
		const uint16_t tr = (uint16_t)(mf_classic_first_block(s) + mf_classic_blocks_in(s) - 1U);
		const uint64_t bit = (uint64_t)1U << s;

		known = (tr < (uint16_t)CONFIG_MIMC_MF_CLASSIC_MAX_BLOCKS) &&
			(((type == MF_CLASSIC_KEY_A) ? l->card->key_a_found : l->card->key_b_found) &
			 bit) != 0U;
		if (known) {
			(void)memcpy(key, &l->card->block[tr][(type == MF_CLASSIC_KEY_A) ? 0U : 10U],
				     MF_CLASSIC_KEY_LEN);
		}
	}
	(void)mimc_crypto1_cuid(l->card->iso14443_3a.uid, l->card->iso14443_3a.uid_len, &cuid);
	l->value_valid = false; /* a new authentication, a new session: no value register */
	if (inner) {
		/* A new key is initialised: nt goes out as nt ^ ks while uid ^ nt is fed in plain
		 * mode, with parity odd(nt) ^ the filter bit; that state is the new session. */
		ret = send_inner_nt(l, key, cuid, nt);
		mimc_crypto1_card_start(&l->c, key, cuid, nt);
	} else {
		mimc_crypto1_card_start(&l->c, key, cuid, nt);
		ret = send_plain_nt(l, nt);
	}
	mimc_wipe(key, sizeof(key));
	if (ret != 0) {
		reset_session(l);
		return MIMC_STEP_CONTINUE;
	}
	l->key_known = known;
	l->auth_block = blk;
	l->auth_key_type = type;
	l->state = MF_CLASSIC_LISTENER_AUTH_NT_SENT;
	return MIMC_STEP_CONTINUE;
}

static enum mimc_step finish_auth(struct mf_classic_listener *l, const struct mimc_buf *rx)
{
	const uint32_t nt = l->nt;
	bool ok = (mimc_buf_size_bits(rx) == (NR_AR_LEN * 8U));
	enum mimc_step cmd = MIMC_STEP_CONTINUE;

	if (ok) {
		ok = mimc_crypto1_card_check_ar(&l->c, nt, rx);
	}
	ok = ok && l->key_known;
	if (ok) {
		ok = (mimc_crypto1_card_at(&l->c, nt, &l->tx) == 0);
	}
	if (ok) {
		ok = (mimc_emul_send(&l->tx) == 0);
	}
	if (ok) {
		l->state = MF_CLASSIC_LISTENER_AUTHED;
	} else {
		/* Wrong key, unknown key or a frame of another shape: silence, the card halts. */
		reset_session(l);
		l->iso.state = ISO14443_3A_LISTENER_IDLE;
		cmd = MIMC_STEP_SLEEP;
	}
	l->nt = FRESH_NONCE(nt); /* this nt is not kept */
	return cmd;
}

/* ---- commands in the encrypted session ---- */

static enum mimc_step do_read(struct mf_classic_listener *l, uint16_t blk)
{
	uint8_t out[MF_CLASSIC_BLOCK_LEN] = {0};
	int ret;

	if (!in_session_sector(l, blk)) {
		return nak(l, NAK_DENIED);
	}
	if (mf_classic_is_trailer(blk)) {
		const uint16_t tr = blk;

		if (!op_allowed(l, blk, MF_CLASSIC_OP_READ_ACCESS)) {
			return nak(l, NAK_DENIED);
		}
		/* Key A reads as zeros; key B only where the access bits give it away. */
		if (tr < (uint16_t)CONFIG_MIMC_MF_CLASSIC_MAX_BLOCKS) {
			(void)memcpy(&out[6], &l->card->block[tr][6], 4U);
			if (op_allowed(l, blk, MF_CLASSIC_OP_READ_KEY_B)) {
				(void)memcpy(&out[10], &l->card->block[tr][10], MF_CLASSIC_KEY_LEN);
			}
		}
	} else {
		if (!op_allowed(l, blk, MF_CLASSIC_OP_READ)) {
			return nak(l, NAK_DENIED);
		}
		if (mf_classic_block_is_read(l->card, blk)) {
			(void)memcpy(out, l->card->block[blk], sizeof(out));
		}
	}
	ret = send_data(l, out, sizeof(out));
	mimc_wipe(out, sizeof(out));
	return (ret == 0) ? MIMC_STEP_CONTINUE : nak(l, NAK_DENIED);
}

static bool write_allowed_any(const struct mf_classic_listener *l, uint16_t blk)
{
	bool ok;

	if (mf_classic_is_trailer(blk)) { /* MISRA 13.5: one call at a time */
		ok = op_allowed(l, blk, MF_CLASSIC_OP_WRITE_KEY_A);
		if (!ok) {
			ok = op_allowed(l, blk, MF_CLASSIC_OP_WRITE_ACCESS);
		}
		if (!ok) {
			ok = op_allowed(l, blk, MF_CLASSIC_OP_WRITE_KEY_B);
		}
	} else {
		ok = (blk != 0U);
		if (ok) {
			ok = op_allowed(l, blk, MF_CLASSIC_OP_WRITE);
		}
	}
	return ok;
}

static enum mimc_step do_write_start(struct mf_classic_listener *l, uint16_t blk)
{
	/* MISRA 13.5: the model bound first (the checks below index by blk), one call at a time */
	bool ok = (blk < (uint16_t)CONFIG_MIMC_MF_CLASSIC_MAX_BLOCKS);

	if (ok) {
		ok = in_session_sector(l, blk);
	}
	if (ok) {
		ok = write_allowed_any(l, blk);
	}
	if (!ok) {
		return nak(l, NAK_DENIED);
	}
	l->pending_block = blk;
	l->state = MF_CLASSIC_LISTENER_WRITE_PENDING;
	return ack(l);
}

static enum mimc_step do_write_data(struct mf_classic_listener *l, const uint8_t *f, size_t n)
{
	const uint16_t blk = l->pending_block;
	uint8_t *b = l->card->block[blk];

	if ((n != FRAME_MAX) || !crc_ok(f, n)) {
		return nak(l, NAK_CRC);
	}
	if (mf_classic_is_trailer(blk)) {
		const bool wa = op_allowed(l, blk, MF_CLASSIC_OP_WRITE_KEY_A);
		const bool wc = op_allowed(l, blk, MF_CLASSIC_OP_WRITE_ACCESS);
		const bool wb = op_allowed(l, blk, MF_CLASSIC_OP_WRITE_KEY_B);
		const uint64_t bit = (uint64_t)1U << mf_classic_sector_of(blk);

		if (wc) {
			uint8_t probe[MF_CLASSIC_BLOCK_LEN] = {0};

			(void)memcpy(&probe[6], &f[6], 4U);
			if (!mf_classic_access_bits_valid(probe)) {
				return nak(l, NAK_DENIED); /* would lock the sector for ever */
			}
		}
		if (wa) {
			(void)memcpy(&b[0], &f[0], MF_CLASSIC_KEY_LEN);
			l->card->key_a_found |= bit;
		}
		if (wc) {
			(void)memcpy(&b[6], &f[6], 4U);
			l->card->block_read[blk / 8U] |= (uint8_t)(1U << (blk % 8U));
		}
		if (wb) {
			(void)memcpy(&b[10], &f[10], MF_CLASSIC_KEY_LEN);
			l->card->key_b_found |= bit;
		}
	} else {
		mf_classic_block_set(l->card, blk, f);
	}
	l->dirty = true;
	l->state = MF_CLASSIC_LISTENER_AUTHED;
	return ack(l);
}

static enum mimc_step do_value_start(struct mf_classic_listener *l, uint8_t cmd, uint16_t blk)
{
	const enum mf_classic_op op = (cmd == MF_CLASSIC_CMD_INCREMENT)
					      ? MF_CLASSIC_OP_INC
					      : MF_CLASSIC_OP_DEC_TRANSFER_RESTORE;

	/* MISRA 13.5: the model bound first (the checks below index by blk), one call at a time */
	bool ok = (blk < (uint16_t)CONFIG_MIMC_MF_CLASSIC_MAX_BLOCKS);

	if (ok) {
		ok = in_session_sector(l, blk);
	}
	if (ok) {
		ok = !mf_classic_is_trailer(blk);
	}
	if (ok) {
		ok = op_allowed(l, blk, op);
	}
	if (ok) {
		ok = mf_classic_block_is_read(l->card, blk);
	}
	if (ok) {
		ok = value_format_ok(l->card->block[blk]);
	}
	if (!ok) {
		return nak(l, NAK_DENIED);
	}
	l->pending_block = blk;
	l->pending_cmd = cmd;
	l->state = MF_CLASSIC_LISTENER_VALUE_PENDING;
	return ack(l);
}

static enum mimc_step do_value_operand(struct mf_classic_listener *l, const uint8_t *f, size_t n)
{
	const int64_t v = (int32_t)le32(l->card->block[l->pending_block]);
	const int64_t op = (int32_t)le32(f);
	int64_t r = v;

	if ((n != VALUE_OPERAND_FRAME) || !crc_ok(f, n)) {
		return nak(l, NAK_CRC);
	}
	if (l->pending_cmd == MF_CLASSIC_CMD_INCREMENT) {
		r = v + op;
	} else if (l->pending_cmd == MF_CLASSIC_CMD_DECREMENT) {
		r = v - op;
	} else {
		/* RESTORE: the register takes the block's value; the operand is ignored */
	}
	const int64_t r_max = INT32_MAX;
	const int64_t r_min = INT32_MIN;

	if ((r > r_max) || (r < r_min)) {
		return nak(l, NAK_DENIED);
	}
	l->value_reg = (uint32_t)(int32_t)r;
	l->value_valid = true;
	l->state = MF_CLASSIC_LISTENER_AUTHED;
	return MIMC_STEP_CONTINUE; /* a successful operand gets no answer; TRANSFER follows */
}

static enum mimc_step do_transfer(struct mf_classic_listener *l, uint16_t blk)
{
	uint8_t v[MF_CLASSIC_BLOCK_LEN];

	/* MISRA 13.5: the model bound first (the checks below index by blk), one call at a time */
	bool ok = l->value_valid && (blk < (uint16_t)CONFIG_MIMC_MF_CLASSIC_MAX_BLOCKS);

	if (ok) {
		ok = in_session_sector(l, blk);
	}
	if (ok) {
		ok = !mf_classic_is_trailer(blk);
	}
	if (ok) {
		ok = op_allowed(l, blk, MF_CLASSIC_OP_DEC_TRANSFER_RESTORE);
	}
	if (!ok) {
		return nak(l, NAK_DENIED);
	}
	put_le32(&v[0], l->value_reg);
	put_le32(&v[4], ~l->value_reg);
	put_le32(&v[8], l->value_reg);
	v[12] = l->card->block[blk][12];
	v[13] = (uint8_t)~v[12];
	v[14] = v[12];
	v[15] = v[13];
	mf_classic_block_set(l->card, blk, v);
	l->value_valid = false;
	l->dirty = true;
	return ack(l);
}

/* Decrypt @p rx into @p plain on a copy of the cipher; commit the advance only when
 * the received parity bits match the encrypted parity (else the frame is ignored). */
static bool decrypt_checked(struct mf_classic_listener *l, const struct mimc_buf *rx,
			    uint8_t plain[FRAME_MAX], size_t *n)
{
	struct mimc_crypto1 t = l->c;
	struct mimc_crypto1 v = l->c;
	uint8_t chk_d[FRAME_MAX];
	uint8_t chk_p[DIV_ROUND_UP(FRAME_MAX, 8U)];
	struct mimc_buf chk = {.data = chk_d, .parity = chk_p, .capacity = FRAME_MAX, .size_bits = 0U};
	const uint16_t bits = mimc_buf_size_bits(rx);
	bool ok = ((bits % 8U) == 0U) && (bits >= 8U) && (bits <= (FRAME_MAX * 8U));

	if (ok) {
		*n = mimc_buf_size_bytes(rx);
		mimc_crypto1_decrypt(&t, rx, plain, *n);
		ok = (mimc_crypto1_encrypt(&v, plain, *n, &chk) == 0);
	}
	for (uint16_t i = 0U; ok && (i < *n); i++) {
		ok = (mimc_buf_parity(&chk, i) == mimc_buf_parity(rx, i));
	}
	if (ok) {
		l->c = t;
	}
	mimc_wipe(&t, sizeof(t));
	mimc_wipe(&v, sizeof(v));
	mimc_wipe(chk_d, sizeof(chk_d));
	return ok;
}

static enum mimc_step handle_session(struct mf_classic_listener *l, const uint8_t *f, size_t n)
{
	enum mimc_step cmd;

	if (l->state == MF_CLASSIC_LISTENER_WRITE_PENDING) {
		return do_write_data(l, f, n);
	}
	if (l->state == MF_CLASSIC_LISTENER_VALUE_PENDING) {
		return do_value_operand(l, f, n);
	}
	if ((n != AUTH_FRAME) || !crc_ok(f, n)) {
		return nak(l, NAK_CRC);
	}
	switch (f[0]) {
	case MF_CLASSIC_CMD_READ:
		cmd = do_read(l, f[1]);
		break;
	case MF_CLASSIC_CMD_WRITE:
		cmd = do_write_start(l, f[1]);
		break;
	case MF_CLASSIC_CMD_DECREMENT:
	case MF_CLASSIC_CMD_INCREMENT:
	case MF_CLASSIC_CMD_RESTORE:
		cmd = do_value_start(l, f[0], f[1]);
		break;
	case MF_CLASSIC_CMD_TRANSFER:
		cmd = do_transfer(l, f[1]);
		break;
	case MF_CLASSIC_CMD_AUTH_A:
	case MF_CLASSIC_CMD_AUTH_B:
		cmd = start_auth(l, f[0], f[1], true); /* inner: readers use it */
		break;
	case MF_CLASSIC_CMD_HALT:
		/* HLTA inside the session: no answer. The card is back to IDLE (listening
		 * restarts, so the radio's activation state is IDLE too and a WUPA finds it). */
		reset_session(l);
		l->iso.state = ISO14443_3A_LISTENER_IDLE;
		cmd = MIMC_STEP_RESET;
		break;
	default:
		cmd = nak(l, NAK_DENIED);
		break;
	}
	return cmd;
}

static enum mimc_step on_session_frame(struct mf_classic_listener *l, const struct mimc_buf *rx)
{
	uint8_t f[FRAME_MAX] = {0};
	size_t n = 0U;
	enum mimc_step cmd = MIMC_STEP_CONTINUE; /* bad parity: ignored */

	if (decrypt_checked(l, rx, f, &n)) {
		cmd = handle_session(l, f, n);
	}
	mimc_wipe(f, sizeof(f)); /* written keys and trailer bytes do not stay on the stack */
	return cmd;
}

static enum mimc_step on_plain_frame(struct mf_classic_listener *l, const struct mimc_buf *rx)
{
	const uint8_t *f = mimc_buf_cdata(rx);
	enum mimc_step cmd = MIMC_STEP_CONTINUE;

	if ((mimc_buf_size_bits(rx) != (AUTH_FRAME * 8U)) || !crc_ok(f, AUTH_FRAME)) {
		return cmd;
	}
	if ((f[0] == MF_CLASSIC_CMD_AUTH_A) || (f[0] == MF_CLASSIC_CMD_AUTH_B)) {
		l->value_valid = false;
		cmd = start_auth(l, f[0], f[1], false);
	} else if ((f[0] == MF_CLASSIC_CMD_HALT) && (f[1] == 0x00U)) {
		reset_session(l);
		l->iso.state = ISO14443_3A_LISTENER_IDLE;
		cmd = MIMC_STEP_SLEEP;
	} else {
		/* nothing else is answered before an authentication */
	}
	return cmd;
}

enum mimc_step mf_classic_listener_step(struct mf_classic_listener *l,
					  const struct mimc_emul_event *ev)
{
	enum mimc_step cmd = MIMC_STEP_CONTINUE;

	__ASSERT_NO_MSG((l != NULL) && (ev != NULL));
	bind(l);

	switch (ev->type) {
	case MIMC_EMUL_EV_ACTIVATED:
		drop_pending_nt(l);
		reset_session(l);
		l->iso.state = ISO14443_3A_LISTENER_ACTIVE;
		break;
	case MIMC_EMUL_EV_FIELD_OFF:
		drop_pending_nt(l);
		reset_session(l);
		l->iso.state = ISO14443_3A_LISTENER_IDLE;
		cmd = MIMC_STEP_SLEEP;
		break;
	case MIMC_EMUL_EV_RX:
		if ((l->iso.state != ISO14443_3A_LISTENER_ACTIVE) || (ev->rx == NULL)) {
			break; /* halted or not selected: silent */
		}
		if (l->state == MF_CLASSIC_LISTENER_IDLE) {
			cmd = on_plain_frame(l, ev->rx);
		} else if (l->state == MF_CLASSIC_LISTENER_AUTH_NT_SENT) {
			cmd = finish_auth(l, ev->rx);
		} else {
			cmd = on_session_frame(l, ev->rx);
		}
		break;
	case MIMC_EMUL_EV_FIELD_ON:
	case MIMC_EMUL_EV_ABORTED:
	case MIMC_EMUL_EV_POLLER_READY:
	default:
		break;
	}
	return cmd;
}

/* The listen hooks L3 reads through protocols/mimc_protocol_listen.h. */
static int mf_classic_listen_begin(void *ctx, struct mimc_card *dev, uint8_t level,
				   struct mimc_emul_params *params)
{
	return mf_classic_listener_begin(ctx, &dev->data.mf_classic, level, params);
}

static enum mimc_step mf_classic_listen_step(void *ctx, const struct mimc_emul_event *ev)
{
	return mf_classic_listener_step(ctx, ev);
}

static bool mf_classic_listen_dirty(const void *ctx)
{
	const struct mf_classic_listener *l = ctx;

	return l->dirty;
}

const struct mimc_protocol_listen_ops mf_classic_listen_ops = {
	.begin = mf_classic_listen_begin,
	.step = mf_classic_listen_step,
	.dirty = mf_classic_listen_dirty,
};
