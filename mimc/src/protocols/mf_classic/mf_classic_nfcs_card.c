/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* Classic card emulation on a radio that listens with caller parity (mf_classic_nfcs.h):
 * the raw NFC-A handler of ce.h. The radio answers collision resolution with the model's
 * identity (UID-size bits from the UID); each later frame reaches mfc_card_frame() with parity.
 * Frame order and answers: MF1S50 section 10 (authentication, READ, WRITE, HALT, ACK and
 * NAK). The cipher is util/mimc_crypto1, card side.
 *
 * What it answers: a plain first authentication with a key the model knows; in the
 * session READ of a block of the opened sector that the access bits let the key read (a
 * trailer with key A as zeros and key B as zeros unless the bits let the key read it),
 * WRITE of a data block of that sector that the bits let the key write (never block 0 or
 * a trailer), the value commands INCREMENT, DECREMENT and RESTORE of a value block that the
 * bits let the key change (the 4-byte operand gets no answer, the value register takes the
 * result) and TRANSFER of the register into a data block of the sector (an authentication
 * clears the register), HALT, and an authentication inside the session (the nt comes in
 * the new key's cipher, as a card does it; the old session ends). Anything else in the
 * session is a NAK, after which the card waits for a new activation, as a card does. A frame
 * in a session whose parity bits are wrong is ignored: no answer, the cipher does not move
 * and the session stays open. */

#include <errno.h>
#include <string.h>

#include <zephyr/random/random.h>
#include <zephyr/sys/util.h>

#include "protocols/mf_classic/mf_classic_nfcs.h"
#include "util/mimc_buf.h"
#include "util/mimc_crc.h"
#include "util/mimc_crypto1.h"

enum { C_READY, C_NT_SENT, C_AUTHED, C_WRITE_DATA, C_VALUE_DATA, C_DEAD };

#define NAK         MF_CLASSIC_NAK_INVALID
#define NIBBLE_BITS 4U
#define BLOCK       MF_CLASSIC_BLOCK_LEN

static uint8_t odd(uint8_t b)
{
	uint8_t p = 1U;

	for (uint8_t i = 0U; i < 8U; i++) {
		p ^= (uint8_t)((b >> i) & 1U);
	}
	return p;
}

static uint8_t par_bit(const uint8_t *par, size_t i)
{
	return (uint8_t)((par[i / 8U] >> (i % 8U)) & 1U);
}

/* A plain standard frame of @p n bytes: odd parity everywhere and its CRC_A. */
static bool plain_ok(const uint8_t *cmd, const uint8_t *par, size_t bits, size_t n)
{
	bool ok = (bits == (n * 8U));

	for (size_t i = 0U; ok && (i < n); i++) {
		ok = (par_bit(par, i) == odd(cmd[i]));
	}
	return ok && (mimc_crc_a(cmd, n - 2U) ==
		      (uint16_t)(cmd[n - 2U] | ((uint16_t)cmd[n - 1U] << 8U)));
}

/* Decrypt @p n bytes and check each encrypted parity bit: the odd parity of the plain
 * byte xor the keystream bit that follows it (the rule util/mimc_crypto1 encrypts by). The
 * decryption runs on a copy of the cipher and the card's cipher moves only when every parity
 * bit is right: a frame with a wrong one is ignored, as if it had not been sent.
 * @return true when every parity bit is right */
static bool decrypt_checked(struct mfc_card *card, const uint8_t *in, const uint8_t *par,
			    uint8_t *plain, size_t n)
{
	struct mimc_crypto1 t = card->c;
	bool ok = true;

	for (size_t i = 0U; i < n; i++) {
		plain[i] = (uint8_t)(in[i] ^ mimc_crypto1_byte(&t, 0U, false));
		if (ok) {
			ok = (par_bit(par, i) == (odd(plain[i]) ^ mimc_crypto1_filter_peek(&t)));
		}
	}
	if (ok) {
		card->c = t;
	}
	mimc_wipe(&t, sizeof(t));
	return ok;
}

static bool plain_auth(const uint8_t *cmd, const uint8_t *par, size_t bits)
{
	return ((cmd[0] == MF_CLASSIC_CMD_AUTH_A) || (cmd[0] == MF_CLASSIC_CMD_AUTH_B)) &&
	       plain_ok(cmd, par, bits, 4U);
}

static uint16_t trailer_of(uint8_t s)
{
	return (uint16_t)(mf_classic_first_block(s) + mf_classic_blocks_in(s) - 1U);
}

/* The trailer of sector @p s as the access table needs it: the model's, else the
 * transport configuration (FF 07 80). */
static void access_of(const struct mfc_card *card, uint8_t s, uint8_t t[BLOCK])
{
	static const uint8_t transport[4] = {0xFFU, 0x07U, 0x80U, 0x69U};
	const uint16_t b = trailer_of(s);

	(void)memcpy(t, card->model->block[b], BLOCK);
	if (!mf_classic_block_is_read(card->model, b)) {
		(void)memcpy(&t[6], transport, sizeof(transport));
	}
}

static bool key_known(const struct mfc_card *card, uint8_t s, uint8_t key_type)
{
	const uint64_t m = (key_type == MF_CLASSIC_KEY_B) ? card->model->key_b_found
							   : card->model->key_a_found;

	return (m & BIT64(s)) != 0U;
}

void mfc_card_reset(struct mfc_card *card)
{
	card->state = C_READY;
	card->nt = 0U;
	card->value_valid = false;
	card->value_reg = 0U;
	mimc_wipe(&card->c, sizeof(card->c));
}

int mfc_card_begin(struct mfc_card *card, struct mf_classic_data *model,
		   struct nfcs_listen_a *id)
{
	const struct iso14443_3a_data *a = &model->iso14443_3a;

	(void)memset(card, 0, sizeof(*card));
	if (((a->uid_len != 4U) && (a->uid_len != 7U)) ||
	    ((model->key_a_found == 0U) && (model->key_b_found == 0U))) {
		return -EINVAL;
	}
	if (mimc_crypto1_cuid(a->uid, a->uid_len, &card->cuid) != 0) {
		return -EINVAL;
	}
	card->model = model;
	(void)memset(id, 0, sizeof(*id));
	mimc_nfcs_sens_res(id->sens_res, a->atqa, a->uid_len);
	id->sel_res = a->sak;
	id->nfcid1_len = a->uid_len;
	(void)memcpy(id->nfcid1, a->uid, a->uid_len);
	mfc_card_reset(card);
	return 0;
}

/* A 4-bit answer in the cipher. */
static enum nfcs_ce_action nibble(struct mfc_card *card, uint8_t v, uint8_t *rsp,
				  size_t *rsp_bits)
{
	rsp[0] = mimc_crypto1_nibble(&card->c, v);
	*rsp_bits = NIBBLE_BITS;
	if (v != MF_CLASSIC_ACK) {
		card->state = C_DEAD;
		mimc_wipe(&card->c, sizeof(card->c));
	}
	return NFCS_CE_SEND;
}

/* nt of an authentication inside a session (ISO/IEC 14443-3, MF1S50 section 10): {nt} = nt
 * xor the keystream of the NEW key's cipher while uid xor nt is fed in plain mode; parity
 * bit i = odd(nt[i]) xor the filter bit that follows byte i. It is not encrypted with the
 * running session cipher. */
static void inner_nt(const uint8_t key[MF_CLASSIC_KEY_LEN], uint32_t cuid, uint32_t nt,
		     uint8_t *rsp, uint8_t *rsp_par)
{
	struct mimc_crypto1 t;

	mimc_crypto1_init(&t, key);
	rsp_par[0] = 0U;
	for (size_t i = 0U; i < 4U; i++) {
		const uint32_t shift = 24U - (8U * (uint32_t)i);
		const uint8_t nb = (uint8_t)(nt >> shift);
		const uint8_t ub = (uint8_t)(cuid >> shift);
		const uint8_t ks = mimc_crypto1_byte(&t, (uint8_t)(ub ^ nb), false);

		rsp[i] = (uint8_t)(nb ^ ks);
		if ((odd(nb) ^ mimc_crypto1_filter_peek(&t)) != 0U) {
			rsp_par[0] |= (uint8_t)BIT(i);
		}
	}
	mimc_wipe(&t, sizeof(t));
}

/* AUTH of the sector of cmd[1]. Plain (first authentication): nt in the clear with odd
 * parity. @p inner (inside a session): nt in the new key's cipher, and the old session ends.
 * The cipher of the new key starts either way. */
static enum nfcs_ce_action start_auth(struct mfc_card *card, const uint8_t *cmd, uint8_t *rsp,
				      uint8_t *rsp_par, size_t *rsp_bits, bool inner)
{
	const uint16_t block = cmd[1];
	const uint8_t s = mf_classic_sector_of(block);
	const uint8_t kt = (cmd[0] == MF_CLASSIC_CMD_AUTH_B) ? MF_CLASSIC_KEY_B : MF_CLASSIC_KEY_A;
	const uint16_t t = trailer_of(s);
	const bool held = (t < MIN(card->model->blocks_total,
				   (uint16_t)CONFIG_MIMC_MF_CLASSIC_MAX_BLOCKS));
	const uint8_t *key;

	if (inner && !held) {
		return nibble(card, NAK, rsp, rsp_bits); /* no such sector: the session is over */
	}
	mimc_wipe(&card->c, sizeof(card->c));
	if (!held || !key_known(card, s, kt)) {
		card->state = C_READY;
		return NFCS_CE_SILENT; /* a key the model does not know: no nonce */
	}
	key = (kt == MF_CLASSIC_KEY_B) ? &card->model->block[t][10] : card->model->block[t];
	/* A card's nonce is a 32-bit window of its 16-bit nonce generator: a random state
	 * moved 32 steps along that generator, so the window is one the generator gives.
	 */
	card->nt = (card->fixed_nt != 0U) ? card->fixed_nt
					  : mimc_crypto1_prng_successor(sys_rand32_get(), 32U);
	card->sector = s;
	card->key_type = kt;
	card->value_valid = false; /* a new authentication, a new session: no value register */
	mimc_crypto1_card_start(&card->c, key, card->cuid, card->nt);
	if (inner) {
		inner_nt(key, card->cuid, card->nt, rsp, rsp_par);
	} else {
		for (size_t i = 0U; i < 4U; i++) {
			rsp[i] = (uint8_t)(card->nt >> (24U - (8U * i)));
			if (odd(rsp[i]) != 0U) {
				rsp_par[0] |= (uint8_t)BIT(i);
			}
		}
	}
	*rsp_bits = 32U;
	card->state = C_NT_SENT;
	return NFCS_CE_SEND;
}

static enum nfcs_ce_action on_read(struct mfc_card *card, uint16_t b, uint8_t *rsp,
				   uint8_t *rsp_par, size_t rsp_cap, size_t *rsp_bits)
{
	uint8_t t[BLOCK];
	uint8_t plain[BLOCK + 2U];
	struct mimc_buf out = {.data = rsp, .parity = rsp_par, .capacity = (uint16_t)rsp_cap};
	const uint8_t g = mf_classic_access_group(b);
	bool ok;

	access_of(card, card->sector, t);
	if (mf_classic_sector_of(b) != card->sector) {
		ok = false;
	} else if (mf_classic_is_trailer(b)) {
		ok = mf_classic_access_allows(t, 3U, card->key_type, MF_CLASSIC_OP_READ_ACCESS);
	} else {
		ok = mf_classic_block_is_read(card->model, b);
		if (ok) {
			ok = mf_classic_access_allows(t, g, card->key_type, MF_CLASSIC_OP_READ);
		}
	}
	if (!ok) {
		mimc_wipe(t, sizeof(t));
		return nibble(card, NAK, rsp, rsp_bits);
	}
	(void)memcpy(plain, mf_classic_is_trailer(b) ? t : card->model->block[b], BLOCK);
	if (mf_classic_is_trailer(b)) {
		(void)memset(plain, 0, MF_CLASSIC_KEY_LEN); /* key A never reads back */
		if (!mf_classic_access_allows(t, 3U, card->key_type, MF_CLASSIC_OP_READ_KEY_B)) {
			(void)memset(&plain[10], 0, MF_CLASSIC_KEY_LEN);
		}
	}
	{
		const uint16_t crc = mimc_crc_a(plain, BLOCK);

		plain[BLOCK] = (uint8_t)crc;
		plain[BLOCK + 1U] = (uint8_t)(crc >> 8U);
	}
	mimc_wipe(t, sizeof(t));
	if (mimc_crypto1_encrypt(&card->c, plain, sizeof(plain), &out) != 0) {
		mimc_wipe(plain, sizeof(plain));
		return NFCS_CE_SILENT;
	}
	mimc_wipe(plain, sizeof(plain));
	*rsp_bits = mimc_buf_size_bits(&out);
	return NFCS_CE_SEND;
}

static enum nfcs_ce_action on_write(struct mfc_card *card, uint16_t b, uint8_t *rsp,
				    size_t *rsp_bits)
{
	/* the block number alone, no state: asked first (MISRA 13.5) */
	const bool trailer = mf_classic_is_trailer(b);
	const uint8_t sector = mf_classic_sector_of(b);
	uint8_t t[BLOCK];
	bool ok;

	access_of(card, card->sector, t);
	ok = (b != 0U) && !trailer && (sector == card->sector);
	if (ok) {
		ok = mf_classic_access_allows(t, mf_classic_access_group(b), card->key_type,
					      MF_CLASSIC_OP_WRITE);
	}
	mimc_wipe(t, sizeof(t));
	if (!ok) {
		return nibble(card, NAK, rsp, rsp_bits);
	}
	card->wblock = b;
	card->state = C_WRITE_DATA;
	return nibble(card, MF_CLASSIC_ACK, rsp, rsp_bits);
}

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

/* A value block: the value, its complement, the value, then the address byte, its
 * complement, the address byte and its complement (MF1S50 section 8.6.2.1). */
static bool value_format_ok(const uint8_t b[BLOCK])
{
	return (le32(&b[0]) == (uint32_t)~le32(&b[4])) && (le32(&b[0]) == le32(&b[8])) &&
	       (b[12] == b[14]) && (b[13] == b[15]) && (b[12] == (uint8_t)~b[13]);
}

/* Is block @p b of the opened sector a data block the model holds? */
static bool data_block_of_session(const struct mfc_card *card, uint16_t b)
{
	bool ok = (b < MIN(card->model->blocks_total, (uint16_t)CONFIG_MIMC_MF_CLASSIC_MAX_BLOCKS));

	if (ok) { /* the model bound first: the checks below index by b */
		ok = (mf_classic_sector_of(b) == card->sector);
	}
	if (ok) {
		ok = !mf_classic_is_trailer(b);
	}
	return ok;
}

/* INCREMENT, DECREMENT or RESTORE of block @p b: an ACK, then the 4-byte operand is due. */
static enum nfcs_ce_action on_value(struct mfc_card *card, uint8_t c, uint16_t b, uint8_t *rsp,
				    size_t *rsp_bits)
{
	const enum mf_classic_op op = (c == MF_CLASSIC_CMD_INCREMENT)
					      ? MF_CLASSIC_OP_INC
					      : MF_CLASSIC_OP_DEC_TRANSFER_RESTORE;
	bool ok = data_block_of_session(card, b);

	if (ok) {
		uint8_t t[BLOCK];

		access_of(card, card->sector, t);
		ok = mf_classic_access_allows(t, mf_classic_access_group(b), card->key_type, op);
		mimc_wipe(t, sizeof(t));
	}
	if (ok) {
		ok = mf_classic_block_is_read(card->model, b) && value_format_ok(card->model->block[b]);
	}
	if (!ok) {
		return nibble(card, NAK, rsp, rsp_bits);
	}
	card->wblock = b;
	card->vcmd = c;
	card->state = C_VALUE_DATA;
	return nibble(card, MF_CLASSIC_ACK, rsp, rsp_bits);
}

/* The operand (4 bytes, CRC_A) of the value command due: the register takes the result.
 * A good operand gets no answer; TRANSFER follows. */
static enum nfcs_ce_action on_operand(struct mfc_card *card, const uint8_t *d, size_t n,
				      uint8_t *rsp, size_t *rsp_bits)
{
	int64_t v;
	int64_t op;
	int64_t r;

	if (n != 6U) {
		return nibble(card, NAK, rsp, rsp_bits);
	}
	v = (int32_t)le32(card->model->block[card->wblock]);
	op = (int32_t)le32(d);
	r = v;
	if (card->vcmd == MF_CLASSIC_CMD_INCREMENT) {
		r = v + op;
	} else if (card->vcmd == MF_CLASSIC_CMD_DECREMENT) {
		r = v - op;
	} else {
		/* RESTORE: the register takes the block's value; the operand is ignored */
	}
	/* the lower bound from INT32_MAX: INT32_MIN is a composite, not to be widened (MISRA 10.8) */
	if ((r > (int64_t)INT32_MAX) || (r < (-(int64_t)INT32_MAX - 1))) {
		return nibble(card, NAK, rsp, rsp_bits);
	}
	card->value_reg = (uint32_t)(int32_t)r;
	card->value_valid = true;
	card->state = C_AUTHED;
	return NFCS_CE_SILENT;
}

/* TRANSFER: the value register into block @p b as a value block (the address byte is the
 * block's own). */
static enum nfcs_ce_action on_transfer(struct mfc_card *card, uint16_t b, uint8_t *rsp,
				       size_t *rsp_bits)
{
	bool ok = card->value_valid;
	uint8_t v[BLOCK];

	if (ok) {
		ok = data_block_of_session(card, b);
	}
	if (ok) {
		uint8_t t[BLOCK];

		access_of(card, card->sector, t);
		ok = mf_classic_access_allows(t, mf_classic_access_group(b), card->key_type,
					      MF_CLASSIC_OP_DEC_TRANSFER_RESTORE);
		mimc_wipe(t, sizeof(t));
	}
	if (!ok) {
		return nibble(card, NAK, rsp, rsp_bits);
	}
	put_le32(&v[0], card->value_reg);
	put_le32(&v[4], ~card->value_reg);
	put_le32(&v[8], card->value_reg);
	v[12] = card->model->block[b][12];
	v[13] = (uint8_t)~v[12];
	v[14] = v[12];
	v[15] = v[13];
	mf_classic_block_set(card->model, b, v);
	card->value_valid = false;
	card->dirty = true;
	return nibble(card, MF_CLASSIC_ACK, rsp, rsp_bits);
}

enum nfcs_ce_action mfc_card_frame(void *user, const uint8_t *cmd, const uint8_t *cmd_par,
				   size_t cmd_bits, uint8_t *rsp, uint8_t *rsp_par, size_t rsp_cap,
				   size_t *rsp_bits)
{
	struct mfc_card *card = user;
	uint8_t d[BLOCK + 2U];
	uint8_t raw[BLOCK + 2U];
	uint8_t raw_par[3] = {0U};
	size_t n;
	enum nfcs_ce_action act = NFCS_CE_SILENT;

	*rsp_bits = 0U;
	if ((card == NULL) || (card->model == NULL) || (cmd_bits < 8U) || ((cmd_bits % 8U) != 0U)) {
		return NFCS_CE_SILENT;
	}
	n = cmd_bits / 8U;
	if (n > sizeof(raw)) {
		return (card->state == C_READY) ? NFCS_CE_GO_IDLE : nibble(card, NAK, rsp, rsp_bits);
	}
	(void)memcpy(raw, cmd, n);
	(void)memcpy(raw_par, cmd_par, DIV_ROUND_UP(n, 8U));
	/* A plain AUTH starts over from any state: the reader activated the card anew. */
	if ((n == 4U) && plain_auth(cmd, cmd_par, cmd_bits)) {
		return start_auth(card, cmd, rsp, rsp_par, rsp_bits, false);
	}
	switch (card->state) {
	case C_NT_SENT: {
		struct mimc_buf in = {.data = raw, .parity = raw_par, .capacity = (uint16_t)n};

		(void)mimc_buf_set_size_bits(&in, (uint16_t)cmd_bits);
		bool ar_ok = false;

		if (n == 8U) {
			ar_ok = mimc_crypto1_card_check_ar(&card->c, card->nt, &in);
		}
		if (ar_ok) {
			struct mimc_buf out = {
				.data = rsp, .parity = rsp_par, .capacity = (uint16_t)rsp_cap};

			if (mimc_crypto1_card_at(&card->c, card->nt, &out) == 0) {
				*rsp_bits = mimc_buf_size_bits(&out);
				card->state = C_AUTHED;
				act = NFCS_CE_SEND;
			}
		}
		if (act != NFCS_CE_SEND) {
			mfc_card_reset(card);
			act = NFCS_CE_GO_IDLE; /* a wrong {ar}: the card stays silent */
		}
		break;
	}
	case C_AUTHED:
	case C_WRITE_DATA:
	case C_VALUE_DATA: {
		const bool par_ok = decrypt_checked(card, raw, raw_par, d, n);

		if (!par_ok) {
			act = NFCS_CE_SILENT; /* a wrong parity bit: ignored, the session stays open */
		} else if ((n < 3U) ||
			   (mimc_crc_a(d, n - 2U) !=
			    (uint16_t)(d[n - 2U] | ((uint16_t)d[n - 1U] << 8U)))) {
			act = nibble(card, MF_CLASSIC_NAK_PARITY, rsp, rsp_bits);
		} else if (card->state == C_WRITE_DATA) {
			if (n == (BLOCK + 2U)) {
				mf_classic_block_set(card->model, card->wblock, d);
				card->dirty = true;
				card->state = C_AUTHED;
				act = nibble(card, MF_CLASSIC_ACK, rsp, rsp_bits);
			} else {
				act = nibble(card, NAK, rsp, rsp_bits);
			}
		} else if (card->state == C_VALUE_DATA) {
			act = on_operand(card, d, n, rsp, rsp_bits);
		} else if ((n == 4U) && (d[0] == MF_CLASSIC_CMD_HALT) && (d[1] == 0x00U)) {
			mfc_card_reset(card);
			act = NFCS_CE_GO_SLEEP;
		} else if ((n == 4U) && ((d[0] == MF_CLASSIC_CMD_AUTH_A) ||
					 (d[0] == MF_CLASSIC_CMD_AUTH_B))) {
			act = start_auth(card, d, rsp, rsp_par, rsp_bits, true);
		} else if ((n == 4U) && (d[0] == MF_CLASSIC_CMD_READ)) {
			act = on_read(card, d[1], rsp, rsp_par, rsp_cap, rsp_bits);
		} else if ((n == 4U) && (d[0] == MF_CLASSIC_CMD_WRITE)) {
			act = on_write(card, d[1], rsp, rsp_bits);
		} else if ((n == 4U) && ((d[0] == MF_CLASSIC_CMD_INCREMENT) ||
					 (d[0] == MF_CLASSIC_CMD_DECREMENT) ||
					 (d[0] == MF_CLASSIC_CMD_RESTORE))) {
			act = on_value(card, d[0], d[1], rsp, rsp_bits);
		} else if ((n == 4U) && (d[0] == MF_CLASSIC_CMD_TRANSFER)) {
			act = on_transfer(card, d[1], rsp, rsp_bits);
		} else {
			act = nibble(card, NAK, rsp, rsp_bits);
		}
		mimc_wipe(d, sizeof(d));
		break;
	}
	case C_DEAD:
		act = NFCS_CE_GO_IDLE;
		break;
	default:
		/* selected, no session: a plain HLTA the radio left to the handler, or noise */
		if ((n == 4U) && (cmd[0] == MF_CLASSIC_CMD_HALT) && plain_ok(cmd, cmd_par, cmd_bits, 4U)) {
			act = NFCS_CE_GO_SLEEP;
		} else {
			act = NFCS_CE_GO_IDLE;
		}
		break;
	}
	return act;
}
