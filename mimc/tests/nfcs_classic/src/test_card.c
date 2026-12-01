/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* The card emulation of a model (mfc_card_frame()) against a reader script, through the test
 * air of air.c with no radio: the script holds Crypto1 itself (util/mimc_crypto1) and sends
 * the frames the engine does not send (an authentication inside a session, value commands,
 * a frame with wrong parity). The keys and the UID are test values, not any real card's. */

#include <errno.h>
#include <string.h>

#include <zephyr/ztest.h>

#include "air.h"
#include "card_img.h"
#include "util/mimc_crc.h"

#define NR 0x0A0B0C0DU

static struct mf_classic_data img;
static struct mfc_card card;
static struct test_air air;
static struct mfc_rf_link rl;
static struct mfc_link link;
static struct nfcs_listen_a id;
static uint32_t cuid;
static uint8_t last_nt_enc[4];
static uint8_t last_nt_par[4];
static uint32_t last_nt;

static void *setup(void)
{
	return NULL;
}

static void before(void *f)
{
	ARG_UNUSED(f);
	card_img_1k(&img);
	zassert_ok(mfc_card_begin(&card, &img, &id));
	test_air_init(&air, &card, &img);
	mfc_rf_open_io(&rl, &air.io, &link);
	rl.fixed_nr = NR;
}

/* A card whose UID is @p uid (4 bytes) and whose keys of sectors 0 and 1 are FF FF FF FF FF FF,
 * the vector of the known answer below. */
static void card_with_ff_keys(const uint8_t uid[4])
{
	static const uint8_t trailer[16] = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x07,
					    0x80, 0x69, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};

	card_img_1k(&img);
	(void)memcpy(img.iso14443_3a.uid, uid, 4U);
	mf_classic_block_set(&img, 3U, trailer);
	mf_classic_block_set(&img, 7U, trailer);
	zassert_ok(mfc_card_begin(&card, &img, &id));
	test_air_init(&air, &card, &img);
	mfc_rf_open_io(&rl, &air.io, &link);
	rl.fixed_nr = NR;
}

static void activate(void)
{
	struct iso14443_3a_data a;

	zassert_ok(mfc_rf_activate(&rl, &a));
	zassert_ok(mimc_crypto1_cuid(a.uid, a.uid_len, &cuid));
}

static int auth(uint16_t block, uint8_t key_type, const uint8_t key[6])
{
	return link.ops->auth(link.ctx, block, key_type, key);
}

/* One command inside the session. @return the link's result; *nib the 4-bit answer or -1 */
static int cmd(const uint8_t *c, size_t n, uint8_t *rsp, size_t *len, int *nib)
{
	return link.ops->cmd(link.ctx, c, n, rsp, 16U, len, nib);
}

/* READ of @p block: 16 bytes, or -EACCES for a NAK, or the link's error. */
static int read_block(uint8_t block, uint8_t out[16])
{
	const uint8_t c[2] = {MF_CLASSIC_CMD_READ, block};
	size_t len = 0U;
	int nib = -1;
	int ret = cmd(c, sizeof(c), out, &len, &nib);

	if (ret != 0) {
		return ret;
	}
	return (nib >= 0) ? -EACCES : (int)len;
}

/* A frame of the session from the reader's cipher, exchanged on the air. */
static int exchange(void)
{
	struct nfcs_rf_frame f = {
		.flags = NFCS_RF_CALLER_PARITY,
		.tx = rl.tx_data,
		.tx_bits = mimc_buf_size_bits(&rl.tx),
		.tx_par = rl.tx_par,
		.fwt_fc = rl.fwt_fc,
		.rx = rl.rx_data,
		.rx_cap = sizeof(rl.rx_data),
		.rx_par = rl.rx_par,
	};
	int ret;

	mimc_buf_reset(&rl.rx);
	ret = air.io.xchg(air.io.ctx, &f);
	if (ret == 0) {
		ret = mimc_buf_set_size_bits(&rl.rx, (uint16_t)f.rx_bits);
	}
	return ret;
}

/* An authentication inside the session (ISO/IEC 14443-3, MF1S50 section 10): the command goes
 * in the running cipher, the card answers nt ^ keystream of the NEW key's cipher with uid ^ nt
 * fed in plain mode; the reader does the same and goes on with {nr}{ar}.
 * @return 0; -EACCES the card did not answer as it should */
static int inner_auth(uint8_t cmd_byte, uint8_t block, const uint8_t key[6], uint32_t nr)
{
	const uint8_t c[2] = {cmd_byte, block};
	uint8_t plain[4];
	struct mimc_crypto1 t;
	uint8_t ntb[4];
	uint16_t crc;
	int ret;

	(void)memcpy(plain, c, 2U);
	crc = mimc_crc_a(plain, 2U);
	plain[2] = (uint8_t)crc;
	plain[3] = (uint8_t)(crc >> 8U);
	mimc_buf_reset(&rl.tx);
	(void)mimc_crypto1_encrypt(&rl.c, plain, sizeof(plain), &rl.tx);
	ret = exchange();
	if ((ret != 0) || (mimc_buf_size_bits(&rl.rx) != 32U)) {
		rl.authed = false;
		return -EACCES;
	}
	mimc_crypto1_init(&t, key);
	for (uint8_t i = 0U; i < 4U; i++) {
		const uint8_t ub = (uint8_t)(cuid >> (24U - (8U * i)));
		const uint8_t ks = mimc_crypto1_byte(&t, (uint8_t)(ub ^ rl.rx_data[i]), true);

		last_nt_enc[i] = rl.rx_data[i];
		last_nt_par[i] = mimc_buf_parity(&rl.rx, i) ? 1U : 0U;
		ntb[i] = (uint8_t)(rl.rx_data[i] ^ ks);
	}
	last_nt = ((uint32_t)ntb[0] << 24U) | ((uint32_t)ntb[1] << 16U) | ((uint32_t)ntb[2] << 8U) |
		  ntb[3];
	rl.authed = false;
	mimc_buf_reset(&rl.tx);
	(void)mimc_crypto1_reader_auth(&rl.c, key, cuid, last_nt, nr, &rl.tx);
	ret = exchange();
	if ((ret != 0) || !mimc_crypto1_reader_check_at(&rl.c, last_nt, &rl.rx)) {
		return -EACCES;
	}
	rl.authed = true;
	return 0;
}

/* Fails if an authentication inside an encrypted session is refused, or the card does not
 * serve the sector the new key opens (readers use it to go on to the next sector). */
ZTEST(nfcs_classic_card, test_inner_auth_opens_the_next_sector)
{
	uint8_t b[16];

	activate();
	zassert_ok(auth(0U, MF_CLASSIC_KEY_A, card_keys_a[0]));
	zassert_equal(read_block(1U, b), 16);
	zassert_ok(inner_auth(MF_CLASSIC_CMD_AUTH_B, 4U, card_keys_b[0], NR + 1U));
	zassert_equal(read_block(5U, b), 16);
	zassert_mem_equal(b, img.block[5], 16U);
}

/* True when @p nt is a 32-bit window of the card's 16-bit nonce generator: in air bit order,
 * bit m+16 = bit m ^ bit m+2 ^ bit m+3 ^ bit m+5 for every m of the window. A random word
 * passes with odds 2^-16.
 */
static bool nt_of_generator(uint32_t nt)
{
	const uint32_t r = ((nt & 0x000000FFU) << 24U) | ((nt & 0x0000FF00U) << 8U) |
			   ((nt & 0x00FF0000U) >> 8U) | ((nt & 0xFF000000U) >> 24U);
	bool ok = true;

	for (uint32_t m = 0U; m < 16U; m++) {
		const uint32_t f = (r >> m) ^ (r >> (m + 2U)) ^ (r >> (m + 3U)) ^ (r >> (m + 5U));

		ok = ok && (((r >> (m + 16U)) & 1U) == (f & 1U));
	}
	return ok;
}

/* Fails if a nonce the card draws itself is not a window of the card nonce generator (a reader
 * that checks it would take the emulated card for another card generation), or if the check
 * itself is wrong on the known vector of test_inner_auth_known_answer.
 */
ZTEST(nfcs_classic_card, test_card_nonce_is_of_the_generator)
{
	zassert_true(nt_of_generator(0x27A733A7U), "suc(0x55667788, 32)");
	zassert_false(nt_of_generator(0x55667788U));
	card.fixed_nt = 0U; /* the card draws its own */
	activate();
	zassert_ok(auth(0U, MF_CLASSIC_KEY_A, card_keys_a[0]));
	for (uint32_t i = 0U; i < 8U; i++) {
		zassert_ok(inner_auth(MF_CLASSIC_CMD_AUTH_B, 4U, card_keys_b[0], NR + i));
		zassert_true(nt_of_generator(last_nt), "nonce %u", i);
	}
}

/* Fails if the nt of an inner authentication is not the new key's nt ^ keystream (with the
 * parity bits odd(nt) ^ filter), or the session that follows does not continue from it. The
 * vector is generated by scripts/tests/crypto1_ref.py, independent of the C code: key FF*6,
 * uid 04 DE AD BE, first nt 0x55667788, second nt = suc(first, 32) = 0x27A733A7; {nt} =
 * D8 18 82 CC, parity bit i = odd_parity(nt[i]) ^ filter-bit-after-byte-i = 0 1 0 1. (An
 * nt encrypted with the running session cipher would give other bytes.) */
ZTEST(nfcs_classic_card, test_inner_auth_known_answer)
{
	static const uint8_t uid[4] = {0x04, 0xDE, 0xAD, 0xBE};
	static const uint8_t key_ff[6] = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};
	static const uint8_t want_enc[4] = {0xD8, 0x18, 0x82, 0xCC};
	static const uint8_t want_par[4] = {0, 1, 0, 1};
	uint8_t b[16];

	card_with_ff_keys(uid);
	card.fixed_nt = 0x55667788U;
	activate();
	zassert_ok(auth(0U, MF_CLASSIC_KEY_A, key_ff));
	card.fixed_nt = 0x27A733A7U;
	zassert_ok(inner_auth(MF_CLASSIC_CMD_AUTH_B, 4U, key_ff, NR + 1U));
	zassert_equal(last_nt, 0x27A733A7U);
	zassert_mem_equal(last_nt_enc, want_enc, 4U);
	zassert_mem_equal(last_nt_par, want_par, 4U);
	zassert_equal(read_block(5U, b), 16);
}

/* A value block holding 100 (value, its complement, value, the address byte and its
 * complement twice). */
static void value_block_1(void)
{
	static const uint8_t v[16] = {100, 0, 0, 0, 0x9B, 0xFF, 0xFF, 0xFF,
				      100, 0, 0, 0, 1,    0xFE, 1,    0xFE};

	mf_classic_block_set(&img, 1U, v);
}

/* One value command on block 1: the command, then its 4-byte operand (no answer to a good
 * one), then TRANSFER. @return the nibble of the TRANSFER, -1 when it was not answered */
static int value_step(uint8_t value_cmd, uint8_t operand)
{
	const uint8_t c[2] = {value_cmd, 1U};
	const uint8_t tr[2] = {MF_CLASSIC_CMD_TRANSFER, 1U};
	const uint8_t op[4] = {operand, 0U, 0U, 0U};
	uint8_t b[16];
	size_t len = 0U;
	int nib = -1;

	zassert_ok(cmd(c, sizeof(c), b, &len, &nib));
	zassert_equal(nib, (int)MF_CLASSIC_ACK, "%02x accepted", value_cmd);
	zassert_equal(cmd(op, sizeof(op), b, &len, &nib), -ETIMEDOUT, "a good operand: no answer");
	zassert_ok(cmd(tr, sizeof(tr), b, &len, &nib));
	return nib;
}

/* Fails if INCREMENT or DECREMENT with TRANSFER does not move the value (and keep the value
 * format), or the card answers an operand, or does not mark the model changed. */
ZTEST(nfcs_classic_card, test_value_inc_dec_transfer)
{
	uint8_t b[16];

	value_block_1();
	activate();
	zassert_ok(auth(0U, MF_CLASSIC_KEY_A, card_keys_a[0]));
	zassert_equal(value_step(MF_CLASSIC_CMD_INCREMENT, 5U), (int)MF_CLASSIC_ACK);
	zassert_equal(read_block(1U, b), 16);
	zassert_true((b[0] == 105U) && (b[1] == 0U) && (b[4] == (uint8_t)~105U) && (b[8] == 105U));
	zassert_equal(value_step(MF_CLASSIC_CMD_DECREMENT, 3U), (int)MF_CLASSIC_ACK);
	zassert_equal(read_block(1U, b), 16);
	zassert_true((b[0] == 102U) && (b[12] == 1U) && (b[13] == 0xFEU));
	zassert_true(card.dirty);
	zassert_equal(img.block[1][0], 102U, "the card's block is the model's");
}

/* Fails if RESTORE with TRANSFER does not write the block's own value back to another block
 * of the sector, or a TRANSFER with nothing in the register is answered with an ACK. */
ZTEST(nfcs_classic_card, test_value_restore_transfer_and_empty_register)
{
	static const uint8_t restore[2] = {MF_CLASSIC_CMD_RESTORE, 1U};
	static const uint8_t to2[2] = {MF_CLASSIC_CMD_TRANSFER, 2U};
	static const uint8_t op0[4] = {0U, 0U, 0U, 0U};
	uint8_t b[16];
	size_t len = 0U;
	int nib = -1;

	value_block_1();
	activate();
	zassert_ok(auth(0U, MF_CLASSIC_KEY_A, card_keys_a[0]));
	zassert_ok(cmd(to2, sizeof(to2), b, &len, &nib));
	zassert_not_equal(nib, (int)MF_CLASSIC_ACK, "nothing to transfer");
	activate();
	zassert_ok(auth(0U, MF_CLASSIC_KEY_A, card_keys_a[0]));
	zassert_ok(cmd(restore, sizeof(restore), b, &len, &nib));
	zassert_equal(nib, (int)MF_CLASSIC_ACK);
	zassert_equal(cmd(op0, sizeof(op0), b, &len, &nib), -ETIMEDOUT);
	zassert_ok(cmd(to2, sizeof(to2), b, &len, &nib));
	zassert_equal(nib, (int)MF_CLASSIC_ACK);
	zassert_equal(read_block(2U, b), 16);
	zassert_true((b[0] == 100U) && (b[4] == 0x9BU) && (b[8] == 100U));
}

/* Fails if a TRANSFER after an authentication inside the session still has the value register
 * of the session before (a new authentication is a new session). */
ZTEST(nfcs_classic_card, test_value_register_cleared_by_inner_auth)
{
	static const uint8_t inc[2] = {MF_CLASSIC_CMD_INCREMENT, 1U};
	static const uint8_t tr[2] = {MF_CLASSIC_CMD_TRANSFER, 1U};
	static const uint8_t op5[4] = {5U, 0U, 0U, 0U};
	uint8_t b[16];
	size_t len = 0U;
	int nib = -1;

	value_block_1();
	activate();
	zassert_ok(auth(0U, MF_CLASSIC_KEY_A, card_keys_a[0]));
	zassert_ok(cmd(inc, sizeof(inc), b, &len, &nib));
	zassert_equal(nib, (int)MF_CLASSIC_ACK);
	zassert_equal(cmd(op5, sizeof(op5), b, &len, &nib), -ETIMEDOUT);
	zassert_ok(inner_auth(MF_CLASSIC_CMD_AUTH_A, 0U, card_keys_a[0], NR + 1U)); /* a new session */
	zassert_ok(cmd(tr, sizeof(tr), b, &len, &nib));
	zassert_not_equal(nib, (int)MF_CLASSIC_ACK, "the value register did not survive");
	zassert_equal(img.block[1][0], 100U, "block 1 unchanged");
}

/* Fails if a frame in a session whose parity bit is wrong is acted on or answered (a NAK
 * included), or ends the session: the same READ, sent right with the reader's cipher where it
 * was, still gets the block. */
ZTEST(nfcs_classic_card, test_bad_parity_frame_in_session_is_ignored)
{
	static const uint8_t w[2] = {MF_CLASSIC_CMD_WRITE, 1U};
	uint8_t plain[4];
	struct mimc_crypto1 kept;
	uint16_t crc;
	uint8_t b[16];

	activate();
	zassert_ok(auth(0U, MF_CLASSIC_KEY_A, card_keys_a[0]));
	(void)memcpy(plain, w, 2U);
	crc = mimc_crc_a(plain, 2U);
	plain[2] = (uint8_t)crc;
	plain[3] = (uint8_t)(crc >> 8U);
	kept = rl.c;
	mimc_buf_reset(&rl.tx);
	(void)mimc_crypto1_encrypt(&rl.c, plain, sizeof(plain), &rl.tx);
	zassert_ok(mimc_buf_set_parity(&rl.tx, 0U, !mimc_buf_parity(&rl.tx, 0U)));
	zassert_equal(exchange(), -ETIMEDOUT, "ignored: no answer, no NAK");
	rl.c = kept; /* the card ignored the frame: its cipher did not move */
	zassert_false(card.dirty);
	zassert_equal(read_block(1U, b), 16);
	zassert_mem_equal(b, img.block[1], 16U);
}

/* ---- the card of a model ---- */

/* Fails if a plain AUTH A is not answered and the READs are not served from the model: block
 * 0 as it is, the trailer with key A as zeros, the access bits and key B (readable with key A
 * in this configuration), and a block of another sector refused. */
ZTEST(nfcs_classic_card, test_auth_a_then_read)
{
	uint8_t b[16];

	activate();
	zassert_ok(auth(0U, MF_CLASSIC_KEY_A, card_keys_a[0]));
	zassert_equal(read_block(0U, b), 16);
	zassert_mem_equal(b, img.block[0], 16U);
	zassert_equal(read_block(3U, b), 16);
	zassert_true((b[0] == 0U) && (b[5] == 0U) && (b[6] == 0xFFU) && (b[7] == 0x07U) &&
		     (b[8] == 0x80U) && (b[9] == 0x69U));
	zassert_mem_equal(&b[10], card_keys_b[0], 6U);
	zassert_equal(read_block(4U, b), -EACCES, "a block of another sector needs its own key");
}

/* Fails if key B of a sector does not authenticate, or key A stands in for it. */
ZTEST(nfcs_classic_card, test_auth_b)
{
	uint8_t b[16];

	activate();
	zassert_equal(auth(4U, MF_CLASSIC_KEY_B, card_keys_a[0]), -EACCES, "key A as key B");
	activate();
	zassert_ok(auth(4U, MF_CLASSIC_KEY_B, card_keys_b[0]));
	zassert_equal(read_block(4U, b), 16);
	zassert_mem_equal(b, img.block[4], 16U);
}

/* Fails if a key the model does not know authenticates, even for a reader that uses the
 * all-zero key the unknown bytes hold. */
ZTEST(nfcs_classic_card, test_auth_unknown_key_never_succeeds)
{
	static const uint8_t zero[6] = {0};
	uint8_t b[16];

	img.key_b_found &= ~BIT64(2);
	(void)memset(&img.block[11][10], 0, 6U);
	activate();
	zassert_equal(auth(8U, MF_CLASSIC_KEY_B, zero), -EACCES, "an unknown key is not zeros");
	activate();
	zassert_ok(auth(8U, MF_CLASSIC_KEY_A, card_keys_a[0]), "its key A is known");
	zassert_equal(read_block(8U, b), 16);
}

/* Fails if a READ the access bits deny to this key is answered with data (sector 1: block 4
 * is readable with key A, block 5 only with key B). */
ZTEST(nfcs_classic_card, test_read_denied_by_access_nak)
{
	uint8_t trailer[16];
	uint8_t b[16];

	(void)memcpy(trailer, img.block[7], 16U);
	(void)memcpy(&trailer[6], (const uint8_t[]){0x1F, 0x01, 0xEE, 0x69}, 4U);
	mf_classic_block_set(&img, 7U, trailer);
	activate();
	zassert_ok(auth(4U, MF_CLASSIC_KEY_A, card_keys_a[0]));
	zassert_equal(read_block(4U, b), 16);
	zassert_equal(read_block(5U, b), -EACCES);
}

/* Fails if the two-part WRITE does not change the model and set the dirty flag. */
ZTEST(nfcs_classic_card, test_write_two_part_dirty)
{
	static const uint8_t w[2] = {MF_CLASSIC_CMD_WRITE, 1U};
	static const uint8_t data[16] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
	uint8_t b[16];
	size_t len = 0U;
	int nib = -1;

	zassert_false(card.dirty);
	activate();
	zassert_ok(auth(0U, MF_CLASSIC_KEY_A, card_keys_a[0]));
	zassert_ok(cmd(w, sizeof(w), b, &len, &nib));
	zassert_equal(nib, (int)MF_CLASSIC_ACK);
	zassert_ok(cmd(data, sizeof(data), b, &len, &nib));
	zassert_equal(nib, (int)MF_CLASSIC_ACK);
	zassert_true(card.dirty);
	zassert_mem_equal(img.block[1], data, 16U);
	zassert_equal(read_block(1U, b), 16);
	zassert_mem_equal(b, data, 16U);
}

/* Fails if block 0 can be written, or a denied WRITE changes the model or is answered with an
 * ACK. */
ZTEST(nfcs_classic_card, test_write_denied_nak)
{
	static const uint8_t w0[2] = {MF_CLASSIC_CMD_WRITE, 0U};
	uint8_t before_b0[16];
	uint8_t b[16];
	size_t len = 0U;
	int nib = -1;

	(void)memcpy(before_b0, img.block[0], 16U);
	activate();
	zassert_ok(auth(0U, MF_CLASSIC_KEY_A, card_keys_a[0]));
	zassert_ok(cmd(w0, sizeof(w0), b, &len, &nib));
	zassert_not_equal(nib, (int)MF_CLASSIC_ACK, "the manufacturer block");
	zassert_false(card.dirty);
	zassert_mem_equal(img.block[0], before_b0, 16U);
}

/* Fails if an encrypted HLTA does not halt the card: it ignores everything but a new
 * activation, which wakes it. */
ZTEST(nfcs_classic_card, test_halt_encrypted)
{
	static const uint8_t h[2] = {MF_CLASSIC_CMD_HALT, 0U};
	uint8_t b[16];
	size_t len = 0U;
	int nib = -1;

	activate();
	zassert_ok(auth(0U, MF_CLASSIC_KEY_A, card_keys_a[0]));
	zassert_equal(cmd(h, sizeof(h), b, &len, &nib), -ETIMEDOUT, "a halted card does not answer");
	zassert_equal(auth(0U, MF_CLASSIC_KEY_A, card_keys_a[0]), -EACCES, "and ignores all but WUPA");
	activate();
	zassert_ok(auth(0U, MF_CLASSIC_KEY_A, card_keys_a[0]));
	zassert_equal(read_block(0U, b), 16);
}

/* The nt of a plain AUTH: one standard frame, the answer's four bytes. */
static uint32_t plain_nt(void)
{
	const uint8_t c[2] = {MF_CLASSIC_CMD_AUTH_A, 0U};
	uint8_t rx[MFC_NFCS_FRAME_MAX];
	struct nfcs_rf_frame f = {
		.flags = NFCS_RF_TX_CRC,
		.tx = c,
		.tx_bits = 16U,
		.fwt_fc = rl.fwt_fc,
		.rx = rx,
		.rx_cap = sizeof(rx),
	};

	zassert_ok(air.io.xchg(air.io.ctx, &f));
	zassert_equal(f.rx_bits, 32U);
	return ((uint32_t)rx[0] << 24U) | ((uint32_t)rx[1] << 16U) | ((uint32_t)rx[2] << 8U) | rx[3];
}

/* Fails if an nt that was sent and abandoned (a new activation instead of {nr}{ar}) is sent
 * again. */
ZTEST(nfcs_classic_card, test_nt_refreshed_when_abandoned_by_activation)
{
	uint32_t nt1;
	uint32_t nt2;

	activate();
	nt1 = plain_nt(); /* sent, never answered */
	activate();
	nt2 = plain_nt();
	zassert_not_equal(nt1, nt2);
}

/* Fails if a card whose UID is neither 4 nor 7 bytes is begun, or a 7-byte one is given the
 * identity of its model. */
ZTEST(nfcs_classic_card, test_card_begin_refuses)
{
	struct mfc_card c2;
	struct nfcs_listen_a i2;

	img.iso14443_3a.uid_len = 10U;
	zassert_equal(mfc_card_begin(&c2, &img, &i2), -EINVAL);
	card_img_1k_7b(&img);
	zassert_ok(mfc_card_begin(&c2, &img, &i2));
	zassert_equal(i2.nfcid1_len, 7U);
	zassert_equal(i2.sel_res, 0x08U);
	zassert_equal(i2.sens_res[0], 0x44U);
}

/* Fails if mfc_card_begin() hands the stored UID-size bits over instead of the ones of the UID's
 * length, changes another bit of the ATQA, or writes the model's ATQA.
 */
ZTEST(nfcs_classic_card, test_card_begin_takes_the_uid_size_bits_from_the_uid)
{
	static const struct {
		bool uid7;
		uint8_t stored[2];
		uint8_t presented;
	} rows[] = {
		{true, {0x04U, 0x00U}, 0x44U},  /* the bits of a 4-byte card */
		{false, {0x44U, 0x03U}, 0x04U}, /* the bits of a 7-byte card, a platform value */
		{true, {0x44U, 0x00U}, 0x44U},  /* these two agree: as stored */
		{false, {0x02U, 0x00U}, 0x02U},
	};

	for (size_t i = 0U; i < ARRAY_SIZE(rows); i++) {
		struct mfc_card c2;
		struct nfcs_listen_a i2;

		if (rows[i].uid7) {
			card_img_1k_7b(&img);
		} else {
			card_img_1k(&img);
		}
		(void)memcpy(img.iso14443_3a.atqa, rows[i].stored, sizeof(rows[i].stored));
		zassert_ok(mfc_card_begin(&c2, &img, &i2), "row %zu", i);
		zassert_equal(i2.sens_res[0], rows[i].presented, "row %zu: %02x", i, i2.sens_res[0]);
		zassert_equal(i2.sens_res[1], rows[i].stored[1], "row %zu", i);
		zassert_mem_equal(img.iso14443_3a.atqa, rows[i].stored, sizeof(rows[i].stored),
				  "row %zu: the model", i);
	}
}

ZTEST_SUITE(nfcs_classic_card, NULL, setup, before, NULL, NULL);
