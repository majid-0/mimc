/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* Ultralight C and Ultralight AES authentication on a zephyr-nfc-stack Type 2 target, one
 * command at a time through mimc_nfcs_io (mf_ultralight_nfcs_auth.h). The frame formats and
 * the cryptography are those of the card (MF0ICU2 and MF0AES(H)20 data sheets); the I/O is
 * the stack's.
 */

#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/kernel.h>
#include <zephyr/random/random.h>

#include "protocols/mf_ultralight/mf_ultralight_aes.h"
#include "protocols/mf_ultralight/mf_ultralight_nfcs_auth.h"
#include "util/mimc_aes.h"
#include "util/mimc_buf.h"
#include "util/mimc_des.h"

#define RND     MF_UL_NFCS_ULC_BLOCK
#define AES_BLK MIMC_AES_BLOCK

/* The nfc-stack's own Type 2 layer waits 100 ms for each exchange (rw.h); the same here. */
#define UL_XCHG_TIMEOUT_MS 100
#define UL_ACK_BITS        4U /* an ACK is 4 bits (rw.h: one byte with four valid bits) */

static int xchg(const struct mimc_nfcs_io *io, const uint8_t *tx, size_t tx_len, uint8_t *rx,
		size_t want, bool data)
{
	uint8_t ack[1] = {0U};
	struct nfcs_xfer x = {
		.tx = tx,
		.tx_len = tx_len,
		.rx = (want == 0U) ? ack : rx,
		.rx_cap = (want == 0U) ? sizeof(ack) : want,
		.timeout = K_MSEC(UL_XCHG_TIMEOUT_MS),
	};
	int ret = io->xchg(io->ctx, &x);

	if (ret == 0) {
		if (want == 0U) {
			ret = ((x.rx_len == 1U) && (x.rx_last_bits == UL_ACK_BITS) &&
			       ((ack[0] & 0x0FU) == MF_UL_ACK))
				      ? 0
				      : -EPROTO;
		} else if (x.rx_last_bits != 0U) {
			ret = -EPROTO;
		} else if (x.rx_len != want) {
			ret = data ? -EBADMSG : -EPROTO;
		} else {
			/* the answer has the expected size */
		}
	}
	return ret;
}

int mf_ul_nfcs_xchg(const struct mimc_nfcs_io *io, const uint8_t *tx, size_t tx_len, uint8_t *rx,
		    size_t want)
{
	return xchg(io, tx, tx_len, rx, want, false);
}

int mf_ul_nfcs_xchg_data(const struct mimc_nfcs_io *io, const uint8_t *tx, size_t tx_len,
			 uint8_t *rx, size_t want)
{
	return xchg(io, tx, tx_len, rx, want, true);
}

/* A nonce. -ENODATA, not -EIO: a random source failure is not a chip fault and must not end
 * the session; the authentication just fails.
 */
static int nonce(uint8_t *dst, size_t len)
{
	return (sys_csrand_get(dst, len) == 0) ? 0 : -ENODATA;
}

/* A NAK or an answer of another shape is the card refusing the proof. */
static int refused(int ret)
{
	return (ret == -EPROTO) ? -EACCES : ret;
}

/* RndB -> RndB': one byte to the left. */
static void rotl8(uint8_t b[RND])
{
	const uint8_t first = b[0];

	(void)memmove(b, &b[1], RND - 1U);
	b[RND - 1U] = first;
}

int mf_ul_nfcs_ulc_probe(const struct mimc_nfcs_io *io, uint8_t ek_rndb[RND])
{
	static const uint8_t cmd[2] = {MF_UL_CMD_AUTH, 0x00U};
	uint8_t reply[1U + RND];
	int ret = mf_ul_nfcs_xchg(io, cmd, sizeof(cmd), reply, sizeof(reply));

	if ((ret == 0) && (reply[0] == MF_UL_CMD_AUTH_CONT)) {
		(void)memcpy(ek_rndb, &reply[1], RND);
		ret = 1;
	} else if ((ret == 0) || !mimc_nfcs_ends(ret)) {
		ret = 0;
	} else {
		/* the session ends */
	}
	return ret;
}

/* Part 2 of the Ultralight C handshake: AF + ek(RndA || RndB') with IV = ek(RndB), the answer
 * 00 + ek(RndA') with IV = the last block sent.
 */
int mf_ul_nfcs_ulc_auth(const struct mimc_nfcs_io *io, const uint8_t key[MF_UL_ULC_KEY_SIZE],
			const uint8_t ek_rndb[RND])
{
	static const uint8_t iv0[RND] = {0U};
	uint8_t rnda[RND];
	uint8_t ab[2U * RND];
	uint8_t cmd[1U + (2U * RND)];
	uint8_t reply[1U + RND];
	int ret = nonce(rnda, sizeof(rnda));

	if (ret == 0) {
		(void)memcpy(ab, rnda, RND);
		ret = mimc_3des_cbc_decrypt(key, iv0, ek_rndb, &ab[RND], RND); /* RndB */
	}
	if (ret == 0) {
		rotl8(&ab[RND]); /* RndB' */
		cmd[0] = MF_UL_CMD_AUTH_CONT;
		ret = mimc_3des_cbc_encrypt(key, ek_rndb, ab, &cmd[1], sizeof(ab));
	}
	if (ret == 0) {
		ret = refused(mf_ul_nfcs_xchg(io, cmd, sizeof(cmd), reply, sizeof(reply)));
	}
	if ((ret == 0) && (reply[0] != 0x00U)) {
		ret = -EACCES;
	}
	if (ret == 0) {
		/* ab is free again: ek(RndA') is decrypted into its first block */
		ret = mimc_3des_cbc_decrypt(key, &cmd[1U + RND], &reply[1], ab, RND);
	}
	if (ret == 0) {
		rotl8(rnda);
		ret = (memcmp(ab, rnda, RND) == 0) ? 0 : -EACCES;
	}
	mimc_wipe(rnda, sizeof(rnda));
	mimc_wipe(ab, sizeof(ab));
	mimc_wipe(cmd, sizeof(cmd));
	return ret;
}

/* The key schedule is 176 bytes: more than a frame of this module may hold (-Wframe-larger-than),
 * so it is the runner thread's, one authentication at a time, wiped at the end.
 */
static struct mimc_aes_ctx aes_kx;

/* Part 2: AF + E(Kx, RndA || RndB'), the card's proof 00 + E(Kx, RndA'). */
static int aes_part2(const struct mimc_nfcs_io *io, const uint8_t rnda[AES_BLK],
		     const uint8_t ek_rndb[AES_BLK])
{
	uint8_t iv[AES_BLK] = {0U};
	uint8_t rndb[AES_BLK];
	uint8_t cmd[1U + (2U * AES_BLK)];
	uint8_t reply[1U + AES_BLK];
	int ret = mimc_aes128_cbc_decrypt(&aes_kx, iv, ek_rndb, rndb, sizeof(rndb));

	if (ret == 0) {
		ret = mf_ul_aes_token(&aes_kx, rnda, rndb, &cmd[1]);
	}
	if (ret == 0) {
		cmd[0] = MF_UL_CMD_AUTH_CONT;
		ret = refused(mf_ul_nfcs_xchg(io, cmd, sizeof(cmd), reply, sizeof(reply)));
	}
	if ((ret == 0) && (reply[0] != 0x00U)) {
		ret = -EACCES;
	}
	if (ret == 0) {
		ret = mf_ul_aes_check_rnda(&aes_kx, rnda, &reply[1]);
	}
	mimc_wipe(rndb, sizeof(rndb));
	mimc_wipe(cmd, sizeof(cmd));
	return ret;
}

int mf_ul_nfcs_aes_auth(const struct mimc_nfcs_io *io, const uint8_t key[MF_UL_AES_KEY_SIZE])
{
	const uint8_t part1[2] = {MF_UL_CMD_AUTH, (uint8_t)MF_UL_AES_KEY_NO};
	uint8_t reply[1U + AES_BLK];
	uint8_t rnda[AES_BLK];
	int ret = refused(mf_ul_nfcs_xchg(io, part1, sizeof(part1), reply, sizeof(reply)));

	if ((ret == 0) && (reply[0] != MF_UL_CMD_AUTH_CONT)) {
		ret = -EACCES;
	}
	if (ret == 0) {
		ret = nonce(rnda, sizeof(rnda));
	}
	if (ret == 0) {
		mimc_aes128_init(&aes_kx, key);
		ret = aes_part2(io, rnda, &reply[1]);
		mimc_wipe(&aes_kx, sizeof(aes_kx));
	}
	mimc_wipe(rnda, sizeof(rnda));
	return ret;
}
