/*
 * Derived from Flipper Zero firmware (GPL-3.0-only; its file has no copyright line):
 * lib/nfc/protocols/mf_plus/mf_plus_i.c
 * Modified by Majid Ahmed, 2026: rewritten for Zephyr and MIMC; the upstream table is kept.
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-only
 *
 * MIFARE Plus on a zephyr-nfc-stack target (mf_plus_nfcs.h): the reader and writer, their
 * commands, checks and card rules (mf_plus_rules.c), run straight through on one target
 * over mimc_nfcs_io. Behavioural references: AN12706 §2.4 (0x70/0x72, PCDCap length 0),
 * Proxmark3 client/src/mifare/mifare4.c (MFP KDF/MAC/IV, 16-bit read counter) and Flipper
 * lib/nfc/protocols/mf_plus (GET_VERSION detection, ATS historical bytes, type/size
 * rules). Differences from them: no field retry (a transport error ends the call; the
 * session takes the next target), and a key row the card refused is reported so the
 * session sends it once.
 */

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/random/random.h>
#include <zephyr/sys/util.h>

#include <nfc_stack/xfer.h>

#include <mimc/mimc_auth.h>
#include <mimc/mimc_device.h>
#include <mimc/mimc_protocol.h>
#include <mimc/mimc_write_types.h>
#include <mimc/protocols/mf_plus.h>

#include "util/mimc_aes.h"
#include "util/mimc_buf.h"
#include "protocols/mimc_nfcs_io.h"
#include "protocols/mimc_protocol_creds.h"
#include "protocols/mimc_protocol_nfcs.h"
#include "protocols/mf_plus/mf_plus_cmd.h"
#include "protocols/mf_plus/mf_plus_nfcs.h"
#include "protocols/mf_plus/mf_plus_rules.h"

#define STATUS_BYTE 1U
#define HDR_SIZE    3U /* block, header, count */
#define SL1_RX_MAX  (MF_PLUS_VERSION_FRAME + 1U)
/* One Type 2 frame: the 100 ms the stack's own Type 2 tag layer gives each exchange (rw.h). */
#define SL1_TIMEOUT_MS 100
#define WRITE_CMD_LEN  (1U + 2U + MF_PLUS_BLOCK_SIZE + MF_PLUS_MAC_SIZE)
#define READ_CMD_LEN   (1U + HDR_SIZE + MF_PLUS_MAC_SIZE)
#define READ_RSP_LEN   (MF_PLUS_BLOCK_SIZE + MF_PLUS_MAC_SIZE)

/* An error of the exchange (xfer.h): it ends the call, the target being out of step or gone.
 * Anything else a step meets is the card's answer.
 */
static bool fatal(int err)
{
	return (err != 0) && (err != -ENOMSG);
}

void mf_plus_nfcs_wipe(struct mf_plus_nfcs *n)
{
	mimc_wipe(&n->kx, sizeof(n->kx));
	mimc_wipe(&n->k_enc, sizeof(n->k_enc));
	mimc_wipe(&n->k_mac, sizeof(n->k_mac));
	mimc_wipe(n->rnd_a, sizeof(n->rnd_a));
	mimc_wipe(n->rnd_b, sizeof(n->rnd_b));
	mimc_wipe(n->ti, sizeof(n->ti));
	mimc_wipe(n->rx, sizeof(n->rx));
	n->r_ctr = 0U;
	n->w_ctr = 0U;
}

/* One Plus command as the whole ISO-DEP message: the answer's status byte into n->status,
 * its data into n->rx. @p want is the exact data byte count of a success or an
 * additional-frame answer when nonzero; an error status may come alone.
 * @return 0; -ENOMSG an answer of the wrong shape (the target stays usable); the
 *         exchange's errors (xfer.h) as they are
 */
static int mfp_xchg(const struct mimc_nfcs_io *io, struct mf_plus_nfcs *n, const uint8_t *cmd,
		    size_t len, size_t want)
{
	/* The runner thread's, one family call at a time; off its stack. */
	static uint8_t rx[STATUS_BYTE + MF_PLUS_NFCS_RX_MAX];
	struct nfcs_xfer x = {
		.tx = cmd,
		.tx_len = len,
		.rx = rx,
		.rx_cap = sizeof(rx),
		.timeout = K_MSEC(MIMC_NFCS_APDU_TIMEOUT_MS),
	};
	int ret = io->xchg(io->ctx, &x);
	size_t data;

	if (ret == -EMSGSIZE) {
		ret = -ENOMSG; /* an answer over the buffer: the target stays usable */
	}
	if (ret != 0) {
		return ret;
	}
	/* A Plus error answer is the status byte alone, with no data. */
	if ((x.rx_len < STATUS_BYTE) || (x.rx_last_bits != 0U)) {
		return -ENOMSG;
	}
	n->status = rx[0];
	data = x.rx_len - STATUS_BYTE;
	if ((want != 0U) && (data != want) &&
	    ((n->status == MF_PLUS_ST_OK) || (n->status == MF_PLUS_ST_ADDITIONAL))) {
		ret = -ENOMSG;
	} else if ((want != 0U) && (data > 0U)) {
		(void)memcpy(n->rx, &rx[STATUS_BYTE], MIN(data, want));
	} else {
		/* the status alone */
	}
	mimc_wipe(rx, sizeof(rx));
	return ret;
}

static int rnd_a_fill(struct mf_plus_nfcs *n)
{
	if (n->rnd_a_fill != NULL) {
		n->rnd_a_fill(n->rnd_a);
		return 0;
	}
	/* A failed CSPRNG is an authentication failure, never a retry. */
	return sys_csrand_get(n->rnd_a, sizeof(n->rnd_a));
}

/* GET_VERSION: 0x60 first, then 0xAF, 7 data bytes each, into d->version.
 * @return 0 (d->version as far as the card answered); the exchange's errors
 */
static int version_chain(const struct mimc_nfcs_io *io, struct mf_plus_nfcs *n,
			 struct mf_plus_data *d)
{
	uint8_t cmd = MF_PLUS_CMD_GET_VERSION;
	size_t off = 0U;

	for (uint8_t frame = 0U; frame < MF_PLUS_VERSION_FRAMES; frame++) {
		const int ret = mfp_xchg(io, n, &cmd, 1U, MF_PLUS_VERSION_FRAME);

		if (ret != 0) {
			return fatal(ret) ? ret : 0; /* no usable answer */
		}
		if ((n->status != MF_PLUS_ST_ADDITIONAL) && (n->status != MF_PLUS_ST_OK)) {
			return 0; /* refused: the ATS fallback */
		}
		if ((off + MF_PLUS_VERSION_FRAME) <= sizeof(d->version)) {
			(void)memcpy(&d->version[off], n->rx, MF_PLUS_VERSION_FRAME);
		}
		off += MF_PLUS_VERSION_FRAME;
		if (n->status != MF_PLUS_ST_ADDITIONAL) {
			break;
		}
		cmd = MF_PLUS_CMD_ADDITIONAL;
	}
	return 0;
}

/* The version, or the ATS, says Plus: type, size, SL3, blocks_total.
 * @return 0; -ENODEV not a Plus; the exchange's errors
 */
static int identify(const struct mimc_nfcs_io *io, struct mf_plus_nfcs *n,
		    struct mf_plus_data *d)
{
	const int ret = version_chain(io, n, d);

	if (ret != 0) {
		return ret;
	}
	if (mf_plus_version_is_plus(d->version)) {
		mf_plus_classify_version(d, MF_PLUS_SL3);
	} else if (!mf_plus_classify_ats(d, MF_PLUS_SL3)) {
		return -ENODEV;
	} else {
		/* ATS says Plus */
	}
	return 0;
}

int mf_plus_nfcs_detect(const struct mimc_nfcs_io *io)
{
	/* The runner thread's, one probe at a time. */
	static struct mf_plus_nfcs n;
	static struct mf_plus_data d;
	int ret;

	(void)memset(&n, 0, sizeof(n));
	(void)memset(d.version, 0, sizeof(d.version));
	ret = version_chain(io, &n, &d);
	if (ret == 0) {
		ret = mf_plus_version_is_plus(d.version) ? 1 : 0;
	} else if (mimc_nfcs_ends(ret)) {
		/* the session ends */
	} else {
		ret = 0; /* not a Plus (another answer, or the card fell silent) */
	}
	return ret;
}

/* Part 2 of the first authentication: 0x72 + E(Kx, RndA || RndB'), the card's proof back,
 * then Kenc/Kmac. @return 0 (session open or not: n->auth_err); the exchange's errors
 */
static int auth_part2(const struct mimc_nfcs_io *io, struct mf_plus_nfcs *n)
{
	uint8_t cmd[MF_PLUS_AUTH_MAX];
	int ret = mf_plus_cmd_auth_part2(&n->kx, n->rnd_a, n->rnd_b, cmd);

	if (ret != 0) {
		n->auth_err = ret;
		return 0;
	}
	ret = mfp_xchg(io, n, cmd, sizeof(cmd), 2U * MIMC_AES_BLOCK);
	mimc_wipe(cmd, sizeof(cmd));
	if (ret != 0) {
		n->auth_err = -EACCES;
		return fatal(ret) ? ret : 0;
	}
	if (n->status != MF_PLUS_ST_OK) {
		n->auth_err = (n->status == MF_PLUS_ST_AUTH) ? -EACCES : -EBADMSG;
		return 0;
	}
	ret = mf_plus_cmd_auth_check(&n->kx, n->rnd_a, n->status, n->rx, n->ti);
	if (ret != 0) {
		n->auth_err = ret;
		return 0;
	}
	mf_plus_session_keys(&n->kx, n->rnd_a, n->rnd_b, &n->k_enc, &n->k_mac);
	mimc_wipe(&n->kx, sizeof(n->kx));
	n->auth_err = 0;
	n->r_ctr = 0U;
	n->w_ctr = 0U;
	return 0;
}

/* First authentication (0x70/0x72) with row @p row on its sector. Following
 * authentication (0x76) is not used.
 * @return 1 a session is open; 0 none (n->auth_err; a refusal marks the row); the
 *         exchange's errors
 */
static int authenticate(const struct mimc_nfcs_io *io, struct mf_plus_nfcs *n, uint8_t row)
{
	const struct mimc_mfp_key *k = &n->keys[row];
	uint8_t cmd[4];
	int ret;

	mf_plus_nfcs_wipe(n);
	mimc_aes128_init(&n->kx, k->key);
	(void)mf_plus_cmd_auth_first(MF_PLUS_CMD_AUTH_FIRST, k->block, cmd);
	ret = mfp_xchg(io, n, cmd, sizeof(cmd), MF_PLUS_RND_SIZE);
	if (fatal(ret)) {
		mf_plus_nfcs_wipe(n);
		return ret;
	}
	if ((ret != 0) || (n->status != MF_PLUS_ST_OK)) {
		/* This card has no such key block (another card may): not a refusal. */
		n->auth_err = -EACCES;
		mf_plus_nfcs_wipe(n);
		return 0;
	} else {
		mimc_aes128_ecb_decrypt(&n->kx, n->rx, n->rnd_b);
		ret = rnd_a_fill(n);
		if (ret != 0) {
			n->auth_err = ret;
			mf_plus_nfcs_wipe(n);
			return 0; /* ours, not the card's refusal */
		}
		ret = auth_part2(io, n);
		if (ret != 0) {
			mf_plus_nfcs_wipe(n);
			return ret;
		}
	}
	if (n->auth_err != 0) {
		/* The card rejected the proof of this key: not sent again this session. */
		n->refused |= (uint64_t)1U << row;
		mf_plus_nfcs_wipe(n);
		return 0;
	}
	return 1;
}

/* Encrypted, MACed READ 0x31 of @p block into @p plain (16 B), its MAC checked.
 * @return 0 read; 1 the card refused the block (n->status); -EBADMSG a MAC that does
 *         not verify or a wrong-shaped answer; the exchange's errors
 */
static int read_block(const struct mimc_nfcs_io *io, struct mf_plus_nfcs *n, uint16_t block,
		      uint8_t plain[MF_PLUS_BLOCK_SIZE])
{
	uint8_t cmd[READ_CMD_LEN];
	uint8_t hdr[HDR_SIZE] = {(uint8_t)block, 0U, 1U};
	uint8_t mdata[HDR_SIZE + MF_PLUS_BLOCK_SIZE];
	uint8_t want[MF_PLUS_MAC_SIZE];
	uint8_t iv[MIMC_AES_BLOCK];
	const uint16_t ctr = (uint16_t)(n->r_ctr + 1U);
	int ret = mf_plus_mac(&n->k_mac, MF_PLUS_CMD_READ_ENC_MAC, n->r_ctr, n->ti, hdr,
			      sizeof(hdr), &cmd[1U + HDR_SIZE]);

	if (ret != 0) {
		return ret;
	}
	cmd[0] = MF_PLUS_CMD_READ_ENC_MAC;
	(void)memcpy(&cmd[1], hdr, sizeof(hdr));
	ret = mfp_xchg(io, n, cmd, sizeof(cmd), READ_RSP_LEN);
	if (ret == -ENOMSG) {
		return -EBADMSG;
	}
	if (ret != 0) {
		return ret;
	}
	if (n->status == MF_PLUS_ST_MAC) {
		return -EBADMSG;
	}
	if (n->status != MF_PLUS_ST_OK) {
		return 1; /* access denied / invalid block: this sector ends, not the card */
	}
	(void)memcpy(mdata, hdr, sizeof(hdr));
	(void)memcpy(&mdata[HDR_SIZE], n->rx, MF_PLUS_BLOCK_SIZE);
	ret = mf_plus_mac(&n->k_mac, MF_PLUS_ST_OK, ctr, n->ti, mdata, sizeof(mdata), want);
	if ((ret != 0) || !mf_plus_mac_equal(&n->rx[MF_PLUS_BLOCK_SIZE], want)) {
		return -EBADMSG;
	}
	mf_plus_read_iv(n->ti, ctr, n->w_ctr, iv);
	ret = mimc_aes128_cbc_decrypt(&n->k_enc, iv, n->rx, plain, MF_PLUS_BLOCK_SIZE);
	if (ret != 0) {
		return ret;
	}
	n->r_ctr = ctr;
	return 0;
}

/* The blocks of the sector row @p row opens, marked in the read bitmap; with the block store
 * (CONFIG_MIMC_MF_PLUS_EMULATION) each verified block's bytes are kept in it as well.
 * @return 0 (the sector read, or ended by the card); the read's errors
 */
static int read_sector(const struct mimc_nfcs_io *io, struct mf_plus_nfcs *n,
		       struct mf_plus_data *d, uint16_t first, uint16_t end)
{
	uint8_t plain[MF_PLUS_BLOCK_SIZE];
	int ret = 0;

	for (uint16_t b = first; (b < end) && (ret == 0); b++) {
		ret = read_block(io, n, b, plain);
		if (ret == 0) {
			mf_plus_mark_read(d, b);
#if defined(CONFIG_MIMC_MF_PLUS_EMULATION)
			(void)memcpy(d->blocks[b], plain, sizeof(plain));
#endif
		}
	}
	mimc_wipe(plain, sizeof(plain));
	return (ret == 1) ? 0 : ret;
}

int mf_plus_nfcs_read(const struct mimc_nfcs_io *io, struct mf_plus_nfcs *n,
		      struct mf_plus_data *d)
{
	int ret;

	n->refused = 0U;
	n->auth_err = 0;
	n->key_count = (n->keys != NULL) ? n->key_count : 0U;
	ret = identify(io, n, d);
	for (uint8_t row = 0U; (ret == 0) && (row < n->key_count); row++) {
		uint16_t first = 0U;
		uint16_t end = 0U;

		if (!mf_plus_key_range(n->keys[row].block, d->blocks_total, &first, &end)) {
			continue;
		}
		ret = authenticate(io, n, row);
		if (ret == 1) {
			ret = read_sector(io, n, d, first, end);
		}
		mf_plus_nfcs_wipe(n);
	}
	mf_plus_nfcs_wipe(n);
	return ret;
}

int mf_plus_nfcs_read_sl1(const struct mimc_nfcs_io *io, struct mf_plus_data *d)
{
	static const uint8_t cmd = MF_PLUS_CMD_GET_VERSION;
	uint8_t rx[SL1_RX_MAX];
	struct nfcs_xfer x = {
		.tx = &cmd,
		.tx_len = 1U,
		.rx = rx,
		.rx_cap = sizeof(rx),
		.timeout = K_MSEC(SL1_TIMEOUT_MS),
	};
	int ret = io->xchg(io->ctx, &x);

	if (mimc_nfcs_ends(ret)) {
		return ret;
	}
	/* No Plus GET_VERSION: not a label-able Plus. */
	if ((ret != 0) || (x.rx_last_bits != 0U)) {
		return -ENODEV;
	}
	return mf_plus_sl1_version(d, rx, x.rx_len) ? 0 : -ENODEV;
}

/* ---- write ---- */

/* A write error the card answered: its reason and errno. */
static int write_status_fail(struct mf_plus_nfcs *n)
{
	int err = -EIO;

	n->w.reason = mf_plus_write_status_reason(n->status, &err);
	return err;
}

/* An exchange of the write that failed: the card lost (a write is not resent), or a
 * wrong-shaped answer.
 */
static int write_xchg_fail(struct mf_plus_nfcs *n, int err)
{
	int ret = err;

	if ((err == -EIO) || (err == -ETIMEDOUT)) {
		n->w.reason = (uint8_t)MIMC_WRITE_R_CARD_LOST;
	} else if ((err == -ENOMSG) || (err == -EBADMSG)) {
		n->w.reason = (uint8_t)MIMC_WRITE_R_INTEGRITY;
		ret = -EBADMSG;
	} else {
		/* as it is */
	}
	return ret;
}

/* Encrypted WRITE 0xA1 of @p src at @p block and its response MAC.
 * @return 0; the write's error (n->w.reason set)
 */
static int write_block(const struct mimc_nfcs_io *io, struct mf_plus_nfcs *n, uint16_t block,
		       const uint8_t src[MF_PLUS_BLOCK_SIZE])
{
	uint8_t iv[MIMC_AES_BLOCK];
	uint8_t cmd[WRITE_CMD_LEN];
	uint8_t want[MF_PLUS_MAC_SIZE];
	const uint16_t ctr = (uint16_t)(n->w_ctr + 1U);
	int ret;

	cmd[0] = MF_PLUS_CMD_WRITE_ENC_MAC;
	cmd[1] = (uint8_t)block;
	cmd[2] = 0x00U;
	mf_plus_write_iv(n->ti, n->r_ctr, n->w_ctr, iv);
	ret = mimc_aes128_cbc_encrypt(&n->k_enc, iv, src, &cmd[3], MF_PLUS_BLOCK_SIZE);
	if (ret == 0) {
		/* MACed: block, header and the ciphertext (cmd[1..18]) */
		ret = mf_plus_mac(&n->k_mac, MF_PLUS_CMD_WRITE_ENC_MAC, n->w_ctr, n->ti, &cmd[1],
				  2U + MF_PLUS_BLOCK_SIZE, &cmd[3U + MF_PLUS_BLOCK_SIZE]);
	}
	if (ret != 0) {
		return ret;
	}
	ret = mfp_xchg(io, n, cmd, sizeof(cmd), MF_PLUS_MAC_SIZE);
	if (ret != 0) {
		return write_xchg_fail(n, ret);
	}
	if (n->status != MF_PLUS_ST_OK) {
		return write_status_fail(n);
	}
	ret = mf_plus_mac(&n->k_mac, MF_PLUS_ST_OK, ctr, n->ti, NULL, 0U, want);
	if ((ret != 0) || !mf_plus_mac_equal(n->rx, want)) {
		n->w.reason = (uint8_t)MIMC_WRITE_R_INTEGRITY;
		return -EBADMSG;
	}
	n->w_ctr = ctr;
	return 0;
}

/* The encrypted read-back of @p block, compared with @p src.
 * @return 0 equal; the read-back's error (n->w.reason set)
 */
static int read_back(const struct mimc_nfcs_io *io, struct mf_plus_nfcs *n, uint16_t block,
		     const uint8_t src[MF_PLUS_BLOCK_SIZE])
{
	uint8_t plain[MF_PLUS_BLOCK_SIZE];
	int ret = read_block(io, n, block, plain);

	if (ret == 1) {
		ret = write_status_fail(n);
	} else if (ret == -EBADMSG) {
		ret = (n->status == MF_PLUS_ST_OK) || (n->status == MF_PLUS_ST_MAC)
			      ? -EBADMSG
			      : write_status_fail(n);
		n->w.reason = (uint8_t)MIMC_WRITE_R_INTEGRITY;
	} else if (ret != 0) {
		ret = write_xchg_fail(n, ret);
	} else if (!mimc_mem_equal_ct(plain, src, sizeof(plain))) {
		n->w.reason = (uint8_t)MIMC_WRITE_R_VERIFY;
		ret = -EIO;
	} else {
		/* read back equal */
	}
	mimc_wipe(plain, sizeof(plain));
	return ret;
}

/* The next saved row whose sector overlaps [first, last) and was not written yet.
 * @return the row's sector, @p lo / @p hi its blocks in the range; MF_PLUS_NO_SECTOR none
 */
static uint32_t next_write_row(const struct mf_plus_nfcs *n, uint8_t *row, uint16_t first,
			       uint16_t last, uint16_t *lo, uint16_t *hi)
{
	for (uint8_t i = *row; i < n->key_count; i++) {
		const uint32_t sector = mf_plus_key_sector(n->keys[i].block);
		uint32_t f;
		uint32_t e;

		if (sector == MF_PLUS_NO_SECTOR) {
			continue;
		}
		f = MAX((uint32_t)mf_plus_sector_first_block(sector), (uint32_t)first);
		e = MIN((uint32_t)mf_plus_sector_first_block(sector) +
				mf_plus_sector_blocks(sector),
			(uint32_t)last);
		if (((n->wr_sector_done[sector / 8U] & (uint8_t)(1U << (sector % 8U))) == 0U) &&
		    (f < e)) {
			*row = i;
			*lo = (uint16_t)f;
			*hi = (uint16_t)e;
			return sector;
		}
	}
	*row = n->key_count;
	return MF_PLUS_NO_SECTOR;
}

/* The data blocks of [lo, hi), each written and read back. @return 0; the write's error */
static int write_sector(const struct mimc_nfcs_io *io, struct mf_plus_nfcs *n,
			const uint8_t *blocks, uint16_t first, uint16_t lo, uint16_t hi)
{
	int ret = 0;

	for (uint16_t b = lo; (b < hi) && (ret == 0); b++) {
		const uint8_t *src = &blocks[((size_t)b - first) * MF_PLUS_BLOCK_SIZE];

		if (mf_plus_block_is_trailer(b)) {
			continue;
		}
		n->w.at = (int32_t)b;
		ret = write_block(io, n, b, src);
		if (ret == 0) {
			ret = read_back(io, n, b, src);
		}
		if (ret == 0) {
			n->w.done++;
			n->w.at = -1;
		}
	}
	return ret;
}

static bool same_uid(const struct iso14443_3a_data *a, const struct iso14443_3a_data *b)
{
	return (a->uid_len == b->uid_len) && (a->uid_len <= ISO14443_3A_UID_MAX) &&
	       (memcmp(a->uid, b->uid, a->uid_len) == 0);
}

/* Before the first exchange: the range, the keys of its sectors, the target's UID. */
static int write_check(struct mf_plus_nfcs *n, const struct mf_plus_data *src,
		       const uint8_t *blocks, uint16_t first, uint16_t count,
		       const struct mf_plus_data *card)
{
	const int ret = ((blocks == NULL) && (count > 0U))
				? -EINVAL
				: mf_plus_write_keys_check(src, first, count, n->keys, n->key_count);

	if (ret == -EACCES) {
		n->w.reason = (uint8_t)MIMC_WRITE_R_NO_KEY;
	} else if (ret == -ENOTSUP) {
		n->w.reason = (uint8_t)MIMC_WRITE_R_UNSUPPORTED;
	} else if (ret != 0) {
		n->w.reason = (uint8_t)MIMC_WRITE_R_TOO_LARGE;
	} else if ((src->iso14443_4a.iso14443_3a.uid_len > 0U) &&
		   !same_uid(&src->iso14443_4a.iso14443_3a, &card->iso14443_4a.iso14443_3a)) {
		n->w.reason = (uint8_t)MIMC_WRITE_R_UID_MISMATCH;
		return -EPERM;
	} else {
		/* ready */
	}
	return ret;
}

static int write_run(const struct mimc_nfcs_io *io, struct mf_plus_nfcs *n,
		     const uint8_t *blocks, uint16_t first, uint16_t count,
		     struct mf_plus_data *card)
{
	const uint16_t last = (uint16_t)((uint32_t)first + count);
	uint8_t row = 0U;
	int ret = identify(io, n, card);

	if (ret != 0) {
		return ret;
	}
	/* The card must hold the whole requested range. */
	if ((card->blocks_total == 0U) || (last > card->blocks_total)) {
		n->w.reason = (uint8_t)MIMC_WRITE_R_TOO_LARGE;
		return -EFBIG;
	}
	while (ret == 0) {
		uint16_t lo = 0U;
		uint16_t hi = 0U;
		const uint32_t sector = next_write_row(n, &row, first, last, &lo, &hi);

		if (sector == MF_PLUS_NO_SECTOR) {
			break;
		}
		ret = authenticate(io, n, row);
		if (ret == 1) {
			ret = write_sector(io, n, blocks, first, lo, hi);
			if (ret == 0) {
				n->wr_sector_done[sector / 8U] |= (uint8_t)(1U << (sector % 8U));
			}
		}
		mf_plus_nfcs_wipe(n);
		row++;
	}
	if (ret != 0) {
		return ret;
	}
	if (n->w.done >= n->w.total) {
		n->w.verified = true;
		return 0;
	}
	n->w.reason = (n->auth_err != 0) ? (uint8_t)MIMC_WRITE_R_KEY_REJECTED
					 : (uint8_t)MIMC_WRITE_R_NO_KEY;
	return -EACCES;
}

int mf_plus_nfcs_write(const struct mimc_nfcs_io *io, struct mf_plus_nfcs *n,
		       const struct mf_plus_data *src, const uint8_t *blocks, uint16_t first,
		       uint16_t count, struct mf_plus_data *card)
{
	int ret;

	n->refused = 0U;
	n->auth_err = 0;
	n->key_count = (n->keys != NULL) ? n->key_count : 0U;
	(void)memset(&n->w, 0, sizeof(n->w));
	(void)memset(n->wr_sector_done, 0, sizeof(n->wr_sector_done));
	n->w.at = -1;
	ret = write_check(n, src, blocks, first, count, card);
	if (ret == 0) {
		n->w.total = mf_plus_writable_blocks(first, count);
		ret = write_run(io, n, blocks, first, count, card);
	}
	mf_plus_nfcs_wipe(n);
	return ret;
}

/* ---- the session's entry points (mimc_protocol_nfcs.h) ---- */

int mf_plus_nfcs_read_card(const struct mimc_nfcs_io *io, struct mimc_card *dev,
			   struct mimc_l3_poll_creds *c)
{
	/* The session runner's: one read at a time. */
	static struct mf_plus_nfcs n;
	int ret;

	(void)memset(&n, 0, sizeof(n));
	if (c != NULL) {
		n.keys = c->mfp;
		n.key_count = c->mfp_n;
	}
	ret = mf_plus_nfcs_read(io, &n, &dev->data.mf_plus);
	for (uint8_t i = 0U; i < n.key_count; i++) {
		if ((n.refused & ((uint64_t)1U << i)) != 0U) {
			/* no key block: never a sector key, so not sent again this session */
			mimc_wipe(&c->mfp[i], sizeof(c->mfp[i]));
		}
	}
	mimc_wipe(&n, sizeof(n));
	return ret;
}
