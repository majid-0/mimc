/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* The RF link (mf_classic_nfcs.h): a radio claimed whole through <nfc_stack/rf.h>, NFC-A
 * at 106 kbit/s. The activation is ISO/IEC 14443-3 / Digital 2.3 sections 6.6 to 6.8
 * (ALL_REQ, SDD and SEL per cascade level). Before the authentication every frame is a
 * standard one; from {nr}{ar} on every frame carries the parity bits Crypto1 gives it
 * (NFCS_RF_CALLER_PARITY), CRC_A computed and checked here, inside the cipher (MF1S50
 * section 10). No nonce is kept beyond its authentication; the keyed frames are wiped. */

#include <errno.h>
#include <string.h>

#include <zephyr/kernel.h>
#include <zephyr/random/random.h>
#include <zephyr/sys/util.h>

#include "protocols/mf_classic/mf_classic_nfcs.h"
#include "util/mimc_buf.h"
#include "util/mimc_crc.h"
#include "util/mimc_crypto1.h"

#define ALL_REQ       0x52U
#define SHORT_BITS    7U
#define SEL_CL1       0x93U
#define NVB_SDD       0x20U
#define NVB_SEL       0x70U
#define CASCADE_TAG   0x88U
#define SAK_MORE      0x04U
#define LEVELS        3U
#define NT_LEN        4U
#define NIBBLE_BITS   4U
/* Field off for a fresh start of the card (Activity 2.3 t_RESET, at least 5.1 ms), then
 * the guard time before the first command (Digital 2.3 Table 30 GT_A, at least 5 ms). */
#define FIELD_OFF_MS  6
#define GUARD_MS      6
/* Frame waiting time: activation answers come within FDT_A of about 91 us; Classic
 * commands within MF_CLASSIC_FWT_MS. In carrier periods
 * (13.56 MHz). */
#define FC_PER_MS     13560U
#define FWT_ACT_FC    (FC_PER_MS * 2U)

/* The air of a claimed radio: the context is the link, which holds the radio's handle. */
static int rf_xchg(void *ctx, struct nfcs_rf_frame *f)
{
	const struct mfc_rf_link *l = ctx;

	return nfcs_rf_transceive(l->rf, f);
}

static int rf_field(void *ctx, bool on)
{
	const struct mfc_rf_link *l = ctx;

	return nfcs_rf_field(l->rf, on);
}

bool mfc_rf_usable(const struct nfcs_rf *rf)
{
	bool ok = false;

	if (rf != NULL) {
		ok = ((nfcs_rf_tiers(rf, NFCS_RF_ROLE_POLL, NFCS_TECH_A) & NFCS_TIER_RF) != 0U);
	}
	if (ok) {
		ok = nfcs_rf_has(rf, NFCS_RF_FEAT_POLL_CALLER_PARITY);
	}
	if (ok) {
		ok = nfcs_rf_has(rf, NFCS_RF_FEAT_DIRECT_CLAIM);
	}
	if (ok) {
		ok = (nfcs_rf_limit(rf, NFCS_RF_LIMIT_MAX_FRAME_CALLER_PARITY, NFCS_TECH_A) >=
		      MFC_NFCS_FRAME_MAX);
	}
	return ok;
}

/* ---- frames ---- */

static void bind(struct mfc_rf_link *l)
{
	l->tx.data = l->tx_data;
	l->tx.parity = l->tx_par;
	l->tx.capacity = (uint16_t)sizeof(l->tx_data);
	l->rx.data = l->rx_data;
	l->rx.parity = l->rx_par;
	l->rx.capacity = (uint16_t)sizeof(l->rx_data);
	mimc_buf_reset(&l->tx);
	mimc_buf_reset(&l->rx);
}

/* A standard frame: @p n bytes (or a short frame of @p bits < 8), the radio's parity. */
static int std_frame(struct mfc_rf_link *l, uint32_t flags, const uint8_t *tx, size_t bits,
		     uint8_t *rx, size_t cap, size_t *rx_bits, uint32_t fwt)
{
	struct nfcs_rf_frame f = {
		.flags = flags,
		.tx = tx,
		.tx_bits = bits,
		.fwt_fc = fwt,
		.rx = rx,
		.rx_cap = cap,
	};
	const int ret = l->io.xchg(l->io.ctx, &f);

	*rx_bits = f.rx_bits;
	return ret;
}

/* A caller-parity frame from l->tx; the answer into l->rx. */
static int par_frame(struct mfc_rf_link *l)
{
	struct nfcs_rf_frame f = {
		.flags = NFCS_RF_CALLER_PARITY,
		.tx = l->tx_data,
		.tx_bits = mimc_buf_size_bits(&l->tx),
		.tx_par = l->tx_par,
		.fwt_fc = l->fwt_fc,
		.rx = l->rx_data,
		.rx_cap = sizeof(l->rx_data),
		.rx_par = l->rx_par,
	};
	int ret;

	mimc_buf_reset(&l->rx);
	ret = l->io.xchg(l->io.ctx, &f);
	if (ret == 0) {
		ret = mimc_buf_set_size_bits(&l->rx, (uint16_t)f.rx_bits);
	}
	return ret;
}

/* ---- activation ---- */

int mfc_rf_activate(struct mfc_rf_link *l, struct iso14443_3a_data *id)
{
	const uint8_t req = ALL_REQ;
	uint8_t rx[5];
	size_t bits = 0U;
	int ret;

	(void)memset(id, 0, sizeof(*id));
	l->authed = false;
	ret = l->io.field(l->io.ctx, false);
	if (ret == 0) {
		(void)k_msleep(FIELD_OFF_MS);
		ret = l->io.field(l->io.ctx, true);
	}
	if (ret != 0) {
		return ret;
	}
	(void)k_msleep(GUARD_MS);
	ret = std_frame(l, NFCS_RF_SHORT_FRAME, &req, SHORT_BITS, rx, sizeof(rx), &bits,
			FWT_ACT_FC);
	if (ret == -ETIMEDOUT) {
		return -ENODEV;
	}
	if ((ret != 0) || (bits != 16U)) {
		return (ret == 0) ? -EBADMSG : ret;
	}
	id->atqa[0] = rx[0];
	id->atqa[1] = rx[1];
	for (uint8_t lvl = 0U; lvl < LEVELS; lvl++) {
		const uint8_t sel = (uint8_t)(SEL_CL1 + (2U * lvl));
		const uint8_t sdd[2] = {sel, NVB_SDD};
		uint8_t sel_cmd[7];
		uint8_t sak = 0U;

		ret = std_frame(l, NFCS_RF_SDD_FRAME, sdd, 16U, rx, sizeof(rx), &bits, FWT_ACT_FC);
		if ((ret == 0) && ((bits != 40U) || ((rx[0] ^ rx[1] ^ rx[2] ^ rx[3]) != rx[4]))) {
			ret = -EBADMSG;
		}
		if (ret != 0) {
			return (ret == -ETIMEDOUT) ? -ENODEV : ret;
		}
		sel_cmd[0] = sel;
		sel_cmd[1] = NVB_SEL;
		(void)memcpy(&sel_cmd[2], rx, 5U);
		ret = std_frame(l, NFCS_RF_TX_CRC | NFCS_RF_RX_CRC, sel_cmd, 56U, &sak, 1U, &bits,
				FWT_ACT_FC);
		if ((ret == 0) && (bits != 8U)) {
			ret = -EBADMSG;
		}
		if (ret != 0) {
			return (ret == -ETIMEDOUT) ? -ENODEV : ret;
		}
		if ((sak & SAK_MORE) != 0U) {
			if ((rx[0] != CASCADE_TAG) || (lvl == (LEVELS - 1U))) {
				return -EBADMSG;
			}
			(void)memcpy(&id->uid[id->uid_len], &rx[1], 3U);
			id->uid_len += 3U;
		} else {
			(void)memcpy(&id->uid[id->uid_len], rx, 4U);
			id->uid_len += 4U;
			id->sak = sak;
			/* Crypto1 keys on these 4 bytes; a 10-byte UID has none (no auth). */
			if (mimc_crypto1_cuid(id->uid, id->uid_len, &l->cuid) != 0) {
				l->cuid = 0U;
			}
			return 0;
		}
	}
	return -EBADMSG;
}

/* ---- the link ---- */

static int link_auth(void *ctx, uint16_t block, uint8_t key_type, const uint8_t key[6])
{
	struct mfc_rf_link *l = ctx;
	uint8_t cmd[2] = {(key_type == MF_CLASSIC_KEY_B) ? MF_CLASSIC_CMD_AUTH_B
							 : MF_CLASSIC_CMD_AUTH_A,
			  (uint8_t)block};
	uint8_t nt_b[MFC_NFCS_FRAME_MAX];
	size_t bits = 0U;
	uint32_t nt = 0U;
	uint32_t nr;
	int ret;

	l->authed = false;
	bind(l);
	ret = std_frame(l, NFCS_RF_TX_CRC, cmd, 16U, nt_b, sizeof(nt_b), &bits, l->fwt_fc);
	if (mimc_nfcs_ends(ret)) {
		return ret;
	}
	if ((ret != 0) || (bits != (NT_LEN * 8U))) {
		return -EACCES;
	}
	nt = ((uint32_t)nt_b[0] << 24U) | ((uint32_t)nt_b[1] << 16U) | ((uint32_t)nt_b[2] << 8U) |
	     (uint32_t)nt_b[3];
	nr = (l->fixed_nr != 0U) ? l->fixed_nr : sys_rand32_get();
	ret = mimc_crypto1_reader_auth(&l->c, key, l->cuid, nt, nr, &l->tx);
	if (ret == 0) {
		ret = par_frame(l);
		/* an error that ends the session passes through */
		if (!mimc_nfcs_ends(ret)) {
			if (ret == 0) {
				l->authed = mimc_crypto1_reader_check_at(&l->c, nt, &l->rx);
			}
			if (!l->authed) {
				ret = -EACCES;
			}
		}
	} else {
		ret = -EACCES;
	}
	mimc_wipe(&nt, sizeof(nt));
	mimc_wipe(&nr, sizeof(nr));
	mimc_wipe(nt_b, sizeof(nt_b));
	mimc_wipe(l->tx_data, sizeof(l->tx_data));
	mimc_wipe(l->rx_data, sizeof(l->rx_data));
	if (!l->authed) {
		mimc_wipe(&l->c, sizeof(l->c));
	}
	return ret;
}

static int link_cmd(void *ctx, const uint8_t *cmd, size_t n, uint8_t *rsp, size_t cap,
		    size_t *len, int *nibble)
{
	struct mfc_rf_link *l = ctx;
	uint8_t plain[MFC_NFCS_FRAME_MAX];
	uint16_t bits;
	int ret;

	*len = 0U;
	*nibble = -1;
	if (!l->authed || (n == 0U) || (n > (MFC_NFCS_FRAME_MAX - 2U))) {
		return -EINVAL;
	}
	bind(l);
	(void)memcpy(plain, cmd, n);
	{
		const uint16_t crc = mimc_crc_a(plain, n);

		plain[n] = (uint8_t)(crc & 0xFFU);
		plain[n + 1U] = (uint8_t)(crc >> 8U);
	}
	ret = mimc_crypto1_encrypt(&l->c, plain, n + 2U, &l->tx);
	mimc_wipe(plain, sizeof(plain));
	if (ret == 0) {
		ret = par_frame(l);
	}
	if (ret != 0) {
		return (ret == -EBADMSG) ? -EIO : ret;
	}
	bits = mimc_buf_size_bits(&l->rx);
	if (bits == NIBBLE_BITS) {
		*nibble = (int)mimc_crypto1_nibble(&l->c, l->rx_data[0] & 0x0FU);
		return 0;
	}
	if (((bits % 8U) != 0U) || (bits < 24U)) {
		return -EIO;
	}
	{
		const size_t m = (size_t)bits / 8U;
		uint8_t d[MFC_NFCS_FRAME_MAX];

		mimc_crypto1_decrypt(&l->c, &l->rx, d, m);
		if (mimc_crc_a(d, m - 2U) != (uint16_t)(d[m - 2U] | ((uint16_t)d[m - 1U] << 8U))) {
			ret = -EIO;
		} else if ((m - 2U) > cap) {
			ret = -EMSGSIZE;
		} else {
			(void)memcpy(rsp, d, m - 2U);
			*len = m - 2U;
		}
		mimc_wipe(d, sizeof(d));
	}
	return ret;
}

static void link_end(void *ctx)
{
	struct mfc_rf_link *l = ctx;

	l->authed = false;
	mimc_wipe(&l->c, sizeof(l->c));
	mimc_wipe(l->tx_data, sizeof(l->tx_data));
	mimc_wipe(l->rx_data, sizeof(l->rx_data));
	mimc_wipe(l->tx_par, sizeof(l->tx_par));
	mimc_wipe(l->rx_par, sizeof(l->rx_par));
}

static const struct mfc_link_ops rf_ops = {
	.auth = link_auth,
	.cmd = link_cmd,
	.end = link_end,
};

void mfc_rf_open_io(struct mfc_rf_link *l, const struct mfc_rf_io *io, struct mfc_link *out)
{
	(void)memset(l, 0, sizeof(*l));
	l->io = *io;
	l->fwt_fc = FC_PER_MS * MF_CLASSIC_FWT_MS;
	bind(l);
	out->ops = &rf_ops;
	out->ctx = l;
}

int mfc_rf_open(struct mfc_rf_link *l, const struct nfcs_rf *rf, struct mfc_link *out)
{
	const struct mfc_rf_io io = {.xchg = rf_xchg, .field = rf_field, .ctx = l};
	const uint32_t fwt_max = nfcs_rf_limit(rf, NFCS_RF_LIMIT_FWT_FC_MAX, NFCS_TECH_A);
	int ret = nfcs_rf_set_mode(rf, NFCS_RF_ROLE_POLL, NFCS_TECH_A, NFCS_BITRATE_106,
				   NFCS_BITRATE_106);

	mfc_rf_open_io(l, &io, out);
	l->rf = rf; /* after the binding, which clears the link */
	if ((fwt_max != 0U) && (l->fwt_fc > fwt_max)) {
		l->fwt_fc = fwt_max;
	}
	return ret;
}

void mfc_rf_close(struct mfc_rf_link *l)
{
	link_end(l);
	(void)l->io.field(l->io.ctx, false);
}
