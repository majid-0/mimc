/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* A test air between the RF link and the card emulation, with no radio: an ISO/IEC
 * 14443-3 type A card front end (IDLE, READY, ACTIVE, HALT; WUPA, SENS_REQ, single size
 * collision resolution and selection, HLTA) that hands every frame after selection to
 * mfc_card_frame() bit for bit, as a raw NFC-A listener would. A frame without caller
 * parity gets its odd parity bits here (and its CRC_A with NFCS_RF_TX_CRC); an answer is
 * checked the way a radio would check it. */

#include <errno.h>
#include <string.h>

#include <zephyr/sys/util.h>

#include "air.h"
#include "util/mimc_crc.h"

enum { A_OFF, A_IDLE, A_READY, A_ACTIVE, A_HALT };

static uint8_t odd(uint8_t b)
{
	uint8_t p = 1U;

	for (uint8_t i = 0U; i < 8U; i++) {
		p ^= (uint8_t)((b >> i) & 1U);
	}
	return p;
}

static void par_set(uint8_t *par, size_t i, uint8_t v)
{
	if (v != 0U) {
		par[i / 8U] |= (uint8_t)BIT(i % 8U);
	} else {
		par[i / 8U] &= (uint8_t)~BIT(i % 8U);
	}
}

static uint8_t par_get(const uint8_t *par, size_t i)
{
	return (uint8_t)((par[i / 8U] >> (i % 8U)) & 1U);
}

static bool plain_ok(const uint8_t *d, const uint8_t *par, size_t n)
{
	bool ok = true;

	for (size_t i = 0U; i < n; i++) {
		ok = ok && (par_get(par, i) == odd(d[i]));
	}
	return ok;
}

static int answer(struct nfcs_rf_frame *f, const uint8_t *d, size_t bits, const uint8_t *par)
{
	const size_t n = DIV_ROUND_UP(bits, 8U);

	if (bits == 0U) {
		f->rx_bits = 0U;
		return -ETIMEDOUT;
	}
	if ((f->flags & NFCS_RF_CALLER_PARITY) != 0U) {
		if (n > f->rx_cap) {
			return -EMSGSIZE;
		}
		(void)memcpy(f->rx, d, n);
		(void)memset(f->rx_par, 0, DIV_ROUND_UP(f->rx_cap, 8U));
		for (size_t i = 0U; i < (bits / 8U); i++) {
			par_set(f->rx_par, i, par_get(par, i));
		}
		f->rx_bits = bits;
		return 0;
	}
	/* A radio checks the parity of whole bytes and, with RX_CRC, the CRC_A. */
	for (size_t i = 0U; i < (bits / 8U); i++) {
		if (par_get(par, i) != odd(d[i])) {
			f->rx_status = NFCS_RF_RX_PARITY_ERR;
			return -EBADMSG;
		}
	}
	if (((f->flags & NFCS_RF_RX_CRC) != 0U) && (bits >= 24U)) {
		const size_t m = bits / 8U;

		if (mimc_crc_a(d, m - 2U) != (uint16_t)(d[m - 2U] | ((uint16_t)d[m - 1U] << 8U))) {
			f->rx_status = NFCS_RF_RX_CRC_ERR;
			return -EBADMSG;
		}
		bits -= 16U;
	}
	if (DIV_ROUND_UP(bits, 8U) > f->rx_cap) {
		return -EMSGSIZE;
	}
	(void)memcpy(f->rx, d, DIV_ROUND_UP(bits, 8U));
	f->rx_bits = bits;
	return 0;
}

static int std_answer(struct nfcs_rf_frame *f, const uint8_t *d, size_t n, bool crc)
{
	uint8_t buf[8];
	uint8_t par[1] = {0U};

	(void)memcpy(buf, d, n);
	if (crc) {
		const uint16_t c = mimc_crc_a(buf, n);

		buf[n] = (uint8_t)c;
		buf[n + 1U] = (uint8_t)(c >> 8U);
		n += 2U;
	}
	for (size_t i = 0U; i < n; i++) {
		par_set(par, i, odd(buf[i]));
	}
	return answer(f, buf, n * 8U, par);
}

static int xchg(void *ctx, struct nfcs_rf_frame *f)
{
	struct test_air *a = ctx;
	uint8_t cmd[MFC_NFCS_FRAME_MAX + 2U];
	uint8_t cpar[3] = {0U};
	size_t bits = f->tx_bits;
	uint8_t rsp[CONFIG_NFC_STACK_CE_FRAME_MAX];
	uint8_t rpar[DIV_ROUND_UP(CONFIG_NFC_STACK_CE_FRAME_MAX, 8U)];
	size_t rbits = 0U;
	enum nfcs_ce_action act;
	const uint8_t sak = a->model->iso14443_3a.sak;
	const uint8_t *uid = a->model->iso14443_3a.uid;

	a->frames++;
	f->rx_bits = 0U;
	f->rx_status = 0U;
	if (a->state == A_OFF) {
		return -ETIMEDOUT;
	}
	if ((f->flags & NFCS_RF_SHORT_FRAME) != 0U) {
		const uint8_t v = f->tx[0] & 0x7FU;

		if ((v == 0x52U) || ((v == 0x26U) && (a->state == A_IDLE))) {
			if ((a->state == A_IDLE) || (a->state == A_HALT)) {
				a->state = A_READY;
				a->level = 0U;
				return std_answer(f, a->model->iso14443_3a.atqa, 2U, false);
			}
		}
		return -ETIMEDOUT;
	}
	if (DIV_ROUND_UP(bits, 8U) > (sizeof(cmd) - 2U)) {
		return -EMSGSIZE;
	}
	(void)memcpy(cmd, f->tx, DIV_ROUND_UP(bits, 8U));
	if ((f->flags & NFCS_RF_CALLER_PARITY) != 0U) {
		(void)memcpy(cpar, f->tx_par, DIV_ROUND_UP(bits / 8U, 8U));
	} else {
		if ((f->flags & NFCS_RF_TX_CRC) != 0U) {
			const uint16_t c = mimc_crc_a(cmd, bits / 8U);

			cmd[bits / 8U] = (uint8_t)c;
			cmd[(bits / 8U) + 1U] = (uint8_t)(c >> 8U);
			bits += 16U;
		}
		for (size_t i = 0U; i < (bits / 8U); i++) {
			par_set(cpar, i, odd(cmd[i]));
		}
	}
	if (a->state == A_READY) {
		/* Cascade level a->level: a 7-byte UID is 88 u0 u1 u2 then u3..u6, a 4-byte one
		 * u0..u3 (ISO/IEC 14443-3 6.5.3). */
		const uint8_t sel_cl = (uint8_t)(0x93U + (2U * a->level));
		const bool cascade = (a->model->iso14443_3a.uid_len == 7U) && (a->level == 0U);
		uint8_t cl[4];

		if (cascade) {
			cl[0] = 0x88U;
			(void)memcpy(&cl[1], uid, 3U);
		} else {
			(void)memcpy(cl, &uid[(a->model->iso14443_3a.uid_len == 7U) ? 3U : 0U], 4U);
		}
		if (((f->flags & NFCS_RF_SDD_FRAME) != 0U) && (bits == 16U) && (cmd[0] == sel_cl) &&
		    (cmd[1] == 0x20U)) {
			const uint8_t r[5] = {cl[0], cl[1], cl[2], cl[3],
					      (uint8_t)(cl[0] ^ cl[1] ^ cl[2] ^ cl[3])};

			return std_answer(f, r, 5U, false);
		}
		if ((bits == 72U) && (cmd[0] == sel_cl) && (cmd[1] == 0x70U) &&
		    (memcmp(&cmd[2], cl, 4U) == 0)) {
			if (cascade) {
				const uint8_t more = 0x04U;

				a->level++;
				return std_answer(f, &more, 1U, true);
			}
			a->state = A_ACTIVE;
			mfc_card_reset(a->card);
			return std_answer(f, &sak, 1U, true);
		}
		a->state = A_IDLE;
		return -ETIMEDOUT;
	}
	if (a->state != A_ACTIVE) {
		return -ETIMEDOUT;
	}
	/* A plain HLTA with good parity and CRC_A: the radio's own sleep (as NFCT does). */
	if ((bits == 32U) && (cmd[0] == 0x50U) && (cmd[1] == 0x00U) && plain_ok(cmd, cpar, 4U) &&
	    (mimc_crc_a(cmd, 2U) == (uint16_t)(cmd[2] | ((uint16_t)cmd[3] << 8U)))) {
		a->state = A_HALT;
		return -ETIMEDOUT;
	}
	if ((a->silent_after != 0U) && (a->answers >= a->silent_after)) {
		return -ETIMEDOUT; /* the card has left the field */
	}
	(void)memset(rpar, 0, sizeof(rpar));
	act = mfc_card_frame(a->card, cmd, cpar, bits, rsp, rpar, sizeof(rsp), &rbits);
	if (act == NFCS_CE_GO_IDLE) {
		a->state = A_IDLE;
		return -ETIMEDOUT;
	}
	if (act == NFCS_CE_GO_SLEEP) {
		a->state = A_HALT;
		return -ETIMEDOUT;
	}
	if (act != NFCS_CE_SEND) {
		return -ETIMEDOUT;
	}
	a->answers++;
	return answer(f, rsp, rbits, rpar);
}

static int field(void *ctx, bool on)
{
	struct test_air *a = ctx;

	a->fields++;
	a->state = on ? A_IDLE : A_OFF;
	mfc_card_reset(a->card);
	return 0;
}

void test_air_init(struct test_air *a, struct mfc_card *card, struct mf_classic_data *model)
{
	(void)memset(a, 0, sizeof(*a));
	a->card = card;
	a->model = model;
	a->state = A_OFF;
	a->io.xchg = xchg;
	a->io.field = field;
	a->io.ctx = a;
}
