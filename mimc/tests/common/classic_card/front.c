/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#include <string.h>

#include <zephyr/sys/util.h>

#include "front.h"
#include "util/mimc_crc.h"

enum { F_OFF, F_IDLE, F_READY, F_ACTIVE, F_HALT };

static uint8_t odd(uint8_t b)
{
	uint8_t p = 1U;

	for (uint8_t i = 0U; i < 8U; i++) {
		p ^= (uint8_t)((b >> i) & 1U);
	}
	return p;
}

static uint8_t pget(const uint8_t *par, size_t i)
{
	return (uint8_t)((par[i / 8U] >> (i % 8U)) & 1U);
}

static bool plain(const uint8_t *d, const uint8_t *par, size_t n)
{
	for (size_t i = 0U; i < n; i++) {
		if (pget(par, i) != odd(d[i])) {
			return false;
		}
	}
	return true;
}

/* A standard answer of @p n bytes (+ CRC_A), odd parity. */
static bool std_rsp(const uint8_t *d, size_t n, bool crc, uint8_t *rsp, uint8_t *rpar,
		    size_t *rbits)
{
	(void)memcpy(rsp, d, n);
	if (crc) {
		const uint16_t c = mimc_crc_a(rsp, n);

		rsp[n] = (uint8_t)c;
		rsp[n + 1U] = (uint8_t)(c >> 8U);
		n += 2U;
	}
	(void)memset(rpar, 0, DIV_ROUND_UP(n, 8U));
	for (size_t i = 0U; i < n; i++) {
		rpar[i / 8U] |= (uint8_t)(odd(rsp[i]) << (i % 8U));
	}
	*rbits = n * 8U;
	return true;
}

void front_init(struct front *f, struct mfc_card *card, const struct mf_classic_data *model)
{
	(void)memset(f, 0, sizeof(*f));
	f->card = card;
	f->model = model;
	f->state = F_OFF;
}

void front_field(struct front *f, bool on)
{
	f->state = on ? F_IDLE : F_OFF;
	mfc_card_reset(f->card);
}

bool front_frame(struct front *f, const uint8_t *cmd, const uint8_t *par, size_t bits,
		 uint8_t *rsp, uint8_t *rpar, size_t cap, size_t *rbits)
{
	const uint8_t *uid = f->model->iso14443_3a.uid;
	const size_t n = bits / 8U;
	enum nfcs_ce_action act;

	f->frames++;
	*rbits = 0U;
	if ((f->state == F_OFF) || (f->gone_stage == 2)) {
		return false;
	}
	if (bits < 8U) {
		const uint8_t v = cmd[0] & 0x7FU;

		if (f->gap_left > 0U) {
			f->gap_left--;
			return false; /* away: the request is not answered */
		}
		if ((bits == 7U) && ((v == 0x52U) || ((v == 0x26U) && (f->state == F_IDLE))) &&
		    ((f->state == F_IDLE) || (f->state == F_HALT))) {
			f->state = F_READY;
			return std_rsp(f->model->iso14443_3a.atqa, 2U, false, rsp, rpar, rbits);
		}
		return false;
	}
	if ((bits % 8U) != 0U) {
		return false;
	}
	if (f->state == F_READY) {
		if ((n == 2U) && (cmd[0] == 0x93U) && (cmd[1] == 0x20U)) {
			const uint8_t r[5] = {uid[0], uid[1], uid[2], uid[3],
					      (uint8_t)(uid[0] ^ uid[1] ^ uid[2] ^ uid[3])};

			return std_rsp(r, 5U, false, rsp, rpar, rbits);
		}
		if ((n == 9U) && (cmd[0] == 0x93U) && (cmd[1] == 0x70U) &&
		    (memcmp(&cmd[2], uid, 4U) == 0) && plain(cmd, par, n) &&
		    (mimc_crc_a(cmd, 7U) == (uint16_t)(cmd[7] | ((uint16_t)cmd[8] << 8U)))) {
			const uint8_t sak = f->model->iso14443_3a.sak;

			f->state = F_ACTIVE;
			mfc_card_reset(f->card);
			f->selects++;
			if ((f->gap_every != 0U) && (f->gaps != 0U) &&
			    ((f->selects % f->gap_every) == 0U)) {
				f->gap_left = f->gap_len; /* away from the next request on */
				f->gaps--;
			}
			return std_rsp(&sak, 1U, true, rsp, rpar, rbits);
		}
		f->state = F_IDLE;
		return false;
	}
	if (f->state != F_ACTIVE) {
		return false;
	}
	if ((n == 4U) && (cmd[0] == 0x50U) && (cmd[1] == 0x00U) && plain(cmd, par, 4U) &&
	    (mimc_crc_a(cmd, 2U) == (uint16_t)(cmd[2] | ((uint16_t)cmd[3] << 8U)))) {
		f->state = F_HALT;
		return false;
	}
	(void)memset(rpar, 0, DIV_ROUND_UP(cap, 8U));
	act = mfc_card_frame(f->card, cmd, par, bits, rsp, rpar, cap, rbits);
	if (act == NFCS_CE_GO_IDLE) {
		f->state = F_IDLE;
	} else if (act == NFCS_CE_GO_SLEEP) {
		f->state = F_HALT;
	} else {
		/* SEND or SILENT */
	}
	if (f->gone_after_first_block) {
		if ((f->gone_stage == 1) && (act == NFCS_CE_SEND)) {
			f->gone_stage = 2; /* this answer is the read-back: the card is gone after it */
		} else if ((f->gone_stage == 0) && f->card->dirty) {
			f->gone_stage = 1; /* the data part was taken */
		} else {
			/* before the first write */
		}
	}
	return act == NFCS_CE_SEND;
}
