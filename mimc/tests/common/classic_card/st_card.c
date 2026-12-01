/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* A card front end (front.c) in the field of zephyr-nfc-stack's emulated ST25R3916B, as a
 * listener of the emulator's test interface (st25r3916_emul.h): each frame on air into
 * bytes and parity bits, the answer back as bit periods. Test equipment only. */

#include <string.h>

#include <zephyr/sys/util.h>

#include "st_card.h"

static uint8_t odd(uint8_t b)
{
	uint8_t p = 1U;

	for (uint8_t i = 0U; i < 8U; i++) {
		p ^= (uint8_t)((b >> i) & 1U);
	}
	return p;
}

static uint8_t bit_at(const uint8_t *d, size_t i)
{
	return (uint8_t)((d[i / 8U] >> (i % 8U)) & 1U);
}

static void bit_put(uint8_t *d, size_t i, uint8_t v)
{
	if (v != 0U) {
		d[i / 8U] |= (uint8_t)BIT(i % 8U);
	}
}

static void on_field(void *ctx, bool on)
{
	front_field(ctx, on);
}

/* A frame on air into bytes and parity bits; then the card's answer as bit periods. */
static bool on_frame(void *ctx, const struct st25r3916_emul_poll_frame *pf,
		     struct st25r3916_emul_listen_frame *ans)
{
	uint8_t cmd[24] = {0U};
	uint8_t par[3] = {0U};
	uint8_t rsp[24];
	uint8_t rpar[3];
	size_t bits = 0U;
	size_t rbits = 0U;
	uint8_t last;

	struct front *fe = ctx;

	if (pf->parity || (pf->bits < 9U)) {
		bits = pf->bits;
		if (DIV_ROUND_UP(bits, 8U) > sizeof(cmd)) {
			return false;
		}
		(void)memcpy(cmd, pf->data, DIV_ROUND_UP(bits, 8U));
		for (size_t i = 0U; i < (bits / 8U); i++) {
			bit_put(par, i, odd(cmd[i]));
		}
		last = (bits >= 8U) ? odd(cmd[(bits / 8U) - 1U]) : bit_at(cmd, bits - 1U);
	} else {
		/* The stream as sent without parity generation: 8 data bits, then the
		 * caller's parity bit, per byte. */
		const size_t groups = pf->bits / 9U;

		if ((groups > sizeof(cmd)) || ((pf->bits % 9U) != 0U)) {
			return false;
		}
		for (size_t g = 0U; g < groups; g++) {
			for (size_t k = 0U; k < 8U; k++) {
				bit_put(cmd, (g * 8U) + k, bit_at(pf->data, (g * 9U) + k));
			}
			bit_put(par, g, bit_at(pf->data, (g * 9U) + 8U));
		}
		bits = groups * 8U;
		last = bit_at(pf->data, pf->bits - 1U);
	}
	if (!front_frame(fe, cmd, par, bits, rsp, rpar, sizeof(rsp), &rbits)) {
		return false;
	}
	/* FDT_A,LISTEN for n = 9: 1236/fc after a last bit 1, 1172/fc after 0 (Digital 2.3
	 * Table 22). */
	ans->delay_fc = (last != 0U) ? 1236U : 1172U;
	ans->slots = 0U;
	for (size_t i = 0U; i < (rbits / 8U); i++) {
		for (size_t k = 0U; k < 8U; k++) {
			bit_put(ans->sym, ans->slots++, bit_at(rsp, (i * 8U) + k));
		}
		bit_put(ans->sym, ans->slots++, bit_at(rpar, i));
	}
	for (size_t k = 0U; k < (rbits % 8U); k++) {
		bit_put(ans->sym, ans->slots++, bit_at(rsp, ((rbits / 8U) * 8U) + k));
	}
	return true;
}

int st_card_attach(const struct emul *chip, struct front *fe)
{
	const struct st25r3916_emul_listener l = {.field = on_field, .frame = on_frame, .ctx = fe};

	return st25r3916_emul_listener_add(chip, &l);
}
