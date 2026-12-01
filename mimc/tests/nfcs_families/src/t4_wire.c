/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* The scripted wire of a Type 4 reader or writer (t4_wire.h). */

#include <errno.h>
#include <string.h>

#include <zephyr/sys/util.h>
#include <zephyr/ztest.h>

#include <mimc/protocols/type4.h>

#include "protocols/mimc_protocol_nfcs.h"
#include "t4_wire.h"

void t4_wire_init(struct t4_wire *w, size_t max_xfer)
{
	(void)memset(w, 0, sizeof(*w));
	w->io.xchg = t4_wire_xchg;
	w->io.ctx = w;
	w->io.max_xfer = max_xfer;
}

int t4_wire_xchg(void *ctx, struct nfcs_xfer *x)
{
	struct t4_wire *w = ctx;
	size_t len;

	w->n++;
	if (w->n <= T4W_LOG) {
		struct t4_logged *l = &w->log[w->n - 1U];

		(void)memcpy(l->b, x->tx, MIN(x->tx_len, sizeof(l->b)));
		l->len = (uint16_t)x->tx_len;
	}
	if (w->n == w->fail_at) {
		return w->fail_err; /* the card never saw it */
	}
	len = nfcs_listen_air_cmd(&w->air, x->tx, x->tx_len, x->rx, x->rx_cap);
	for (size_t i = 0U; i < T4W_OV; i++) {
		if ((w->ov[i].at == w->n) && (w->ov[i].len <= x->rx_cap)) {
			(void)memcpy(x->rx, w->ov[i].data, w->ov[i].len);
			len = w->ov[i].len;
		}
	}
	if ((w->n >= w->sw_first) && (w->n <= w->sw_last) && (len >= 2U)) {
		x->rx[len - 2U] = (uint8_t)(w->sw >> 8);
		x->rx[len - 1U] = (uint8_t)(w->sw & 0xFFU);
	}
	x->rx_len = len;
	x->rx_last_bits = 0U;
	return 0;
}

void t4_wire_expect(const struct t4_wire *w, uint32_t i, const uint8_t *want, size_t n, size_t len)
{
	zassert_true((i >= 1U) && (i <= MIN(w->n, T4W_LOG)), "command %u was not sent", (unsigned int)i);
	zassert_equal(w->log[i - 1U].len, len, "command %u: length", (unsigned int)i);
	zassert_mem_equal(w->log[i - 1U].b, want, MIN(n, (size_t)T4W_CMD), "command %u", (unsigned int)i);
}

uint32_t t4_wire_count(const struct t4_wire *w, uint8_t ins)
{
	uint32_t c = 0U;

	for (uint32_t i = 0U; i < MIN(w->n, T4W_LOG); i++) {
		c += (w->log[i].b[1] == ins) ? 1U : 0U;
	}
	return c;
}

uint32_t t4_wire_find(const struct t4_wire *w, uint8_t ins, uint32_t from)
{
	for (uint32_t i = MAX(from, 1U); i <= MIN(w->n, T4W_LOG); i++) {
		if (w->log[i - 1U].b[1] == ins) {
			return i;
		}
	}
	return 0U;
}

void t4_wire_card(struct mimc_card *card, const uint8_t *msg, size_t n)
{
	struct type4_data *t = &card->data.type4;

	mimc_card_reset(card);
	card->protocol = MIMC_PROTOCOL_TYPE4;
	t->iso14443_4a.iso14443_3a = (struct iso14443_3a_data){
		.uid = {0x04, 0x04, 0x08, 0x30, 0x00, 0x11, 0x05}, .uid_len = 7U,
		.atqa = {0x44, 0x00}, .sak = 0x20U};
	t->iso14443_4a.ats[0] = 0x05U;
	t->iso14443_4a.ats[1] = 0x75U;
	t->iso14443_4a.ats[2] = 0x77U;
	t->iso14443_4a.ats[3] = 0x81U;
	t->iso14443_4a.ats[4] = 0x02U;
	t->iso14443_4a.ats_len = 5U;
	t->t4t_version = TYPE4_VERSION_DEFAULT;
	t->mle = TYPE4_MLE_DEFAULT;
	t->mlc = TYPE4_MLC_DEFAULT;
	t->ndef_file_id = TYPE4_NDEF_FILE_ID_DEFAULT;
	t->ndef_max_len = TYPE4_NDEF_FILE_MAX;
	if (n > 0U) {
		(void)memcpy(t->ndef, msg, n);
	}
	t->ndef_len = (uint16_t)n;
	t->ndef_read = (uint16_t)n;
}

void t4_wire_start(struct t4_wire *w, const struct mimc_card *card)
{
	const struct nfcs_ce_profile *p = NULL;

	zassert_ok(mimc_nfcs_listen_profile(card, &p));
	w->air.profile = p;
}

void t4_wire_let_go(struct mimc_card *card)
{
	const struct nfcs_event ev = {.type = NFCS_EVT_CE_DEACTIVATED};

	mimc_nfcs_listen_event(card, &ev);
}
