/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* A mimc listener as the logic of a card model (nfcs_card_host.h). */

#include <string.h>

#include <zephyr/sys/util.h>
#include <zephyr/ztest.h>

#include "nfcs_card_host.h"

/* One step of the listener with @p ev; the reply it gave, if any, is in h->cap. */
static enum mimc_step step(struct nfcs_card_host *h, enum mimc_emul_event_type type,
			   const struct mimc_buf *rx)
{
	const struct mimc_emul_event ev = {.type = type, .rx = rx, .tech = MIMC_TECH_A};

	mimc_buf_reset(&h->cap);
	h->iso->capture = &h->cap;
	return h->cb(&ev, h->ctx);
}

static bool rx_set(struct nfcs_card_host *h, const uint8_t *cmd, size_t len)
{
	return (len <= sizeof(h->rx_data)) && (mimc_buf_set(&h->rx, cmd, len) == 0);
}

static enum nfcs_card_model_action host_apdu(void *user, const uint8_t *cmd, size_t cmd_len,
					     uint8_t *rsp, size_t rsp_cap, size_t *rsp_len)
{
	struct nfcs_card_host *h = user;
	size_t n;

	if (!rx_set(h, cmd, cmd_len)) {
		return NFCS_CARD_MODEL_SILENT;
	}
	(void)step(h, MIMC_EMUL_EV_RX, &h->rx);
	n = mimc_buf_size_bytes(&h->cap);
	if ((mimc_buf_size_bits(&h->cap) == 0U) || (n > rsp_cap)) {
		return NFCS_CARD_MODEL_SILENT;
	}
	(void)memcpy(rsp, mimc_buf_cdata(&h->cap), n);
	*rsp_len = n;
	return NFCS_CARD_MODEL_SEND;
}

static enum nfcs_card_model_action host_frame(void *user, const uint8_t *cmd, size_t cmd_len,
					      uint8_t *rsp, size_t rsp_cap, size_t *rsp_bits)
{
	struct nfcs_card_host *h = user;
	enum mimc_step s;
	uint16_t bits;

	if (!rx_set(h, cmd, cmd_len)) {
		return NFCS_CARD_MODEL_SILENT;
	}
	s = step(h, MIMC_EMUL_EV_RX, &h->rx);
	bits = mimc_buf_size_bits(&h->cap);
	if ((bits == 0U) || (DIV_ROUND_UP(bits, 8U) > rsp_cap)) {
		/* No reply: RESET is the card back to IDLE, SLEEP halted. */
		if (s == MIMC_STEP_RESET) {
			return NFCS_CARD_MODEL_GO_IDLE;
		}
		return (s == MIMC_STEP_SLEEP) ? NFCS_CARD_MODEL_GO_SLEEP : NFCS_CARD_MODEL_SILENT;
	}
	(void)memcpy(rsp, mimc_buf_cdata(&h->cap), DIV_ROUND_UP(bits, 8U));
	*rsp_bits = bits;
	/* A NAK: the reply goes out, then the card is back to IDLE. */
	return (s == MIMC_STEP_RESET) ? NFCS_CARD_MODEL_SEND_GO_IDLE : NFCS_CARD_MODEL_SEND;
}

static void host_event(void *user, enum nfcs_card_model_event e)
{
	struct nfcs_card_host *h = user;

	switch (e) {
	case NFCS_CARD_MODEL_EV_FIELD_ON:
		(void)step(h, MIMC_EMUL_EV_FIELD_ON, NULL);
		break;
	case NFCS_CARD_MODEL_EV_FIELD_OFF:
		(void)step(h, MIMC_EMUL_EV_FIELD_OFF, NULL);
		break;
	case NFCS_CARD_MODEL_EV_ACTIVATED:
		(void)step(h, MIMC_EMUL_EV_ACTIVATED, NULL);
		break;
	default:
		/* Deactivated: the next ACTIVATED starts the listener afresh. */
		break;
	}
}

/* FSCI, FWI and the historical bytes of an ATS (TL first). ISO/IEC 14443-4 5.2. */
static void ats_take(struct nfcs_card_model_a *a, const uint8_t *ats, uint8_t len)
{
	uint8_t i = 2U;
	uint8_t t0;

	a->fsci = 8U;
	a->fwi = 4U;
	if (len < 2U) {
		return;
	}
	t0 = ats[1];
	a->fsci = MIN((uint8_t)(t0 & 0x0FU), 8U);
	if ((t0 & 0x10U) != 0U) {
		i++;
	}
	if (((t0 & 0x20U) != 0U) && (i < len)) {
		a->fwi = MIN((uint8_t)(ats[i] >> 4), 14U);
		i++;
	}
	if ((t0 & 0x40U) != 0U) {
		i++;
	}
	if (i < len) {
		a->hist_len = (uint8_t)MIN((size_t)(len - i), sizeof(a->hist));
		(void)memcpy(a->hist, &ats[i], a->hist_len);
	}
}

void nfcs_card_host_init(struct nfcs_card_host *h, const struct iso14443_4a_data *d, bool apdu,
			 struct iso14443_3a_listener *iso, mimc_emul_cb cb, void *ctx)
{
	const struct iso14443_3a_data *a3 = &d->iso14443_3a;

	(void)memset(&h->id, 0, sizeof(h->id));
	h->cb = cb;
	h->ctx = ctx;
	h->iso = iso;
	h->cap = (struct mimc_buf){
		.data = h->cap_data, .parity = h->cap_parity, .capacity = sizeof(h->cap_data)};
	h->rx = (struct mimc_buf){
		.data = h->rx_data, .parity = h->rx_parity, .capacity = sizeof(h->rx_data)};
	h->id.sens_res[0] = a3->atqa[0];
	h->id.sens_res[1] = a3->atqa[1];
	h->id.sel_res = (uint8_t)(a3->sak & ~0x04U);
	h->id.nfcid1_len = a3->uid_len;
	(void)memcpy(h->id.nfcid1, a3->uid, a3->uid_len);
	if (apdu) {
		ats_take(&h->id, d->ats, d->ats_len);
		zassert_ok(nfcs_card_model_init_apdu(&h->card, &h->id, host_apdu, h));
	} else {
		zassert_ok(nfcs_card_model_init_frame(&h->card, &h->id, host_frame, h));
	}
	nfcs_card_model_set_event_fn(&h->card, host_event);
	iso->capture = &h->cap;
}
