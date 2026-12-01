/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* A struct mimc_card as a card on the antenna of an emulated reader (bench_card.h). */

#include <errno.h>
#include <string.h>

#include <zephyr/sys/util.h>

#include "bench_card.h"

#define SEL_RES_ISODEP 0x20U /* b6 of SEL_RES: the card runs ISO-DEP (Digital 2.3 Table 20) */

static bool is_v(uint8_t protocol)
{
	return (protocol == MIMC_PROTOCOL_ISO15693_3) || (protocol == MIMC_PROTOCOL_SLIX);
}

static bool silent(const struct nfcs_card_dev *d)
{
	return (d->silent_at != 0U) && ((uint32_t)atomic_get(&d->activations) >= d->silent_at);
}

/* One step of the listener; the reply it gave, if any, is in d->cap. */
static void step(struct nfcs_card_dev *d, enum mimc_emul_event_type type, const struct mimc_buf *rx)
{
	const struct mimc_emul_event ev = {.type = type, .rx = rx, .tech = MIMC_TECH_A};

	mimc_buf_reset(&d->cap);
	d->ctx.iso.capture = &d->cap;
	(void)d->ops->step(&d->ctx, &ev);
}

static enum nfcs_card_model_action apdu_fn(void *user, const uint8_t *cmd, size_t cmd_len,
					   uint8_t *rsp, size_t rsp_cap, size_t *rsp_len)
{
	struct nfcs_card_dev *d = user;
	size_t n;

	if (silent(d) || (cmd_len > sizeof(d->rx_data)) || (mimc_buf_set(&d->rx, cmd, cmd_len) != 0)) {
		return NFCS_CARD_MODEL_SILENT;
	}
	step(d, MIMC_EMUL_EV_RX, &d->rx);
	n = mimc_buf_size_bytes(&d->cap);
	if ((mimc_buf_size_bits(&d->cap) == 0U) || (n > rsp_cap)) {
		return NFCS_CARD_MODEL_SILENT;
	}
	(void)memcpy(rsp, mimc_buf_cdata(&d->cap), n);
	*rsp_len = n;
	return NFCS_CARD_MODEL_SEND;
}

static void event_fn(void *user, enum nfcs_card_model_event e)
{
	struct nfcs_card_dev *d = user;

	switch (e) {
	case NFCS_CARD_MODEL_EV_FIELD_ON:
		(void)atomic_inc(&d->field_ons);
		step(d, MIMC_EMUL_EV_FIELD_ON, NULL);
		break;
	case NFCS_CARD_MODEL_EV_FIELD_OFF:
		step(d, MIMC_EMUL_EV_FIELD_OFF, NULL);
		break;
	case NFCS_CARD_MODEL_EV_ACTIVATED:
		(void)atomic_inc(&d->activations);
		if (!silent(d)) {
			step(d, MIMC_EMUL_EV_ACTIVATED, NULL);
		}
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
	i += ((t0 & 0x10U) != 0U) ? 1U : 0U;
	if (((t0 & 0x20U) != 0U) && (i < len)) {
		a->fwi = MIN((uint8_t)(ats[i] >> 4), 14U);
		i++;
	}
	i += ((t0 & 0x40U) != 0U) ? 1U : 0U;
	if (i < len) {
		a->hist_len = (uint8_t)MIN((size_t)(len - i), sizeof(a->hist));
		(void)memcpy(a->hist, &ats[i], a->hist_len);
	}
}

/* An ISO-DEP type A card: the listener begun at APDU level, the identity it presents. */
static int place_apdu(struct nfcs_card_dev *d, const struct device *antenna, struct mimc_card *dev)
{
	struct nfcs_card_model_a id = {0};
	const struct mimc_emul_params *p = &d->params;
	int ret = -ENOTSUP;

	d->tech = MIMC_TECH_A;
	d->ops = mimc_protocol_listen_ops_of(dev->protocol);
	if ((d->ops != NULL) && (d->ops->begin != NULL) && (d->ops->step != NULL)) {
		ret = d->ops->begin(&d->ctx, dev, MIMC_LEVEL_APDU, &d->params);
	}
	if (ret != 0) {
		return ret;
	}
	if ((p->tech != MIMC_TECH_A) || ((p->sak & SEL_RES_ISODEP) == 0U) ||
	    ((p->uid_len != 4U) && (p->uid_len != 7U) && (p->uid_len != 10U))) {
		return -EINVAL;
	}
	id.sens_res[0] = p->atqa[0];
	id.sens_res[1] = p->atqa[1];
	id.sel_res = (uint8_t)(p->sak & ~0x04U);
	id.nfcid1_len = p->uid_len;
	(void)memcpy(id.nfcid1, p->uid, p->uid_len);
	ats_take(&id, p->ats, p->ats_len);
	ret = nfcs_card_model_init_apdu(&d->card, &id, apdu_fn, d);
	if (ret == 0) {
		nfcs_card_model_set_event_fn(&d->card, event_fn);
		d->ctx.iso.capture = &d->cap;
		ret = nfcs_card_model_place(antenna, &d->card);
		d->placed = (ret == 0);
	}
	return ret;
}

int bench_card_place(struct bench_card *b, const struct device *antenna, struct mimc_card *dev,
		     uint32_t silent_at)
{
	struct nfcs_card_dev *d = &b->d;
	const struct mimc_protocol_listen_ops *ops = mimc_protocol_listen_ops_of(dev->protocol);
	int ret;

	if (is_v(dev->protocol)) {
		return nfcs_card_dev_place(d, antenna, dev, silent_at);
	}
	/* Whether the card runs ISO-DEP is what its listener presents at the level it is begun at;
	 * begin it at FRAME first (the type A frame card), at APDU when that is refused.
	 */
	ret = nfcs_card_dev_place(d, antenna, dev, silent_at);
	if ((ret == -EINVAL) || ((ret == -ENOTSUP) && (ops != NULL))) {
		nfcs_card_dev_remove(d, antenna);
		(void)memset(d, 0, sizeof(*d));
		d->silent_at = silent_at;
		d->rx = (struct mimc_buf){.data = d->rx_data, .parity = d->rx_parity,
					  .capacity = sizeof(d->rx_data)};
		d->cap = (struct mimc_buf){.data = d->cap_data, .parity = d->cap_parity,
					   .capacity = sizeof(d->cap_data)};
		ret = place_apdu(d, antenna, dev);
	}
	return ret;
}

void bench_card_remove(struct bench_card *b, const struct device *antenna)
{
	if (b->d.placed) {
		/* The card itself first: an NFC-V or NFC-B card of the emulated ST25R3916B is in its
		 * card path, which the antenna's remove-all does not always take it out of.
		 */
		(void)nfcs_card_model_remove_card(&b->d.card);
	}
	nfcs_card_dev_remove(&b->d, antenna);
}

uint32_t bench_card_activations(const struct bench_card *b)
{
	return (uint32_t)atomic_get(&b->d.activations);
}

uint32_t bench_card_field_ons(const struct bench_card *b)
{
	return (uint32_t)atomic_get(&b->d.field_ons);
}
