/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* A struct mimc_card as a card model on an emulated antenna (nfcs_card_dev.h). */

#include <errno.h>
#include <string.h>

#include <zephyr/sys/util.h>

#include "nfcs_card_dev.h"
#include "util/mimc_crc.h"

#define SEL_RES_MASK 0x60U /* b7 and b6 of SEL_RES: a frame card has neither ISO-DEP nor NFC-DEP */
#define NFC_V_UID    8U

static bool is_v(uint8_t protocol)
{
	return (protocol == MIMC_PROTOCOL_ISO15693_3) || (protocol == MIMC_PROTOCOL_SLIX);
}

/* Where the listener of the card puts a reply instead of sending it: the capture of its own
 * filter, the first member of every listener's context (a SLIX listener's first member is the
 * 15693 listener).
 */
static void capture_set(struct nfcs_card_dev *d)
{
#if defined(CONFIG_MIMC_ISO15693_3_EMULATION)
	if (d->tech == MIMC_TECH_V) {
		d->ctx.v.capture = &d->cap;
	} else {
		d->ctx.iso.capture = &d->cap;
	}
#else
	/* no NFC-V listener in this build: an NFC-V card has no ops and is never placed */
	d->ctx.iso.capture = &d->cap;
#endif
}

/* One step of the listener with @p type; the reply it gave, if any, is in d->cap. */
static enum mimc_step step(struct nfcs_card_dev *d, enum mimc_emul_event_type type,
			   const struct mimc_buf *rx)
{
	const struct mimc_emul_event ev = {.type = type, .rx = rx, .tech = d->tech};

	mimc_buf_reset(&d->cap);
	capture_set(d);
	return d->ops->step(&d->ctx, &ev);
}

static bool silent(const struct nfcs_card_dev *d)
{
	return (d->silent_at != 0U) && ((uint32_t)atomic_get(&d->activations) >= d->silent_at);
}

/* A type A frame card: the frame as the stack gave it, the reply with the CRC_A the stack adds
 * (a 4-bit ACK or NAK goes out as it is).
 */
static enum nfcs_card_model_action frame_a(void *user, const uint8_t *cmd, size_t cmd_len,
					   uint8_t *rsp, size_t rsp_cap, size_t *rsp_bits)
{
	struct nfcs_card_dev *d = user;
	enum mimc_step s;
	uint16_t bits;

	if (silent(d) || (cmd_len > sizeof(d->rx_data)) || (mimc_buf_set(&d->rx, cmd, cmd_len) != 0)) {
		return NFCS_CARD_MODEL_SILENT;
	}
	s = step(d, MIMC_EMUL_EV_RX, &d->rx);
	bits = mimc_buf_size_bits(&d->cap);
	if ((bits == 0U) || (DIV_ROUND_UP(bits, 8U) > rsp_cap)) {
		/* No reply: RESET is the card back to IDLE, SLEEP halted. */
		if (s == MIMC_STEP_RESET) {
			return NFCS_CARD_MODEL_GO_IDLE;
		}
		return (s == MIMC_STEP_SLEEP) ? NFCS_CARD_MODEL_GO_SLEEP : NFCS_CARD_MODEL_SILENT;
	}
	(void)memcpy(rsp, mimc_buf_cdata(&d->cap), DIV_ROUND_UP(bits, 8U));
	*rsp_bits = bits;
	/* A NAK: the reply goes out, then the card is back to IDLE. */
	return (s == MIMC_STEP_RESET) ? NFCS_CARD_MODEL_SEND_GO_IDLE : NFCS_CARD_MODEL_SEND;
}

/* An NFC-V card: the frame without its CRC_V, which the listener (at RAW) wants back, and its
 * reply with the CRC taken off (the stack adds it), whole bytes.
 */
static enum nfcs_card_model_action frame_v(void *user, const uint8_t *cmd, size_t cmd_len,
					   uint8_t *rsp, size_t rsp_cap, size_t *rsp_bits)
{
	struct nfcs_card_dev *d = user;
	enum mimc_step s;
	size_t n;

	if (silent(d) || (cmd_len == 0U) || ((cmd_len + MIMC_CRC_B_SIZE) > sizeof(d->rx_data)) ||
	    (mimc_buf_set(&d->rx, cmd, cmd_len) != 0) || (mimc_crc_b_append(&d->rx) != 0)) {
		return NFCS_CARD_MODEL_SILENT;
	}
	s = step(d, MIMC_EMUL_EV_RX, &d->rx);
	n = mimc_buf_size_bytes(&d->cap);
	if (((mimc_buf_size_bits(&d->cap) % 8U) == 0U) && (n > MIMC_CRC_B_SIZE) &&
	    ((n - MIMC_CRC_B_SIZE) <= rsp_cap)) {
		(void)memcpy(rsp, mimc_buf_cdata(&d->cap), n - MIMC_CRC_B_SIZE);
		*rsp_bits = (n - MIMC_CRC_B_SIZE) * 8U;
		return NFCS_CARD_MODEL_SEND;
	}
	if (s == MIMC_STEP_RESET) {
		return NFCS_CARD_MODEL_GO_IDLE;
	}
	return (s == MIMC_STEP_SLEEP) ? NFCS_CARD_MODEL_GO_SLEEP : NFCS_CARD_MODEL_SILENT;
}

static void on_event(void *user, enum nfcs_card_model_event e)
{
	struct nfcs_card_dev *d = user;

	switch (e) {
	case NFCS_CARD_MODEL_EV_FIELD_ON:
		(void)atomic_inc(&d->field_ons);
		(void)step(d, MIMC_EMUL_EV_FIELD_ON, NULL);
		break;
	case NFCS_CARD_MODEL_EV_FIELD_OFF:
		(void)step(d, MIMC_EMUL_EV_FIELD_OFF, NULL);
		break;
	case NFCS_CARD_MODEL_EV_ACTIVATED:
		(void)atomic_inc(&d->activations);
		if (!silent(d)) {
			(void)step(d, MIMC_EMUL_EV_ACTIVATED, NULL);
		}
		break;
	default:
		/* Deactivated: the next ACTIVATED starts the listener afresh. */
		break;
	}
}

/* The identity of a type A frame card, from what its listener presents. */
static int identity_a(struct nfcs_card_dev *d)
{
	struct nfcs_card_model_a id = {0};
	const struct mimc_emul_params *p = &d->params;

	if ((p->tech != MIMC_TECH_A) || ((p->sak & SEL_RES_MASK) != 0U) ||
	    ((p->uid_len != 4U) && (p->uid_len != 7U) && (p->uid_len != 10U))) {
		return -EINVAL;
	}
	id.sens_res[0] = p->atqa[0];
	id.sens_res[1] = p->atqa[1];
	id.sel_res = (uint8_t)(p->sak & ~0x04U);
	id.nfcid1_len = p->uid_len;
	(void)memcpy(id.nfcid1, p->uid, p->uid_len);
	return nfcs_card_model_init_frame(&d->card, &id, frame_a, d);
}

/* The identity of an NFC-V card, from its model: the UID E0 first in the model, LSB first on air. */
static int identity_v(struct nfcs_card_dev *d, const struct mimc_card *dev)
{
	const struct iso15693_3_data *m = (dev->protocol == MIMC_PROTOCOL_SLIX)
						  ? &dev->data.slix.iso15693_3
						  : &dev->data.iso15693_3;
	struct nfcs_card_model_v id = {0};

	for (size_t i = 0U; i < NFC_V_UID; i++) {
		id.uid[i] = m->uid[NFC_V_UID - 1U - i];
	}
	id.dsfid = m->has_dsfid ? m->dsfid : 0U;
	return nfcs_card_model_init_v_frame(&d->card, &id, frame_v, d);
}

int nfcs_card_dev_place(struct nfcs_card_dev *d, const struct device *antenna,
			struct mimc_card *dev, uint32_t silent_at)
{
	int ret = -ENOTSUP;

	nfcs_card_dev_remove(d, antenna);
	(void)memset(d, 0, sizeof(*d));
	d->ops = mimc_protocol_listen_ops_of(dev->protocol);
	d->tech = is_v(dev->protocol) ? MIMC_TECH_V : MIMC_TECH_A;
	d->silent_at = silent_at;
	d->rx = (struct mimc_buf){.data = d->rx_data, .parity = d->rx_parity,
				  .capacity = sizeof(d->rx_data)};
	d->cap = (struct mimc_buf){.data = d->cap_data, .parity = d->cap_parity,
				   .capacity = sizeof(d->cap_data)};
	if ((d->ops != NULL) && (d->ops->begin != NULL) && (d->ops->step != NULL)) {
		/* A frame card is begun at FRAME, an NFC-V card at RAW (the CRC is the listener's). */
		ret = d->ops->begin(&d->ctx, dev, (d->tech == MIMC_TECH_V) ? MIMC_LEVEL_RAW : MIMC_LEVEL_FRAME,
				    &d->params);
	}
	if (ret == 0) {
		ret = (d->tech == MIMC_TECH_V) ? identity_v(d, dev) : identity_a(d);
	}
	if (ret == 0) {
		nfcs_card_model_set_event_fn(&d->card, on_event);
		capture_set(d);
		ret = nfcs_card_model_place(antenna, &d->card);
		d->placed = (ret == 0);
	}
	return ret;
}

void nfcs_card_dev_remove(struct nfcs_card_dev *d, const struct device *antenna)
{
	if (d->placed) {
		(void)nfcs_card_model_remove(antenna);
		if ((d->ops != NULL) && (d->ops->wipe != NULL)) {
			d->ops->wipe(&d->ctx);
		}
		d->placed = false;
	}
}
