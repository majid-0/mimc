/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* Aliro card emulation: replays the read model verbatim. It
 * answers SELECT expedited (CSA Aliro 1.0 Table 10-3 AID) and AUTH0 from the
 * stored bytes; AUTH1 (81), EXCHANGE (C9), LOAD CERT (D1) and the pre-spec
 * 82 get 69 82 and never data; the step-up AID gets 6A 81. Nothing is
 * computed from a reader's command. There is no deterministic-vector path and no
 * NFC_ALIRO_PROTOCOL_VERIFIED. */

#include <errno.h>
#include <string.h>

#include <zephyr/sys/__assert.h>
#include <zephyr/sys/util.h>

#include "util/mimc_apdu.h"
#include "protocols/aliro/aliro_listener.h"
#include "protocols/mimc_protocol_listen.h"

#define CLA_ISO       0x00U
#define CLA_PROP      0x80U
#define INS_SELECT    0xA4U
#define P1_BY_NAME    0x04U
#define INS_AUTH0     0x80U /* Table 8-3 */
#define INS_AUTH1     0x81U /* Table 8-9 */
#define INS_EXCHANGE  0xC9U /* Table 8-14 */
#define INS_LOAD_CERT 0xD1U /* Table 8-8 */
#define INS_OLD_EXCH  0x82U /* the pre-spec in-house EXCHANGE, refused too */

static void wire(struct aliro_listener *l)
{
	l->rsp.data = l->rsp_data;
	l->rsp.parity = l->rsp_parity;
	l->rsp.capacity = (uint16_t)sizeof(l->rsp_data);
}

int aliro_listener_begin(struct aliro_listener *l, const struct aliro_data *card, uint8_t level,
			 struct mimc_emul_params *params_out)
{
	int ret;

	__ASSERT_NO_MSG((l != NULL) && (card != NULL) && (params_out != NULL));

	if ((card->select_len > ALIRO_FCI_MAX) || (card->auth0_rsp_len > ALIRO_AUTH0_MAX)) {
		return -EINVAL;
	}
	(void)memset(l, 0, sizeof(*l));
	ret = iso14443_4a_listener_begin(&l->iso, &card->iso14443_4a, level, params_out);
	if (ret == 0) {
		l->card = card;
		l->state = ALIRO_LISTENER_IDLE;
		wire(l);
	}
	return ret;
}

/* SELECT by name: the expedited AID, the step-up AID (6A 81) or another. */
static uint16_t on_select(struct aliro_listener *l, const struct mimc_apdu *c,
			  const uint8_t **data, size_t *n)
{
	uint16_t sw;

	l->state = ALIRO_LISTENER_IDLE;
	if ((c->lc == ALIRO_AID_LEN) && (memcmp(c->data, aliro_expedited_aid, ALIRO_AID_LEN) == 0)) {
		l->state = ALIRO_LISTENER_SELECTED;
		/* the stored R-APDU verbatim, SW included; 90 00 when none */
		*data = l->card->select_rsp;
		*n = l->card->select_len;
		sw = (l->card->select_len == 0U) ? MIMC_SW_OK : 0U;
	} else if ((c->lc == ALIRO_AID_LEN) &&
		   (memcmp(c->data, aliro_stepup_aid, ALIRO_AID_LEN) == 0)) {
		sw = MIMC_SW_FUNC_NOT_SUPPORTED; /* no step-up phase: read model only */
	} else {
		sw = MIMC_SW_FILE_NOT_FOUND;
	}
	return sw;
}

/* The answer to one C-APDU: stored bytes in data and n (verbatim, SW
 * included), or a bare status word (return value, 0 when data is the whole
 * reply). */
static uint16_t answer(struct aliro_listener *l, const struct mimc_buf *capdu, const uint8_t **data,
		       size_t *n)
{
	struct mimc_apdu c;
	uint16_t sw;

	*data = NULL;
	*n = 0U;
	if (mimc_apdu_parse(mimc_buf_cdata(capdu), mimc_buf_size_bytes(capdu), &c) != 0) {
		return MIMC_SW_WRONG_LENGTH;
	}
	if ((c.cla == CLA_ISO) && (c.ins == INS_SELECT) && (c.p1 == P1_BY_NAME)) {
		sw = on_select(l, &c, data, n);
	} else if ((c.cla == CLA_PROP) &&
		   ((c.ins == INS_AUTH1) || (c.ins == INS_EXCHANGE) || (c.ins == INS_LOAD_CERT) ||
		    (c.ins == INS_OLD_EXCH))) {
		sw = MIMC_SW_SECURITY_STATUS; /* 69 82, never data, any state */
	} else if (l->state == ALIRO_LISTENER_IDLE) {
		sw = ((c.cla == CLA_PROP) && (c.ins == INS_AUTH0)) ? MIMC_SW_CONDITIONS_NOT_SAT
								     : MIMC_SW_INS_NOT_SUPPORTED;
	} else if (c.cla != CLA_PROP) {
		sw = MIMC_SW_CLA_NOT_SUPPORTED;
	} else if (c.ins != INS_AUTH0) {
		sw = MIMC_SW_INS_NOT_SUPPORTED;
	} else if ((l->state != ALIRO_LISTENER_SELECTED) || (l->card->auth0_rsp_len == 0U)) {
		sw = MIMC_SW_CONDITIONS_NOT_SAT;
	} else {
		/* the stored AUTH0 R-APDU verbatim: the request body is not read */
		l->state = ALIRO_LISTENER_AUTH0_DONE;
		*data = l->card->auth0_rsp;
		*n = l->card->auth0_rsp_len;
		sw = 0U;
	}
	return sw;
}

enum mimc_step aliro_listener_step(struct aliro_listener *l, const struct mimc_emul_event *ev)
{
	const struct mimc_buf *capdu = NULL;
	enum mimc_step cmd = MIMC_STEP_CONTINUE;
	int r;

	__ASSERT_NO_MSG((l != NULL) && (ev != NULL));

	wire(l);
	r = iso14443_4a_listener_rx(&l->iso, ev, &capdu, &cmd);
	if (r == 1) {
		const uint8_t *data;
		size_t n;
		const uint16_t sw = answer(l, capdu, &data, &n);
		int ret;

		if (sw == 0U) {
			ret = mimc_buf_set(&l->rsp, data, n);
		} else {
			ret = mimc_apdu_rsp(&l->rsp, NULL, 0U, sw);
		}
		if (ret == 0) {
			ret = iso14443_4a_listener_send(&l->iso, &l->rsp);
		}
		cmd = (ret == 0) ? MIMC_STEP_CONTINUE : MIMC_STEP_RESET;
	}
	if (l->iso.state != ISO14443_4A_LISTENER_ACTIVE) {
		l->state = ALIRO_LISTENER_IDLE; /* DESELECT, HLTA, field off */
	}
	return cmd;
}

/* The listen hooks L3 reads through protocols/mimc_protocol_listen.h. */
static int aliro_listen_begin(void *ctx, struct mimc_card *dev, uint8_t level,
			      struct mimc_emul_params *params)
{
	return aliro_listener_begin(ctx, &dev->data.aliro, level, params);
}

static enum mimc_step aliro_listen_step(void *ctx, const struct mimc_emul_event *ev)
{
	return aliro_listener_step(ctx, ev);
}

const struct mimc_protocol_listen_ops aliro_listen_ops = {
	.begin = aliro_listen_begin,
	.step = aliro_listen_step,
};
