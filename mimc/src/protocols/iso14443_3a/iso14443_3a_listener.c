/*
 * Derived from Flipper Zero firmware (GPL-3.0-only; its file has no copyright line):
 * lib/nfc/protocols/iso14443_3a/iso14443_3a_listener.c
 * Modified by Majid Ahmed, 2026: ported to Zephyr and zephyr-nfc-stack.
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-only
 */

/* 3A card emulation filter. Logic derived from Flipper lib/nfc/protocols/
 * iso14443_3a/iso14443_3a_listener.c (run: ACTIVATED, FIELD_OFF, RX with
 * HLTA / standard frame) and iso14443_3a_listener_i.c (send_standard_frame),
 * with these changes (R2a §B.3):
 * - no callbacks or heap: the caller's core callback calls rx() and gets the
 *   child payload back; it calls send() to answer;
 * - a FRAME listen level (the chip strips/adds CRC_A): frames pass through;
 * - at RAW the child gets a copy without the CRC_A (ev->rx is const, so it
 *   is never trimmed in place, MISRA 11.8); a bad CRC_A is not delivered
 *   (Flipper passes it up as "ReceivedData", and its children reset on it).
 */

#include <errno.h>
#include <string.h>

#include <zephyr/sys/__assert.h>

#include <mimc/mimc_types.h>

#include "util/mimc_crc.h"
#include "protocols/iso14443_3a/iso14443_3a_listener.h"
#include "protocols/mimc_protocol_listen.h"

#define CMD_HLTA 0x50U

static void bind(struct iso14443_3a_listener *l)
{
	l->tx.data = l->tx_data;
	l->tx.parity = l->tx_parity;
	l->tx.capacity = (uint16_t)CONFIG_MIMC_ISO14443_3A_BUF_SIZE;
	l->rx.data = l->rx_data;
	l->rx.parity = l->rx_parity;
	l->rx.capacity = (uint16_t)CONFIG_MIMC_ISO14443_3A_BUF_SIZE;
}

void iso14443_3a_listener_begin(struct iso14443_3a_listener *l, const struct iso14443_3a_data *card,
				uint8_t level, struct mimc_emul_params *params_out)
{
	__ASSERT_NO_MSG((l != NULL) && (card != NULL) && (params_out != NULL));
	__ASSERT_NO_MSG((level == MIMC_LEVEL_RAW) || (level == MIMC_LEVEL_FRAME));
	__ASSERT_NO_MSG(card->uid_len <= MIMC_EMUL_UID_MAX);

	bind(l);
	mimc_buf_reset(&l->tx);
	mimc_buf_reset(&l->rx);
	l->level = level;
	l->state = ISO14443_3A_LISTENER_IDLE;
	l->capture = NULL;

	(void)memset(params_out, 0, sizeof(*params_out));
	params_out->tech = MIMC_TECH_A;
	(void)memcpy(params_out->uid, card->uid, card->uid_len);
	params_out->uid_len = card->uid_len;
	params_out->atqa[0] = card->atqa[0];
	params_out->atqa[1] = card->atqa[1];
	params_out->sak = card->sak;
	params_out->ats_len = 0U;
	params_out->level = level;
}

/* HLTA as delivered at the listen level: 50 00 + valid CRC_A (RAW), 50 00 (FRAME). */
static bool is_hlta(const struct iso14443_3a_listener *l, const struct mimc_buf *rx)
{
	const bool raw = (l->level == MIMC_LEVEL_RAW);
	const uint16_t want = raw ? (uint16_t)((2U + MIMC_CRC_A_SIZE) * 8U) : 16U;
	const uint8_t *d = mimc_buf_cdata(rx);

	return (mimc_buf_size_bits(rx) == want) && (d[0] == CMD_HLTA) && (d[1] == 0x00U) &&
	       (!raw || mimc_crc_a_check(rx));
}

/* RAW: copy the frame into l->rx; strip the CRC_A of a byte-aligned frame. */
static int raw_payload(struct iso14443_3a_listener *l, const struct mimc_buf *rx)
{
	const bool aligned = ((mimc_buf_size_bits(rx) % 8U) == 0U);
	int ret = mimc_buf_copy(&l->rx, rx); /* -EMSGSIZE above BUF_SIZE */

	if ((ret == 0) && aligned) {
		/* Bad or missing CRC_A (also frames of 2 bytes or less): not delivered. */
		ret = mimc_crc_a_check(&l->rx) ? mimc_crc_a_trim(&l->rx) : -EBADMSG;
	}
	return ret;
}

static int on_rx(struct iso14443_3a_listener *l, const struct mimc_buf *rx,
		 const struct mimc_buf **payload, enum mimc_step *cmd)
{
	int ret;

	if (rx == NULL) {
		return -EINVAL;
	}
	if (is_hlta(l, rx)) {
		l->state = ISO14443_3A_LISTENER_IDLE;
		*cmd = MIMC_STEP_SLEEP;
		return 0;
	}
	if (l->level == MIMC_LEVEL_RAW) {
		ret = raw_payload(l, rx);
		if (ret == 0) {
			*payload = &l->rx;
			ret = 1;
		}
	} else {
		*payload = rx;
		ret = 1;
	}
	return ret;
}

int iso14443_3a_listener_rx(struct iso14443_3a_listener *l, const struct mimc_emul_event *ev,
			    const struct mimc_buf **payload, enum mimc_step *cmd)
{
	int ret = 0;

	if ((l == NULL) || (ev == NULL) || (payload == NULL) || (cmd == NULL)) {
		if (payload != NULL) {
			*payload = NULL;
		}
		return -EINVAL;
	}
	*payload = NULL;
	bind(l);

	switch (ev->type) {
	case MIMC_EMUL_EV_ACTIVATED:
		l->state = ISO14443_3A_LISTENER_ACTIVE;
		*cmd = MIMC_STEP_CONTINUE;
		break;
	case MIMC_EMUL_EV_FIELD_OFF:
		l->state = ISO14443_3A_LISTENER_IDLE;
		*cmd = MIMC_STEP_SLEEP;
		break;
	case MIMC_EMUL_EV_FIELD_ON:
	case MIMC_EMUL_EV_ABORTED:
		*cmd = MIMC_STEP_CONTINUE;
		break;
	case MIMC_EMUL_EV_RX:
		ret = on_rx(l, ev->rx, payload, cmd);
		break;
	default:
		ret = -EINVAL; /* POLLER_READY: not a listen event */
		break;
	}
	return ret;
}

int iso14443_3a_listener_send(struct iso14443_3a_listener *l, struct mimc_buf *tx)
{
	int ret = 0;

	__ASSERT_NO_MSG((l != NULL) && (tx != NULL));

	if ((l->level == MIMC_LEVEL_RAW) && ((mimc_buf_size_bits(tx) % 8U) == 0U)) {
		ret = mimc_crc_a_append(tx); /* -EMSGSIZE: no room */
	}
	if ((ret == 0) && (l->capture != NULL)) {
		ret = mimc_buf_copy(l->capture, tx);
	} else if (ret == 0) {
		ret = mimc_emul_send(tx);
	} else {
		/* no room for the CRC_A */
	}
	return ret;
}

/* The listen hooks L3 reads through protocols/mimc_protocol_listen.h. */
static int iso14443_3a_listen_begin(void *ctx, struct mimc_card *dev, uint8_t level,
				    struct mimc_emul_params *params)
{
	iso14443_3a_listener_begin(ctx, &dev->data.iso14443_3a, level, params);
	return 0;
}

/* 3A only: the chip answers anticollision; this card answers no frame. A frame (or a bad
 * one) is an unanswered command: the card goes back to IDLE (RESET), as a real tag.
 */
static enum mimc_step iso14443_3a_listen_step(void *ctx, const struct mimc_emul_event *ev)
{
	const struct mimc_buf *payload = NULL;
	enum mimc_step cmd = MIMC_STEP_RESET;

	if (iso14443_3a_listener_rx(ctx, ev, &payload, &cmd) != 0) {
		cmd = MIMC_STEP_RESET;
	}
	return cmd;
}

const struct mimc_protocol_listen_ops iso14443_3a_listen_ops = {
	.begin = iso14443_3a_listen_begin,
	.step = iso14443_3a_listen_step,
};
