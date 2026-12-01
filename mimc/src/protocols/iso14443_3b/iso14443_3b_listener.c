/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* 3B card emulation filter, re-derived from ISO/IEC 14443-3 §7 (REQB/WUPB,
 * ATQB, ATTRIB, HLTB; the PICC states IDLE, READY, ACTIVE, HALT). The card
 * answers every slot immediately (N is not honoured: one card in the field).
 * At RAW the CRC_B is ours; a frame with a bad CRC_B is not delivered and not
 * answered. ev->rx is const, so the child's payload is a copy.
 */

#include <errno.h>
#include <string.h>

#include <zephyr/sys/__assert.h>

#include <mimc/mimc_types.h>

#include "util/mimc_crc.h"
#include "protocols/iso14443_3b/iso14443_3b_listener.h"
#include "protocols/mimc_protocol_listen.h"

#define CMD_REQB_WUPB 0x05U
#define CMD_ATQB      0x50U
#define CMD_ATTRIB    0x1DU
#define CMD_HLTB      0x50U
#define ANS_00        0x00U
#define PARAM_WUPB    0x08U
#define REQB_LEN      3U /* 05 AFI PARAM, CRC_B stripped */
#define ATTRIB_MIN    9U /* 1D PUPI 4 + param 1..4 */
#define HLTB_LEN      5U /* 50 PUPI 4 */
#define FSDI_MASK     0x0FU
#define ATQB_PL       (1U + ISO14443_3B_PUPI_LEN + ISO14443_3B_APP_DATA_LEN + \
		       ISO14443_3B_PROTO_INFO_LEN)

BUILD_ASSERT(ISO14443_3B_LISTENER_TX_LEN >= (ATQB_PL + MIMC_CRC_B_SIZE),
	     "the listener's reply buffer must hold an ATQB with its CRC_B");

static void bind(struct iso14443_3b_listener *l)
{
	l->tx.data = l->tx_data;
	l->tx.parity = l->tx_parity;
	l->tx.capacity = (uint16_t)ISO14443_3B_LISTENER_TX_LEN;
	l->rx.data = l->rx_data;
	l->rx.parity = l->rx_parity;
	l->rx.capacity = (uint16_t)CONFIG_MIMC_ISO14443_3B_BUF_SIZE;
}

int iso14443_3b_listener_begin(struct iso14443_3b_listener *l,
			       const struct iso14443_3b_data *card, uint8_t level,
			       struct mimc_emul_params *params_out)
{
	if ((l == NULL) || (card == NULL) || (params_out == NULL)) {
		return -EINVAL;
	}
	const bool iso_dep = iso14443_3b_supports_iso_dep(card); /* MISRA 13.5 */

	if ((level != MIMC_LEVEL_RAW) && ((level != MIMC_LEVEL_APDU) || !iso_dep)) {
		return -ENOTSUP; /* RAW, or APDU for an ISO-DEP card */
	}
	(void)memset(l, 0, sizeof(*l));
	bind(l);
	mimc_buf_reset(&l->tx);
	mimc_buf_reset(&l->rx);
	l->card = card;
	l->state = ISO14443_3B_LISTENER_IDLE;

	(void)memset(params_out, 0, sizeof(*params_out));
	params_out->tech = MIMC_TECH_B;
	params_out->uid_len = 0U; /* B has no NFCID1: at RAW the PUPI is ours */
	params_out->level = level;
	l->level = level;
	if (level == MIMC_LEVEL_APDU) {
		/* the chip presents the ATQB (after 0x50) and runs ATTRIB and ISO-DEP itself */
		(void)memcpy(params_out->atqb, card->pupi, ISO14443_3B_PUPI_LEN);
		(void)memcpy(&params_out->atqb[ISO14443_3B_PUPI_LEN], card->app_data,
			     ISO14443_3B_APP_DATA_LEN);
		(void)memcpy(&params_out->atqb[ISO14443_3B_PUPI_LEN + ISO14443_3B_APP_DATA_LEN],
			     card->proto_info, ISO14443_3B_PROTO_INFO_LEN);
		params_out->atqb_len = (uint8_t)(ATQB_PL - 1U);
	}
	return 0;
}

/* ISO/IEC 14443-3 §7.9.3: AFI 00 selects every card; a nibble of 0 is a
 * wildcard for that nibble, else it must equal the card's. */
static bool afi_matches(uint8_t afi, uint8_t card_afi)
{
	const uint8_t hi = (uint8_t)(afi >> 4);
	const uint8_t lo = (uint8_t)(afi & 0x0FU);

	return (afi == 0U) || (((hi == 0U) || (hi == (card_afi >> 4))) &&
			       ((lo == 0U) || (lo == (card_afi & 0x0FU))));
}

static bool pupi_is_ours(const struct iso14443_3b_listener *l, const uint8_t *p)
{
	return memcmp(p, l->card->pupi, ISO14443_3B_PUPI_LEN) == 0;
}

/* tx = @p b, CRC_B, on the air. */
static int answer(struct iso14443_3b_listener *l, const uint8_t *b, size_t n)
{
	int ret = mimc_buf_set(&l->tx, b, n);

	return (ret == 0) ? iso14443_3b_listener_send(l, &l->tx) : ret;
}

static int send_atqb(struct iso14443_3b_listener *l)
{
	uint8_t atqb[ATQB_PL];

	atqb[0] = CMD_ATQB;
	(void)memcpy(&atqb[1], l->card->pupi, ISO14443_3B_PUPI_LEN);
	(void)memcpy(&atqb[1U + ISO14443_3B_PUPI_LEN], l->card->app_data,
		     ISO14443_3B_APP_DATA_LEN);
	(void)memcpy(&atqb[1U + ISO14443_3B_PUPI_LEN + ISO14443_3B_APP_DATA_LEN],
		     l->card->proto_info, ISO14443_3B_PROTO_INFO_LEN);
	return answer(l, atqb, sizeof(atqb));
}

/* A frame in a state before ACTIVE. Returns 0; *cmd is CONTINUE (SLEEP after HLTB). */
static int on_command(struct iso14443_3b_listener *l, const uint8_t *f, size_t n,
		      enum mimc_step *cmd)
{
	const uint8_t zero = ANS_00;
	int ret = 0;

	*cmd = MIMC_STEP_CONTINUE;
	if ((n == REQB_LEN) && (f[0] == CMD_REQB_WUPB)) {
		const bool wupb = ((f[2] & PARAM_WUPB) != 0U);
		const bool wake = (l->state != ISO14443_3B_LISTENER_HALT) || wupb;

		if (wake && afi_matches(f[1], l->card->app_data[0])) {
			ret = send_atqb(l);
			if (ret == 0) {
				l->state = ISO14443_3B_LISTENER_READY;
			}
		}
	} else if ((n >= ATTRIB_MIN) && (f[0] == CMD_ATTRIB) && pupi_is_ours(l, &f[1]) &&
		   (l->state == ISO14443_3B_LISTENER_READY)) {
		l->fsdi = (uint8_t)(f[6] & FSDI_MASK);
		ret = answer(l, &zero, 1U); /* MBLI 0 | CID 0 */
		l->state = ISO14443_3B_LISTENER_ACTIVE;
	} else if ((n == HLTB_LEN) && (f[0] == CMD_HLTB) && pupi_is_ours(l, &f[1]) &&
		   (l->state == ISO14443_3B_LISTENER_READY)) {
		ret = answer(l, &zero, 1U);
		l->state = ISO14443_3B_LISTENER_HALT;
		*cmd = MIMC_STEP_SLEEP;
	} else {
		/* not for this card, or not valid in this state: silence */
	}
	return ret;
}

static int on_rx(struct iso14443_3b_listener *l, const struct mimc_buf *rx,
		 const struct mimc_buf **frame, enum mimc_step *cmd)
{
	int ret;

	*cmd = MIMC_STEP_CONTINUE;
	if (rx == NULL) {
		return -EINVAL;
	}
	ret = mimc_buf_copy(&l->rx, rx); /* -EMSGSIZE above BUF_SIZE */
	if (ret != 0) {
		return ret;
	}
	if (l->level == MIMC_LEVEL_APDU) {
		/* a whole C-APDU from the chip: no CRC_B, nothing to filter */
		if (l->state != ISO14443_3B_LISTENER_ACTIVE) {
			return 0; /* before ACTIVATED: not ours to answer */
		}
		*frame = &l->rx;
		return 1;
	}
	const bool crc_ok = mimc_crc_b_check(&l->rx); /* MISRA 13.5: not an || operand */

	if (((mimc_buf_size_bits(&l->rx) % 8U) != 0U) || !crc_ok) {
		return -EBADMSG;
	}
	ret = mimc_crc_b_trim(&l->rx);
	if (ret != 0) {
		return ret;
	}
	if (l->state == ISO14443_3B_LISTENER_ACTIVE) {
		*frame = &l->rx;
		return 1;
	}
	return on_command(l, mimc_buf_cdata(&l->rx), mimc_buf_size_bytes(&l->rx), cmd);
}

int iso14443_3b_listener_rx(struct iso14443_3b_listener *l, const struct mimc_emul_event *ev,
			    const struct mimc_buf **frame, enum mimc_step *cmd)
{
	int ret = 0;

	if ((l == NULL) || (l->card == NULL) || (ev == NULL) || (frame == NULL) || (cmd == NULL)) {
		if (frame != NULL) {
			*frame = NULL;
		}
		return -EINVAL;
	}
	*frame = NULL;
	*cmd = MIMC_STEP_CONTINUE;
	bind(l);

	switch (ev->type) {
	case MIMC_EMUL_EV_FIELD_OFF:
		l->state = ISO14443_3B_LISTENER_IDLE;
		break;
	case MIMC_EMUL_EV_ACTIVATED:
		if (l->level == MIMC_LEVEL_APDU) {
			l->state = ISO14443_3B_LISTENER_ACTIVE; /* the chip answered ATTRIB */
		}
		break;
	case MIMC_EMUL_EV_FIELD_ON:
	case MIMC_EMUL_EV_ABORTED:
		break;
	case MIMC_EMUL_EV_RX:
		ret = on_rx(l, ev->rx, frame, cmd);
		break;
	default:
		ret = -EINVAL; /* POLLER_READY: not a listen event */
		break;
	}
	return ret;
}

int iso14443_3b_listener_send(struct iso14443_3b_listener *l, struct mimc_buf *payload)
{
	int ret;

	__ASSERT_NO_MSG((l != NULL) && (payload != NULL));

	ret = (l->level == MIMC_LEVEL_APDU) ? 0 : mimc_crc_b_append(payload); /* -EMSGSIZE */
	if ((ret == 0) && (l->capture != NULL)) {
		ret = mimc_buf_copy(l->capture, payload); /* -EMSGSIZE: no room for the reply */
	} else if (ret == 0) {
		ret = mimc_emul_send(payload);
	} else {
		/* no room for the CRC_B */
	}
	return ret;
}

/* The listen hooks L3 reads through protocols/mimc_protocol_listen.h. */
static int iso14443_3b_listen_begin(void *ctx, struct mimc_card *dev, uint8_t level,
				    struct mimc_emul_params *params)
{
	return iso14443_3b_listener_begin(ctx, &dev->data.iso14443_3b, level, params);
}

/* Plain 3B: the 3B filter answers REQB/WUPB/ATTRIB/HLTB; a frame in the ACTIVE state gets
 * no answer. A frame with a bad CRC_B or over the buffer is dropped (-EBADMSG / -EMSGSIZE
 * with *cmd CONTINUE): the session goes on.
 */
static enum mimc_step iso14443_3b_listen_step(void *ctx, const struct mimc_emul_event *ev)
{
	const struct mimc_buf *frame = NULL;
	enum mimc_step cmd = MIMC_STEP_RESET;
	const int r = iso14443_3b_listener_rx(ctx, ev, &frame, &cmd);

	if (r == 1) {
		cmd = MIMC_STEP_CONTINUE; /* an unanswered command */
	} else if ((r < 0) && (r != -EBADMSG) && (r != -EMSGSIZE)) {
		cmd = MIMC_STEP_RESET;
	} else {
		/* handled by the 3B filter, or a dropped frame: cmd is set */
	}
	return cmd;
}

const struct mimc_protocol_listen_ops iso14443_3b_listen_ops = {
	.begin = iso14443_3b_listen_begin,
	.step = iso14443_3b_listen_step,
};
