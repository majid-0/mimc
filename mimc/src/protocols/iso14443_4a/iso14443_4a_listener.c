/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* 4A card emulation filter (PICC), re-derived from ISO/IEC 14443-4:2018
 * §5.1-5.3 (RATS, ATS, PPS) and §7.5 (§7.5.3 block numbering, §7.5.4.3 PICC
 * rules, §7.5.5 chaining). Behavioural reference only: Flipper
 * lib/nfc/helpers/iso14443_4_layer.c:183-269 (listener block decode) and
 * lib/nfc/protocols/iso14443_4a/iso14443_4a_listener.c. Differences from
 * Flipper: R-APDUs longer than FSD - 3 are chained (Flipper sends one block),
 * chained C-APDUs are assembled and one over APDU_MAX is answered 67 00;
 * R(NAK) is answered per rules 11/12, the presented ATS has its FSCI
 * clamped to our buffers and TA(1) 80h, and S(WTX) can be requested.
 * No NAD, no S(PARAMETERS).
 */

#include <errno.h>
#include <string.h>

#include <zephyr/sys/__assert.h>
#include <zephyr/sys/util.h>

#include <mimc/mimc_types.h>

#include "util/mimc_isodep.h"
#include "util/mimc_isodep_link.h"
#include "protocols/iso14443_4a/iso14443_4a_listener.h"
#include "protocols/mimc_protocol_listen.h"

#define CRC_LEN        2U
#define HDR_NO_CID     ((uint16_t)3U) /* PCB + CRC_A */
#define HDR_CID        ((uint16_t)4U) /* PCB + CID + CRC_A */
#define TA1_106_ONLY   0x80U /* 106 kbit/s both ways, same divisor */
#define TC1_NAD        0x01U /* TC(1) b1: NAD supported */
#define PPSS_CID       0x0FU
#define PPSS_MASK      0xF0U
#define PPSS           0xD0U
#define PPS0_PPS1      0x10U
#define PPS1_RATES     0x0FU /* DSI, DRI */

/* The one place the listener's fields are copied into the engine's cfg (util/nfc_isodep_link):
 * frames of at most MIN(fsd, link, BLOCK_SIZE) bytes, CRC included. The listener's own
 * fields (fsd, link, cid, cid_supported) are authoritative; picc.cfg is a copy refreshed from
 * them before every engine call. The one value that flows back is cfg.cid_present (the engine
 * answers as the last accepted block was addressed): on_block copies it into l->cid_present
 * right after the call, which stays the copy the tests and the next sync read. */
static void sync_cfg(struct iso14443_4a_listener *l)
{
	l->picc.cfg.fsx = MIN(MIN(l->fsd, l->link), (uint16_t)CONFIG_MIMC_ISO14443_4A_BLOCK_SIZE);
	l->picc.cfg.apdu_max = (uint16_t)CONFIG_MIMC_ISO14443_4A_APDU_MAX;
	l->picc.cfg.cid = l->cid;
	l->picc.cfg.cid_supported = l->cid_supported;
	l->picc.cfg.cid_present = l->cid_present;
}

/* A new activation (begin, RATS): block number 1 (rule B), nothing sent, nothing assembled. */
static void link_reset(struct iso14443_4a_listener *l)
{
	const struct mimc_isodep_link_cfg cfg = {0};

	mimc_isodep_picc_init(&l->picc, &cfg);
	sync_cfg(l);
}

/* Transmit the block the engine put in l->tx (an engine SEND or DESELECTED). */
static int transmit(struct iso14443_4a_listener *l)
{
	return iso14443_3a_listener_send(&l->iso, &l->tx);
}

static void bind(struct iso14443_4a_listener *l)
{
	l->capdu.data = l->capdu_data;
	l->capdu.parity = l->capdu_parity;
	l->capdu.capacity = (uint16_t)CONFIG_MIMC_ISO14443_4A_APDU_MAX;
	l->rapdu.data = l->rapdu_data;
	l->rapdu.parity = l->rapdu_parity;
	l->rapdu.capacity = (uint16_t)CONFIG_MIMC_ISO14443_4A_APDU_MAX;
	l->tx.data = l->tx_data;
	l->tx.parity = l->tx_parity;
	l->tx.capacity = (uint16_t)CONFIG_MIMC_ISO14443_4A_BLOCK_SIZE;
}

/* The ATS we present: FSCI = MIN(card FSCI, fsxi_for(MIN(BLOCK_SIZE, link))),
 * TA(1) 80h. A card without an ATS presents {01}.
 */
static int present_ats(struct iso14443_4a_listener *l, uint16_t link)
{
	uint8_t parity[DIV_ROUND_UP(MIMC_EMUL_ATS_MAX, 8U)];
	struct mimc_isodep_ats a = {.tl = 1U};
	struct mimc_buf out = {
		.data = l->ats, .parity = parity, .capacity = (uint16_t)MIMC_EMUL_ATS_MAX};
	int ret = 0;

	if (l->card->ats_len > 0U) {
		ret = (mimc_isodep_ats_parse(l->card->ats, l->card->ats_len, &a) == 0) ? 0
										       : -EINVAL;
	}
	if ((ret == 0) && (a.tl > 1U)) {
		const uint8_t ours = mimc_isodep_fsxi_for(
			MIN((uint16_t)CONFIG_MIMC_ISO14443_4A_BLOCK_SIZE, link));
		/* RFU 13..15 read as 4096: clamp them too; never send them */
		const uint8_t fsci = MIN(mimc_isodep_ats_fsci(&a), MIMC_ISODEP_FSXI_MAX);

		a.t0 = (uint8_t)((a.t0 & 0xF0U) | MIN(fsci, ours));
		if (a.has_ta1) {
			a.ta1 = TA1_106_ONLY;
		}
		if (a.has_tc1) {
			a.tc1 = (uint8_t)(a.tc1 & (uint8_t)~TC1_NAD); /* we take no NAD */
		}
	}
	if (ret == 0) {
		ret = mimc_isodep_ats_build(&out, &a);
		l->ats_len = (ret == 0) ? (uint8_t)mimc_buf_size_bytes(&out) : 0U;
		ret = (ret == 0) ? 0 : -EINVAL;
	}
	return ret;
}

int iso14443_4a_listener_begin(struct iso14443_4a_listener *l, const struct iso14443_4a_data *card,
			       uint8_t level, struct mimc_emul_params *out)
{
	const uint16_t frame = (uint16_t)CONFIG_MIMC_MAX_FRAME;
	int ret;

	__ASSERT_NO_MSG((l != NULL) && (card != NULL) && (out != NULL));

	if ((card->ats_len > MIMC_EMUL_ATS_MAX) ||
	    (card->iso14443_3a.uid_len > MIMC_EMUL_UID_MAX) || /* a saved model may be malformed */
	    ((level != MIMC_LEVEL_RAW) && (level != MIMC_LEVEL_FRAME) &&
	     (level != MIMC_LEVEL_APDU))) {
		return -EINVAL;
	}
	/* The 3A filter runs at FRAME under an APDU chip: frames pass through. */
	iso14443_3a_listener_begin(&l->iso, &card->iso14443_3a,
				   (level == MIMC_LEVEL_RAW) ? MIMC_LEVEL_RAW : MIMC_LEVEL_FRAME,
				   out);
	out->level = level;
	l->level = level;
	l->state = ISO14443_4A_LISTENER_IDLE;
	l->card = card;
	l->params = out;
	l->fsd = 0U;
	l->link = (level == MIMC_LEVEL_RAW) ? frame : (uint16_t)(frame + CRC_LEN);
	l->cid_supported = false;
	l->cid_present = false;
	l->cid = 0U;
	link_reset(l);
	bind(l);
	mimc_buf_reset(&l->capdu);
	mimc_buf_reset(&l->rapdu);
	ret = present_ats(l, l->link);
	if (ret == 0) {
		(void)memcpy(out->ats, l->ats, l->ats_len);
		out->ats_len = l->ats_len;
	}
	return ret;
}

/* Did the host set the radio's caps in the identity begin() was given? */
static bool caps_known(const struct iso14443_4a_listener *l)
{
	return (l->params != NULL) && l->params->caps_set;
}

uint16_t iso14443_4a_listener_apdu_max(const struct iso14443_4a_listener *l)
{
	uint16_t bound = (uint16_t)CONFIG_MIMC_ISO14443_4A_APDU_MAX;

	__ASSERT_NO_MSG(l != NULL);

	if (l->level == MIMC_LEVEL_APDU) {
		const uint16_t chip = caps_known(l) ? l->params->caps.max_frame
						    : (uint16_t)CONFIG_MIMC_MAX_FRAME;

		bound = MIN(bound, chip);
	}
	return bound;
}

/* The session radio's link (RAW: max_frame, FRAME: + 2); begin's bound until the host
 * has set the caps. */
static uint16_t session_link(const struct iso14443_4a_listener *l)
{
	uint16_t link = l->link;

	if (caps_known(l)) {
		const uint16_t frame = l->params->caps.max_frame;

		link = (l->level == MIMC_LEVEL_RAW) ? frame : (uint16_t)(frame + CRC_LEN);
	}
	return link;
}

/* IDLE: RATS opens the protocol (§5.1); anything else makes us a 3A card. */
static int on_rats(struct iso14443_4a_listener *l, const uint8_t *f, uint16_t n,
		   enum mimc_step *cmd)
{
	struct mimc_isodep_ats a;
	uint8_t fsdi = 0U;
	uint8_t cid = 0U;
	int ret = 0;

	if (mimc_isodep_rats_parse(f, n, &fsdi, &cid) != 0) {
		*cmd = MIMC_STEP_RESET;
		return 0;
	}
	l->link = session_link(l);
	ret = present_ats(l, l->link);
	if (ret == 0) {
		(void)mimc_isodep_ats_parse(l->ats, l->ats_len, &a); /* built above: parses */
		l->fsd = mimc_isodep_fsx(fsdi);
		/* A CID is used when we support it and the reader gave one (§5.1). */
		l->cid_supported = mimc_isodep_ats_cid(&a);
		l->cid = l->cid_supported ? cid : 0U;
		/* until a block says otherwise, answer with the CID when it is not 0 */
		l->cid_present = l->cid_supported && (cid != 0U);
		link_reset(l); /* §7.5.3.2 rule B: block number 1 */
		mimc_buf_reset(&l->capdu);
		mimc_buf_reset(&l->rapdu);
		ret = mimc_buf_set(&l->tx, l->ats, l->ats_len);
	}
	if (ret == 0) {
		ret = transmit(l);
	}
	if (ret == 0) {
		l->state = ISO14443_4A_LISTENER_ACTIVE;
		*cmd = MIMC_STEP_CONTINUE;
	}
	return ret;
}

/* PPS (§5.3) right after the ATS: answered only for 106 kbit/s. */
static int on_pps(struct iso14443_4a_listener *l, const uint8_t *f, uint16_t n)
{
	const bool has_pps1 = (n == 3U) && ((f[1] & PPS0_PPS1) != 0U);
	const bool plain = (n == 2U) && ((f[1] & PPS0_PPS1) == 0U);
	int ret = 0;

	const bool ours = ((f[0] & PPSS_CID) == l->cid); /* l->cid is 0 without CID support */

	if (ours && (plain || (has_pps1 && ((f[2] & PPS1_RATES) == 0U)))) {
		ret = mimc_buf_set(&l->tx, f, 1U); /* PPSS echoed */
		if (ret == 0) {
			ret = iso14443_3a_listener_send(&l->iso, &l->tx);
		}
	}
	return ret;
}

/* One block in ACTIVE state (RAW/FRAME): PPS right after the ATS, else the block engine. */
static int on_block(struct iso14443_4a_listener *l, const struct mimc_buf *payload,
		    const uint8_t *f, uint16_t n, const struct mimc_buf **capdu,
		    enum mimc_step *cmd)
{
	int act = 0;
	int ret;

	*cmd = MIMC_STEP_CONTINUE;
	if (((f[0] & PPSS_MASK) == PPSS) && (l->picc.state == MIMC_ISODEP_PICC_NONE)) {
		return on_pps(l, f, n);
	}
	sync_cfg(l);
	/* DONE: the C-APDU; 0: ignored (the reader times out and recovers); < 0: dropped */
	ret = mimc_isodep_picc_block(&l->picc, payload, l->capdu_data, sizeof(l->capdu_data),
				    &l->capdu, capdu, &l->tx, &act);
	l->cid_present = l->picc.cfg.cid_present; /* answer as addressed (§7.1.2.2) */
	if ((act == (int)MIMC_ISODEP_LINK_SEND) || (act == (int)MIMC_ISODEP_LINK_DESELECTED)) {
		ret = transmit(l);
	}
	if (act == (int)MIMC_ISODEP_LINK_DESELECTED) {
		/* §8: S(DESELECT) answered, then we sleep */
		l->state = ISO14443_4A_LISTENER_IDLE;
		*cmd = MIMC_STEP_SLEEP;
	}
	return ret;
}

int iso14443_4a_listener_rx(struct iso14443_4a_listener *l, const struct mimc_emul_event *ev,
			    const struct mimc_buf **capdu, enum mimc_step *cmd)
{
	const struct mimc_buf *payload = NULL;
	int ret;

	if ((l == NULL) || (ev == NULL) || (capdu == NULL) || (cmd == NULL)) {
		if (capdu != NULL) {
			*capdu = NULL;
		}
		return -EINVAL;
	}
	*capdu = NULL;
	bind(l);
	ret = iso14443_3a_listener_rx(&l->iso, ev, &payload, cmd);
	if (ret == 0) {
		if (*cmd == MIMC_STEP_SLEEP) {
			l->state = ISO14443_4A_LISTENER_IDLE; /* field off or HLTA */
		} else if ((ev->type == MIMC_EMUL_EV_ACTIVATED) && (l->level == MIMC_LEVEL_APDU)) {
			l->state = ISO14443_4A_LISTENER_ACTIVE; /* the chip answered RATS */
		} else {
			/* FIELD_ON, ABORTED, or ACTIVATED at RAW/FRAME (RATS still to come) */
		}
	} else if (ret == 1) {
		const uint8_t *f = mimc_buf_cdata(payload);
		const uint16_t n = mimc_buf_size_bytes(payload);

		if (l->level == MIMC_LEVEL_APDU) {
			l->state = ISO14443_4A_LISTENER_ACTIVE;
			*capdu = payload;
		} else if ((n == 0U) || ((mimc_buf_size_bits(payload) % 8U) != 0U)) {
			ret = 0;
			*cmd = (l->state == ISO14443_4A_LISTENER_IDLE) ? MIMC_STEP_RESET
									: MIMC_STEP_CONTINUE;
		} else if (l->state == ISO14443_4A_LISTENER_IDLE) {
			ret = on_rats(l, f, n, cmd);
		} else {
			ret = on_block(l, payload, f, n, capdu, cmd);
		}
	} else {
		/* a 3A error: dropped */
	}
	if (ret < 0) {
		*capdu = NULL;
		*cmd = MIMC_STEP_RESET;
	}
	return ret;
}

int iso14443_4a_listener_send(struct iso14443_4a_listener *l, struct mimc_buf *rapdu)
{
	int ret;

	__ASSERT_NO_MSG((l != NULL) && (rapdu != NULL));

	if (l->level == MIMC_LEVEL_APDU) {
		return iso14443_3a_listener_send(&l->iso, rapdu);
	}
	if (l->state != ISO14443_4A_LISTENER_ACTIVE) {
		return -EINVAL;
	}
	bind(l);
	l->picc.wtx_pending = false;
	ret = mimc_buf_copy(&l->rapdu, rapdu); /* -EMSGSIZE over APDU_MAX */
	if (ret == 0) {
		sync_cfg(l);
		ret = mimc_isodep_picc_send(&l->picc, mimc_buf_cdata(&l->rapdu), mimc_buf_size_bytes(&l->rapdu),
					   &l->tx);
		ret = (ret > 0) ? transmit(l) : ret;
	}
	return ret;
}

int iso14443_4a_listener_wtx(struct iso14443_4a_listener *l, uint8_t wtxm)
{
	int ret;

	__ASSERT_NO_MSG(l != NULL);

	if (l->level == MIMC_LEVEL_APDU) {
		ret = -ENOTSUP; /* the chip would need an op */
	} else if ((wtxm == 0U) || (wtxm > MIMC_ISODEP_WTXM_MAX) ||
		   (l->state != ISO14443_4A_LISTENER_ACTIVE)) {
		ret = -EINVAL;
	} else {
		bind(l);
		sync_cfg(l);
		ret = mimc_isodep_picc_wtx(&l->picc, wtxm, &l->tx);
		ret = (ret > 0) ? transmit(l) : ret;
	}
	return ret;
}

/* The listen hooks L3 reads through protocols/mimc_protocol_listen.h. */
static int iso14443_4a_listen_begin(void *ctx, struct mimc_card *dev, uint8_t level,
				    struct mimc_emul_params *params)
{
	struct iso14443_4a_plain_listener *w = ctx;

	return iso14443_4a_listener_begin(&w->l, &dev->data.iso14443_4a, level, params);
}

/* The status word of a plain card for @p capdu. */
static int iso14443_4a_plain_sw(struct iso14443_4a_plain_listener *w, const struct mimc_buf *capdu)
{
	return mimc_isodep_plain_sw(&w->sw, w->sw_data, w->sw_parity, (uint16_t)sizeof(w->sw_data),
				   capdu);
}

/* Plain 4A: the 4A filter does RATS, blocks and DESELECT; a C-APDU gets a status word only
 * (the card has no application).
 */
static enum mimc_step iso14443_4a_listen_step(void *ctx, const struct mimc_emul_event *ev)
{
	struct iso14443_4a_plain_listener *w = ctx;
	const struct mimc_buf *capdu = NULL;
	enum mimc_step cmd = MIMC_STEP_RESET;
	const int r = iso14443_4a_listener_rx(&w->l, ev, &capdu, &cmd);

	if (r == 1) {
		int ret = iso14443_4a_plain_sw(w, capdu);

		if (ret == 0) {
			ret = iso14443_4a_listener_send(&w->l, &w->sw);
		}
		cmd = (ret == 0) ? MIMC_STEP_CONTINUE : MIMC_STEP_RESET;
	} else if (r < 0) {
		cmd = MIMC_STEP_RESET;
	} else {
		/* handled by the filter: cmd is set */
	}
	return cmd;
}

const struct mimc_protocol_listen_ops iso14443_4a_listen_ops = {
	.begin = iso14443_4a_listen_begin,
	.step = iso14443_4a_listen_step,
};
