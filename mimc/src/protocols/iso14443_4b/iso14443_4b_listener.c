/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* 4B card emulation filter (PICC), re-derived from ISO/IEC 14443-4:2018 §5.1
 * (ATTRIB is 14443-3 §7.10), §7.5 (block protocol: §7.5.3 block numbering,
 * §7.5.4.3 PICC rules, §7.5.5 chaining) and §8 (DESELECT). Behavioural
 * reference only: Flipper lib/nfc/helpers/iso14443_4_layer.c:183-269. The block
 * protocol is the shared engine of 4A (util/nfc_isodep_link); this
 * file is the type B glue: the 3B listener is the transport (CRC_B, ATTRIB,
 * HLTB), the frame size is the ATTRIB's FSDI. No CID (ATTRIB answers CID 0), no
 * NAD. At APDU a chip answers REQB, ATTRIB and runs the block
 * protocol from the ATQB of the listen parameters: C-APDUs pass through whole and
 * R-APDUs go out bare.
 */

#include <errno.h>
#include <string.h>

#include <zephyr/sys/__assert.h>
#include <zephyr/sys/util.h>

#include <mimc/mimc_types.h>

#include "util/mimc_isodep.h"
#include "util/mimc_isodep_link.h"
#include "protocols/iso14443_4b/iso14443_4b_listener.h"
#include "protocols/mimc_protocol_listen.h"

BUILD_ASSERT(CONFIG_MIMC_ISO14443_3B_BUF_SIZE >= (CONFIG_MIMC_ISO14443_4B_BLOCK_SIZE + 2),
	     "MIMC_ISO14443_3B_BUF_SIZE must be >= MIMC_ISO14443_4B_BLOCK_SIZE + 2");
BUILD_ASSERT(CONFIG_MIMC_ISO14443_4B_BLOCK_SIZE <= MIMC_BUF_CAPACITY_MAX, "block size");
BUILD_ASSERT(CONFIG_MIMC_ISO14443_4B_APDU_MAX <= MIMC_BUF_CAPACITY_MAX, "APDU size");

/* The one place the listener's fields are copied into the engine's cfg: frames of at most
 * MIN(fsd, radio_frame, BLOCK_SIZE) bytes, CRC_B included. The listener's own fields are
 * authoritative; link.cfg is a copy refreshed before every engine call. No CID on type B here
 * (ATTRIB answers CID 0), so cid_supported stays false and no block carries a CID field. */
static void sync_cfg(struct iso14443_4b_listener *l)
{
	l->link.cfg.fsx = MIN(MIN(l->fsd, l->radio_frame), (uint16_t)CONFIG_MIMC_ISO14443_4B_BLOCK_SIZE);
	l->link.cfg.apdu_max = (uint16_t)CONFIG_MIMC_ISO14443_4B_APDU_MAX;
	l->link.cfg.cid = 0U;
	l->link.cfg.cid_supported = false;
	l->link.cfg.cid_present = false;
}

/* A new activation (begin, ATTRIB): block number 1 (rule B), nothing sent, nothing assembled. */
static void link_reset(struct iso14443_4b_listener *l)
{
	const struct mimc_isodep_link_cfg cfg = {0};

	mimc_isodep_picc_init(&l->link, &cfg);
	sync_cfg(l);
}

static void bind(struct iso14443_4b_listener *l)
{
	l->capdu.data = l->capdu_data;
	l->capdu.parity = l->capdu_parity;
	l->capdu.capacity = (uint16_t)CONFIG_MIMC_ISO14443_4B_APDU_MAX;
	l->tx.data = l->tx_data;
	l->tx.parity = l->tx_parity;
	l->tx.capacity = (uint16_t)CONFIG_MIMC_ISO14443_4B_BLOCK_SIZE;
}

/* Transmit the block the engine put in l->tx (CRC_B is appended in place). */
static int transmit(struct iso14443_4b_listener *l)
{
	return iso14443_3b_listener_send(&l->iso, &l->tx);
}

/* The session radio's largest frame; begin's bound until the host has set the caps. */
static uint16_t session_frame(const struct iso14443_4b_listener *l)
{
	uint16_t frame = (uint16_t)CONFIG_MIMC_MAX_FRAME;

	if ((l->params != NULL) && l->params->caps_set) {
		frame = l->params->caps.max_frame;
	}
	return frame;
}

int iso14443_4b_listener_begin(struct iso14443_4b_listener *l, const struct iso14443_4b_data *card,
			       uint8_t level, struct mimc_emul_params *out)
{
	int ret;

	__ASSERT_NO_MSG((l != NULL) && (card != NULL) && (out != NULL));

	if (!iso14443_3b_supports_iso_dep(&card->iso14443_3b)) {
		return -EINVAL;
	}
	ret = iso14443_3b_listener_begin(&l->iso, &card->iso14443_3b, level, out);
	if (ret == 0) {
		l->state = ISO14443_4B_LISTENER_IDLE;
		l->card = card;
		l->params = out;
		l->fsd = 0U;
		l->radio_frame = (uint16_t)CONFIG_MIMC_MAX_FRAME;
		link_reset(l);
		bind(l);
		mimc_buf_reset(&l->capdu);
	}
	return ret;
}

/* The 3B listener just answered ATTRIB: open the block protocol (§7.5.3.2 rule B). */
static void on_attrib(struct iso14443_4b_listener *l)
{
	l->radio_frame = session_frame(l);
	l->fsd = mimc_isodep_fsx(MIN(l->iso.fsdi, (uint8_t)ISO14443_4B_FSCI_MAX));
	link_reset(l);
	mimc_buf_reset(&l->capdu);
	l->state = ISO14443_4B_LISTENER_ACTIVE;
}

/* One block in ACTIVE state: the block engine. */
static int on_block(struct iso14443_4b_listener *l, const struct mimc_buf *payload,
		    const struct mimc_buf **capdu, enum mimc_step *cmd)
{
	int act = 0;
	int ret;

	*cmd = MIMC_STEP_CONTINUE;
	sync_cfg(l);
	/* DONE: the C-APDU; 0: ignored (the reader times out and recovers); < 0: dropped */
	ret = mimc_isodep_picc_block(&l->link, payload, l->capdu_data, sizeof(l->capdu_data),
				    &l->capdu, capdu, &l->tx, &act);
	if ((act == (int)MIMC_ISODEP_LINK_SEND) || (act == (int)MIMC_ISODEP_LINK_DESELECTED)) {
		ret = transmit(l);
	}
	if (act == (int)MIMC_ISODEP_LINK_DESELECTED) {
		/* §8: S(DESELECT) answered; the card goes to HALT (only WUPB wakes it) */
		l->state = ISO14443_4B_LISTENER_IDLE;
		l->iso.state = ISO14443_3B_LISTENER_HALT;
	}
	return ret;
}

int iso14443_4b_listener_rx(struct iso14443_4b_listener *l, const struct mimc_emul_event *ev,
			    const struct mimc_buf **capdu, enum mimc_step *cmd)
{
	const struct mimc_buf *frame = NULL;
	int ret;

	if ((l == NULL) || (ev == NULL) || (capdu == NULL) || (cmd == NULL)) {
		if (capdu != NULL) {
			*capdu = NULL;
		}
		return -EINVAL;
	}
	*capdu = NULL;
	bind(l);
	ret = iso14443_3b_listener_rx(&l->iso, ev, &frame, cmd);
	if (ret == 0) {
		if ((l->iso.state == ISO14443_3B_LISTENER_ACTIVE) &&
		    (l->state != ISO14443_4B_LISTENER_ACTIVE)) {
			on_attrib(l);
		} else if (l->iso.state != ISO14443_3B_LISTENER_ACTIVE) {
			l->state = ISO14443_4B_LISTENER_IDLE; /* field off or HLTB */
		} else {
			/* still ACTIVE: nothing to do */
		}
	} else if ((ret == 1) && (l->iso.level == MIMC_LEVEL_APDU)) {
		*capdu = frame; /* the chip runs ISO-DEP: a whole C-APDU */
	} else if (ret == 1) {
		ret = on_block(l, frame, capdu, cmd);
		if (ret < 0) {
			*cmd = MIMC_STEP_RESET; /* a send error */
		}
	} else {
		/* a 3B error: dropped, *cmd as set by the 3B listener */
	}
	if (ret < 0) {
		*capdu = NULL;
	}
	return ret;
}

int iso14443_4b_listener_send(struct iso14443_4b_listener *l, struct mimc_buf *rapdu)
{
	size_t n;
	int ret;

	__ASSERT_NO_MSG((l != NULL) && (rapdu != NULL));

	if (l->state != ISO14443_4B_LISTENER_ACTIVE) {
		return -EINVAL;
	}
	if (l->iso.level == MIMC_LEVEL_APDU) {
		return iso14443_3b_listener_send(&l->iso, rapdu); /* bare: the chip frames it */
	}
	n = mimc_buf_size_bytes(rapdu);
	if (n > sizeof(l->rapdu_data)) {
		return -EMSGSIZE;
	}
	bind(l);
	l->link.wtx_pending = false;
	(void)memcpy(l->rapdu_data, mimc_buf_cdata(rapdu), n);
	sync_cfg(l);
	ret = mimc_isodep_picc_send(&l->link, l->rapdu_data, n, &l->tx);
	return (ret > 0) ? transmit(l) : ret;
}

/* The listen hooks L3 reads through protocols/mimc_protocol_listen.h. */
static int iso14443_4b_listen_begin(void *ctx, struct mimc_card *dev, uint8_t level,
				    struct mimc_emul_params *params)
{
	struct iso14443_4b_plain_listener *w = ctx;

	return iso14443_4b_listener_begin(&w->l, &dev->data.iso14443_4b, level, params);
}

/* The status word of a plain card for @p capdu. */
static int iso14443_4b_plain_sw(struct iso14443_4b_plain_listener *w, const struct mimc_buf *capdu)
{
	return mimc_isodep_plain_sw(&w->sw, w->sw_data, w->sw_parity, (uint16_t)sizeof(w->sw_data),
				   capdu);
}

/* Plain 4B: as plain 4A, over the 4B filter. */
static enum mimc_step iso14443_4b_listen_step(void *ctx, const struct mimc_emul_event *ev)
{
	struct iso14443_4b_plain_listener *w = ctx;
	const struct mimc_buf *capdu = NULL;
	enum mimc_step cmd = MIMC_STEP_RESET;
	const int r = iso14443_4b_listener_rx(&w->l, ev, &capdu, &cmd);

	if (r == 1) {
		int ret = iso14443_4b_plain_sw(w, capdu);

		if (ret == 0) {
			ret = iso14443_4b_listener_send(&w->l, &w->sw);
		}
		cmd = (ret == 0) ? MIMC_STEP_CONTINUE : MIMC_STEP_RESET;
	} else if ((r < 0) && (r != -EBADMSG) && (r != -EMSGSIZE)) {
		cmd = MIMC_STEP_RESET;
	} else {
		/* handled by the filter, or a dropped frame: cmd is set */
	}
	return cmd;
}

const struct mimc_protocol_listen_ops iso14443_4b_listen_ops = {
	.begin = iso14443_4b_listen_begin,
	.step = iso14443_4b_listen_step,
};
