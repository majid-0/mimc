/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* ISO-DEP block engine, moved out of iso14443_4a: the PCD rules of the 4A poller and the
 * PICC rules of the 4A listener, re-derived from ISO/IEC 14443-4:2018 s7.5.3 (rules A-E block
 * numbering), s7.5.4.2 (PCD rules 1-6) and s7.5.4.3 (PICC rules 7-13), s7.5.5 chaining, s7.5.6
 * error recovery.
 */

#include "util/mimc_isodep_link.h"

#include <errno.h>
#include <string.h>

#include <zephyr/sys/util.h>

#include "util/mimc_isodep.h"

#define HDR_NO_CID 3U /* PCB + CRC */
#define HDR_CID    4U /* PCB + CID + CRC */
#define WTXM_MASK  0x3FU
#define US_PER_MS  1000U

/* "67 00": a chained C-APDU over apdu_max is answered with it. */
static const uint8_t sw_wrong_len[2] = {0x67U, 0x00U};

static uint16_t room_of(const struct mimc_isodep_link_cfg *cfg)
{
	const uint16_t hdr = cfg->cid_present ? (uint16_t)HDR_CID : (uint16_t)HDR_NO_CID;

	return (cfg->fsx > hdr) ? (uint16_t)(cfg->fsx - hdr) : 1U;
}

static int encode_block(struct mimc_buf *tx, const struct mimc_isodep_link_cfg *cfg, enum mimc_isodep_kind kind,
			uint8_t block_num, const uint8_t *inf, uint16_t len, bool chaining)
{
	const struct mimc_isodep_block b = {
		.kind = kind,
		.block_num = ((kind == MIMC_ISODEP_S_WTX) || (kind == MIMC_ISODEP_S_DESELECT)) ? 0U : block_num,
		.chaining = chaining,
		.cid_present = cfg->cid_present,
		.cid = cfg->cid,
		.inf = inf,
		.inf_len = len,
	};
	int ret = mimc_isodep_encode(tx, &b);

	return (ret == 0) ? (int)MIMC_ISODEP_LINK_SEND : ret;
}

/* ------------------------------------------------------------------------------------------ */
/* PCD                                                                                         */
/* ------------------------------------------------------------------------------------------ */

void mimc_isodep_pcd_init(struct mimc_isodep_pcd *s, const struct mimc_isodep_link_cfg *cfg)
{
	(void)memset(s, 0, sizeof(*s));
	s->cfg = *cfg;
	s->state = MIMC_ISODEP_PCD_IDLE;
}

/* A new block exchange: the retry budgets and the S(WTX) allowance start afresh. */
static void pcd_new_exchange(struct mimc_isodep_pcd *s)
{
	s->retries_left = s->cfg.retries;
	s->resends_left = s->cfg.retries;
	s->wtx_used_us = 0U;
}

/* The I-block of the C-APDU that starts at @p off. */
static int pcd_send_i(struct mimc_isodep_pcd *s, const uint8_t *capdu, size_t n, size_t off, struct mimc_buf *tx)
{
	const size_t left = n - off;
	const uint16_t room = room_of(&s->cfg);
	const uint16_t len = (uint16_t)MIN(left, (size_t)room);
	const bool chaining = (size_t)len < left;
	const int ret = encode_block(tx, &s->cfg, MIMC_ISODEP_I, s->block_num, &capdu[off], len, chaining);

	if (ret > 0) {
		s->tx_off = (uint16_t)off;
		s->last_len = len;
		s->last_chain = chaining;
	}
	return ret;
}

int mimc_isodep_pcd_begin(struct mimc_isodep_pcd *s, const uint8_t *capdu, size_t n, struct mimc_buf *tx,
			 uint32_t *wait_us)
{
	int ret;

	if ((s == NULL) || (capdu == NULL) || (tx == NULL) || (wait_us == NULL) || (n == 0U) ||
	    (n > UINT16_MAX)) {
		return -EINVAL;
	}

	s->state = MIMC_ISODEP_PCD_TX;
	s->rx_len = 0U;
	s->drain = false;
	pcd_new_exchange(s);
	ret = pcd_send_i(s, capdu, n, 0U, tx);
	if (ret > 0) {
		*wait_us = s->cfg.fwt_us;
	} else {
		s->state = MIMC_ISODEP_PCD_IDLE;
	}
	return ret;
}

int mimc_isodep_pcd_deselect(struct mimc_isodep_pcd *s, struct mimc_buf *tx)
{
	if ((s == NULL) || (tx == NULL)) {
		return -EINVAL;
	}
	return encode_block(tx, &s->cfg, MIMC_ISODEP_S_DESELECT, 0U, NULL, 0U, false);
}

int mimc_isodep_link_rx_soft(int ret, const struct mimc_buf *rx_buf, const struct mimc_buf **rx,
			    int *soft)
{
	int out = ret;

	*rx = NULL;
	*soft = 0;
	if (ret == 0) {
		*rx = rx_buf;
	} else if (ret == -EMSGSIZE) {
		*soft = -EBADMSG;
		out = 0;
	} else if ((ret == -ETIMEDOUT) || (ret == -EBADMSG) || (ret == -EIO)) {
		*soft = ret;
		out = 0;
	} else {
		/* not recoverable: as returned */
	}
	return out;
}

int mimc_isodep_pcd_run(struct mimc_isodep_pcd *s, const struct mimc_buf *capdu,
			struct mimc_buf *rapdu, struct mimc_buf *tx, mimc_isodep_pcd_xchg_fn xchg,
			void *ctx)
{
	const uint8_t *c = mimc_buf_cdata(capdu);
	const size_t n = mimc_buf_size_bytes(capdu);
	const struct mimc_buf *rx = NULL;
	size_t len = 0U;
	uint32_t wait = 0U;
	int soft = 0;
	int act;

	act = mimc_isodep_pcd_begin(s, c, n, tx, &wait);
	while (act == (int)MIMC_ISODEP_LINK_SEND) {
		act = xchg(ctx, wait, &rx, &soft);
		if (act == 0) {
			act = mimc_isodep_pcd_on_rx(s, c, n, rx, tx, mimc_buf_data(rapdu),
						   rapdu->capacity, &len, &wait);
		}
	}
	if ((act == -ETIMEDOUT) && (soft != 0)) {
		act = soft; /* the retries ran out on the lower layer's own error: as returned */
	}
	if (act == (int)MIMC_ISODEP_LINK_DONE) {
		act = mimc_buf_set_size_bits(rapdu, (uint16_t)(len * 8U));
	}
	return act;
}

/* Silence, a bad CRC or an invalid block: R(NAK) (R(ACK) while the card chains) up to
 * cfg.retries times (rules 4, 5), then the error. */
static int pcd_recover(struct mimc_isodep_pcd *s, struct mimc_buf *tx, uint32_t *wait_us, int err)
{
	int ret = err;

	if (s->retries_left > 0U) {
		s->retries_left--;
		ret = encode_block(tx, &s->cfg, (s->state == MIMC_ISODEP_PCD_RX) ? MIMC_ISODEP_R_ACK : MIMC_ISODEP_R_NAK,
				   s->block_num, NULL, 0U, false);
		*wait_us = s->cfg.fwt_us;
	}
	return ret;
}

/* S(WTX): answered, bounded in time; the next wait is the grant. */
static int pcd_on_wtx(struct mimc_isodep_pcd *s, const struct mimc_isodep_block *b, struct mimc_buf *tx,
		      uint32_t *wait_us)
{
	const uint8_t wtxm = (uint8_t)(b->inf[0] & WTXM_MASK);
	const uint32_t max_us = s->cfg.wtx_max_ms * US_PER_MS;
	const uint32_t grant = MIN(s->cfg.fwt_us * (uint32_t)wtxm, max_us);
	int ret;

	if ((wtxm == 0U) || (wtxm > MIMC_ISODEP_WTXM_MAX)) {
		ret = -EBADMSG;
	} else if ((s->wtx_used_us + grant) > max_us) {
		ret = -ETIMEDOUT; /* the card keeps asking: budget spent */
	} else {
		s->wtx_used_us += grant;
		*wait_us = grant;
		ret = encode_block(tx, &s->cfg, MIMC_ISODEP_S_WTX, 0U, &wtxm, 1U, false);
	}
	return ret;
}

/* A reply I-block (already checked for its number): toggle (rule 2), collect, ACK or finish. */
static int pcd_on_reply(struct mimc_isodep_pcd *s, const struct mimc_isodep_block *b, struct mimc_buf *tx,
			uint8_t *rapdu, size_t cap, size_t *len, uint32_t *wait_us)
{
	int ret;

	s->block_num ^= 1U;
	if (!s->drain && (b->inf_len > 0U)) {
		if (((size_t)s->rx_len + b->inf_len) <= cap) {
			(void)memcpy(&rapdu[s->rx_len], b->inf, b->inf_len);
			s->rx_len = (uint16_t)(s->rx_len + b->inf_len);
		} else {
			s->drain = true; /* keep draining */
			s->rx_len = 0U;
		}
	}
	if (b->chaining) {
		s->state = MIMC_ISODEP_PCD_RX;
		pcd_new_exchange(s);
		ret = encode_block(tx, &s->cfg, MIMC_ISODEP_R_ACK, s->block_num, NULL, 0U, false);
		*wait_us = s->cfg.fwt_us;
	} else {
		s->state = MIMC_ISODEP_PCD_IDLE;
		*len = s->drain ? 0U : (size_t)s->rx_len;
		ret = s->drain ? -EMSGSIZE : (int)MIMC_ISODEP_LINK_DONE;
	}
	return ret;
}

/* A valid block while we wait for the answer to our I-block. */
static int pcd_on_block_tx(struct mimc_isodep_pcd *s, const uint8_t *capdu, size_t n,
			   const struct mimc_isodep_block *b, struct mimc_buf *tx, uint8_t *rapdu, size_t cap,
			   size_t *len, uint32_t *wait_us)
{
	int ret;

	if (s->last_chain) {
		/* rule 2: an R(ACK) with our number acknowledges the block */
		if (b->kind != MIMC_ISODEP_R_ACK) {
			ret = -EBADMSG;
		} else {
			s->block_num ^= 1U;
			pcd_new_exchange(s);
			ret = pcd_send_i(s, capdu, n, (size_t)s->tx_off + s->last_len, tx);
			*wait_us = s->cfg.fwt_us;
		}
	} else if ((b->kind == MIMC_ISODEP_I) && (b->block_num == s->block_num)) {
		ret = pcd_on_reply(s, b, tx, rapdu, cap, len, wait_us);
	} else {
		ret = -EBADMSG;
	}
	return ret;
}

/* Everything but silence and bad frames. */
static int pcd_on_block(struct mimc_isodep_pcd *s, const uint8_t *capdu, size_t n, const struct mimc_isodep_block *b,
			struct mimc_buf *tx, uint8_t *rapdu, size_t cap, size_t *len, uint32_t *wait_us)
{
	int ret;

	if (b->kind == MIMC_ISODEP_S_WTX) {
		ret = pcd_on_wtx(s, b, tx, wait_us);
	} else if ((b->kind == MIMC_ISODEP_R_ACK) && (b->block_num != s->block_num) &&
		   (s->state == MIMC_ISODEP_PCD_TX)) {
		/* rule 6: the card did not get our I-block: send it again (own budget) */
		if (s->resends_left == 0U) {
			ret = -EBADMSG;
		} else {
			s->resends_left--;
			ret = pcd_send_i(s, capdu, n, s->tx_off, tx);
			*wait_us = s->cfg.fwt_us;
		}
	} else if ((b->kind == MIMC_ISODEP_R_NAK) || (b->kind == MIMC_ISODEP_S_DESELECT)) {
		ret = -EBADMSG; /* a PICC never sends these here */
	} else if (s->state == MIMC_ISODEP_PCD_RX) {
		if ((b->kind == MIMC_ISODEP_I) && (b->block_num == s->block_num)) {
			ret = pcd_on_reply(s, b, tx, rapdu, cap, len, wait_us);
		} else {
			ret = -EBADMSG;
		}
	} else {
		ret = pcd_on_block_tx(s, capdu, n, b, tx, rapdu, cap, len, wait_us);
	}
	return ret;
}

/* Decode a received block; false for a frame that is not whole bytes or not a valid block. */
static bool decode_rx(const struct mimc_buf *rx, struct mimc_isodep_block *b)
{
	bool ok = (mimc_buf_size_bits(rx) % 8U) == 0U;

	if (ok) {
		ok = (mimc_isodep_decode(mimc_buf_cdata(rx), mimc_buf_size_bytes(rx), b) == 0) &&
		     (b->kind != MIMC_ISODEP_INVALID);
	}
	return ok;
}

int mimc_isodep_pcd_on_rx(struct mimc_isodep_pcd *s, const uint8_t *capdu, size_t n, const struct mimc_buf *rx,
			 struct mimc_buf *tx, uint8_t *rapdu, size_t cap, size_t *len, uint32_t *wait_us)
{
	struct mimc_isodep_block b = {.kind = MIMC_ISODEP_INVALID};
	int ret;

	if ((s == NULL) || (capdu == NULL) || (tx == NULL) || (rapdu == NULL) || (len == NULL) ||
	    (wait_us == NULL) || (s->state == MIMC_ISODEP_PCD_IDLE)) {
		return -EINVAL;
	}
	*len = 0U;
	*wait_us = s->cfg.fwt_us;

	if (rx == NULL) {
		ret = pcd_recover(s, tx, wait_us, -ETIMEDOUT);
	} else if (!decode_rx(rx, &b)) {
		ret = pcd_recover(s, tx, wait_us, -EBADMSG); /* a short frame is no ISO-DEP block */
	} else {
		ret = pcd_on_block(s, capdu, n, &b, tx, rapdu, cap, len, wait_us);
	}
	if (ret <= 0) {
		/* an error, or -EMSGSIZE after the drain: the exchange is over */
		s->state = MIMC_ISODEP_PCD_IDLE;
	}
	return ret;
}

/* ------------------------------------------------------------------------------------------ */
/* PICC                                                                                        */
/* ------------------------------------------------------------------------------------------ */

void mimc_isodep_picc_init(struct mimc_isodep_picc *s, const struct mimc_isodep_link_cfg *cfg)
{
	(void)memset(s, 0, sizeof(*s));
	s->cfg = *cfg;
	s->block_num = 1U; /* rule B */
	s->state = MIMC_ISODEP_PICC_NONE;
}

static int picc_block(struct mimc_isodep_picc *s, struct mimc_buf *tx, enum mimc_isodep_kind kind, const uint8_t *inf,
		      uint16_t len, bool chaining)
{
	return encode_block(tx, &s->cfg, kind, s->block_num, inf, len, chaining);
}

/* The R-APDU I-block that starts at @p off (chained when more follows). */
static int picc_send_i_at(struct mimc_isodep_picc *s, struct mimc_buf *tx, uint16_t off)
{
	const uint16_t left = (uint16_t)(s->rsp_len - off);
	const uint16_t n = MIN(left, room_of(&s->cfg));
	const bool chaining = n < left;

	s->state = MIMC_ISODEP_PICC_I;
	s->last_len = n;
	s->last_chain = chaining;
	s->rsp_sent = (uint16_t)(off + n);
	return picc_block(s, tx, MIMC_ISODEP_I, &s->rsp[off], n, chaining);
}

static int picc_send_rack(struct mimc_isodep_picc *s, struct mimc_buf *tx)
{
	s->state = MIMC_ISODEP_PICC_RACK;
	return picc_block(s, tx, MIMC_ISODEP_R_ACK, NULL, 0U, false);
}

/* Rule 11: the last block again. Nothing sent yet: nothing to repeat (0). */
static int picc_retransmit(struct mimc_isodep_picc *s, struct mimc_buf *tx)
{
	int ret = 0;

	if (s->state == MIMC_ISODEP_PICC_I) {
		ret = picc_send_i_at(s, tx, (uint16_t)(s->rsp_sent - s->last_len));
	} else if (s->state == MIMC_ISODEP_PICC_RACK) {
		ret = picc_send_rack(s, tx);
	} else if (s->state == MIMC_ISODEP_PICC_WTX) {
		ret = picc_block(s, tx, MIMC_ISODEP_S_WTX, &s->last_wtxm, 1U, false);
	} else {
		/* nothing sent yet */
	}
	return ret;
}

int mimc_isodep_picc_send(struct mimc_isodep_picc *s, const uint8_t *rapdu, size_t n, struct mimc_buf *tx)
{
	if ((s == NULL) || (rapdu == NULL) || (tx == NULL)) {
		return -EINVAL;
	}
	if (n > MIN((size_t)s->cfg.apdu_max, (size_t)UINT16_MAX)) {
		return -EMSGSIZE;
	}

	s->wtx_pending = false;
	s->rsp = rapdu;
	s->rsp_len = (uint16_t)n;
	return picc_send_i_at(s, tx, 0U);
}

int mimc_isodep_picc_wtx(struct mimc_isodep_picc *s, uint8_t wtxm, struct mimc_buf *tx)
{
	if ((s == NULL) || (tx == NULL) || (wtxm == 0U) || (wtxm > MIMC_ISODEP_WTXM_MAX)) {
		return -EINVAL;
	}

	s->state = MIMC_ISODEP_PICC_WTX;
	s->last_wtxm = wtxm;
	s->wtx_pending = true;
	return picc_block(s, tx, MIMC_ISODEP_S_WTX, &s->last_wtxm, 1U, false);
}

/* §7.1.2.2: with CID support, CID 0 may come with or without the CID field. */
static bool picc_for_us(const struct mimc_isodep_picc *s, const struct mimc_isodep_block *b)
{
	bool ok;

	if (b->cid_present) {
		ok = s->cfg.cid_supported && (b->cid == s->cfg.cid);
	} else {
		ok = !s->cfg.cid_supported || (s->cfg.cid == 0U);
	}
	return ok;
}

static int picc_on_i(struct mimc_isodep_picc *s, const struct mimc_isodep_block *b, uint8_t *capdu, size_t cap,
		     size_t *len, struct mimc_buf *tx)
{
	const size_t room = MIN(cap, (size_t)s->cfg.apdu_max);
	int ret;

	s->block_num = b->block_num; /* rule C: toggled to the received number */
	s->wtx_pending = false;
	if (!s->chain_open) {
		s->cap_len = 0U; /* a new C-APDU */
		s->overflow = false;
	}
	s->chain_open = b->chaining;
	if (!s->overflow && (b->inf_len > 0U)) {
		if (((size_t)s->cap_len + b->inf_len) <= room) {
			(void)memcpy(&capdu[s->cap_len], b->inf, b->inf_len);
			s->cap_len = (uint16_t)(s->cap_len + b->inf_len);
		} else {
			s->overflow = true; /* keep ACKing to the end */
			s->cap_len = 0U;
		}
	}
	if (b->chaining) {
		ret = picc_send_rack(s, tx);
	} else if (s->overflow) {
		s->overflow = false;
		s->cap_len = 0U;
		s->rsp = sw_wrong_len;
		s->rsp_len = (uint16_t)sizeof(sw_wrong_len);
		ret = picc_send_i_at(s, tx, 0U);
	} else {
		*len = s->cap_len;
		ret = (int)MIMC_ISODEP_LINK_DONE;
	}
	return ret;
}

int mimc_isodep_picc_on_rx(struct mimc_isodep_picc *s, const struct mimc_buf *rx, uint8_t *capdu, size_t cap,
			  size_t *len, struct mimc_buf *tx)
{
	struct mimc_isodep_block b;
	int ret = 0;

	if ((s == NULL) || (rx == NULL) || (capdu == NULL) || (len == NULL) || (tx == NULL)) {
		return -EINVAL;
	}
	*len = 0U;
	if (!decode_rx(rx, &b) || !picc_for_us(s, &b)) {
		return 0; /* ignored: the reader times out and recovers (§7.5.4.3) */
	}
	s->cfg.cid_present = b.cid_present; /* answer as addressed (§7.1.2.2) */

	switch (b.kind) {
	case MIMC_ISODEP_I:
		ret = picc_on_i(s, &b, capdu, cap, len, tx);
		break;
	case MIMC_ISODEP_R_ACK:
		if (b.block_num == s->block_num) {
			ret = picc_retransmit(s, tx); /* rule 11 */
		} else if ((s->state == MIMC_ISODEP_PICC_I) && s->last_chain) {
			s->block_num ^= 1U; /* rule 13: chaining continues */
			ret = picc_send_i_at(s, tx, s->rsp_sent);
		} else {
			/* nothing to continue: ignored */
		}
		break;
	case MIMC_ISODEP_R_NAK:
		ret = (b.block_num == s->block_num) ? picc_retransmit(s, tx) /* rule 11 */
						     : picc_send_rack(s, tx);  /* rule 12 */
		break;
	case MIMC_ISODEP_S_WTX:
		if (s->wtx_pending) {
			s->wtx_pending = false;
			*len = s->cap_len; /* the child answers now */
			ret = (int)MIMC_ISODEP_LINK_DONE;
		}
		break;
	case MIMC_ISODEP_S_DESELECT: /* §8 */
		ret = picc_block(s, tx, MIMC_ISODEP_S_DESELECT, NULL, 0U, false);
		ret = (ret > 0) ? (int)MIMC_ISODEP_LINK_DESELECTED : ret;
		break;
	default: /* MIMC_ISODEP_INVALID is filtered above: never here */
		ret = 0;
		break;
	}
	return ret;
}

struct mimc_isodep_link_cfg mimc_isodep_pcd_cfg(uint16_t fsc, uint16_t radio_frame,
						uint16_t block_size, uint8_t retries,
						uint32_t wtx_max_ms, uint32_t fwt_us)
{
	const struct mimc_isodep_link_cfg cfg = {
		.fsx = MIN(MIN(fsc, radio_frame), block_size),
		.retries = retries,
		.wtx_max_ms = wtx_max_ms,
		.fwt_us = fwt_us,
	};

	return cfg;
}

int mimc_isodep_picc_block(struct mimc_isodep_picc *s, const struct mimc_buf *rx,
			  uint8_t *capdu_data, size_t cap, struct mimc_buf *capdu_buf,
			  const struct mimc_buf **capdu,
			  struct mimc_buf *tx, int *act)
{
	size_t len = 0U;
	int ret;

	*act = mimc_isodep_picc_on_rx(s, rx, capdu_data, cap, &len, tx);
	if (*act == (int)MIMC_ISODEP_LINK_DONE) {
		ret = mimc_buf_set_size_bits(capdu_buf, (uint16_t)(len * 8U));
		if (ret == 0) {
			*capdu = capdu_buf;
			ret = 1;
		}
	} else {
		ret = *act;
	}
	return ret;
}

/* ISO/IEC 7816-4 status words of a plain card: SELECT has no file or application to
 * select, any other command is not supported.
 */
#define PLAIN_INS_SELECT     0xA4U
#define PLAIN_SW_NOT_FOUND_1 0x6AU
#define PLAIN_SW_NOT_FOUND_2 0x82U
#define PLAIN_SW_NO_INS_1    0x6DU
#define PLAIN_SW_NO_INS_2    0x00U
#define PLAIN_SW_LEN         2U

int mimc_isodep_plain_sw(struct mimc_buf *sw, uint8_t *data, uint8_t *parity, uint16_t cap,
			const struct mimc_buf *capdu)
{
	const bool select = (mimc_buf_size_bytes(capdu) >= 2U) &&
			    (mimc_buf_cdata(capdu)[1] == PLAIN_INS_SELECT);
	const uint8_t status[PLAIN_SW_LEN] = {
		select ? PLAIN_SW_NOT_FOUND_1 : PLAIN_SW_NO_INS_1,
		select ? PLAIN_SW_NOT_FOUND_2 : PLAIN_SW_NO_INS_2,
	};

	*sw = (struct mimc_buf){.data = data, .parity = parity, .capacity = cap, .size_bits = 0U};
	return mimc_buf_set(sw, status, sizeof(status));
}
