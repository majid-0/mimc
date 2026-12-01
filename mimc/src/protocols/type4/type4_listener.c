/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* Type 4 Tag card emulation. The decision table is the NFC Forum T4T v2.0
 * command set on ISO/IEC 7816-4 status words: NDEF Tag Application Select
 * (SELECT by name, v2 and v1 AIDs), CC Select and NDEF Select (SELECT by
 * file id), ReadBinary, UpdateBinary. No statics, no k_work, no vtable;
 * Flipper lib/nfc/protocols/type_4_tag/
 * type_4_tag_listener_i.c:28-120 (SELECT) as behavioural reference.
 *
 * The NDEF file the reader sees is NLEN (the bytes the model holds,
 * ndef_read) followed by ndef[]; its size is ndef_max_len. A write to the
 * NLEN bytes sets ndef_len and ndef_read (the phone's write order is NLEN 0,
 * data, NLEN n). */

#include <errno.h>
#include <string.h>

#include <zephyr/sys/__assert.h>
#include <zephyr/sys/util.h>

#include "util/mimc_apdu.h"
#include "protocols/type4/type4_priv.h"
#include "protocols/type4/type4_listener.h"
#include "protocols/mimc_protocol_listen.h"

#define NDEF_MAX ((uint32_t)CONFIG_MIMC_TYPE4_NDEF_MAX)
#define APDU_MAX ((uint32_t)CONFIG_MIMC_ISO14443_4A_APDU_MAX)

/* The CC (15 B) and its status word must fit one R-APDU. */
BUILD_ASSERT(CONFIG_MIMC_ISO14443_4A_APDU_MAX >= 17,
	     "MIMC_ISO14443_4A_APDU_MAX must hold a CC read (17 bytes)");

#define INS_SELECT  0xA4U
#define INS_READ    0xB0U
#define INS_READ_ODO   0xB1U
#define INS_UPDATE  0xD6U
#define INS_UPDATE_ODO 0xD7U

#define P1_BY_ID      0x00U
#define P1_BY_EF_ID   0x02U
#define P1_BY_NAME    0x04U
#define P1_SHORT_EF   0x80U /* READ/UPDATE BINARY: P1 bit 8 = short EF id, not an offset */
#define P2_FIRST      0x00U
#define P2_NO_FCI     0x0CU

#define NAME_LEN 7U
static const uint8_t aid_v2[NAME_LEN] = {0xD2, 0x76, 0x00, 0x00, 0x85, 0x01, 0x01};
static const uint8_t aid_v1[NAME_LEN] = {0xD2, 0x76, 0x00, 0x00, 0x85, 0x01, 0x00};

#define CC_MLE_OFF 3U /* CC file layout (type4.c) */
#define CC_MLC_OFF 5U

static uint16_t clamp16(uint16_t v, uint16_t dflt, uint16_t hi)
{
	uint16_t r = v;

	if (r == 0U) {
		r = dflt;
	}
	return (r > hi) ? hi : r;
}

/* Emulation defaults for what a model built by hand or read from a real card
 * leaves out, clamped to what this listener can carry. */
static void normalise(struct type4_data *c, uint16_t bound)
{
	const uint16_t mle_cap = (uint16_t)(bound - 2U);
	const uint16_t mlc_cap = (uint16_t)MIN(255U, (uint32_t)bound - 5U);

	if ((c->t4t_version >> 4) == 0U) {
		c->t4t_version = TYPE4_VERSION_DEFAULT;
	}
	c->mle = clamp16(c->mle, TYPE4_MLE_DEFAULT, mle_cap);
	c->mlc = clamp16(c->mlc, TYPE4_MLC_DEFAULT, mlc_cap);
	if (!type4_file_id_ok(c->ndef_file_id)) {
		c->ndef_file_id = TYPE4_NDEF_FILE_ID_DEFAULT;
	}
	if ((c->ndef_max_len < 5U) || (c->ndef_max_len > TYPE4_NDEF_FILE_MAX)) {
		c->ndef_max_len = TYPE4_NDEF_FILE_MAX; /* the file cannot outgrow ndef[] */
	}
}

int type4_listener_begin(struct type4_listener *l, struct type4_data *card, uint8_t level,
			 struct mimc_emul_params *params_out)
{
	int ret;

	__ASSERT_NO_MSG((l != NULL) && (card != NULL) && (params_out != NULL));

	ret = iso14443_4a_listener_begin(&l->iso, &card->iso14443_4a, level, params_out);
	if (ret == 0) {
		l->card = card;
		l->selected = TYPE4_SEL_NONE;
		l->dirty = false;
		l->rsp.data = l->rsp_data;
		l->rsp.parity = l->rsp_parity;
		l->rsp.capacity = (uint16_t)CONFIG_MIMC_ISO14443_4A_APDU_MAX;
		l->rsp.size_bits = 0U;
		normalise(card, iso14443_4a_listener_apdu_max(&l->iso));
	}
	return ret;
}

/* ---- responses ---- */

static int send_rsp(struct type4_listener *l, uint16_t sw)
{
	int ret = mimc_buf_append_byte(&l->rsp, (uint8_t)(sw >> 8));

	if (ret == 0) {
		ret = mimc_buf_append_byte(&l->rsp, (uint8_t)(sw & 0xFFU));
	}
	if (ret == 0) {
		ret = iso14443_4a_listener_send(&l->iso, &l->rsp);
	}
	return ret;
}

static int send_sw(struct type4_listener *l, uint16_t sw)
{
	mimc_buf_reset(&l->rsp);
	return send_rsp(l, sw);
}

/* ---- SELECT ---- */

static int do_select(struct type4_listener *l, const struct mimc_apdu *a)
{
	uint16_t sw = MIMC_SW_FILE_NOT_FOUND;
	const bool p2_ok = (a->p2 == P2_FIRST) || (a->p2 == P2_NO_FCI);

	if (a->p1 == P1_BY_NAME) {
		if (!p2_ok) {
			sw = MIMC_SW_WRONG_P1P2;
		} else if ((a->lc == NAME_LEN) && ((memcmp(a->data, aid_v2, NAME_LEN) == 0) ||
						   (memcmp(a->data, aid_v1, NAME_LEN) == 0))) {
			l->selected = TYPE4_SEL_NONE; /* a new application: no current file */
			sw = MIMC_SW_OK;
		} else {
			/* 6A82 */
		}
	} else if (((a->p1 == P1_BY_ID) || (a->p1 == P1_BY_EF_ID)) && p2_ok) {
		if (a->lc != 2U) {
			sw = MIMC_SW_WRONG_LENGTH;
		} else {
			const uint16_t id = (uint16_t)(((uint16_t)a->data[0] << 8) | a->data[1]);

			if (id == TYPE4_CC_FILE_ID) {
				l->selected = TYPE4_SEL_CC;
				sw = MIMC_SW_OK;
			} else if (id == l->card->ndef_file_id) {
				l->selected = TYPE4_SEL_NDEF;
				sw = MIMC_SW_OK;
			} else {
				/* 6A82 */
			}
		}
	} else {
		sw = MIMC_SW_WRONG_P1P2;
	}
	return send_sw(l, sw);
}

/* ---- READ BINARY ---- */

/* Append @p n bytes of the NDEF file from @p off to l->rsp: NLEN (the bytes
 * the model holds), then ndef[]. */
static int append_ndef(struct type4_listener *l, uint32_t off, uint32_t n)
{
	const uint16_t nlen = l->card->ndef_read;
	uint32_t at = off;
	uint32_t left = n;
	int ret = 0;

	while ((ret == 0) && (left > 0U) && (at < TYPE4_NLEN_SIZE)) {
		ret = mimc_buf_append_byte(&l->rsp, (at == 0U) ? (uint8_t)(nlen >> 8)
							       : (uint8_t)(nlen & 0xFFU));
		at++;
		left--;
	}
	if ((ret == 0) && (left > 0U)) {
		ret = mimc_buf_append(&l->rsp, &l->card->ndef[at - TYPE4_NLEN_SIZE], left);
	}
	return ret;
}

/* The CC the reader sees: the model's, with MLe and MLc clamped to the live APDU
 * bound. type4_listener_begin may run outside the session (no radio: the bound
 * then falls back to MIMC_MAX_FRAME), so the chip's real max_frame is only
 * known here. */
static int build_cc(const struct type4_listener *l, uint8_t cc[TYPE4_CC_SIZE])
{
	const uint32_t bound = iso14443_4a_listener_apdu_max(&l->iso);
	const uint16_t mle = (uint16_t)MIN((uint32_t)l->card->mle, bound - 2U);
	const uint16_t mlc = (uint16_t)MIN((uint32_t)l->card->mlc, MIN(255U, bound - 5U));
	const int ret = (bound < (TYPE4_CC_SIZE + 2U)) ? -EINVAL : type4_cc_build(l->card, cc);

	if (ret == 0) {
		cc[CC_MLE_OFF] = (uint8_t)(mle >> 8); /* both stay >= 15 / 1: BUILD_ASSERT above */
		cc[CC_MLE_OFF + 1U] = (uint8_t)(mle & 0xFFU);
		cc[CC_MLC_OFF] = (uint8_t)(mlc >> 8);
		cc[CC_MLC_OFF + 1U] = (uint8_t)(mlc & 0xFFU);
	}
	return ret;
}

static int do_read(struct type4_listener *l, const struct mimc_apdu *a)
{
	const struct type4_data *c = l->card;
	uint8_t cc[TYPE4_CC_SIZE] = {0U};
	uint16_t sw = MIMC_SW_OK;
	uint32_t flen = 0U;
	uint32_t off = (((uint32_t)a->p1 << 8) | a->p2);
	uint32_t n = 0U;
	int ret;
	const int cc_ret = (l->selected == TYPE4_SEL_CC) ? build_cc(l, cc) : 0;

	if (l->selected == TYPE4_SEL_NONE) {
		sw = MIMC_SW_NO_EF;
	} else if ((a->p1 & P1_SHORT_EF) != 0U) {
		sw = MIMC_SW_FUNC_NOT_SUPPORTED;
	} else if (!a->has_le) {
		sw = MIMC_SW_WRONG_LENGTH;
	} else if ((l->selected == TYPE4_SEL_NDEF) && (c->read_lock != TYPE4_ACCESS_OPEN)) {
		sw = MIMC_SW_SECURITY_STATUS;
	} else if ((l->selected == TYPE4_SEL_CC) && (cc_ret != 0)) {
		sw = MIMC_SW_CONDITIONS_NOT_SAT; /* a model whose values the CC cannot carry */
	} else {
		flen = (l->selected == TYPE4_SEL_CC) ? TYPE4_CC_SIZE : (uint32_t)c->ndef_max_len;
		if (off >= flen) {
			sw = MIMC_SW_WRONG_OFFSET;
		} else {
			const uint32_t bound = (uint32_t)iso14443_4a_listener_apdu_max(&l->iso) - 2U;

			n = MIN(MIN(a->le, flen - off), MIN((uint32_t)c->mle, bound));
		}
	}
	if (sw != MIMC_SW_OK) {
		ret = send_sw(l, sw);
	} else {
		mimc_buf_reset(&l->rsp);
		ret = (l->selected == TYPE4_SEL_CC) ? mimc_buf_append(&l->rsp, &cc[off], n)
						    : append_ndef(l, off, n);
		/* n is bounded by the APDU buffer, so the append cannot fail */
		ret = (ret == 0) ? send_rsp(l, MIMC_SW_OK) : send_sw(l, MIMC_SW_WRONG_LENGTH);
	}
	return ret;
}

/* ---- UPDATE BINARY ---- */

static uint16_t update_check(const struct type4_listener *l, const struct mimc_apdu *a)
{
	const struct type4_data *c = l->card;
	uint16_t sw = MIMC_SW_OK;

	if (l->selected == TYPE4_SEL_NONE) {
		sw = MIMC_SW_NO_EF;
	} else if ((l->selected == TYPE4_SEL_CC) || (c->write_lock != TYPE4_ACCESS_OPEN)) {
		sw = MIMC_SW_CONDITIONS_NOT_SAT;
	} else if ((a->p1 & P1_SHORT_EF) != 0U) {
		sw = MIMC_SW_FUNC_NOT_SUPPORTED;
	} else if ((a->lc == 0U) || (a->data == NULL) || (a->lc > c->mlc)) {
		sw = MIMC_SW_WRONG_LENGTH;
	} else if ((((uint32_t)a->p1 << 8) | a->p2) + a->lc > (uint32_t)c->ndef_max_len) {
		sw = MIMC_SW_WRONG_LENGTH; /* past the end of the file */
	} else {
		/* ok */
	}
	return sw;
}

static int do_update(struct type4_listener *l, const struct mimc_apdu *a)
{
	struct type4_data *c = l->card;
	uint16_t sw = update_check(l, a);
	const uint32_t off = (((uint32_t)a->p1 << 8) | a->p2);
	uint8_t nlen_b[TYPE4_NLEN_SIZE] = {(uint8_t)(c->ndef_read >> 8),
					   (uint8_t)(c->ndef_read & 0xFFU)};
	const bool touches_nlen = (off < TYPE4_NLEN_SIZE);

	if ((sw == MIMC_SW_OK) && touches_nlen) {
		for (uint32_t i = 0U; (i < a->lc) && ((off + i) < TYPE4_NLEN_SIZE); i++) {
			nlen_b[off + i] = a->data[i];
		}
		if ((uint32_t)((uint32_t)(nlen_b[0] << 8) | nlen_b[1]) >
		    ((uint32_t)c->ndef_max_len - TYPE4_NLEN_SIZE)) {
			sw = MIMC_SW_WRONG_LENGTH; /* more than the file holds: nothing written */
		}
	}
	if (sw == MIMC_SW_OK) {
		for (uint32_t i = MAX(off, (uint32_t)TYPE4_NLEN_SIZE); i < (off + a->lc); i++) {
			c->ndef[i - TYPE4_NLEN_SIZE] = a->data[i - off];
		}
		if (touches_nlen) {
			c->ndef_len = (uint16_t)(((uint16_t)nlen_b[0] << 8) | nlen_b[1]);
			c->ndef_read = c->ndef_len;
		}
		l->dirty = true;
	}
	return send_sw(l, sw);
}

/* ---- dispatch ---- */

static int on_capdu(struct type4_listener *l, const struct mimc_buf *capdu)
{
	struct mimc_apdu a;
	int ret;

	if (mimc_apdu_parse(mimc_buf_cdata(capdu), mimc_buf_size_bytes(capdu), &a) != 0) {
		ret = send_sw(l, MIMC_SW_WRONG_LENGTH);
	} else if (a.cla != 0x00U) {
		ret = send_sw(l, MIMC_SW_CLA_NOT_SUPPORTED);
	} else {
		switch (a.ins) {
		case INS_SELECT:
			ret = do_select(l, &a);
			break;
		case INS_READ:
			ret = do_read(l, &a);
			break;
		case INS_UPDATE:
			ret = do_update(l, &a);
			break;
		case INS_READ_ODO:
		case INS_UPDATE_ODO:
			ret = send_sw(l, MIMC_SW_FUNC_NOT_SUPPORTED); /* no ODO */
			break;
		default:
			ret = send_sw(l, MIMC_SW_INS_NOT_SUPPORTED);
			break;
		}
	}
	return ret;
}

enum mimc_step type4_listener_step(struct type4_listener *l, const struct mimc_emul_event *ev)
{
	const struct mimc_buf *capdu = NULL;
	enum mimc_step cmd = MIMC_STEP_CONTINUE;
	int r;

	__ASSERT_NO_MSG((l != NULL) && (ev != NULL));

	if ((ev->type == MIMC_EMUL_EV_ACTIVATED) || (ev->type == MIMC_EMUL_EV_FIELD_ON)) {
		l->selected = TYPE4_SEL_NONE; /* a new reader: nothing selected */
	}
	r = iso14443_4a_listener_rx(&l->iso, ev, &capdu, &cmd);
	if (r == 1) {
		const int s = on_capdu(l, capdu);

		/* A reply that missed its window is the reader's retry; any other send
		 * failure drops the session (as the Ultralight listener). */
		cmd = ((s == 0) || (s == -ETIMEDOUT)) ? MIMC_STEP_CONTINUE : MIMC_STEP_RESET;
	} else if ((r < 0) || (cmd != MIMC_STEP_CONTINUE)) {
		l->selected = TYPE4_SEL_NONE; /* SLEEP (field off, HLTA, DESELECT) or RESET */
	} else {
		/* handled by the 4A filter */
	}
	return cmd;
}

/* The listen hooks L3 reads through protocols/mimc_protocol_listen.h. */
static int type4_listen_begin(void *ctx, struct mimc_card *dev, uint8_t level,
			      struct mimc_emul_params *params)
{
	return type4_listener_begin(ctx, &dev->data.type4, level, params);
}

static enum mimc_step type4_listen_step(void *ctx, const struct mimc_emul_event *ev)
{
	return type4_listener_step(ctx, ev);
}

static bool type4_listen_dirty(const void *ctx)
{
	const struct type4_listener *l = ctx;

	return l->dirty;
}

const struct mimc_protocol_listen_ops type4_listen_ops = {
	.begin = type4_listen_begin,
	.step = type4_listen_step,
	.dirty = type4_listen_dirty,
};
