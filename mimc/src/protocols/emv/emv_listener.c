/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* EMV card emulation: replays the stored read model verbatim. It
 * answers SELECT (Book 1 §11.3), GET PROCESSING OPTIONS in format 1 only
 * (Book 3 §6.5.8.4) and READ RECORD (Book 3 §6.5.11) from the model;
 * GENERATE AC and every other command answer 6D 00 with no data. Nothing is
 * computed: there is no cryptogram, signature or key in this module.
 * Card data is never logged.
 */

#include <errno.h>
#include <string.h>

#include <zephyr/sys/__assert.h>
#include <zephyr/sys/util.h>

#include "emv_priv.h"
#include "emv_listener.h"
#include "util/mimc_apdu.h"
#include "protocols/mimc_protocol_listen.h"

#define CLA_ISO 0x00U
#define CLA_EMV 0x80U
#define INS_SELECT      0xA4U
#define INS_GPO         0xA8U
#define INS_READ_RECORD 0xB2U
#define P1_BY_NAME 0x04U
#define P2_FIRST   0x00U
#define P2_REF_MASK 0x07U
#define P2_SFI_REC  0x04U
#define AIP_LEN 2U
#define AFL_ENTRY 4U
#define TAG_TRACK2      0x57U   /* Track 2 Equivalent Data (Book 3 Annex A) */
#define TAG_TRACK2_DATA 0x9F6BU /* Track 2 Data */
#define TRACK2_SEPARATOR 0x0DU  /* field separator D */
#define TRACK2_YYMM_SC   7U     /* expiry YYMM (4 nibbles) and service code (3) */
#define TAG_TRACK1       0x56U   /* Track 1 Equivalent Data */
#define TAG_TRACK1_DD    0x9F1FU /* Track 1 Discretionary Data */
#define TAG_TRACK2_DD    0x9F20U /* Track 2 Discretionary Data */
#define TRACK1_SEPARATOR 0x5EU   /* '^' */
#define TRACK1_YYMM_SC   7U      /* YYMM (4 characters) and service code (3) */

static const uint8_t ppse_name[] = {'2', 'P', 'A', 'Y', '.', 'S', 'Y', 'S',
				    '.', 'D', 'D', 'F', '0', '1'};

static void wire(struct emv_listener *l)
{
	l->rsp.data = l->rsp_data;
	l->rsp.parity = l->rsp_parity;
	l->rsp.capacity = sizeof(l->rsp_data);
}

static bool model_ok(const struct emv_data *c)
{
	bool ok = (c->ppse_len <= EMV_FCI_MAX) && (c->aid_len <= EMV_AID_MAX) &&
		  (c->app_fci_len <= EMV_FCI_MAX) && (c->gpo_data_len <= (EMV_PDOL_MAX + 2U)) &&
		  (c->gpo_rsp_len <= EMV_GPO_MAX) && (c->afl_len <= EMV_AFL_MAX) &&
		  ((c->afl_len % AFL_ENTRY) == 0U) &&
		  (c->record_count <= (uint8_t)CONFIG_MIMC_EMV_MAX_RECORDS);

	/* Nothing replayed holds a cryptogram tag at any
	 * depth, and every TLV value walks (the track data mask needs it)
	 */
	if (ok) {
		ok = !emv_tlv_has_cryptogram(c->ppse_fci, c->ppse_len);
	}
	if (ok) {
		ok = !emv_tlv_has_cryptogram(c->app_fci, c->app_fci_len);
	}
	if (ok) {
		ok = !emv_tlv_has_cryptogram(c->gpo_rsp, c->gpo_rsp_len);
	}
	for (uint8_t i = 0U; ok && (i < c->record_count); i++) {
		ok = (c->record[i].len <= (uint16_t)CONFIG_MIMC_EMV_RECORD_MAX);
		if (ok) {
			ok = !emv_tlv_has_cryptogram(c->record[i].data, c->record[i].len);
		}
	}
	return ok;
}

/* Zero every nibble of @p v from nibble @p start on, but a final F filler. */
static void zero_nibbles_from(uint8_t *v, size_t len, size_t start)
{
	const size_t nibbles = len * 2U;

	for (size_t k = start; k < nibbles; k++) {
		const bool last_filler = (k == (nibbles - 1U)) && ((v[k / 2U] & 0x0FU) == 0x0FU);

		if (last_filler) {
			/* the F filler of an odd digit count stays */
		} else if ((k % 2U) == 0U) {
			v[k / 2U] &= 0x0FU;
		} else {
			v[k / 2U] &= 0xF0U;
		}
	}
}

/* Zero the discretionary data of a track 2 value (tag 57 or 9F6B):
 * every nibble after the separator D, YYMM and the service code, but a
 * final F filler. A value without a separator is zeroed whole. */
static void zero_track2(uint8_t *v, size_t len)
{
	const size_t nibbles = len * 2U;
	size_t start = 0U; /* no separator: zero everything */
	bool found = false;

	for (size_t k = 0U; (!found) && (k < nibbles); k++) {
		const uint8_t nib = ((k % 2U) == 0U) ? (uint8_t)(v[k / 2U] >> 4U)
						     : (uint8_t)(v[k / 2U] & 0x0FU);

		if (nib == TRACK2_SEPARATOR) {
			start = k + 1U + TRACK2_YYMM_SC;
			found = true;
		}
	}
	zero_nibbles_from(v, len, start);
}

/* Track 1 Equivalent Data (tag 56, ans): "B" PAN "^"
 * name "^" YYMM, service code, discretionary data. The characters after the
 * second "^", YYMM and the service code become '0'; a value without two
 * "^" becomes all '0'. */
static void zero_track1(uint8_t *v, size_t len)
{
	size_t start = 0U;
	uint32_t carets = 0U;

	for (size_t i = 0U; (carets < 2U) && (i < len); i++) {
		if (v[i] == TRACK1_SEPARATOR) {
			carets++;
			if (carets == 2U) {
				start = i + 1U + TRACK1_YYMM_SC;
			}
		}
	}
	for (size_t i = start; i < len; i++) {
		v[i] = (uint8_t)'0';
	}
}

/* Mask every tag 57 / 9F6B (track 2), 56 (track 1), 9F1F (track 1
 * discretionary data, ans: all '0') and 9F20 (track 2 discretionary data,
 * cn: all nibbles 0, an F filler kept) in @p buf (a replayed FCI or record,
 * walked by model_ok, so it parses). */
static void mask_track2(uint8_t *buf, size_t n)
{
	struct emv_tlv_iter it;
	struct emv_tlv t = {0};

	emv_tlv_iter_init(&it, buf, n);
	while (emv_tlv_iter_next(&it, &t) == 0) {
		if ((t.tag == TAG_TRACK2) || (t.tag == TAG_TRACK2_DATA)) {
			zero_track2(&buf[t.val], t.len);
		} else if (t.tag == TAG_TRACK1) {
			zero_track1(&buf[t.val], t.len);
		} else if (t.tag == TAG_TRACK1_DD) {
			(void)memset(&buf[t.val], (int)'0', t.len);
		} else if (t.tag == TAG_TRACK2_DD) {
			zero_nibbles_from(&buf[t.val], t.len, 0U);
		} else {
			/* not a track */
		}
	}
}

int emv_listener_begin(struct emv_listener *l, const struct emv_data *card, uint8_t level,
		       struct mimc_emul_params *params_out)
{
	int ret;

	__ASSERT_NO_MSG((l != NULL) && (card != NULL) && (params_out != NULL));

	(void)memset(l, 0, sizeof(*l));
	if (!model_ok(card)) {
		return -EINVAL; /* fail closed: a corrupt model is never replayed */
	}
	ret = iso14443_4a_listener_begin(&l->iso, &card->iso14443_4a, level, params_out);
	if (ret == 0) {
		l->card = card;
		l->session = EMV_SESSION_IDLE;
		wire(l);
	}
	return ret;
}

/* Send @p data then @p sw; a reply over the link's APDU bound is 67 00. */
static int respond(struct emv_listener *l, const uint8_t *data, size_t n, uint16_t sw)
{
	const size_t bound = iso14443_4a_listener_apdu_max(&l->iso);
	int ret;

	if ((n + 2U) > bound) {
		ret = mimc_apdu_rsp(&l->rsp, NULL, 0U, MIMC_SW_WRONG_LENGTH);
	} else {
		ret = mimc_apdu_rsp(&l->rsp, data, n, sw);
		if ((ret == 0) && (n > 0U)) {
			mask_track2(mimc_buf_data(&l->rsp), n); /* the copy, never the model */
		}
	}
	if (ret == 0) {
		ret = iso14443_4a_listener_send(&l->iso, &l->rsp);
	}
	return ret;
}

static int on_select(struct emv_listener *l, const struct mimc_apdu *c)
{
	const struct emv_data *d = l->card;
	const bool by_name = (c->p1 == P1_BY_NAME) && (c->p2 == P2_FIRST);

	if (by_name && (d->ppse_len > 0U) && (c->lc == sizeof(ppse_name)) &&
	    (memcmp(c->data, ppse_name, sizeof(ppse_name)) == 0)) {
		l->session = EMV_SESSION_PPSE;
		return respond(l, d->ppse_fci, d->ppse_len, MIMC_SW_OK);
	}
	if (by_name && (d->aid_len > 0U) && (d->app_fci_len > 0U) && (c->lc == d->aid_len) &&
	    (memcmp(c->data, d->aid, d->aid_len) == 0)) {
		l->session = EMV_SESSION_APP;
		return respond(l, d->app_fci, d->app_fci_len, MIMC_SW_OK);
	}
	l->session = EMV_SESSION_IDLE;
	return respond(l, NULL, 0U, MIMC_SW_FILE_NOT_FOUND);
}

static int on_gpo(struct emv_listener *l)
{
	const struct emv_data *d = l->card;
	uint8_t fmt1[2U + AIP_LEN + EMV_AFL_MAX];

	if (l->session != EMV_SESSION_APP) {
		return respond(l, NULL, 0U, MIMC_SW_CONDITIONS_NOT_SAT);
	}
	if (d->gpo_rsp_len == 0U) {
		/* no GPO response was captured (the card refused us): answer as it
		 * did, never an invented one
		 */
		return respond(l, NULL, 0U, MIMC_SW_CONDITIONS_NOT_SAT);
	}
	l->session = EMV_SESSION_GPO;
	if (d->gpo_rsp[0] == EMV_TAG_RSP_FMT1) {
		return respond(l, d->gpo_rsp, d->gpo_rsp_len, MIMC_SW_OK); /* verbatim */
	}
	/* Format 2 is never replayed (it may carry a cryptogram); 80 L AIP AFL from the model */
	fmt1[0] = EMV_TAG_RSP_FMT1;
	fmt1[1] = (uint8_t)(AIP_LEN + d->afl_len);
	(void)memcpy(&fmt1[2], d->aip, AIP_LEN);
	(void)memcpy(&fmt1[2U + AIP_LEN], d->afl_data, d->afl_len);
	return respond(l, fmt1, 2U + AIP_LEN + (size_t)d->afl_len, MIMC_SW_OK);
}

static int on_read_record(struct emv_listener *l, const struct mimc_apdu *c)
{
	const struct emv_data *d = l->card;
	const uint8_t sfi = (uint8_t)(c->p2 >> 3U);

	if (l->session != EMV_SESSION_GPO) {
		return respond(l, NULL, 0U, MIMC_SW_CONDITIONS_NOT_SAT);
	}
	if ((c->p2 & P2_REF_MASK) != P2_SFI_REC) {
		return respond(l, NULL, 0U, MIMC_SW_WRONG_P1P2);
	}
	for (uint8_t i = 0U; i < d->record_count; i++) {
		const struct emv_record *r = &d->record[i];

		if ((r->sfi == sfi) && (r->number == c->p1)) {
			return respond(l, r->data, r->len, MIMC_SW_OK);
		}
	}
	return respond(l, NULL, 0U, MIMC_SW_RECORD_NOT_FOUND);
}

static int answer(struct emv_listener *l, const struct mimc_buf *in)
{
	struct mimc_apdu c;
	int ret;

	if (mimc_apdu_parse(mimc_buf_cdata(in), mimc_buf_size_bytes(in), &c) != 0) {
		ret = respond(l, NULL, 0U, MIMC_SW_INS_NOT_SUPPORTED);
	} else if ((c.cla == CLA_ISO) && (c.ins == INS_SELECT)) {
		ret = on_select(l, &c);
	} else if ((c.cla == CLA_EMV) && (c.ins == INS_GPO)) {
		ret = on_gpo(l);
	} else if ((c.cla == CLA_ISO) && (c.ins == INS_READ_RECORD)) {
		ret = on_read_record(l, &c);
	} else {
		/* GENERATE AC (80 AE), INTERNAL AUTHENTICATE, GET CHALLENGE,
		 * COMPUTE CRYPTOGRAPHIC CHECKSUM, anything else: replay only,
		 * no cryptogram. The session is unchanged.
		 */
		ret = respond(l, NULL, 0U, MIMC_SW_INS_NOT_SUPPORTED);
	}
	return ret;
}

enum mimc_step emv_listener_step(struct emv_listener *l, const struct mimc_emul_event *ev)
{
	const struct mimc_buf *in = NULL;
	enum mimc_step cmd = MIMC_STEP_CONTINUE;

	__ASSERT_NO_MSG((l != NULL) && (ev != NULL) && (l->card != NULL));

	wire(l);
	if (iso14443_4a_listener_rx(&l->iso, ev, &in, &cmd) == 1) {
		cmd = (answer(l, in) == 0) ? MIMC_STEP_CONTINUE : MIMC_STEP_RESET;
	}
	if (l->iso.state != ISO14443_4A_LISTENER_ACTIVE) {
		l->session = EMV_SESSION_IDLE; /* DESELECT, HLTA, field off */
	}
	return cmd;
}

/* The listen hooks L3 reads through protocols/mimc_protocol_listen.h. */
static int emv_listen_begin(void *ctx, struct mimc_card *dev, uint8_t level,
			    struct mimc_emul_params *params)
{
	return emv_listener_begin(ctx, &dev->data.emv, level, params);
}

static enum mimc_step emv_listen_step(void *ctx, const struct mimc_emul_event *ev)
{
	return emv_listener_step(ctx, ev);
}

const struct mimc_protocol_listen_ops emv_listen_ops = {
	.begin = emv_listen_begin,
	.step = emv_listen_step,
};
