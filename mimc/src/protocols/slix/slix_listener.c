/*
 * Derived from Flipper Zero firmware (GPL-3.0-only; its file has no copyright line):
 * lib/nfc/protocols/slix/slix_i.h
 * Modified by Majid Ahmed, 2026: rewritten for Zephyr and MIMC; the upstream table is kept.
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-only
 */

/* SLIX card emulation, from the SL2S2002 / SL2S2602 datasheets; Flipper
 * slix_listener_i.c is the behaviour reference for the capability semantics
 * (Default, AcceptAllPasswords) and the password XOR rule. Differences: the
 * gates are plain data in the parent's context (no callbacks); only the five
 * commands GET RANDOM NUMBER, SET PASSWORD, ENABLE PRIVACY, GET NXP SYSTEM INFO and
 * READ SIGNATURE are answered (no WRITE PASSWORD, PROTECT PAGE, EAS or
 * DESTROY, so no stored password is ever changed); every other custom command
 * gets error 01. A wrong or malformed password gets no answer, as on a card.
 * Nothing here logs: a password value is compared and dropped. */

#include <errno.h>
#include <string.h>

#include <zephyr/random/random.h>
#include <zephyr/sys/__assert.h>
#include <zephyr/sys/util.h>

#include "protocols/slix/slix_listener.h"
#include "util/mimc_buf.h"
#include "protocols/mimc_protocols_test_support.h"
#include "protocols/mimc_protocol_listen.h"

#define PWD_ID_MASK    0x1FU /* identifier bit k = password kind k */
#define RANDOM_MASK    0xFFFFU
#define RANDOM_LEN     2U
#define SET_PWD_LEN    (1U + SLIX_PASSWORD_LEN) /* identifier, XORed password */
#define SYSINFO_LOCK_AFI   0x01U
#define SYSINFO_LOCK_EAS   0x02U
#define SYSINFO_LOCK_DSFID 0x04U
#define SYSINFO_LOCK_PPL   0x08U
/* Feature flags of a SLIX2 (SL2S2602): UM PP, counter, EAS ID, EAS PP, AFI PP,
 * inventory read ext, EAS IR, originality signature, persistent quiet,
 * privacy, destroy; sent least significant byte first. */
#define SLIX2_FEATURE_FLAGS 0x000034FFUL

static void attach_tx(struct slix_listener *l)
{
	l->tx.data = l->tx_data;
	l->tx.parity = l->tx_parity;
	l->tx.capacity = (uint16_t)sizeof(l->tx_data);
}

static enum slix_type type_of(const struct slix_listener *l)
{
	return slix_data_type(l->card);
}

/* A success reply: the response flags 00 and @p n payload bytes. */
static void reply(struct slix_listener *l, const uint8_t *payload, size_t n)
{
	mimc_buf_reset(&l->tx);
	(void)mimc_buf_append_byte(&l->tx, 0U);
	if (n > 0U) {
		(void)mimc_buf_append(&l->tx, payload, n);
	}
	(void)iso15693_3_listener_send(&l->iso, &l->tx);
}

static void reply_error(struct slix_listener *l, uint8_t code)
{
	(void)iso15693_3_listener_send_error(&l->iso, code);
}

/* Set the parent's gates from the model. */
static void apply_gates(struct slix_listener *l)
{
	const enum slix_type t = type_of(l);
	const bool can_private = slix_type_has_password(t, SLIX_PWD_PRIVACY);

	l->iso.privacy = l->card->privacy && can_private;
	if (t == SLIX_TYPE_SLIX2) {
		l->iso.protect_from = l->card->protection_pointer;
		l->iso.protect_cond = l->card->protection_condition;
	} else {
		l->iso.protect_from = 0U;
		l->iso.protect_cond = 0U;
	}
	l->iso.read_unlocked = ((l->unlocked & (1U << (unsigned int)SLIX_PWD_READ)) != 0U);
	l->iso.write_unlocked = ((l->unlocked & (1U << (unsigned int)SLIX_PWD_WRITE)) != 0U);
}

/* A field change: the card is powered down, nothing stays unlocked. */
static void drop_session(struct slix_listener *l)
{
	l->unlocked = 0U;
	l->random_valid = l->random_fixed;
	apply_gates(l);
}

/* The password kind an identifier byte names (exactly one of bits 0..4), or
 * SLIX_PWD_COUNT. */
static enum slix_password kind_of_id(uint8_t id)
{
	enum slix_password k = SLIX_PWD_COUNT;

	for (unsigned int i = 0U; i < (unsigned int)SLIX_PWD_COUNT; i++) {
		if (id == (uint8_t)(1U << i)) {
			k = (enum slix_password)i;
		}
	}
	return k;
}

/* The password the XORed bytes @p w carry (file order), with the random of this
 * field. The wire form is the file bytes in reverse, XORed with the random's
 * low and high byte alternately, low first (the Flipper Zero firmware's file convention). */
static void unxor_password(const struct slix_listener *l, const uint8_t *w,
			   uint8_t out[SLIX_PASSWORD_LEN])
{
	const uint8_t lo = (uint8_t)(l->random & 0xFFU);
	const uint8_t hi = (uint8_t)((l->random >> 8U) & 0xFFU);

	for (size_t i = 0U; i < SLIX_PASSWORD_LEN; i++) {
		const size_t j = SLIX_PASSWORD_LEN - 1U - i; /* wire position */

		out[i] = w[j] ^ (((j & 1U) == 0U) ? lo : hi);
	}
}

/* Does the received password open kind @p k? Default capabilities compare with
 * the stored value, AcceptAllPasswords opens whatever comes. */
static bool password_ok(const struct slix_listener *l, enum slix_password k, const uint8_t *w)
{
	uint8_t pwd[SLIX_PASSWORD_LEN];
	bool ok = (l->card->capabilities == SLIX_CAP_ACCEPT_ALL);

	unxor_password(l, w, pwd);
	if (!ok) {
		ok = mimc_mem_equal_ct(pwd, l->card->password[k], SLIX_PASSWORD_LEN);
	}
	mimc_wipe(pwd, sizeof(pwd));
	return ok;
}

/* ---- handlers: @p p, @p n are the bytes after the manufacturer code (and the UID) ---- */

static void h_get_random(struct slix_listener *l)
{
	uint8_t b[RANDOM_LEN];

	if (!l->random_fixed) {
		l->random = sys_rand32_get() & RANDOM_MASK;
	}
	l->random_valid = true;
	b[0] = (uint8_t)(l->random & 0xFFU);
	b[1] = (uint8_t)((l->random >> 8U) & 0xFFU);
	reply(l, b, sizeof(b));
}

static void h_set_password(struct slix_listener *l, const uint8_t *p, size_t n)
{
	enum slix_password k;
	bool accepted;

	if ((n != SET_PWD_LEN) || ((p[0] & ~PWD_ID_MASK) != 0U)) {
		return; /* malformed: no answer */
	}
	k = kind_of_id(p[0]);
	if (k == SLIX_PWD_COUNT) {
		return;
	}
	if (!slix_type_has_password(type_of(l), k)) {
		reply_error(l, ISO15693_3_ERR_NOT_SUPPORTED);
		return;
	}
	if ((l->iso.privacy && (k != SLIX_PWD_PRIVACY)) || !l->random_valid) {
		return; /* a card in privacy mode takes only the privacy password */
	}
	accepted = password_ok(l, k, &p[1]);
	if (!accepted) {
		return;
	}
	l->unlocked |= (uint8_t)(1U << (unsigned int)k);
	if (k == SLIX_PWD_PRIVACY) {
		if (l->card->privacy) {
			l->card->privacy = false;
			l->iso.dirty = true;
		}
	}
	apply_gates(l);
	reply(l, NULL, 0U);
}

static void h_enable_privacy(struct slix_listener *l, const uint8_t *p, size_t n)
{
	bool accepted;

	if (!slix_type_has_password(type_of(l), SLIX_PWD_PRIVACY)) {
		reply_error(l, ISO15693_3_ERR_NOT_SUPPORTED);
		return;
	}
	if ((n != SLIX_PASSWORD_LEN) || !l->random_valid) {
		return;
	}
	accepted = password_ok(l, SLIX_PWD_PRIVACY, p);
	if (!accepted) {
		return;
	}
	l->card->privacy = true;
	l->iso.dirty = true;
	reply(l, NULL, 0U); /* answered, then the card goes private */
	apply_gates(l);
}

static void h_system_info(struct slix_listener *l)
{
	const struct slix_data *c = l->card;
	uint8_t b[7];
	uint8_t lock = 0U;

	if (type_of(l) != SLIX_TYPE_SLIX2) {
		reply_error(l, ISO15693_3_ERR_NOT_SUPPORTED);
		return;
	}
	lock |= c->iso15693_3.lock_afi ? SYSINFO_LOCK_AFI : 0U;
	lock |= c->lock_eas ? SYSINFO_LOCK_EAS : 0U;
	lock |= c->iso15693_3.lock_dsfid ? SYSINFO_LOCK_DSFID : 0U;
	lock |= c->lock_ppl ? SYSINFO_LOCK_PPL : 0U;
	b[0] = c->protection_pointer;
	b[1] = c->protection_condition;
	b[2] = lock;
	b[3] = (uint8_t)(SLIX2_FEATURE_FLAGS & 0xFFUL);
	b[4] = (uint8_t)((SLIX2_FEATURE_FLAGS >> 8U) & 0xFFUL);
	b[5] = (uint8_t)((SLIX2_FEATURE_FLAGS >> 16U) & 0xFFUL);
	b[6] = (uint8_t)((SLIX2_FEATURE_FLAGS >> 24U) & 0xFFUL);
	reply(l, b, sizeof(b));
}

static void h_signature(struct slix_listener *l)
{
	/* The stored bytes only; a model without a signature answers as a card
	 * that does not have the command. */
	if (slix_type_has_signature(type_of(l)) && l->card->has_signature) {
		reply(l, l->card->signature, SLIX_SIGNATURE_LEN);
	} else {
		reply_error(l, ISO15693_3_ERR_NOT_SUPPORTED);
	}
}

/* One custom request handed up by the parent (CRC removed). */
static void on_custom(struct slix_listener *l, const struct mimc_buf *req)
{
	const uint8_t *p = NULL;
	size_t n = 0U;
	uint8_t cmd;

	if (iso15693_3_listener_req_params(req, &p, &n) != 0) {
		return;
	}
	cmd = mimc_buf_cdata(req)[1];
	/* privacy mode: GET RANDOM NUMBER and SET PASSWORD only */
	if (l->iso.privacy && (cmd != SLIX_CMD_GET_RANDOM_NUMBER) &&
	    (cmd != SLIX_CMD_SET_PASSWORD)) {
		return;
	}
	switch (cmd) {
	case SLIX_CMD_GET_RANDOM_NUMBER:
		h_get_random(l);
		break;
	case SLIX_CMD_SET_PASSWORD:
		h_set_password(l, p, n);
		break;
	case SLIX_CMD_ENABLE_PRIVACY:
		h_enable_privacy(l, p, n);
		break;
	case SLIX_CMD_GET_NXP_SYSTEM_INFO:
		h_system_info(l);
		break;
	case SLIX_CMD_READ_SIGNATURE:
		h_signature(l);
		break;
	default:
		reply_error(l, ISO15693_3_ERR_NOT_SUPPORTED);
		break;
	}
}

/* ---- public ---- */

int slix_listener_begin(struct slix_listener *l, struct slix_data *card, uint8_t level,
			struct mimc_emul_params *params_out)
{
	int ret;

	__ASSERT_NO_MSG((l != NULL) && (card != NULL) && (params_out != NULL));

	if (slix_data_type(card) == SLIX_TYPE_UNKNOWN) {
		return -EINVAL;
	}
	(void)memset(l, 0, sizeof(*l));
	ret = iso15693_3_listener_begin(&l->iso, &card->iso15693_3, level, params_out);
	if (ret == 0) {
		l->card = card;
		attach_tx(l);
		apply_gates(l);
	}
	return ret;
}

enum mimc_step slix_listener_step(struct slix_listener *l, const struct mimc_emul_event *ev)
{
	const struct mimc_buf *req = NULL;
	enum mimc_step cmd = MIMC_STEP_CONTINUE;

	__ASSERT_NO_MSG((l != NULL) && (ev != NULL));

	attach_tx(l);
	if ((ev->type == MIMC_EMUL_EV_FIELD_ON) || (ev->type == MIMC_EMUL_EV_FIELD_OFF) ||
	    (ev->type == MIMC_EMUL_EV_ACTIVATED)) {
		drop_session(l);
	}
	if ((iso15693_3_listener_rx(&l->iso, ev, &req, &cmd) == 1) && (req != NULL)) {
		on_custom(l, req);
	}
	return cmd;
}

#if defined(CONFIG_MIMC_PROTOCOLS_TEST_SUPPORT)
void slix_listener_set_random(struct slix_listener *l, uint16_t r)
{
	__ASSERT_NO_MSG(l != NULL);
	l->random = r;
	l->random_valid = true;
	l->random_fixed = true;
}
#endif

/* The listen hooks L3 reads through protocols/mimc_protocol_listen.h. */
static int slix_listen_begin(void *ctx, struct mimc_card *dev, uint8_t level,
			     struct mimc_emul_params *params)
{
	return slix_listener_begin(ctx, &dev->data.slix, level, params);
}

static enum mimc_step slix_listen_step(void *ctx, const struct mimc_emul_event *ev)
{
	return slix_listener_step(ctx, ev);
}

static bool slix_listen_dirty(const void *ctx)
{
	const struct slix_listener *l = ctx;

	return l->iso.dirty;
}

const struct mimc_protocol_listen_ops slix_listen_ops = {
	.begin = slix_listen_begin,
	.step = slix_listen_step,
	.dirty = slix_listen_dirty,
};
