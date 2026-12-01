/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#include <string.h>

#include <nfc_stack/test/card_model.h>

#include "l3/mimc_nfcs.h"
#include "sess_common.h"

#if defined(CONFIG_MIMC_MF_ULTRALIGHT)
static enum mimc_step ul_card_cb(const struct mimc_emul_event *ev, void *ctx)
{
	return mf_ultralight_listener_step(ctx, ev);
}

void sess_ul_load(struct sess_ul *c, enum fixture_id id)
{
	(void)memset(c, 0, sizeof(*c));
	zassert_ok(fixture_load(id, &c->tag));
}

void sess_ul_place(struct sess_ul *c, const struct device *radio)
{
	const struct iso14443_4a_data id = {.iso14443_3a = c->tag.iso14443_3a};

	zassert_ok(mf_ultralight_listener_begin(&c->listener, &c->tag, MIMC_LEVEL_FRAME,
						&c->params));
	nfcs_card_host_init(&c->host, &id, false, &c->listener.iso, ul_card_cb, &c->listener);
	zassert_ok(nfcs_card_model_place(radio, &c->host.card));
}

void sess_ul_dev(struct mimc_card *dev, const struct mf_ultralight_data *tag)
{
	mimc_card_reset(dev);
	dev->protocol = MIMC_PROTOCOL_MF_ULTRALIGHT;
	dev->data.mf_ultralight = *tag;
}
#endif /* CONFIG_MIMC_MF_ULTRALIGHT */

static enum mimc_step bare_3a_cb(const struct mimc_emul_event *ev, void *ctx)
{
	struct sess_3a *c = ctx;
	const struct mimc_buf *payload = NULL;
	enum mimc_step cmd = MIMC_STEP_CONTINUE;

	if (iso14443_3a_listener_rx(&c->l, ev, &payload, &cmd) == 1) {
		k_sem_give(&c->seen);
		cmd = MIMC_STEP_CONTINUE;
	}
	return cmd;
}

void sess_3a_place(struct sess_3a *c, const struct device *radio,
		   const struct iso14443_3a_data *id)
{
	const struct iso14443_4a_data d = {.iso14443_3a = *id};

	(void)memset(c, 0, sizeof(*c));
	(void)k_sem_init(&c->seen, 0U, K_SEM_MAX_LIMIT);
	c->id = *id;
	iso14443_3a_listener_begin(&c->l, &c->id, MIMC_LEVEL_FRAME, &c->params);
	nfcs_card_host_init(&c->host, &d, false, &c->l, bare_3a_cb, c);
	zassert_ok(nfcs_card_model_place(radio, &c->host.card));
}

static enum mimc_step silent_apdu_cb(const struct mimc_emul_event *ev, void *ctx)
{
	struct sess_4a *c = ctx;

	if (ev->type == MIMC_EMUL_EV_RX) {
		k_sem_give(&c->seen);
	}
	return MIMC_STEP_CONTINUE;
}

void sess_4a_silent_place(struct sess_4a *c, const struct device *radio,
			  const struct iso14443_4a_data *d)
{
	(void)memset(c, 0, sizeof(*c));
	(void)k_sem_init(&c->seen, 0U, K_SEM_MAX_LIMIT);
	nfcs_card_host_init(&c->host, d, true, &c->l, silent_apdu_cb, c);
	zassert_ok(nfcs_card_model_place(radio, &c->host.card));
}

void sess_card_remove(const struct device *radio)
{
	(void)nfcs_card_model_remove(radio);
}

void sess_prec_init(struct sess_prec *r, const struct device *radio)
{
	(void)memset(r, 0, sizeof(*r));
	r->type = -1;
	r->radio = radio;
	(void)k_sem_init(&r->done, 0U, K_SEM_MAX_LIMIT);
}

enum mimc_step sess_poller_cb(const struct mimc_poller_event *ev, void *ctx)
{
	struct sess_prec *r = ctx;

	r->type = (int)ev->type;
	r->err = ev->err;
	r->worker = k_current_get();
	r->creds_zero = mimc_nfcs_test_creds_zero(); /* on the runner's thread, before anything else */
	if (r->call_stop) {
		r->stop_ret = mimc_poller_stop(r->radio);
	}
	(void)atomic_inc(&r->calls);
	k_sem_give(&r->done);
	return MIMC_STEP_STOP;
}

void sess_wrec_init(struct sess_wrec *r)
{
	(void)memset(r, 0, sizeof(*r));
	(void)k_sem_init(&r->done, 0U, K_SEM_MAX_LIMIT);
}

enum mimc_step sess_writer_cb(const struct mimc_writer_event *ev, void *ctx)
{
	struct sess_wrec *r = ctx;

	r->ev = *ev;
	r->worker = k_current_get();
	r->creds_zero = mimc_nfcs_test_creds_zero(); /* on the runner's thread, before anything else */
	(void)atomic_inc(&r->calls);
	k_sem_give(&r->done);
	return MIMC_STEP_STOP;
}

void sess_lrec_init(struct sess_lrec *r, const struct device *radio)
{
	(void)memset(r, 0, sizeof(*r));
	r->radio = radio;
	(void)k_sem_init(&r->activated, 0U, K_SEM_MAX_LIMIT);
}

enum mimc_step sess_listener_cb(const struct mimc_listener_event *ev, void *ctx)
{
	struct sess_lrec *r = ctx;

	(void)atomic_inc(&r->calls);
	if (ev->type == MIMC_LISTENER_EV_ACTIVATED) {
		(void)atomic_inc(&r->n_activated);
		k_sem_give(&r->activated);
	} else if (ev->type == MIMC_LISTENER_EV_FIELD_OFF) {
		(void)atomic_inc(&r->n_field_off);
	} else {
		(void)atomic_inc(&r->n_aborted);
	}
	if (r->call_stop) {
		r->stop_ret = mimc_listener_stop(r->radio);
	}
	if (r->check_src != NULL) {
		r->check_ret = mimc_writer_check(r->check_src);
	}
	return MIMC_STEP_CONTINUE;
}

uint32_t sess_stack_used(k_tid_t t)
{
	size_t unused = 0U;

	zassert_not_null(t);
	zassert_ok(k_thread_stack_space_get(t, &unused));
	return (uint32_t)(t->stack_info.size - unused);
}

void sess_drec_init(struct sess_drec *r, const struct device *radio)
{
	(void)memset(r, 0, sizeof(*r));
	r->radio = radio;
	(void)k_sem_init(&r->done, 0U, K_SEM_MAX_LIMIT);
}

enum mimc_step sess_detect_cb(const struct mimc_detect_event *ev, void *ctx)
{
	struct sess_drec *r = ctx;

	r->last = *ev;
	r->worker = k_current_get();
	if (r->call_calls) {
		r->start_ret = mimc_detect_start(r->radio, sess_detect_cb, r);
		r->stop_ret = mimc_detect_stop(r->radio);
	}
	(void)atomic_inc(&r->calls);
	k_sem_give(&r->done);
	if ((r->stop_after > 0) && (atomic_get(&r->calls) >= r->stop_after)) {
		return MIMC_STEP_STOP;
	}
	return MIMC_STEP_CONTINUE;
}
