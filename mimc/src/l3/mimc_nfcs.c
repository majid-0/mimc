/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* The poll-role sessions on a zephyr-nfc-stack radio (mimc_nfcs.h): scan, read and write
 * as jobs of the session runner (mimc_run.h), with the claims of mimc_l3.h.
 *
 * - max_resets counts, in a row, the targets whose read or write failed with a transient error
 *   (the card moved, a frame was damaged) and the rounds without a target: the stack does not
 *   report field cycles, so the runner counts a round when the stack has had the time to poll
 *   every technology once and found no target (mimc_run_idle_fn; CONFIG_NFC_STACK_DIGITAL_POLL_
 *   PERIOD_MS plus 100 ms, or CONFIG_MIMC_NFCS_NCI_ROUND_MS on an NCI radio). A session gives up
 *   instead of the (max_resets + 1)-th counted failure or round; 0 is no limit. A target that
 *   the run carries on with (a Classic run's next activation) starts the count again. A detect
 *   session scans on for ever.
 * - Credentials are copied at the start and wiped once the session's event is out. The
 *   families that authenticate on this path read them from the copy (mimc_nfcs_read(),
 *   mimc_nfcs_write()).
 * - The detect event's ATQA and SAK come from the stack's NFC-A activation data.
 */

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/device.h>
#include <zephyr/kernel.h>
#include <zephyr/sys/util.h>

#include <nfc_stack/stack.h>

#include <mimc/mimc_auth.h>
#include <mimc/mimc_desfire_admin.h>
#include <mimc/mimc_detect.h>
#include <mimc/mimc_device.h>
#include <mimc/mimc_poller.h>
#include <mimc/mimc_protocol.h>
#include <mimc/mimc_radio.h>
#include <mimc/mimc_types.h>
#include <mimc/mimc_write_types.h>
#include <mimc/mimc_writer.h>

#include "l3/mimc_l3_claim.h"
#include "l3/mimc_nfcs.h"
#include "l3/mimc_run.h"
#include "protocols/mimc_protocol_creds.h"
#include "protocols/mimc_nfcs_io.h"
#include "protocols/mimc_protocol_nfcs.h"
#include "util/mimc_buf.h"

/* One poll-role session's state. */
struct nfcs_session {
	mimc_detect_cb detect_cb;
	mimc_detect_list_cb list_cb;
	mimc_poller_cb poller_cb;
	mimc_writer_cb writer_cb;
	void *ctx;
	struct mimc_card *dev;
	const struct mimc_card *src;
	uint8_t protocol;
	uint32_t max_resets;
	uint32_t resets;
	bool delivered;
	uint8_t uid[10];  /**< uid_len above 0: only the card with this identifier */
	uint8_t uid_len;
	bool cmp_uid;     /**< the read card's identifier is compared with uid at the end */
	bool classic;     /**< scan: the radio reads Classic with the RF link (mimc_nfcs_scan_classic()) */
	struct mimc_protocol_write_view view;
	struct mimc_run_job job;
};

BUILD_ASSERT(MIMC_DETECT_LIST_MAX == MIMC_RUN_CANDIDATES_MAX,
	     "a list holds the candidates the runner reads");
BUILD_ASSERT(SIZEOF_FIELD(struct nfcs_session, uid) == SIZEOF_FIELD(struct mimc_detect_event, uid),
	     "uid sizes differ");

/* One poll-role session at a time (one claim). */
static struct nfcs_session S;

/* The session's copy of the caller's credentials: taken at the start, wiped once the
 * session's event is out and when the start fails. Kept out of struct nfcs_session, which
 * a start builds on the caller's stack. A family that runs its own session (a run,
 * mimc_nfcs_runs()) copies its keys itself.
 */
static struct mimc_l3_poll_creds C;
static uint8_t run_protocol(void);
static enum mimc_tech tech_of(enum nfcs_tech t);

/* The administration session's state (the poll claim's, with S: one session at a time). The
 * request holds the new key of a CHANGE_KEY: it is wiped with the credentials when the
 * session's event is out and when the start fails. Kept out of struct nfcs_session, which a
 * start builds on the caller's stack.
 */
struct nfcs_admin {
	const struct mf_desfire_data *src;
	struct mimc_desfire_admin_request req;
	mimc_desfire_admin_cb cb;
	void *ctx;
	uint8_t uid[MIMC_DESFIRE_ADMIN_UID_MAX]; /* the card the user named */
	uint8_t uid_len;
	uint32_t max_resets;
	uint32_t resets;
	bool delivered;
	struct mimc_desfire_admin_report rep;
	struct mimc_run_job job;
};

static struct nfcs_admin AD;

static void admin_wipe(void)
{
	mimc_protocol_creds_wipe(&C);
	mimc_wipe(&AD.req, sizeof(AD.req));
}

#if defined(CONFIG_ZTEST)
bool mimc_nfcs_test_creds_zero(void)
{
	const uint8_t *req = (const uint8_t *)&AD.req;
	bool zero = mimc_protocol_creds_zero(&C);

	for (size_t i = 0U; i < sizeof(AD.req); i++) {
		zero = zero && (req[i] == 0U);
	}
	return zero;
}
#endif

/* Stop the session the given claim holds on @p radio: join the runner, release the claim. */
static int nfcs_session_stop(const struct device *radio, uint8_t owner)
{
	int ret = 0;

	if (mimc_run_is_runner()) {
		return -EDEADLK;
	}
	mimc_l3_lock(MIMC_ROLE_POLL);
	if ((radio != NULL) && (mimc_l3_owner(MIMC_ROLE_POLL) == owner) &&
	    (mimc_l3_radio(MIMC_ROLE_POLL) == radio)) {
		ret = mimc_run_stop(radio);
		/* Past -EINVAL and -EDEADLK the runner is joined: an error is the stack's stop
		 * (-EIO, a clean-up step failed; mimc_run.h). The caller gets it, the claim is
		 * released all the same.
		 */
		if ((ret != -EINVAL) && (ret != -EDEADLK)) {
			if (owner == MIMC_L3_OWNER_ADMIN) {
				admin_wipe(); /* the copied keys and the new key */
			} else if (mimc_nfcs_runs(run_protocol())) {
				mimc_nfcs_run_end(run_protocol()); /* wipes the copied keys */
			} else {
				/* nothing a run holds */
			}
			mimc_l3_set(MIMC_ROLE_POLL, MIMC_L3_OWNER_NONE, NULL);
		}
	}
	mimc_l3_unlock(MIMC_ROLE_POLL);
	return ret;
}

/* What the radio states of its poll (mimc_protocol_supported()), not a chip name: the session's
 * protocol (the card to write, the protocol to read), or for a scan any protocol of this build.
 * @return 0; -ENODEV the radio is not ready; -ENOTSUP the radio polls none of them
 */
static int nfcs_poll_check(const struct device *radio, const struct nfcs_session *a)
{
	const bool any = (a->src == NULL) && (a->dev == NULL);
	const uint8_t protocol = (a->src != NULL) ? a->src->protocol : a->protocol;
	int ret = device_is_ready(radio) ? -ENOTSUP : -ENODEV;

	for (uint8_t p = 0U; (ret == -ENOTSUP) && (p < (uint8_t)MIMC_PROTOCOL_COUNT); p++) {
		if (any || (p == protocol)) {
			if (mimc_protocol_supported(radio, p, MIMC_ROLE_POLL)) {
				ret = 0;
			}
		}
	}
	return ret;
}

/* Take the claim, copy the session state @p a and the credentials @p auth (may be NULL)
 * in, start the runner, record the claim. With @p run, the family's run begins once the
 * claim is held (it copies the keys), and ends again if the runner does not start. A radio that
 * polls nothing the session reads is -ENOTSUP here, with the claim released and no event, as the
 * headers promise (errors in the header's order:
 * -EBUSY, -ENODEV, -ENOTSUP).
 */
static int nfcs_session_start_run(const struct device *radio, uint8_t owner,
				  const struct nfcs_session *a, bool run,
				  const struct mimc_auth *auth)
{
	int ret;

	if (mimc_run_is_runner()) {
		return -EBUSY; /* a session callback starts no session */
	}
	ret = mimc_l3_session_open(MIMC_ROLE_POLL);
	if (ret == 0) {
		ret = nfcs_poll_check(radio, a);
	}
	if (ret == 0) {
		S = *a;
		S.classic = mimc_nfcs_run_on_rf(MIMC_PROTOCOL_MF_CLASSIC, mimc_run_rf(radio));
		if (S.classic) {
			S.classic = mimc_protocol_supported(radio, MIMC_PROTOCOL_MF_CLASSIC,
							    MIMC_ROLE_POLL);
		}
		mimc_nfcs_session_begin();
		if (run) {
			ret = mimc_nfcs_run_begin(run_protocol(), S.dev, S.src, auth);
		} else {
			mimc_protocol_creds_copy(&C, auth);
		}
		if (ret == 0) {
			ret = mimc_run_start(radio, &S.job);
			if ((ret != 0) && run) {
				mimc_nfcs_run_end(run_protocol());
			} else if (ret != 0) {
				mimc_protocol_creds_wipe(&C);
			} else {
				/* started */
			}
		}
	}
	return mimc_l3_session_close(MIMC_ROLE_POLL, owner, radio, ret);
}

static int nfcs_session_start(const struct device *radio, uint8_t owner,
			      const struct nfcs_session *a, const struct mimc_auth *auth)
{
	return nfcs_session_start_run(radio, owner, a, false, auth);
}

/* One more transient failure in a row: true when the budget is used up. */
static bool budget_spent(void)
{
	S.resets++;
	return (S.max_resets != 0U) && (S.resets > S.max_resets);
}

/* The card was activated again: the count of failures in a row starts again. */
static void budget_reset(void)
{
	S.resets = 0U;
}

/* ---- scan ---- */

static enum mimc_step detect_target(struct nfcs_stack *stack, const struct nfcs_target *target,
				    void *ctx)
{
	const struct nfcs_nfca_params *a = nfcs_target_nfca(target);
	struct mimc_detect_event ev;
	struct mimc_nfcs_io io;
	int n;

	ARG_UNUSED(ctx);
	(void)memset(&ev, 0, sizeof(ev));
	mimc_nfcs_io_of_stack(&io, stack, target);
	n = mimc_nfcs_scan_classic(&io, target, S.classic, ev.protocols, ARRAY_SIZE(ev.protocols));
	if (n < 0) {
		return MIMC_STEP_CONTINUE; /* -ECANCELED, -EIO, -EBUSY: the runner sees it next */
	}
	ev.n = (uint8_t)n;
	ev.uid_len = (uint8_t)mimc_nfcs_uid(target->tech, target->id, target->id_len, ev.uid,
					    sizeof(ev.uid));
	ev.tech = tech_of(target->tech);
	if (a != NULL) {
		ev.atqa[0] = a->sens_res[0]; /* both in on-air order */
		ev.atqa[1] = a->sens_res[1];
		ev.sak = a->sel_res;
	}
	return S.detect_cb(&ev, S.ctx);
}

static void detect_end(int err, void *ctx)
{
	ARG_UNUSED(ctx);
	if (err != -ECANCELED) {
		struct mimc_detect_event ev;

		(void)memset(&ev, 0, sizeof(ev));
		ev.err = (err < 0) ? err : -EIO;
		(void)S.detect_cb(&ev, S.ctx);
	}
}

int mimc_nfcs_detect_start(const struct device *radio, mimc_detect_cb cb, void *ctx)
{
	const struct nfcs_session a = {
		.detect_cb = cb,
		.ctx = ctx,
		.job = {.on_target = detect_target, .on_end = detect_end, .ctx = NULL},
	};

	if ((radio == NULL) || (cb == NULL)) {
		return -EINVAL;
	}
	return nfcs_session_start(radio, MIMC_L3_OWNER_SCANNER, &a, NULL);
}

int mimc_nfcs_detect_stop(const struct device *radio)
{
	return nfcs_session_stop(radio, MIMC_L3_OWNER_SCANNER);
}

/* ---- choosing among a poll's candidates: the list, and the card with a given identifier ---- */

/* SAK bit 4: the card is (or may be) a MIFARE Classic (the scanner's SCANNER_SAK_CLASSIC and the
 * Classic scan ops' sak_mask).
 */
#define GUESS_SAK_CLASSIC 0x08U

/* @p p when its family is built, else @p parent. */
static uint8_t built_or(uint8_t p, uint8_t parent)
{
	return (mimc_protocol_name(p) != NULL) ? p : parent;
}

/* The family a candidate is most likely: from its SENS_RES, SEL_RES and offered protocols only
 * (nothing is sent to it). The ATS and the exact protocols come from scanning the opened card.
 */
static uint8_t guess_of(const struct nfcs_candidate *c)
{
	const bool iso_dep = (c->protocols & (uint8_t)BIT((uint32_t)NFCS_PROTO_ISO_DEP)) != 0U;
	uint8_t p = MIMC_PROTOCOL_ISO14443_3A;

	switch (c->tech) {
	case NFCS_TECH_B:
		p = iso_dep ? built_or(MIMC_PROTOCOL_ISO14443_4B, MIMC_PROTOCOL_ISO14443_3B)
			    : MIMC_PROTOCOL_ISO14443_3B;
		break;
	case NFCS_TECH_F:
		p = MIMC_PROTOCOL_FELICA;
		break;
	case NFCS_TECH_V:
		p = MIMC_PROTOCOL_ISO15693_3;
		break;
	default:
		if (iso_dep) {
			p = built_or(MIMC_PROTOCOL_ISO14443_4A, MIMC_PROTOCOL_ISO14443_3A);
		} else if ((c->nfca.sel_res & GUESS_SAK_CLASSIC) != 0U) {
			p = built_or(MIMC_PROTOCOL_MF_CLASSIC, MIMC_PROTOCOL_ISO14443_3A);
		} else if ((c->protocols & (uint8_t)BIT((uint32_t)NFCS_PROTO_T2T)) != 0U) {
			p = built_or(MIMC_PROTOCOL_MF_ULTRALIGHT, MIMC_PROTOCOL_ISO14443_3A);
		} else {
			/* the parent alone */
		}
		break;
	}
	return p;
}

static enum mimc_tech tech_of(enum nfcs_tech t)
{
	enum mimc_tech ret = MIMC_TECH_A;

	switch (t) {
	case NFCS_TECH_B:
		ret = MIMC_TECH_B;
		break;
	case NFCS_TECH_F:
		ret = MIMC_TECH_F;
		break;
	case NFCS_TECH_V:
		ret = MIMC_TECH_V;
		break;
	default:
		break;
	}
	return ret;
}

static void card_of(const struct nfcs_candidate *c, struct mimc_detect_card *out)
{
	(void)memset(out, 0, sizeof(*out));
	out->uid_len = (uint8_t)mimc_nfcs_uid(c->tech, c->id, c->id_len, out->uid, sizeof(out->uid));
	out->tech = tech_of(c->tech);
	if (c->tech == NFCS_TECH_A) {
		out->atqa[0] = c->nfca.sens_res[0]; /* both in on-air order */
		out->atqa[1] = c->nfca.sens_res[1];
		out->sak = c->nfca.sel_res;
	}
	out->protocol = guess_of(c);
}

/* A list session never activates a card: its on_choose always leaves *index at n. */
static enum mimc_step list_target(struct nfcs_stack *stack, const struct nfcs_target *target,
				  void *ctx)
{
	ARG_UNUSED(stack);
	ARG_UNUSED(target);
	ARG_UNUSED(ctx);
	return MIMC_STEP_STOP;
}

static enum mimc_step list_choose(const struct nfcs_candidate *cands, size_t n, size_t total,
				  size_t *index, enum nfcs_protocol *protocol, void *ctx)
{
	enum mimc_step step = MIMC_STEP_CONTINUE;

	ARG_UNUSED(index); /* in: n, left there: nothing is activated */
	ARG_UNUSED(protocol);
	ARG_UNUSED(ctx);
	if (n != 0U) {
		struct mimc_detect_list list;

		(void)memset(&list, 0, sizeof(list));
		list.n = (uint8_t)MIN(n, (size_t)MIMC_DETECT_LIST_MAX);
		list.total = (uint8_t)MIN(MAX(total, n), (size_t)UINT8_MAX);
		for (uint8_t i = 0U; i < list.n; i++) {
			card_of(&cands[i], &list.cards[i]);
		}
		step = S.list_cb(&list, S.ctx);
	}
	return step;
}

static void list_end(int err, void *ctx)
{
	ARG_UNUSED(ctx);
	if (err != -ECANCELED) {
		struct mimc_detect_list list;

		(void)memset(&list, 0, sizeof(list));
		list.err = (err < 0) ? err : -EIO;
		(void)S.list_cb(&list, S.ctx);
	}
}

int mimc_nfcs_detect_list_start(const struct device *radio, mimc_detect_list_cb cb, void *ctx)
{
	const struct nfcs_session a = {
		.list_cb = cb,
		.ctx = ctx,
		.job = {.on_choose = list_choose,
			.on_target = list_target,
			.on_end = list_end,
			.ctx = NULL},
	};

	if ((radio == NULL) || (cb == NULL)) {
		return -EINVAL;
	}
	return nfcs_session_start(radio, MIMC_L3_OWNER_SCANNER, &a, NULL);
}

/* Is @p c the card with the session's identifier? That is the detect event's: compared in its
 * order.
 */
static bool has_session_uid(const struct nfcs_candidate *c)
{
	uint8_t id[sizeof(S.uid)];
	bool same = false;

	if (c->id_len == S.uid_len) {
		if (mimc_nfcs_uid(c->tech, c->id, c->id_len, id, sizeof(id)) == S.uid_len) {
			same = (memcmp(id, S.uid, S.uid_len) == 0);
		}
	}
	return same;
}

/* The on_choose of a session limited to the card with the session's identifier: that candidate
 * is activated, none when it is not among them (the poll goes on).
 */
static enum mimc_step uid_choose(const struct nfcs_candidate *cands, size_t n, size_t total,
				 size_t *index, enum nfcs_protocol *protocol, void *ctx)
{
	size_t i = 0U;

	ARG_UNUSED(total);
	ARG_UNUSED(ctx);
	while (i < n) {
		if (has_session_uid(&cands[i])) {
			break;
		}
		i++;
	}
	if (i < n) {
		*index = i;
		*protocol = mimc_run_protocol_of(&cands[i]);
	}
	return MIMC_STEP_CONTINUE;
}

int mimc_nfcs_detect_start_uid(const struct device *radio, const uint8_t *uid, uint8_t uid_len,
			       mimc_detect_cb cb, void *ctx)
{
	struct nfcs_session a = {
		.detect_cb = cb,
		.ctx = ctx,
		.job = {.on_choose = uid_choose,
			.on_target = detect_target,
			.on_end = detect_end,
			.ctx = NULL},
	};

	if ((radio == NULL) || (cb == NULL) || (uid == NULL) || (uid_len == 0U) ||
	    (uid_len > (uint8_t)sizeof(a.uid))) {
		return -EINVAL;
	}
	a.uid_len = uid_len;
	(void)memcpy(a.uid, uid, uid_len);
	return nfcs_session_start(radio, MIMC_L3_OWNER_SCANNER, &a, NULL);
}

/* ---- read ---- */
static enum mimc_step poller_finish(enum mimc_poller_event_type type, int err);
static enum mimc_step writer_finish(enum mimc_writer_event_type type, int err);

/* ---- runs: a family that reads or writes across activations (mimc_protocol_nfcs.h) ----
 * On a radio whose handle carries the family's own link the session is a radio job on the
 * claimed radio; otherwise the stack polls and each target found is one activation. */

static uint8_t run_protocol(void)
{
	return (S.src != NULL) ? S.src->protocol : S.protocol;
}

static enum mimc_step run_finish(int ret)
{
	enum mimc_step step;

	/* The run's copy of the keys goes before the event's callback runs, as the session's own copy
	 * does (poller_finish(), writer_finish()): the event reads S, the card and the view, never the
	 * run.
	 */
	mimc_nfcs_run_end(run_protocol());
	if (S.src == NULL) {
		step = poller_finish((ret == 0) ? MIMC_POLLER_EV_READ_SUCCESS
						: MIMC_POLLER_EV_READ_FAILED,
				     ret);
	} else {
		step = writer_finish((ret == 0) ? MIMC_WRITER_EV_WRITE_SUCCESS
						: MIMC_WRITER_EV_WRITE_FAILED,
				     ret);
	}
	return step;
}

static enum mimc_step run_rf_job(const struct nfcs_rf *rf, void *ctx)
{
	int ret;

	ARG_UNUSED(ctx);
	ret = mimc_nfcs_run_rf(run_protocol(), rf, &S.view, budget_spent, budget_reset);
	if (ret == -ECANCELED) {
		mimc_nfcs_run_end(run_protocol());
		return MIMC_STEP_CONTINUE; /* stopped: the end function reports it */
	}
	return run_finish(ret);
}

static enum mimc_step run_target(struct nfcs_stack *stack, const struct nfcs_target *target)
{
	const int ret = mimc_nfcs_run_target(run_protocol(), stack, target, &S.view);

	if (ret == -EAGAIN) {
		S.resets = 0U; /* the run goes on with the next activation: the count starts again */
	}
	/* -EBUSY: the stack refused the call in FAULT, or once stopped (errors.h): as -EIO
	 * and -ECANCELED, the runner restarts or ends the session.
	 */
	if ((ret == -EAGAIN) || (ret == -ECANCELED) || (ret == -EIO) || (ret == -EBUSY)) {
		return MIMC_STEP_CONTINUE; /* next target, or the runner ends the session */
	}
	return run_finish(ret);
}

/* Start a run session: the radio job where the radio carries the family's link. */
static int run_start(const struct device *radio, uint8_t owner, struct nfcs_session *a,
		     const struct mimc_auth *auth)
{
	const uint8_t protocol = (a->src != NULL) ? a->src->protocol : a->protocol;

	if (mimc_nfcs_run_on_rf(protocol, mimc_run_rf(radio))) {
		a->job.on_rf = run_rf_job;
		a->job.on_idle = NULL; /* the radio job counts its own misses (budget_spent) */
		a->job.on_target = NULL;
		a->job.on_choose = NULL; /* the radio is claimed whole: no candidates */
		a->cmp_uid = (a->uid_len != 0U); /* the card read is compared at the end */
	}
	return nfcs_session_start_run(radio, owner, a, true, auth);
}


static enum mimc_step poller_finish(enum mimc_poller_event_type type, int err)
{
	if (!S.delivered) {
		struct mimc_poller_event ev = {.type = type, .err = err};

		if ((type == MIMC_POLLER_EV_READ_SUCCESS) && S.cmp_uid) {
			size_t len = 0U;
			const uint8_t *uid = mimc_card_uid(S.dev, &len);

			if ((uid == NULL) || (len != S.uid_len) || (memcmp(uid, S.uid, len) != 0)) {
				ev.type = MIMC_POLLER_EV_READ_FAILED; /* another card was read */
				ev.err = -ENODEV;
			}
		}
		S.delivered = true;
		mimc_protocol_creds_wipe(&C);
		(void)S.poller_cb(&ev, S.ctx);
	}
	return MIMC_STEP_STOP;
}

static enum mimc_step poller_target(struct nfcs_stack *stack, const struct nfcs_target *target,
				    void *ctx)
{
	struct mimc_nfcs_io io;
	int ret;

	ARG_UNUSED(ctx);
	if (S.delivered) {
		return MIMC_STEP_STOP; /* the one event is out: nothing more on any card */
	}
	if (mimc_nfcs_runs(S.protocol)) {
		return run_target(stack, target);
	}
	if (!mimc_nfcs_readable(S.protocol, target)) {
		return MIMC_STEP_CONTINUE; /* another kind of card: wait for this one */
	}
	mimc_nfcs_io_of_stack(&io, stack, target);
	ret = mimc_nfcs_read(&io, target, S.protocol, S.dev, &C);
	if (ret == 0) {
		return poller_finish(MIMC_POLLER_EV_READ_SUCCESS, 0);
	}
	/* -EIO with the reason VERIFY or COMMIT is the family's verdict on the card
	 * (mimc_write_types.h), not the chip's failure: it is reported. -EBUSY is the stack
	 * refusing a call in FAULT or once stopped (errors.h): the runner's.
	 */
	if ((ret == -ECANCELED) || (ret == -EBUSY) ||
	    ((ret == -EIO) && (S.view.reason != (uint8_t)MIMC_WRITE_R_VERIFY) &&
	     (S.view.reason != (uint8_t)MIMC_WRITE_R_COMMIT))) {
		return MIMC_STEP_CONTINUE; /* the runner ends the session */
	}
	if (mimc_nfcs_transient(ret)) {
		return budget_spent() ? poller_finish(MIMC_POLLER_EV_READ_FAILED, -ETIMEDOUT)
				      : MIMC_STEP_CONTINUE;
	}
	return poller_finish(MIMC_POLLER_EV_READ_FAILED, ret);
}

/* A round passed with no target: one more against the budget, as a transient failure is. */
static enum mimc_step poller_idle(void *ctx)
{
	ARG_UNUSED(ctx);
	if (S.delivered) {
		return MIMC_STEP_STOP;
	}
	if (!budget_spent()) {
		return MIMC_STEP_CONTINUE;
	}
	return mimc_nfcs_runs(S.protocol) ? run_finish(-ETIMEDOUT)
					  : poller_finish(MIMC_POLLER_EV_READ_FAILED, -ETIMEDOUT);
}

static void poller_end(int err, void *ctx)
{
	ARG_UNUSED(err);
	ARG_UNUSED(ctx);
	(void)poller_finish(MIMC_POLLER_EV_ABORTED, 0);
}

/* mimc_nfcs_poller_start() and _start_uid(): @p uid of @p uid_len bytes, or NULL for any card. */
static int poller_start_impl(const struct device *radio, uint8_t protocol, struct mimc_card *dev,
			     const struct mimc_auth *auth, uint32_t max_resets, const uint8_t *uid,
			     uint8_t uid_len, mimc_poller_cb cb, void *ctx)
{
	if ((radio == NULL) || (dev == NULL) || (cb == NULL) ||
	    (mimc_protocol_name(protocol) == NULL)) {
		return -EINVAL;
	}
	struct nfcs_session a = {
		.poller_cb = cb,
		.ctx = ctx,
		.dev = dev,
		.protocol = protocol,
		.max_resets = max_resets,
		.job = {.on_choose = (uid != NULL) ? uid_choose : NULL,
			.on_idle = poller_idle,
			.on_target = poller_target,
			.on_end = poller_end,
			.ctx = NULL},
	};
	int ret;

	if (uid != NULL) {
		a.uid_len = uid_len;
		(void)memcpy(a.uid, uid, uid_len);
	}

	ret = mimc_protocol_creds_check(auth);
	if (ret != 0) {
		return ret;
	}
	if (mimc_nfcs_runs(protocol)) {
		return run_start(radio, MIMC_L3_OWNER_POLLER, &a, auth);
	}
	if (!mimc_nfcs_reads(protocol)) {
		return -ENOTSUP; /* not on nfc-stack radios yet */
	}
	return nfcs_session_start(radio, MIMC_L3_OWNER_POLLER, &a, auth);
}

int mimc_nfcs_poller_start(const struct device *radio, uint8_t protocol, struct mimc_card *dev,
			   const struct mimc_auth *auth, uint32_t max_resets, mimc_poller_cb cb,
			   void *ctx)
{
	return poller_start_impl(radio, protocol, dev, auth, max_resets, NULL, 0U, cb, ctx);
}

int mimc_nfcs_poller_start_uid(const struct device *radio, uint8_t protocol, struct mimc_card *dev,
			       const struct mimc_auth *auth, uint32_t max_resets,
			       const uint8_t *uid, uint8_t uid_len, mimc_poller_cb cb, void *ctx)
{
	if ((uid == NULL) || (uid_len == 0U) || (uid_len > (uint8_t)sizeof(S.uid))) {
		return -EINVAL;
	}
	return poller_start_impl(radio, protocol, dev, auth, max_resets, uid, uid_len, cb, ctx);
}

int mimc_nfcs_poller_stop(const struct device *radio)
{
	return nfcs_session_stop(radio, MIMC_L3_OWNER_POLLER);
}

/* ---- write ---- */

static enum mimc_step writer_finish(enum mimc_writer_event_type type, int err)
{
	if (!S.delivered) {
		struct mimc_writer_event ev = {.type = type, .err = err};

		ev.report.protocol = S.src->protocol;
		ev.report.reason = S.view.reason;
		ev.report.unit = S.view.unit;
		ev.report.verified = S.view.verified;
		ev.report.header_cleared = S.view.header_cleared;
		ev.report.first = S.view.first;
		ev.report.last = S.view.last;
		ev.report.done = S.view.done;
		ev.report.at = S.view.at;
		ev.report.detail = S.view.detail;
		ev.report.skipped = S.view.skipped;
		ev.report.card_type = S.view.card_type;
		ev.report.uid_len = S.view.uid_len;
		(void)memcpy(ev.report.uid, S.view.uid, sizeof(ev.report.uid));
		ev.report.cleanup_incomplete = S.view.cleanup_incomplete;
		S.delivered = true;
		mimc_protocol_creds_wipe(&C);
		(void)S.writer_cb(&ev, S.ctx);
	}
	return MIMC_STEP_STOP;
}

static enum mimc_step writer_target(struct nfcs_stack *stack, const struct nfcs_target *target,
				    void *ctx)
{
	struct mimc_nfcs_io io;
	int ret;

	ARG_UNUSED(ctx);
	if (S.delivered) {
		return MIMC_STEP_STOP; /* the one event is out: nothing more on any card */
	}
	if (mimc_nfcs_runs(S.src->protocol)) {
		return run_target(stack, target);
	}
	(void)memset(&S.view, 0, sizeof(S.view));
	mimc_nfcs_io_of_stack(&io, stack, target);
	ret = mimc_nfcs_write(&io, target, S.src, &S.view, &C);
	if (ret == 0) {
		return writer_finish(MIMC_WRITER_EV_WRITE_SUCCESS, 0);
	}
	/* -EIO with the reason VERIFY or COMMIT is the family's verdict on the card
	 * (mimc_write_types.h), not the chip's failure: it is reported. -EBUSY is the stack
	 * refusing a call in FAULT or once stopped (errors.h): the runner's.
	 */
	if ((ret == -ECANCELED) || (ret == -EBUSY) ||
	    ((ret == -EIO) && (S.view.reason != (uint8_t)MIMC_WRITE_R_VERIFY) &&
	     (S.view.reason != (uint8_t)MIMC_WRITE_R_COMMIT))) {
		return MIMC_STEP_CONTINUE; /* the runner ends the session */
	}
	if (mimc_nfcs_transient(ret)) {
		if (budget_spent()) {
			S.view.reason = (uint8_t)MIMC_WRITE_R_CARD_LOST;
			return writer_finish(MIMC_WRITER_EV_WRITE_FAILED, -ETIMEDOUT);
		}
		return MIMC_STEP_CONTINUE; /* the whole write again on the next target */
	}
	return writer_finish(MIMC_WRITER_EV_WRITE_FAILED, ret);
}

/* A round passed with no target: one more against the budget; the end is CARD_LOST. */
static enum mimc_step writer_idle(void *ctx)
{
	ARG_UNUSED(ctx);
	if (S.delivered) {
		return MIMC_STEP_STOP;
	}
	if (!budget_spent()) {
		return MIMC_STEP_CONTINUE;
	}
	if (S.view.uid_len == 0U) {
		mimc_nfcs_write_range(S.src, &S.view); /* no card was seen: the report names the files */
	}
	S.view.reason = (uint8_t)MIMC_WRITE_R_CARD_LOST;
	return mimc_nfcs_runs(S.src->protocol) ? run_finish(-ETIMEDOUT)
					       : writer_finish(MIMC_WRITER_EV_WRITE_FAILED, -ETIMEDOUT);
}

static void writer_end(int err, void *ctx)
{
	ARG_UNUSED(err);
	ARG_UNUSED(ctx);
	(void)writer_finish(MIMC_WRITER_EV_ABORTED, 0);
}

int mimc_nfcs_writer_start(const struct device *radio, const struct mimc_card *src,
			   const struct mimc_auth *auth, uint32_t flags, uint32_t max_resets,
			   mimc_writer_cb cb, void *ctx)
{
	if ((radio == NULL) || (src == NULL) || (cb == NULL)) {
		return -EINVAL;
	}
	struct nfcs_session a = {
		.writer_cb = cb,
		.ctx = ctx,
		.src = src,
		.max_resets = max_resets,
		.job = {.on_idle = writer_idle,
			.on_target = writer_target,
			.on_end = writer_end,
			.ctx = NULL},
	};
	bool writable;
	int ret;

	ret = mimc_protocol_creds_check(auth);
	if (ret != 0) {
		return ret;
	}
	writable = mimc_nfcs_runs(src->protocol);
	if (!writable) {
		writable = mimc_nfcs_writable(src);
	}
	if ((flags != 0U) || !writable) {
		return -ENOTSUP; /* the reserved flag; other families: not on nfc-stack yet */
	}
	/* The refusals that need no card: nothing is claimed, copied or delivered yet. */
	ret = mimc_nfcs_write_check(src, auth, true);
	if (ret != 0) {
		return ret;
	}
	if (mimc_nfcs_runs(src->protocol)) {
		return run_start(radio, MIMC_L3_OWNER_WRITER, &a, auth);
	}
	return nfcs_session_start(radio, MIMC_L3_OWNER_WRITER, &a, auth);
}

int mimc_nfcs_writer_stop(const struct device *radio)
{
	return nfcs_session_stop(radio, MIMC_L3_OWNER_WRITER);
}

/* ---- DESFire administration ---- */

/* Deliver the session's one event (at most once), after the keys are wiped, and end it. */
static enum mimc_step admin_finish(enum mimc_desfire_admin_event_type type, int err)
{
	if (!AD.delivered) {
		const struct mimc_desfire_admin_event ev = {.type = type, .err = err, .report = AD.rep};

		AD.delivered = true;
		admin_wipe();
		(void)AD.cb(&ev, AD.ctx);
	}
	return MIMC_STEP_STOP;
}

/* The one destructive command goes out once per session: after it was sent every outcome is
 * the session's last (a stack that restarts after a fault must not run the request again on the
 * next target).
 */
static enum mimc_step admin_target(struct nfcs_stack *stack, const struct nfcs_target *target,
				   void *ctx)
{
	struct mimc_nfcs_io io;
	int ret;

	ARG_UNUSED(ctx);
	if (AD.delivered) {
		return MIMC_STEP_STOP;
	}
	if (!mimc_nfcs_readable(MIMC_PROTOCOL_MF_DESFIRE, target)) {
		return MIMC_STEP_CONTINUE; /* another kind of card: nothing is sent to it */
	}
	mimc_nfcs_io_of_stack(&io, stack, target);
	ret = mimc_nfcs_desfire_admin(&io, target, AD.src, &AD.req, AD.uid, AD.uid_len, &C,
				      &AD.rep);
	if (ret == 0) {
		return admin_finish(MIMC_DESFIRE_ADMIN_EV_SUCCESS, 0);
	}
	if (ret == -ECANCELED) {
		return MIMC_STEP_CONTINUE; /* stopped: the end function reports it */
	}
	if (AD.rep.sent) {
		return admin_finish(MIMC_DESFIRE_ADMIN_EV_FAILED, ret);
	}
	if ((ret == -EBUSY) || (ret == -EIO)) {
		return MIMC_STEP_CONTINUE; /* the stack's: the runner restarts it or ends the session */
	}
	if (mimc_nfcs_transient(ret)) {
		AD.resets++;
		if ((AD.max_resets != 0U) && (AD.resets > AD.max_resets)) {
			AD.rep.reason = (uint8_t)MIMC_DESFIRE_ADMIN_R_CARD_LOST;
			return admin_finish(MIMC_DESFIRE_ADMIN_EV_FAILED, -ETIMEDOUT);
		}
		return MIMC_STEP_CONTINUE; /* the whole request again on the next target */
	}
	return admin_finish(MIMC_DESFIRE_ADMIN_EV_FAILED, ret);
}

/* A round passed with no target: one more against the budget, as a transient failure is. */
static enum mimc_step admin_idle(void *ctx)
{
	ARG_UNUSED(ctx);
	if (AD.delivered) {
		return MIMC_STEP_STOP;
	}
	AD.resets++;
	if ((AD.max_resets == 0U) || (AD.resets <= AD.max_resets)) {
		return MIMC_STEP_CONTINUE;
	}
	AD.rep.reason = (uint8_t)MIMC_DESFIRE_ADMIN_R_CARD_LOST;
	return admin_finish(MIMC_DESFIRE_ADMIN_EV_FAILED, -ETIMEDOUT);
}

static void admin_end(int err, void *ctx)
{
	ARG_UNUSED(err);
	ARG_UNUSED(ctx);
	(void)admin_finish(MIMC_DESFIRE_ADMIN_EV_ABORTED, 0);
}

int mimc_nfcs_desfire_admin_start(const struct device *radio, const struct mf_desfire_data *src,
				  const struct mimc_auth *auth,
				  const struct mimc_desfire_admin_request *req,
				  const struct mimc_desfire_admin_confirm *confirm,
				  uint32_t max_resets, mimc_desfire_admin_cb cb, void *ctx)
{
	int ret;

	if ((radio == NULL) || (src == NULL) || (req == NULL) || (confirm == NULL) || (cb == NULL)) {
		return -EINVAL;
	}
	if (mimc_run_is_runner()) {
		return -EBUSY; /* a session callback starts no session */
	}
	ret = mimc_nfcs_desfire_admin_check(src, req, confirm->uid, confirm->uid_len, auth);
	if (ret != 0) {
		return ret;
	}
	ret = mimc_l3_session_open(MIMC_ROLE_POLL);
	if ((ret == 0) && !device_is_ready(radio)) {
		ret = -ENODEV;
	}
	if (ret == 0) {
		if (!mimc_protocol_supported(radio, MIMC_PROTOCOL_MF_DESFIRE, MIMC_ROLE_POLL)) {
			ret = -ENOTSUP; /* a radio that cannot poll DESFire */
		}
	}
	if (ret == 0) {
		(void)memset(&AD, 0, sizeof(AD));
		AD.src = src;
		AD.req = *req;
		AD.cb = cb;
		AD.ctx = ctx;
		AD.max_resets = max_resets;
		AD.uid_len = confirm->uid_len;
		(void)memcpy(AD.uid, confirm->uid, sizeof(AD.uid));
		AD.rep.op = req->op; /* what an event before any card reports */
		(void)memcpy(AD.rep.aid, req->aid, sizeof(AD.rep.aid));
		AD.rep.file_id = req->file_id;
		AD.rep.key_no = req->key_no;
		AD.rep.new_key_type = req->new_key_type;
		AD.rep.new_key_version = req->new_key_version;
		AD.rep.uid_len = confirm->uid_len;
		(void)memcpy(AD.rep.uid, confirm->uid, sizeof(AD.rep.uid));
		AD.job.on_idle = admin_idle;
		AD.job.on_target = admin_target;
		AD.job.on_end = admin_end;
		AD.job.ctx = NULL;
		mimc_protocol_creds_copy(&C, auth);
		ret = mimc_run_start(radio, &AD.job);
		if (ret != 0) {
			admin_wipe(); /* nothing started: no copy left behind */
		}
	}
	return mimc_l3_session_close(MIMC_ROLE_POLL, MIMC_L3_OWNER_ADMIN, radio, ret);
}

int mimc_nfcs_desfire_admin_stop(const struct device *radio)
{
	return nfcs_session_stop(radio, MIMC_L3_OWNER_ADMIN);
}
