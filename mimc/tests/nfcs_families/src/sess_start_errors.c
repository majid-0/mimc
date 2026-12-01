/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* The refusals of the session starts on the stack's radios, per entry point and in check order: a
 * NULL radio, a NULL callback, a radio that is not ready, a role that is already claimed, and a
 * NULL callback on a claimed role. The codes pin the order of the checks the entry points share.
 * The claim is held by a real session (a detection holds the poll role, a listener the listen
 * role). The DESFire admin start is in nfcs_desfire's session cases (test_start_errors_in_check_order).
 */

#include <errno.h>
#include <string.h>

#include "sess_common.h"

static struct mimc_card poll_dev;
static struct mimc_card src;
static struct mimc_card listen_dev;
static struct sess_drec held;
static struct sess_lrec lheld;
static struct sess_ul ul;

static void before(void *f)
{
	ARG_UNUSED(f);
	sess_drec_init(&held, SESS_RA);
	sess_lrec_init(&lheld, SESS_RN);
	mimc_card_reset(&poll_dev);
	poll_dev.protocol = MIMC_PROTOCOL_ISO14443_3A;
	sess_ul_load(&ul, FX_NTAG216);
	sess_ul_dev(&src, &ul.tag);
	sess_ul_dev(&listen_dev, &ul.tag);
}

static void after(void *f)
{
	ARG_UNUSED(f);
	(void)mimc_detect_stop(SESS_RA);
	(void)mimc_listener_stop(SESS_RN);
}

ZTEST_SUITE(nfcs_sess_start_errors, NULL, NULL, before, after, NULL);

static enum mimc_step refused_poller_cb(const struct mimc_poller_event *ev, void *ctx)
{
	ARG_UNUSED(ev);
	ARG_UNUSED(ctx);
	zassert_unreachable("a refused start must deliver no event");
	return MIMC_STEP_STOP;
}

static enum mimc_step refused_listener_cb(const struct mimc_listener_event *ev, void *ctx)
{
	ARG_UNUSED(ev);
	ARG_UNUSED(ctx);
	zassert_unreachable("a refused start must deliver no event");
	return MIMC_STEP_STOP;
}

static enum mimc_step refused_detect_cb(const struct mimc_detect_event *ev, void *ctx)
{
	ARG_UNUSED(ev);
	ARG_UNUSED(ctx);
	zassert_unreachable("a refused start must deliver no event");
	return MIMC_STEP_STOP;
}

static enum mimc_step refused_writer_cb(const struct mimc_writer_event *ev, void *ctx)
{
	ARG_UNUSED(ev);
	ARG_UNUSED(ctx);
	zassert_unreachable("a refused start must deliver no event");
	return MIMC_STEP_STOP;
}

/* Hold the poll role as a running detection does. */
static void hold_poll(void)
{
	zassert_ok(mimc_detect_start(SESS_RA, sess_detect_cb, &held));
}

static void release_poll(void)
{
	zassert_ok(mimc_detect_stop(SESS_RA));
}

/* Hold the listen role as a running listener does. */
static void hold_listen(void)
{
	zassert_ok(mimc_listener_start(SESS_RN, &listen_dev, sess_listener_cb, &lheld));
}

static void release_listen(void)
{
	zassert_ok(mimc_listener_stop(SESS_RN));
}

/* A radio that is not ready: the state of the emulated chip taken back for the call. */
static void not_ready(const struct device *radio, bool set)
{
	radio->state->initialized = !set;
}

/* Fails if the poller start reorders or drops one of its checks: the code of each refusal is
 * exact and a refusal leaves the role free.
 */
ZTEST(nfcs_sess_start_errors, test_poller_start_errors)
{
	zassert_equal(mimc_poller_start(NULL, MIMC_PROTOCOL_ISO14443_3A, &poll_dev, NULL, 0U,
					refused_poller_cb, NULL),
		      -EINVAL);
	zassert_equal(mimc_poller_start(SESS_RB, MIMC_PROTOCOL_ISO14443_3A, &poll_dev, NULL, 0U,
					NULL, NULL),
		      -EINVAL);
	not_ready(SESS_RB, true);
	zassert_equal(mimc_poller_start(SESS_RB, MIMC_PROTOCOL_ISO14443_3A, &poll_dev, NULL, 0U,
					refused_poller_cb, NULL),
		      -ENODEV);
	not_ready(SESS_RB, false);
	hold_poll();
	zassert_equal(mimc_poller_start(SESS_RA, MIMC_PROTOCOL_ISO14443_3A, &poll_dev, NULL, 0U,
					refused_poller_cb, NULL),
		      -EBUSY);
	zassert_equal(mimc_poller_start(SESS_RA, MIMC_PROTOCOL_ISO14443_3A, &poll_dev, NULL, 0U,
					NULL, NULL),
		      -EINVAL);
	release_poll();
}

/* The same for the detection. */
ZTEST(nfcs_sess_start_errors, test_detect_start_errors)
{
	zassert_equal(mimc_detect_start(NULL, refused_detect_cb, NULL), -EINVAL);
	zassert_equal(mimc_detect_start(SESS_RB, NULL, NULL), -EINVAL);
	hold_poll();
	zassert_equal(mimc_detect_start(SESS_RA, refused_detect_cb, NULL), -EBUSY);
	zassert_equal(mimc_detect_start(SESS_RA, NULL, NULL), -EINVAL);
	release_poll();
	not_ready(SESS_RB, true);
	zassert_equal(mimc_detect_start(SESS_RB, refused_detect_cb, NULL), -ENODEV);
	not_ready(SESS_RB, false);
}

/* The same for the writer: the source must be a writable protocol and a writable card. */
ZTEST(nfcs_sess_start_errors, test_writer_start_errors)
{
	zassert_equal(mimc_writer_start(NULL, &src, NULL, 0U, 1U, refused_writer_cb, NULL),
		      -EINVAL);
	zassert_equal(mimc_writer_start(SESS_RA, &src, NULL, 0U, 1U, NULL, NULL), -EINVAL);
	not_ready(SESS_RB, true);
	zassert_equal(mimc_writer_start(SESS_RB, &src, NULL, 0U, 1U, refused_writer_cb, NULL),
		      -ENODEV);
	not_ready(SESS_RB, false);
	hold_poll();
	zassert_equal(mimc_writer_start(SESS_RA, &src, NULL, 0U, 1U, refused_writer_cb, NULL),
		      -EBUSY);
	zassert_equal(mimc_writer_start(SESS_RA, &src, NULL, 0U, 1U, NULL, NULL), -EINVAL);
	release_poll();
}

/* The same for the listener, which has its own role. */
ZTEST(nfcs_sess_start_errors, test_listener_start_errors)
{
	zassert_equal(mimc_listener_start(NULL, &listen_dev, refused_listener_cb, NULL), -EINVAL);
	not_ready(SESS_RN, true);
	zassert_equal(mimc_listener_start(SESS_RN, &listen_dev, refused_listener_cb, NULL),
		      -ENODEV);
	not_ready(SESS_RN, false);
	hold_listen();
	zassert_equal(mimc_listener_start(SESS_RN, &listen_dev, refused_listener_cb, NULL),
		      -EBUSY);
	release_listen();
}

/* Every refusal left both roles free: a poll session and a listen session start and stop. */
ZTEST(nfcs_sess_start_errors, test_refusals_leave_the_roles_free)
{
	zassert_equal(mimc_poller_start(NULL, MIMC_PROTOCOL_ISO14443_3A, &poll_dev, NULL, 0U,
					refused_poller_cb, NULL),
		      -EINVAL);
	zassert_equal(mimc_listener_start(NULL, &listen_dev, refused_listener_cb, NULL), -EINVAL);
	zassert_equal(mimc_detect_start(SESS_RA, NULL, NULL), -EINVAL);
	hold_poll();
	release_poll();
	hold_listen();
	release_listen();
}
