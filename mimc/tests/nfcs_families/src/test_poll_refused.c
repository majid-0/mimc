/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* The starts of the poll role on a radio that cannot poll: nfc-radio0 is zephyr-nfc-stack's NFCT
 * radio over its model, which never polls. The headers (mimc_detect.h, mimc_poller.h,
 * mimc_writer.h) promise -ENOTSUP from the start itself, not an error event later. The radio states
 * what it polls (mimc_protocol_supported()), so the answer needs no chip name. The same starts
 * are accepted on the emulated ST25R3916B in test_runner.c (test_the_starts_are_accepted_...).
 */

#include <errno.h>
#include <string.h>

#include <zephyr/devicetree.h>
#include <zephyr/kernel.h>
#include <zephyr/ztest.h>

#include <mimc/mimc_detect.h>
#include <mimc/mimc_device.h>
#include <mimc/mimc_poller.h>
#include <mimc/mimc_protocol.h>
#include <mimc/mimc_writer.h>

static const struct device *const radio = DEVICE_DT_GET(DT_ALIAS(nfc_radio0));
static atomic_t events;
static struct mimc_card dev;
static struct mimc_card src;

static enum mimc_step on_detect(const struct mimc_detect_event *ev, void *ctx)
{
	ARG_UNUSED(ev);
	ARG_UNUSED(ctx);
	atomic_inc(&events);
	return MIMC_STEP_CONTINUE;
}

static enum mimc_step on_list(const struct mimc_detect_list *ev, void *ctx)
{
	ARG_UNUSED(ev);
	ARG_UNUSED(ctx);
	atomic_inc(&events);
	return MIMC_STEP_CONTINUE;
}

static enum mimc_step on_poll(const struct mimc_poller_event *ev, void *ctx)
{
	ARG_UNUSED(ev);
	ARG_UNUSED(ctx);
	atomic_inc(&events);
	return MIMC_STEP_CONTINUE;
}

static enum mimc_step on_write(const struct mimc_writer_event *ev, void *ctx)
{
	ARG_UNUSED(ev);
	ARG_UNUSED(ctx);
	atomic_inc(&events);
	return MIMC_STEP_CONTINUE;
}

static void after(void *f)
{
	ARG_UNUSED(f);
	(void)mimc_detect_stop(radio);
	(void)mimc_poller_stop(radio);
	(void)mimc_writer_stop(radio);
}

ZTEST_SUITE(nfcs_poll_refused, NULL, NULL, NULL, after, NULL);

/* Fails if a start on the radio that polls nothing is accepted (the refusal then comes as an error
 * event), or holds the poll claim after it refused (the next start would be -EBUSY, not -ENOTSUP),
 * or is followed by an event.
 */
ZTEST(nfcs_poll_refused, test_every_start_is_enotsup_at_once)
{
	static const uint8_t uid[] = {0x04, 0x11, 0x22, 0x33};

	src.protocol = MIMC_PROTOCOL_TYPE4;
	zassert_equal(mimc_detect_start(radio, on_detect, NULL), -ENOTSUP);
	zassert_equal(mimc_detect_list_start(radio, on_list, NULL), -ENOTSUP);
	zassert_equal(mimc_detect_start_uid(radio, uid, sizeof(uid), on_detect, NULL), -ENOTSUP);
	zassert_equal(mimc_poller_start(radio, MIMC_PROTOCOL_TYPE4, &dev, NULL, 0U, on_poll, NULL),
		      -ENOTSUP);
	zassert_equal(mimc_poller_start_uid(radio, MIMC_PROTOCOL_TYPE4, &dev, NULL, 0U, uid,
					    sizeof(uid), on_poll, NULL), -ENOTSUP);
	zassert_equal(mimc_writer_start(radio, &src, NULL, 0U, 0U, on_write, NULL), -ENOTSUP);
	k_msleep(200);
	zassert_equal(atomic_get(&events), 0, "an event followed a refused start");
}

/* Fails if the errors are not in the header's order: -EINVAL before -ENOTSUP. */
ZTEST(nfcs_poll_refused, test_einval_comes_before_enotsup)
{
	zassert_equal(mimc_detect_start(radio, NULL, NULL), -EINVAL);
	zassert_equal(mimc_detect_start(NULL, on_detect, NULL), -EINVAL);
	zassert_equal(mimc_poller_start(radio, MIMC_PROTOCOL_TYPE4, NULL, NULL, 0U, on_poll, NULL),
		      -EINVAL);
}
