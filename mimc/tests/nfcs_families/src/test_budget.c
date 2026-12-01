/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* The budget of a session on a stack radio: max_resets counts the rounds without a card
 * (mimc_run.h, mimc_run_idle_fn) as well as the transient failures, on the emulated ST25R3916B
 * (digital backend) and the emulated PN7160 (NCI backend). The asserts: a poller with
 * max_resets 1 and a card after the first cycle reads it all, a read with no card and max_resets 3
 * ends READ_FAILED -ETIMEDOUT, a card removed mid read ends READ_FAILED, a writer with no card
 * and max_resets 3 ends CARD_LOST, and test_detect_no_card_gives_no_event (mimc_detect.h: a scan
 * goes on for ever).
 */

#include <errno.h>
#include <string.h>

#include <zephyr/device.h>
#include <zephyr/devicetree.h>
#include <zephyr/kernel.h>
#include <zephyr/sys/atomic.h>
#include <zephyr/ztest.h>

#include <nfc_stack/test/card_model.h>

#include <mimc/mimc_detect.h>
#include <mimc/mimc_poller.h>
#include <mimc/mimc_writer.h>
#include <mimc/protocols/mf_ultralight.h>

#define RADIO DT_ALIAS(nfc_radio0)
#define WAIT_MS 20000

/* LOOK_MS: the longest the stack goes between two looks for a card: the digital backend's poll period; the emulated PN7160 reports a card within 130 ms.
 * ROUND_MS: what the runner counts as a round (mimc_run.c).
 */
#if DT_NODE_HAS_COMPAT(RADIO, st_st25r3916b)
#define LOOK_MS  CONFIG_NFC_STACK_DIGITAL_POLL_PERIOD_MS
#define ROUND_MS (CONFIG_NFC_STACK_DIGITAL_POLL_PERIOD_MS + 100)
#else
#define LOOK_MS  130
#define ROUND_MS CONFIG_MIMC_NFCS_NCI_ROUND_MS
#endif

static const struct device *const radio = DEVICE_DT_GET(RADIO);

static const struct nfcs_card_model_a card_id = {
	.sens_res = {0x44, 0x00},
	.sel_res = 0x00,
	.nfcid1 = {0x04, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66},
	.nfcid1_len = 7U,
};
static uint8_t card_mem[64] = {[12] = 0xE1, 0x10, 0x06, 0x00, [16] = 0x03, 0x00, 0xFE};
static struct nfcs_card_model card;
static struct mimc_card dev;
static struct mimc_card src;

static struct {
	struct k_sem sem;
	atomic_t events;
	enum mimc_poller_event_type type;
	int err;
} pol;

static struct {
	struct k_sem sem;
	atomic_t events;
	struct mimc_writer_event ev;
} wr;

static struct {
	struct k_sem sem;
	atomic_t events;
} det;

static struct k_sem activated;

static enum mimc_step poller_cb(const struct mimc_poller_event *ev, void *ctx)
{
	ARG_UNUSED(ctx);
	pol.type = ev->type;
	pol.err = ev->err;
	(void)atomic_inc(&pol.events);
	k_sem_give(&pol.sem);
	return MIMC_STEP_STOP;
}

static enum mimc_step writer_cb(const struct mimc_writer_event *ev, void *ctx)
{
	ARG_UNUSED(ctx);
	wr.ev = *ev;
	(void)atomic_inc(&wr.events);
	k_sem_give(&wr.sem);
	return MIMC_STEP_STOP;
}

static enum mimc_step detect_cb(const struct mimc_detect_event *ev, void *ctx)
{
	ARG_UNUSED(ev);
	ARG_UNUSED(ctx);
	(void)atomic_inc(&det.events);
	k_sem_give(&det.sem);
	return MIMC_STEP_CONTINUE;
}

static void card_event(void *user, enum nfcs_card_model_event ev)
{
	ARG_UNUSED(user);
	if (ev == NFCS_CARD_MODEL_EV_ACTIVATED) {
		k_sem_give(&activated);
	}
}

static void place_card(void)
{
	zassert_ok(nfcs_card_model_init_t2t(&card, &card_id, card_mem, sizeof(card_mem), false));
	nfcs_card_model_set_event_fn(&card, card_event);
	zassert_ok(nfcs_card_model_place(radio, &card));
}

static void *suite_setup(void)
{
	zassert_true(device_is_ready(radio));
	return NULL;
}

static void before(void *fixture)
{
	ARG_UNUSED(fixture);
	(void)memset(&pol, 0, sizeof(pol));
	(void)memset(&wr, 0, sizeof(wr));
	(void)memset(&det, 0, sizeof(det));
	(void)k_sem_init(&pol.sem, 0U, K_SEM_MAX_LIMIT);
	(void)k_sem_init(&wr.sem, 0U, K_SEM_MAX_LIMIT);
	(void)k_sem_init(&det.sem, 0U, K_SEM_MAX_LIMIT);
	(void)k_sem_init(&activated, 0U, K_SEM_MAX_LIMIT);
	mimc_card_reset(&src);
	src.protocol = MIMC_PROTOCOL_MF_ULTRALIGHT;
	src.data.mf_ultralight.type = MF_UL_TYPE_NTAG215;
	src.data.mf_ultralight.pages_total = 135U; /* a whole file: the start refuses a partial one */
	src.data.mf_ultralight.pages_read = 135U;
}

static void after(void *fixture)
{
	ARG_UNUSED(fixture);
	(void)mimc_poller_stop(radio);
	(void)mimc_writer_stop(radio);
	(void)mimc_detect_stop(radio);
	(void)nfcs_card_model_remove(radio);
}

ZTEST_SUITE(nfcs_budget, NULL, suite_setup, before, after, NULL);

static void start_poller(uint32_t max_resets)
{
	zassert_ok(mimc_poller_start(radio, MIMC_PROTOCOL_MF_ULTRALIGHT, &dev, NULL, max_resets,
				     poller_cb, NULL));
}

/* Fails if a poller with no card and max_resets 3 does not end READ_FAILED -ETIMEDOUT, once,
 * after the stack looked four times (three periods apart) and not much later (a session on a
 * radio with no card waited for ever before).
 */
ZTEST(nfcs_budget, test_poller_no_card_max_resets_3_read_failed_etimedout)
{
	const int64_t t0 = k_uptime_get();
	int64_t dt;

	start_poller(3U);
	zassert_ok(k_sem_take(&pol.sem, K_MSEC(WAIT_MS)), "no event");
	dt = k_uptime_get() - t0;
	zassert_ok(mimc_poller_stop(radio));
	zassert_equal(pol.type, MIMC_POLLER_EV_READ_FAILED);
	zassert_equal(pol.err, -ETIMEDOUT);
	zassert_equal(atomic_get(&pol.events), 1);
	zassert_true(dt >= (3 * LOOK_MS), "gave up after %lld ms", dt);
	zassert_true(dt < (6 * ROUND_MS), "gave up after %lld ms", dt);
}

/* Fails if a poller with max_resets 0 gives up (0 is no limit) or ends other than ABORTED once
 * when it is stopped.
 */
ZTEST(nfcs_budget, test_poller_no_card_max_resets_0_waits_until_the_stop)
{
	start_poller(0U);
	zassert_equal(k_sem_take(&pol.sem, K_MSEC(8 * ROUND_MS)), -EAGAIN, "ended by itself");
	zassert_ok(mimc_poller_stop(radio));
	zassert_equal(atomic_get(&pol.events), 1);
	zassert_equal(pol.type, MIMC_POLLER_EV_ABORTED);
}

/* Fails if a card that arrives after the first counted round, inside the budget, is not read
 * (the budget must not run out before the stack has looked max_resets + 1 times).
 */
ZTEST(nfcs_budget, test_poller_max_resets_1_card_after_first_round_reads_all)
{
	const int64_t t0 = k_uptime_get();

	start_poller(1U);
	zassert_equal(k_sem_take(&pol.sem, K_MSEC(ROUND_MS + 50)), -EAGAIN, "ended too early");
	place_card();
	zassert_ok(k_sem_take(&pol.sem, K_MSEC(WAIT_MS)), "no event");
	zassert_ok(mimc_poller_stop(radio));
	zassert_equal(pol.type, MIMC_POLLER_EV_READ_SUCCESS, "type %d err %d", pol.type, pol.err);
	zassert_true((k_uptime_get() - t0) >= ROUND_MS);
}

/* Fails if a card that goes silent for good in the middle of the read, and leaves, does not end
 * READ_FAILED -ETIMEDOUT once (the card lost, not a hang).
 */
ZTEST(nfcs_budget, test_poller_card_removed_mid_read_read_failed)
{
	place_card();
	nfcs_card_model_fault(&card, NFCS_CARD_MODEL_FAULT_SILENT, 2U, 0U);
	start_poller(3U);
	zassert_ok(k_sem_take(&activated, K_MSEC(WAIT_MS)), "card never activated");
	k_msleep(5);
	zassert_ok(nfcs_card_model_remove(radio));
	zassert_ok(k_sem_take(&pol.sem, K_MSEC(WAIT_MS)), "reader hung");
	zassert_ok(mimc_poller_stop(radio));
	zassert_equal(pol.type, MIMC_POLLER_EV_READ_FAILED);
	zassert_equal(pol.err, -ETIMEDOUT);
	zassert_equal(atomic_get(&pol.events), 1);
}

/* Fails if a writer with no card does not end WRITE_FAILED -ETIMEDOUT with CARD_LOST, nothing
 * written and no card seen (uid_len 0).
 */
ZTEST(nfcs_budget, test_writer_no_card_max_resets_card_lost)
{
	zassert_ok(mimc_writer_start(radio, &src, NULL, 0U, 2U, writer_cb, NULL));
	zassert_ok(k_sem_take(&wr.sem, K_MSEC(WAIT_MS)), "no event");
	zassert_ok(mimc_writer_stop(radio));
	zassert_equal(wr.ev.type, MIMC_WRITER_EV_WRITE_FAILED);
	zassert_equal(wr.ev.err, -ETIMEDOUT);
	zassert_equal(wr.ev.report.reason, MIMC_WRITE_R_CARD_LOST);
	zassert_equal(wr.ev.report.done, 0U);
	zassert_false(wr.ev.report.verified);
	zassert_equal(wr.ev.report.uid_len, 0U);
	zassert_equal(atomic_get(&wr.events), 1);
}

/* ---- an Ultralight page that stays silent ---- */

/* A Type 2 card as a frame model: READ answers four pages (a rollover at the end, NAK past it),
 * every other command is not answered, and a READ of SILENT_PAGE is not answered while
 * silent_left is above 0. A capability container of 496 bytes: 135 pages.
 */
#define SILENT_PAGE 20U
#define T2T_PAGES   135U

static uint8_t t2t_img[T2T_PAGES][4];
static struct nfcs_card_model frame_card;
static uint32_t silent_left;
static uint32_t silent_asked;

static enum nfcs_card_model_action t2t_frame(void *user, const uint8_t *cmd, size_t cmd_len,
					     uint8_t *rsp, size_t rsp_cap, size_t *rsp_bits)
{
	ARG_UNUSED(user);
	if ((cmd_len != 2U) || (cmd[0] != 0x30U) || (rsp_cap < 16U)) {
		return NFCS_CARD_MODEL_SILENT;
	}
	if (cmd[1] == SILENT_PAGE) {
		silent_asked++;
		if (silent_left > 0U) {
			silent_left--;
			return NFCS_CARD_MODEL_SILENT;
		}
	}
	if (cmd[1] >= T2T_PAGES) {
		rsp[0] = 0x00U; /* NAK */
		*rsp_bits = 4U;
		return NFCS_CARD_MODEL_SEND;
	}
	for (uint32_t i = 0U; i < 4U; i++) {
		(void)memcpy(&rsp[4U * i], t2t_img[(cmd[1] + i) % T2T_PAGES], 4U);
	}
	*rsp_bits = 128U;
	return NFCS_CARD_MODEL_SEND;
}

static void place_frame_card(uint32_t silent)
{
	for (uint32_t p = 0U; p < T2T_PAGES; p++) {
		(void)memset(t2t_img[p], (int)p, 4U);
	}
	t2t_img[3][0] = 0xE1U; /* the capability container: 496 bytes */
	t2t_img[3][1] = 0x10U;
	t2t_img[3][2] = 0x3EU;
	t2t_img[3][3] = 0x00U;
	silent_left = silent;
	silent_asked = 0U;
	zassert_ok(nfcs_card_model_init_frame(&frame_card, &card_id, t2t_frame, NULL));
	zassert_ok(nfcs_card_model_place(radio, &frame_card));
}

/* Fails if a page READ that is never answered ends the read as a lost card (READ_FAILED) or is
 * tried other than twice: the silent page is asked on the next activation again, and a page
 * silent again ends READ_SUCCESS with the pages before it.
 */
ZTEST(nfcs_budget, test_poller_silent_page_retried_once_then_partial)
{
	place_frame_card(UINT32_MAX);
	start_poller(3U);
	zassert_ok(k_sem_take(&pol.sem, K_MSEC(WAIT_MS)), "reader hung");
	zassert_ok(mimc_poller_stop(radio));
	zassert_equal(pol.type, MIMC_POLLER_EV_READ_SUCCESS, "type %d err %d", pol.type, pol.err);
	zassert_equal(dev.data.mf_ultralight.pages_read, SILENT_PAGE, "pages_read %u",
		      dev.data.mf_ultralight.pages_read);
	/* Twice per activation (the stack sends a READ again once after it re-activated the card,
	 * rw.h), on two activations: one retry, never a third activation.
	 */
	zassert_equal(silent_asked, 4U, "page %u asked %u times", SILENT_PAGE, silent_asked);
}

/* Fails if a card that answers the second try is not read whole (the same pages as a read
 * with no silence at all).
 */
ZTEST(nfcs_budget, test_poller_silent_page_answered_the_second_time_reads_all)
{
	uint16_t clean;

	place_frame_card(0U);
	start_poller(3U);
	zassert_ok(k_sem_take(&pol.sem, K_MSEC(WAIT_MS)), "no event");
	zassert_ok(mimc_poller_stop(radio));
	zassert_equal(pol.type, MIMC_POLLER_EV_READ_SUCCESS, "clean: type %d", pol.type);
	clean = dev.data.mf_ultralight.pages_read;
	zassert_true(clean > SILENT_PAGE, "clean read: %u pages", clean);
	zassert_ok(nfcs_card_model_remove(radio));
	k_sem_reset(&pol.sem);
	(void)atomic_clear(&pol.events);
	place_frame_card(2U); /* both asks of the first activation: the stack's own resend too */
	start_poller(3U);
	zassert_ok(k_sem_take(&pol.sem, K_MSEC(WAIT_MS)), "no event");
	zassert_ok(mimc_poller_stop(radio));
	zassert_equal(pol.type, MIMC_POLLER_EV_READ_SUCCESS, "type %d err %d", pol.type, pol.err);
	zassert_equal(dev.data.mf_ultralight.pages_read, clean, "pages_read %u, whole is %u",
		      dev.data.mf_ultralight.pages_read, clean);
	zassert_equal(silent_asked, 3U, "page %u asked %u times", SILENT_PAGE, silent_asked);
}

/* Fails if a detect session with no card ends or reports anything (it scans silently). */
ZTEST(nfcs_budget, test_detect_no_card_gives_no_event)
{
	zassert_ok(mimc_detect_start(radio, detect_cb, NULL));
	zassert_equal(k_sem_take(&det.sem, K_MSEC(8 * ROUND_MS)), -EAGAIN, "an event");
	zassert_ok(mimc_detect_stop(radio));
	zassert_equal(atomic_get(&det.events), 0);
}
