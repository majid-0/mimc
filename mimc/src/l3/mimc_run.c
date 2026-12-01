/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* The session runner on zephyr-nfc-stack radios (mimc_run.h). The calls and their
 * threading rules are the stack's public ones (<nfc_stack/stack.h>, <nfc_stack/rw.h>):
 * the runner thread calls nfcs_start(), so it is the pump; mimc_run_stop() calls
 * nfcs_stop() from the caller, which the stack allows from any thread. The codes are
 * those of <nfc_stack/errors.h>. Power: the stack lets a radio sleep only while it is
 * stopped, so every way a session ends goes through nfcs_stop().
 */

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <zephyr/device.h>
#include <zephyr/devicetree.h>
#include <zephyr/kernel.h>
#include <zephyr/logging/log.h>
#include <zephyr/sys/atomic.h>
#include <zephyr/sys/util.h>

#include <nfc_stack/errors.h>
#include <nfc_stack/rf.h>
#include <nfc_stack/rw.h>
#include <nfc_stack/stack.h>
#include <nfc_stack/types.h>

#include "l3/mimc_run.h"
#include "protocols/mimc_protocol_nfcs.h"

LOG_MODULE_REGISTER(mimc_l3_run, LOG_LEVEL_INF);

/* How long one nfcs_process() call waits before the runner looks at its stop flag
 * again. nfcs_stop() ends the wait at once; this bounds only the window in which a stop
 * raced the stack's start (chosen, not from a document).
 */
#define RUN_PROCESS_WAIT_MS 100

/* A round without a target (mimc_run_idle_fn): the stack tells its caller of no empty poll, so
 * the runner counts time. On the digital backend a poll over every technology runs once per
 * CONFIG_NFC_STACK_DIGITAL_POLL_PERIOD_MS (Kconfig of nfc-stack; 200 ms where the symbol is
 * not built) and takes tens of ms (28 ms measured with a card on the emulated ST25R3916B), so
 * a round is the period and RUN_ROUND_SLACK_MS (chosen). A radio reached through the NCI backend
 * has the discovery period of its controller, which the stack states in no public symbol:
 * CONFIG_MIMC_NFCS_NCI_ROUND_MS.
 */
#if defined(CONFIG_NFC_STACK_DIGITAL_POLL_PERIOD_MS)
#define RUN_DIGITAL_PERIOD_MS CONFIG_NFC_STACK_DIGITAL_POLL_PERIOD_MS
#else
#define RUN_DIGITAL_PERIOD_MS 200
#endif
#define RUN_ROUND_SLACK_MS 100

/* How long nfcs_select() waits for the chosen candidate's activation (chosen, not from a
 * document); a target that does not answer in time resumes the discovery.
 */
#define RUN_SELECT_WAIT_MS 1000

/* An alias names an nfc-stack radio when its node is an enabled node of a chip nfc-stack
 * drives: the ST25R3916 or ST25R3916B and the PN7160 (readers: a backend, so the stack
 * polls), or the nRF54 NFCT (a radio only, so the stack emulates a card). The list
 * repeats nfc-stack's README (its bindings and its NFCT radio's compatibles): the stack
 * has no public query for "this node has a provider".
 */
#define RUN_IS_RADIO(n)                                                                            \
	(DT_NODE_HAS_COMPAT_STATUS(DT_ALIAS(nfc_radio##n), st_st25r3916b, okay) ||                 \
	 DT_NODE_HAS_COMPAT_STATUS(DT_ALIAS(nfc_radio##n), st_st25r3916, okay) ||                  \
	 DT_NODE_HAS_COMPAT_STATUS(DT_ALIAS(nfc_radio##n), nxp_pn7160, okay) ||                    \
	 DT_NODE_HAS_COMPAT_STATUS(DT_ALIAS(nfc_radio##n), nordic_nrf_nfct_v2, okay) ||            \
	 DT_NODE_HAS_COMPAT_STATUS(DT_ALIAS(nfc_radio##n), nordic_nrf_nfct, okay))

/* A radio with a handle of rf.h here: the chips nfc-stack drives through its radio layer
 * (the ST25R3916 family, the NFCT), when the radio layer is built. Same source as the
 * list above. */
#define RUN_HAS_RF(n)                                                                              \
	(IS_ENABLED(CONFIG_NFC_STACK_RF) &&                                                        \
	 (DT_NODE_HAS_COMPAT_STATUS(DT_ALIAS(nfc_radio##n), st_st25r3916b, okay) ||                \
	  DT_NODE_HAS_COMPAT_STATUS(DT_ALIAS(nfc_radio##n), st_st25r3916, okay) ||                 \
	  DT_NODE_HAS_COMPAT_STATUS(DT_ALIAS(nfc_radio##n), nordic_nrf_nfct_v2, okay) ||           \
	  DT_NODE_HAS_COMPAT_STATUS(DT_ALIAS(nfc_radio##n), nordic_nrf_nfct, okay)))

/* A radio that sends no 4-bit frame as a card: none at the pinned stack (the ST25R3916 family
 * sends the ACK and NAK since stack 4cd7e91); kept for a radio that cannot. */
#define RUN_NO_ACK(n) false

#if RUN_HAS_RF(0)
#define RUN_RF0 NFCS_RF_DT_GET(DT_ALIAS(nfc_radio0))
#else
#define RUN_RF0 NULL
#endif
#if RUN_HAS_RF(1)
#define RUN_RF1 NFCS_RF_DT_GET(DT_ALIAS(nfc_radio1))
#else
#define RUN_RF1 NULL
#endif
#if RUN_HAS_RF(2)
#define RUN_RF2 NFCS_RF_DT_GET(DT_ALIAS(nfc_radio2))
#else
#define RUN_RF2 NULL
#endif
#if RUN_HAS_RF(3)
#define RUN_RF3 NFCS_RF_DT_GET(DT_ALIAS(nfc_radio3))
#else
#define RUN_RF3 NULL
#endif

struct run_slot {
	const struct device *dev;
	const struct nfcs_rf *rf;
	bool no_ack; /* sends no 4-bit frame as a card (RUN_NO_ACK) */
	struct nfcs_stack *stack;
	k_thread_stack_t *thread_stack;
	struct k_thread thread;
	const struct mimc_run_job *job;
	atomic_t stopping;
	bool running; /* a thread was created and not joined yet */
	struct k_sem begun; /* listen job: given once nfcs_start() has answered */
	int begin_ret;      /* listen job: what nfcs_start() answered */
	int stop_ret;       /* the runner thread's last stop that did something: 0 or its error */
	int owed_ret;       /* -EIO: a release mimc_run_stop()'s stop left owed failed; else 0 */
	struct nfcs_candidate cands[MIMC_RUN_CANDIDATES_MAX]; /* on_choose job: a poll's targets */
};

#if RUN_IS_RADIO(0)
NFCS_STACK_DT_DEFINE(run_stack0, DT_ALIAS(nfc_radio0));
static K_THREAD_STACK_DEFINE(run_thread_stack0, CONFIG_MIMC_NFCS_STACK_SIZE);
#define RUN_SLOT0                                                                                  \
	{.dev = DEVICE_DT_GET(DT_ALIAS(nfc_radio0)),                                               \
	 .rf = RUN_RF0,                                                                          \
	 .no_ack = RUN_NO_ACK(0),                                                                  \
	 .stack = &run_stack0,                                                                     \
	 .thread_stack = run_thread_stack0},
#else
#define RUN_SLOT0
#endif
#if RUN_IS_RADIO(1)
NFCS_STACK_DT_DEFINE(run_stack1, DT_ALIAS(nfc_radio1));
static K_THREAD_STACK_DEFINE(run_thread_stack1, CONFIG_MIMC_NFCS_STACK_SIZE);
#define RUN_SLOT1                                                                                  \
	{.dev = DEVICE_DT_GET(DT_ALIAS(nfc_radio1)),                                               \
	 .rf = RUN_RF1,                                                                          \
	 .no_ack = RUN_NO_ACK(1),                                                                  \
	 .stack = &run_stack1,                                                                     \
	 .thread_stack = run_thread_stack1},
#else
#define RUN_SLOT1
#endif
#if RUN_IS_RADIO(2)
NFCS_STACK_DT_DEFINE(run_stack2, DT_ALIAS(nfc_radio2));
static K_THREAD_STACK_DEFINE(run_thread_stack2, CONFIG_MIMC_NFCS_STACK_SIZE);
#define RUN_SLOT2                                                                                  \
	{.dev = DEVICE_DT_GET(DT_ALIAS(nfc_radio2)),                                               \
	 .rf = RUN_RF2,                                                                          \
	 .no_ack = RUN_NO_ACK(2),                                                                  \
	 .stack = &run_stack2,                                                                     \
	 .thread_stack = run_thread_stack2},
#else
#define RUN_SLOT2
#endif
#if RUN_IS_RADIO(3)
NFCS_STACK_DT_DEFINE(run_stack3, DT_ALIAS(nfc_radio3));
static K_THREAD_STACK_DEFINE(run_thread_stack3, CONFIG_MIMC_NFCS_STACK_SIZE);
#define RUN_SLOT3                                                                                  \
	{.dev = DEVICE_DT_GET(DT_ALIAS(nfc_radio3)),                                               \
	 .rf = RUN_RF3,                                                                          \
	 .no_ack = RUN_NO_ACK(3),                                                                  \
	 .stack = &run_stack3,                                                                     \
	 .thread_stack = run_thread_stack3},
#else
#define RUN_SLOT3
#endif

#define RUN_SLOT_COUNT (RUN_IS_RADIO(0) + RUN_IS_RADIO(1) + RUN_IS_RADIO(2) + RUN_IS_RADIO(3))

/* The protocol of a candidate the stack's own automatic activation would take: its digital
 * backend (auto_protocol() in digital_backend.c) activates ISO-DEP when the SEL_RES says so,
 * else Type 2; its NCI backend (proto_of() in nci_backend.c) reports one protocol per
 * candidate, so that is the only bit set. Both are the rule below for the protocols they
 * report; the vendor and the lowest-bit steps are this runner's own, for a mask no backend
 * of the pinned stack gives.
 */
enum nfcs_protocol mimc_run_protocol_of(const struct nfcs_candidate *c)
{
	enum nfcs_protocol proto = NFCS_PROTO_NONE;

	if (c != NULL) {
		const uint8_t mask = c->protocols;

		if ((mask & (uint8_t)BIT((uint32_t)NFCS_PROTO_ISO_DEP)) != 0U) {
			proto = NFCS_PROTO_ISO_DEP;
		} else if ((mask & (uint8_t)BIT((uint32_t)NFCS_PROTO_VENDOR)) != 0U) {
			proto = NFCS_PROTO_VENDOR;
		} else if ((mask & (uint8_t)BIT((uint32_t)NFCS_PROTO_T2T)) != 0U) {
			proto = NFCS_PROTO_T2T;
		} else {
			for (uint32_t b = 0U; (b < 8U) && (proto == NFCS_PROTO_NONE); b++) {
				if ((mask & (1U << b)) != 0U) {
					proto = (enum nfcs_protocol)b;
				}
			}
		}
	}
	return proto;
}

#if RUN_SLOT_COUNT > 0

static struct run_slot slots[RUN_SLOT_COUNT] = {RUN_SLOT0 RUN_SLOT1 RUN_SLOT2 RUN_SLOT3};

/* Serialises starts and stops (a stop never races a start of the same radio). */
static K_MUTEX_DEFINE(run_lock);

/* NFC-A alone: what a poll falls back to when the backend cannot poll the technologies of
 * mimc_nfcs_poll_techs() (the families read on the stack decide which those are).
 */
#define RUN_POLL_A ((uint32_t)NFCS_TECH_BIT((uint32_t)NFCS_TECH_A))

static struct run_slot *slot_of(const struct device *radio)
{
	struct run_slot *found = NULL;

	for (size_t i = 0U; (i < ARRAY_SIZE(slots)) && (found == NULL); i++) {
		if ((radio != NULL) && (slots[i].dev == radio)) {
			found = &slots[i];
		}
	}
	return found;
}

bool mimc_run_is_runner(void)
{
	bool on = false;
	const k_tid_t self = k_current_get();

	for (size_t i = 0U; i < ARRAY_SIZE(slots); i++) {
		on = on || (slots[i].running && (self == &slots[i].thread));
	}
	return on;
}

/* One target: the job, then the release. @return 0, or the error that ends the
 * session (the job's STOP is reported as 1).
 */
static int run_target(struct run_slot *s, const struct nfcs_target *target)
{
	const enum mimc_step step = s->job->on_target(s->stack, target, s->job->ctx);
	int ret = nfcs_rw_release(s->stack, NFCS_RELEASE_DROP);

	if (step == MIMC_STEP_STOP) {
		ret = 1; /* the job is done whatever the release gave: it never runs again */
	} else if ((ret == -ENOTCONN) || (ret == -ECANCELED)) {
		ret = 0; /* gone, or a stop: the loop sees the flag */
	} else {
		/* 0, or an error that ends or restarts the session (-EBUSY in FAULT: the loop) */
	}
	return ret;
}

/* Activate the candidate the job chose and run the job on it.
 * @return 0 (also when the target left, did not answer in time, or the stack refused the
 * index or protocol: the poll goes on), 1 when the job stops, or the error that ends or
 * restarts the session.
 */
static int run_select(struct run_slot *s, size_t index, enum nfcs_protocol protocol)
{
	const struct nfcs_target *target = NULL;
	int ret = nfcs_select(s->stack, (uint8_t)index, protocol, K_MSEC(RUN_SELECT_WAIT_MS),
			      &target);

	if (ret == 0) {
		ret = run_target(s, target);
	} else if ((ret == -ENOTCONN) || (ret == -ETIMEDOUT)) {
		ret = 0; /* the discovery resumed */
	} else if (ret == -EINVAL) {
		/* The candidates stay until the next nfcs_process(), which drops them. */
		LOG_WRN("nfcs_select: index %u or protocol %d refused", (unsigned int)index,
			(int)protocol);
		ret = 0;
	} else {
		/* -EBUSY, -ECANCELED, -EIO: the loop handles them */
	}
	return ret;
}

/* The targets one poll found, to the job's on_choose, then the one it picks.
 * @return as run_select(); 1 when on_choose stops the session.
 */
static int run_choose(struct run_slot *s)
{
	size_t total = 0U;
	int ret = nfcs_targets(s->stack, s->cands, MIMC_RUN_CANDIDATES_MAX, &total);

	if (ret == -EMSGSIZE) {
		ret = 0; /* more targets than room: the first MIMC_RUN_CANDIDATES_MAX are copied */
	}
	if ((ret == 0) && (total > 0U)) {
		const size_t n = (total < MIMC_RUN_CANDIDATES_MAX) ? total : MIMC_RUN_CANDIDATES_MAX;
		size_t index = n; /* none */
		enum nfcs_protocol protocol = mimc_run_protocol_of(&s->cands[0]);
		const enum mimc_step step =
			s->job->on_choose(s->cands, n, total, &index, &protocol, s->job->ctx);

		if (step == MIMC_STEP_STOP) {
			ret = 1;
		} else if (index < n) {
			ret = run_select(s, index, protocol);
		} else {
			/* none chosen: the next nfcs_process() drops the candidates and polls */
		}
	}
	return ret;
}

/* nfcs_process() waited without a target: when a round has passed since @p since, tell the
 * job and start the next round.
 * @return 0, or 1 when the job stops.
 */
static int run_idle(const struct run_slot *s, int64_t *since)
{
	const int64_t round = (s->rf != NULL)
				      ? ((int64_t)RUN_DIGITAL_PERIOD_MS + (int64_t)RUN_ROUND_SLACK_MS)
				      : (int64_t)CONFIG_MIMC_NFCS_NCI_ROUND_MS;
	const int64_t now = k_uptime_get();
	int ret = 0;

	if ((s->job->on_idle != NULL) && ((now - *since) >= round)) {
		*since = now;
		ret = (s->job->on_idle(s->job->ctx) == MIMC_STEP_STOP) ? 1 : 0;
	}
	return ret;
}

/* Whether the stack holds a fault of this run: after an -EIO the stack is in FAULT, where
 * every call but nfcs_stop() is refused with -EBUSY (stack.h, "After -EIO"), and the
 * record of nfcs_last_fault() is set until the next accepted nfcs_start(). So -EBUSY
 * with a record is FAULT; -EBUSY without one is a stopped stack.
 */
static bool run_in_fault(const struct run_slot *s)
{
	struct nfcs_fault f = {.layer = NFCS_FAULT_NONE, .cause = 0, .detail = 0U};
	const int ret = nfcs_last_fault(s->stack, &f);

	return (ret == 0) && (f.layer != NFCS_FAULT_NONE);
}

/* Stop the slot's stack from the runner thread. A failed stop (-EIO: a clean-up step
 * failed, the chip may still have its field on or not be in its low-power state) is
 * logged with its code and kept for mimc_run_stop(); -EALREADY (not started, or
 * mimc_run_stop() is stopping it) changes nothing.
 */
static void run_stop_stack(struct run_slot *s)
{
	const int ret = nfcs_stop(s->stack);

	if (ret != -EALREADY) {
		if (ret != 0) {
			struct nfcs_fault f = {.layer = NFCS_FAULT_NONE, .cause = 0, .detail = 0U};

			(void)nfcs_last_fault(s->stack, &f);
			LOG_ERR("nfcs_stop: %d (fault layer %d cause %d)", ret, (int)f.layer,
				f.cause);
		}
		s->stop_ret = ret;
	}
}

/* Start the stack for the slot's job: poll (with manual selection when the job chooses: the
 * stack then activates none and reports the targets of a poll), or emulate the job's card.
 * The stack activates the first target it resolves.
 */
static int run_begin(struct run_slot *s)
{
	const struct nfcs_discovery_cfg listen_cfg = {.listen = s->job->listen};
	const uint32_t flags = (s->job->on_choose != NULL) ? NFCS_DISCOVERY_SELECT_MANUAL : 0U;
	/* A radio with no rf.h handle is the NCI backend's: it polls all four technologies. */
	const uint32_t techs = (s->rf == NULL) ? mimc_nfcs_poll_techs_nci() : mimc_nfcs_poll_techs();
	const struct nfcs_discovery_cfg poll_cfg = {.poll_techs = techs, .flags = flags};
	int ret;

	if (s->job->listen != NULL) {
		return nfcs_start(s->stack, &listen_cfg);
	}
	ret = nfcs_start(s->stack, &poll_cfg);
	if ((ret == -ENOTSUP) && (techs != RUN_POLL_A)) {
		/* This backend cannot poll NFC-B, NFC-F or NFC-V: NFC-A alone. */
		const struct nfcs_discovery_cfg a_cfg = {.poll_techs = RUN_POLL_A, .flags = flags};

		ret = nfcs_start(s->stack, &a_cfg);
	}
	return ret;
}

/* Restart the stack from FAULT (stack.h, "After -EIO"): nfcs_stop(), then nfcs_start().
 * The stack is stopped whatever the stop returns, so the start follows a failed stop
 * too (the next stop tries again to bring the chip to idle).
 * @return 0 or nfcs_start()'s error.
 */
static int run_restart(struct run_slot *s)
{
	int ret = -ECANCELED;

	run_stop_stack(s);
	/* mimc_run_stop() may have stopped the stack meanwhile: then no new start. */
	if (atomic_get(&s->stopping) == 0) {
		ret = run_begin(s);
	}
	return ret;
}

/* One card emulation event of a listen job. @return 0, or 1 when the job stops. */
static int run_ce(struct run_slot *s, const struct nfcs_event *ev)
{
	return (s->job->on_ce(ev, s->job->ctx) == MIMC_STEP_STOP) ? 1 : 0;
}

/* A job that drives the radio itself: claim, the job, release. */
static void run_rf_job(struct run_slot *s)
{
#if defined(CONFIG_NFC_STACK_RF)
	enum mimc_step step = MIMC_STEP_CONTINUE;
	int ret = nfcs_rf_claim(s->rf);

	if ((ret == 0) && (atomic_get(&s->stopping) == 0)) {
		step = s->job->on_rf(s->rf, s->job->ctx);
	}
	if (ret == 0) {
		(void)nfcs_rf_release(s->rf);
	}
	if (atomic_get(&s->stopping) != 0) {
		ret = -ECANCELED;
	}
	if (step != MIMC_STEP_STOP) {
		s->job->on_end((ret != 0) ? ret : -EIO, s->job->ctx);
	}
#else
	s->job->on_end(-ENOTSUP, s->job->ctx); /* no radio handle without the radio layer */
#endif
}

static void run_thread(void *p1, void *p2, void *p3)
{
	struct run_slot *s = NULL;
	bool restarted = false; /* one restart per -EIO in a row */
	int64_t since;          /* the uptime at which the current round began */
	int ret;

	ARG_UNUSED(p1);
	ARG_UNUSED(p2);
	ARG_UNUSED(p3);
	/* The slot is the one whose thread this is (no pointer passed through void *). */
	for (size_t i = 0U; i < ARRAY_SIZE(slots); i++) {
		if (k_current_get() == &slots[i].thread) {
			s = &slots[i];
		}
	}
	if (s == NULL) {
		return;
	}
	if (s->job->on_rf != NULL) {
		run_rf_job(s);
		return;
	}
	ret = run_begin(s);
	if (s->job->listen != NULL) {
		/* mimc_run_start() waits for this and returns a refusal itself. */
		s->begin_ret = ret;
		k_sem_give(&s->begun);
		if (ret != 0) {
			return;
		}
	}
	since = k_uptime_get(); /* after nfcs_start(): the first round starts here */
	while (ret == 0) {
		struct nfcs_event ev;
		bool idle;

		if (atomic_get(&s->stopping) != 0) {
			ret = -ECANCELED;
			break;
		}
		ret = nfcs_process(s->stack, &ev, K_MSEC(RUN_PROCESS_WAIT_MS));
		idle = (ret == -EAGAIN);
		if (idle) {
			ret = run_idle(s, &since);
		} else if ((ret == 0) && (ev.type == NFCS_EVT_TARGET_FOUND) &&
			   (s->job->listen == NULL)) {
			ret = run_target(s, ev.target);
			restarted = (ret == 0) ? false : restarted;
		} else if ((ret == 0) && (ev.type == NFCS_EVT_TARGETS_FOUND) &&
			   (s->job->listen == NULL) && (s->job->on_choose != NULL)) {
			ret = run_choose(s);
			restarted = (ret == 0) ? false : restarted;
		} else if ((ret == 0) && (s->job->listen != NULL)) {
			ret = run_ce(s, &ev);
			restarted = (ret == 0) ? false : restarted;
		} else {
			/* no other event kind; an error is handled below */
		}
		if (ret == -EBUSY) {
			const bool fault = run_in_fault(s);

			ret = fault ? -EIO : ret; /* refused in FAULT: the -EIO a job's call had */
		}
		if ((ret == -EIO) && !restarted && (atomic_get(&s->stopping) == 0)) {
			restarted = true;
			ret = run_restart(s);
		}
		if (!idle) {
			since = k_uptime_get(); /* a target, a list or a restart: a new round */
		}
	}
	run_stop_stack(s); /* no stack is left running when a job ends */
	if (atomic_get(&s->stopping) != 0) {
		/* After mimc_run_stop()'s stop, -EIO is a failed release that the stop left
		 * owed (stack.h, nfcs_process()): kept for mimc_run_stop().
		 */
		if (ret == -EIO) {
			LOG_ERR("release owed by the stop: %d", ret);
			s->owed_ret = ret;
		}
		/* A job's own STOP (1) that raced mimc_run_stop() stays its own: the session
		 * ended other than by the stop, so no on_end (mimc_run.h).
		 */
		if (ret != 1) {
			ret = -ECANCELED;
		}
	}
	if (ret != 1) {
		s->job->on_end(ret, s->job->ctx);
	}
}

bool mimc_run_is_radio(const struct device *radio)
{
	return slot_of(radio) != NULL;
}

#if defined(CONFIG_NFC_STACK_RF)
/* The stack's tiers as mimc levels, named one by one (the bit values are not the same). */
static uint8_t levels_of_tiers(uint8_t tiers)
{
	uint8_t levels = 0U;

	if ((tiers & (uint8_t)NFCS_TIER_RF) != 0U) {
		levels |= MIMC_LEVEL_RAW;
	}
	if ((tiers & (uint8_t)NFCS_TIER_FRAME) != 0U) {
		levels |= MIMC_LEVEL_FRAME;
	}
	if ((tiers & (uint8_t)NFCS_TIER_ISO_DEP) != 0U) {
		levels |= MIMC_LEVEL_APDU;
	}
	return levels;
}

/* The listen UID sizes of a largest NFCID1 of @p nfcid1_max bytes (rf.h: every smaller size
 * of 4, 7 and 10 is presented too). 0 for a radio with no type A listen.
 */
static uint8_t uid_sizes_of(uint32_t nfcid1_max)
{
	uint8_t sizes = 0U;

	if (nfcid1_max >= 4U) {
		sizes |= MIMC_RADIO_UID_SIZE_4;
	}
	if (nfcid1_max >= 7U) {
		sizes |= MIMC_RADIO_UID_SIZE_7;
	}
	if (nfcid1_max >= 10U) {
		sizes |= MIMC_RADIO_UID_SIZE_10;
	}
	return sizes;
}

/* One feature of rf.h as one flag of mimc's caps, or 0. */
static uint32_t flag_if(const struct nfcs_rf *rf, enum nfcs_rf_feature feature, uint32_t flag)
{
	return nfcs_rf_has(rf, feature) ? flag : 0U;
}

/* The caps of a radio with an rf.h handle, from the stack's own capability queries. */
static void rf_caps(const struct nfcs_rf *rf, struct mimc_radio_caps *out)
{
	/* mimc's technologies in the stack's names, in the order of enum mimc_tech */
	static const enum nfcs_tech techs[MIMC_TECH_COUNT] = {
		NFCS_TECH_A, NFCS_TECH_B, NFCS_TECH_F, NFCS_TECH_V,
	};
	struct mimc_radio_caps caps = {0};
	uint32_t max_frame = 0U;

	for (uint8_t t = 0U; t < (uint8_t)MIMC_TECH_COUNT; t++) {
		caps.poll[t] = levels_of_tiers(nfcs_rf_tiers(rf, NFCS_RF_ROLE_POLL, techs[t]));
		caps.listen[t] = levels_of_tiers(nfcs_rf_tiers(rf, NFCS_RF_ROLE_LISTEN, techs[t]));
		if ((caps.poll[t] != 0U) || (caps.listen[t] != 0U)) {
			max_frame = MAX(max_frame, nfcs_rf_limit(rf, NFCS_RF_LIMIT_MAX_FRAME, techs[t]));
		}
	}
	/* A radio that answers the collision resolution itself takes the card's UID. The
	 * stack states nothing on a halted card's wake-up: POLL_WAKES_HALTED stays 0.
	 */
	caps.features =
		flag_if(rf, NFCS_RF_FEAT_LISTEN_AUTO_SDD,
			MIMC_RADIO_F_LISTEN_SET_UID | MIMC_RADIO_F_LISTEN_HW_ANTICOLL) |
		flag_if(rf, NFCS_RF_FEAT_POLL_CALLER_PARITY, MIMC_RADIO_F_RAW_CUSTOM_PARITY) |
		flag_if(rf, NFCS_RF_FEAT_LISTEN_CALLER_PARITY, MIMC_RADIO_F_LISTEN_RAW_CUSTOM_PARITY) |
		flag_if(rf, NFCS_RF_FEAT_LPCD, MIMC_RADIO_F_POLL_LPCD);
	/* The ATS of an ISO-DEP listener is the stack's to present. */
	if ((caps.listen[MIMC_TECH_A] & MIMC_LEVEL_APDU) != 0U) {
		caps.features |= MIMC_RADIO_F_LISTEN_SET_ATS;
	}
#if defined(CONFIG_NFC_STACK_CE_APDU)
	/* A radio that listens on NFC-A carries the stack's own ISO-DEP card (its RF or frame tier),
	 * which announces the FSCI of the frame it receives: the smaller of the radio's NFC-A frame
	 * and its own buffer (ce.h, "Type 4 tag, activation and ISO-DEP"). That is the frame stated
	 * for the listen role: the most a card on that radio announces in T0. A card stored with a
	 * smaller FSCI announces its own (the host states it, mimc_nfcs_emul.c ats_take()); a card
	 * with a larger one announces this.
	 */
	if (caps.listen[MIMC_TECH_A] != 0U) {
		max_frame = MIN(max_frame, MIN((uint32_t)CONFIG_NFC_STACK_CE_FRAME_MAX,
					       nfcs_rf_limit(rf, NFCS_RF_LIMIT_MAX_FRAME, NFCS_TECH_A)));
	}
#endif
	caps.max_frame = (uint16_t)MIN(max_frame, (uint32_t)UINT16_MAX);
	caps.listen_uid_sizes =
		uid_sizes_of(nfcs_rf_limit(rf, NFCS_RF_LIMIT_NFCID1_MAX, NFCS_TECH_A));
	*out = caps;
}
#endif /* CONFIG_NFC_STACK_RF */

/* The caps of a radio the stack reaches through its NCI backend only. The stack states none for
 * it (no rf.h handle, and no public query of the backend: its get_caps() is inside the stack),
 * so this is what the backend does at the pin, from its public documentation (ce.h "Controller",
 * stack.h, the stack's Kconfig):
 * - poll on NFC-A: a Type 2 tag on the Frame RF Interface (FRAME) and an ISO-DEP card on the
 *   ISO-DEP RF Interface (APDU), both read through rw.h; Classic through the chip's TAG-CMD
 *   interface when the stack has it (CLASSIC_CMD). No RAW: a controller hands over no bit-exact
 *   frame. NFC-B (FRAME, APDU), NFC-F and NFC-V (FRAME) where a session asks for them
 *   (mimc_nfcs_poll_techs_nci()): the backend polls them, and a card model of each technology on
 *   the emulated PN7160 is found and read in a detect session and a poller session (suites
 *   mimc.nfcs_families.supported_nci, mimc.nfcs_nfcbf.pn7160, mimc.nfcs_nfcv.pn7160); a project
 *   decision states them and the bench proves them on the chip.
 * - listen: a Type 4 tag and an APDU card on NFC-A only (ce.h, "Controller"); the controller does
 *   the collision resolution with the profile's NFCID1 (4, 7 or 10 bytes) and builds the ATS from
 *   the profile's historical bytes and the bit rate of its TA(1); its T0 with FSCI and TB(1) are
 *   its own. `LISTEN_SET_ATS` is true to that: the card's historical bytes and TA(1) are given.
 *   NFC-B at APDU too: the stack's ISO-DEP card on NFC-B (NFCS_CE_APDU_B_DEFINE, delivered at the
 *   pin, served by the NCI controller only), whose NFCID0, application data and protocol info are
 *   the profile's (ce.h, "Controller"); no FRAME or RAW there (a controller takes no frame kind),
 *   so a 3B card, whose listener runs at RAW, has no profile on it. No listen on F or V.
 * - the largest frame: a command or response APDU of the stack's APDU card.
 */
static void nci_caps(struct mimc_radio_caps *out)
{
	struct mimc_radio_caps caps = {0};

	if (IS_ENABLED(CONFIG_NFC_STACK_RW)) {
		const uint32_t techs = mimc_nfcs_poll_techs_nci(); /* what a session asks it for */

		caps.poll[MIMC_TECH_A] = (uint8_t)(MIMC_LEVEL_FRAME | MIMC_LEVEL_APDU);
		if (IS_ENABLED(CONFIG_NFC_STACK_PN7160_TAGCMD)) {
			caps.poll[MIMC_TECH_A] |= MIMC_LEVEL_CLASSIC_CMD;
		}
		/* NFC-B: an ISO-DEP card on the ISO-DEP RF Interface (APDU) or a device without
		 * ISO-DEP on the Frame RF Interface; NFC-F and NFC-V: Type 3 and Type 5 on the Frame
		 * RF Interface (nci_backend.h).
		 */
		if ((techs & (uint32_t)NFCS_TECH_BIT((uint32_t)NFCS_TECH_B)) != 0U) {
			caps.poll[MIMC_TECH_B] = (uint8_t)(MIMC_LEVEL_FRAME | MIMC_LEVEL_APDU);
		}
		if ((techs & (uint32_t)NFCS_TECH_BIT((uint32_t)NFCS_TECH_F)) != 0U) {
			caps.poll[MIMC_TECH_F] = MIMC_LEVEL_FRAME;
		}
		if ((techs & (uint32_t)NFCS_TECH_BIT((uint32_t)NFCS_TECH_V)) != 0U) {
			caps.poll[MIMC_TECH_V] = MIMC_LEVEL_FRAME;
		}
	}
	if (IS_ENABLED(CONFIG_NFC_STACK_CE_APDU)) {
		caps.listen[MIMC_TECH_A] = MIMC_LEVEL_APDU;
		caps.listen[MIMC_TECH_B] = MIMC_LEVEL_APDU;
		caps.features = MIMC_RADIO_F_LISTEN_SET_UID | MIMC_RADIO_F_LISTEN_HW_ANTICOLL |
				MIMC_RADIO_F_LISTEN_SET_ATS;
		caps.listen_uid_sizes = MIMC_RADIO_UID_SIZE_ALL;
		caps.max_frame = (uint16_t)MIN((uint32_t)CONFIG_NFC_STACK_CE_APDU_MAX,
					       (uint32_t)UINT16_MAX);
	}
	*out = caps;
}

int mimc_run_caps(const struct device *radio, struct mimc_radio_caps *out)
{
	int ret = -ENOTSUP; /* not an nfc-stack radio of this build */

	if ((out != NULL) && mimc_run_is_radio(radio)) {
#if defined(CONFIG_NFC_STACK_RF)
		const struct nfcs_rf *rf = mimc_run_rf(radio);

		if (rf != NULL) {
			rf_caps(rf, out);
		} else {
			nci_caps(out);
		}
#else
		nci_caps(out);
#endif
		ret = 0;
	}
	return ret;
}

const struct nfcs_rf *mimc_run_rf(const struct device *radio)
{
	const struct run_slot *s = slot_of(radio);

	return (s == NULL) ? NULL : s->rf;
}

bool mimc_run_no_ack(const struct device *radio)
{
	const struct run_slot *s = slot_of(radio);

	return (s != NULL) && s->no_ack;
}

int mimc_run_start(const struct device *radio, const struct mimc_run_job *job)
{
	struct run_slot *s = slot_of(radio);
	int ret = 0;

	if ((s == NULL) || (job == NULL) || (job->on_end == NULL) ||
	    ((job->on_rf != NULL) && (s->rf == NULL)) ||
	    ((job->on_rf == NULL) && (job->listen == NULL) && (job->on_target == NULL)) ||
	    ((job->listen != NULL) && (job->on_ce == NULL)) ||
	    ((job->on_choose != NULL) && ((job->listen != NULL) || (job->on_rf != NULL)))) {
		return -EINVAL;
	}
	if (mimc_run_is_runner()) {
		return -EBUSY;
	}
	if (!device_is_ready(radio)) {
		return -ENODEV;
	}
	(void)k_mutex_lock(&run_lock, K_FOREVER);
	if (s->running) {
		ret = -EBUSY;
	} else {
		s->job = job;
		(void)atomic_set(&s->stopping, 0);
		(void)k_sem_init(&s->begun, 0U, 1U);
		s->begin_ret = 0;
		s->stop_ret = 0;
		s->owed_ret = 0;
		s->running = true;
		(void)k_thread_create(&s->thread, s->thread_stack, CONFIG_MIMC_NFCS_STACK_SIZE,
				      run_thread, NULL, NULL, NULL,
				      K_PRIO_PREEMPT(CONFIG_MIMC_NFCS_PRIORITY), 0, K_NO_WAIT);
		(void)k_thread_name_set(&s->thread, "mimc_run");
		if (job->listen != NULL) {
			/* Card emulation: the start's refusal (a profile the radio cannot
			 * present, no provider for the node) is the caller's error, not an
			 * ABORTED event later.
			 */
			(void)k_sem_take(&s->begun, K_FOREVER);
			ret = s->begin_ret;
			if (ret != 0) {
				(void)k_thread_join(&s->thread, K_FOREVER);
				s->running = false;
				s->job = NULL;
			}
		}
	}
	(void)k_mutex_unlock(&run_lock);
	return ret;
}

int mimc_run_stop(const struct device *radio)
{
	struct run_slot *s = slot_of(radio);
	int ret = 0;

	if (s == NULL) {
		return -EINVAL;
	}
	if (mimc_run_is_runner()) {
		return -EDEADLK;
	}
	(void)k_mutex_lock(&run_lock, K_FOREVER);
	if (s->running) {
		int stop = -EALREADY; /* a radio job starts no stack */

		(void)atomic_set(&s->stopping, 1);
		if ((s->job != NULL) && (s->job->on_rf != NULL)) {
#if defined(CONFIG_NFC_STACK_RF)
			nfcs_rf_abort(s->rf); /* the job's next or blocked call: -ECANCELED */
#endif
		} else {
			/* -EALREADY: not started yet, ended, or the runner is stopping it */
			stop = nfcs_stop(s->stack);
		}
		(void)k_thread_join(&s->thread, K_FOREVER);
		/* The stop that brought the stack down: this one, or else the runner's. */
		if (stop == -EALREADY) {
			ret = s->stop_ret;
		} else {
			ret = stop;
			if (ret != 0) {
				LOG_ERR("nfcs_stop: %d", ret);
			}
		}
		if (ret == 0) {
			ret = s->owed_ret; /* the release this stop left owed failed: -EIO */
		}
		s->running = false;
		s->job = NULL;
	}
	(void)k_mutex_unlock(&run_lock);
	return ret;
}

#else /* RUN_SLOT_COUNT == 0: no nfc-stack radio in this devicetree */

bool mimc_run_is_radio(const struct device *radio)
{
	ARG_UNUSED(radio);
	return false;
}

bool mimc_run_is_runner(void)
{
	return false;
}

bool mimc_run_no_ack(const struct device *radio)
{
	ARG_UNUSED(radio);
	return false;
}

int mimc_run_caps(const struct device *radio, struct mimc_radio_caps *out)
{
	ARG_UNUSED(radio);
	ARG_UNUSED(out);
	return -ENOTSUP;
}

int mimc_run_start(const struct device *radio, const struct mimc_run_job *job)
{
	ARG_UNUSED(radio);
	ARG_UNUSED(job);
	return -EINVAL;
}

int mimc_run_stop(const struct device *radio)
{
	ARG_UNUSED(radio);
	return -EINVAL;
}

#endif /* RUN_SLOT_COUNT > 0 */
