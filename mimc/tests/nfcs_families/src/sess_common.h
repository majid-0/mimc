/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* Shared by the session cases (sess_*.c, scenario mimc.nfcs_families.sessions): the three radios
 * of boards/sessions.overlay, an Ultralight card of mimc hosted by a card model of zephyr-nfc-stack
 * on a radio's antenna, and recorders for the events of the four public session types.
 */

#ifndef MIMC_TESTS_NFCS_FAMILIES_SESS_COMMON_H_
#define MIMC_TESTS_NFCS_FAMILIES_SESS_COMMON_H_

#include <stdbool.h>
#include <stdint.h>

#include <zephyr/device.h>
#include <zephyr/devicetree.h>
#include <zephyr/kernel.h>
#include <zephyr/sys/atomic.h>
#include <zephyr/ztest.h>

#include <mimc/mimc_detect.h>
#include <mimc/mimc_device.h>
#include <mimc/mimc_listener.h>
#include <mimc/mimc_poller.h>
#include <mimc/mimc_protocol.h>
#include <mimc/mimc_radio.h>
#include <mimc/mimc_writer.h>
#include "nfcs_card_host.h"
#if defined(CONFIG_MIMC_MF_ULTRALIGHT)
#include <mimc/protocols/mf_ultralight.h>

#include "fixtures.h"
#include "protocols/mf_ultralight/mf_ultralight_listener.h"
#endif

/** An emulated ST25R3916B: nfc-radio0 and nfc-radio1 (two radios, two claim sets). */
#define SESS_RA DEVICE_DT_GET(DT_ALIAS(nfc_radio0))
#define SESS_RB DEVICE_DT_GET(DT_ALIAS(nfc_radio1))
/** The NFCT on its model: nfc-radio2, the radio of the listen sessions. */
#define SESS_RN DEVICE_DT_GET(DT_ALIAS(nfc_radio2))
/** The emulated PN7160: nfc-radio3, an NCI controller (what it refuses is its own). */
#define SESS_RP DEVICE_DT_GET(DT_ALIAS(nfc_radio3))

#define SESS_WAIT K_SECONDS(30)

#if defined(CONFIG_MIMC_MF_ULTRALIGHT)
/** An Ultralight card of mimc as a card model on a radio's antenna. */
struct sess_ul {
	struct mf_ultralight_data tag;
	struct mf_ultralight_listener listener;
	struct mimc_emul_params params;
	struct nfcs_card_host host;
};

/** Load fixture @p id into @p c->tag. */
void sess_ul_load(struct sess_ul *c, enum fixture_id id);

/** Place @p c (its tag as loaded or edited) on the antenna of @p radio. */
void sess_ul_place(struct sess_ul *c, const struct device *radio);

/** The device @p dev as the Ultralight card @p tag (protocol set). */
void sess_ul_dev(struct mimc_card *dev, const struct mf_ultralight_data *tag);
#endif /* CONFIG_MIMC_MF_ULTRALIGHT */

/** Take the card off the antenna of @p radio. */
void sess_card_remove(const struct device *radio);

/** A bare type A card on a radio's antenna: it answers the anticollision and selection of the 3A
 *  filter and stays silent to every command; @p seen is given once per command frame it got.
 */
struct sess_3a {
	struct iso14443_3a_listener l;
	struct iso14443_3a_data id;
	struct mimc_emul_params params;
	struct nfcs_card_host host;
	struct k_sem seen;
};

/** Place a bare 3A card of identity @p id on the antenna of @p radio. */
void sess_3a_place(struct sess_3a *c, const struct device *radio,
		   const struct iso14443_3a_data *id);

/** A bare ISO-DEP card on a radio's antenna: it answers the anticollision, the selection and the
 *  RATS (the card model's ISO-DEP) and stays silent to every APDU; @p seen is given once per APDU.
 */
struct sess_4a {
	struct iso14443_3a_listener l;
	struct nfcs_card_host host;
	struct k_sem seen;
};

/** Place a silent ISO-DEP card of identity @p d on the antenna of @p radio. */
void sess_4a_silent_place(struct sess_4a *c, const struct device *radio,
			  const struct iso14443_4a_data *d);

/** Records the events of a poller session. */
struct sess_prec {
	atomic_t calls;
	int type;
	int err;
	struct k_sem done;
	bool call_stop;           /**< call mimc_poller_stop() in the callback */
	bool call_start;          /**< call mimc_poller_start() in the callback */
	int stop_ret;
	int start_ret;
	k_tid_t worker;           /**< the thread the callback ran in */
	const struct device *radio;
	bool creds_zero;          /**< the session's copy of the credentials was zero in the callback */
};

void sess_prec_init(struct sess_prec *r, const struct device *radio);
enum mimc_step sess_poller_cb(const struct mimc_poller_event *ev, void *ctx);

/** Records the events of a listener session. */
struct sess_lrec {
	atomic_t calls;
	atomic_t n_activated;
	atomic_t n_field_off;
	atomic_t n_aborted;
	struct k_sem activated;
	bool call_stop;           /**< call mimc_listener_stop() in the callback */
	int stop_ret;
	const struct mimc_card *check_src; /**< not NULL: call mimc_writer_check() on it */
	int check_ret;
	const struct device *radio;
};

void sess_lrec_init(struct sess_lrec *r, const struct device *radio);
enum mimc_step sess_listener_cb(const struct mimc_listener_event *ev, void *ctx);

/** Records the events of a writer session. */
struct sess_wrec {
	atomic_t calls;
	struct mimc_writer_event ev;
	struct k_sem done;
	k_tid_t worker;
	bool creds_zero;          /**< the session's copy of the credentials was zero in the callback */
};

void sess_wrec_init(struct sess_wrec *r);
enum mimc_step sess_writer_cb(const struct mimc_writer_event *ev, void *ctx);

/** Records the events of a detect session. */
struct sess_drec {
	atomic_t calls;
	struct mimc_detect_event last;
	struct k_sem done;
	int stop_after;           /**< STOP at this many events (0: never) */
	bool call_calls;          /**< call mimc_detect_start()/stop() in the callback */
	int start_ret;
	int stop_ret;
	k_tid_t worker;           /**< the thread the callback ran in */
	const struct device *radio;
};

/** Runner-thread stack use of @p t in bytes (CONFIG_THREAD_STACK_INFO). */
uint32_t sess_stack_used(k_tid_t t);

void sess_drec_init(struct sess_drec *r, const struct device *radio);
enum mimc_step sess_detect_cb(const struct mimc_detect_event *ev, void *ctx);

#endif /* MIMC_TESTS_NFCS_FAMILIES_SESS_COMMON_H_ */
