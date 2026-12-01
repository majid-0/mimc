/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/** @file mimc_emul.h
 *  The listen seam: what a card listener (`*_listener.[ch]`) takes from its host.
 *
 *  A listener is card logic. Its host hands it the events of an emulation session
 *  (struct mimc_emul_event), takes from it the identity to present (struct mimc_emul_params),
 *  takes its replies (through the listener's capture, or mimc_emul_send()) and answers the
 *  radio's caps from data (mimc_emul_params.caps). The host is a profile of zephyr-nfc-stack
 *  (mimc_nfcs_emul.c), which takes every reply through the listener's capture, so no session of
 *  this build sends through mimc_emul_send(); this header names no host. Private to the
 *  protocol layer and its hosts.
 */

#ifndef PROTOCOLS_MIMC_EMUL_H_
#define PROTOCOLS_MIMC_EMUL_H_

#include <stdbool.h>
#include <stdint.h>

#include <mimc/mimc_types.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Defined in util/mimc_buf.h; only pointers are used here. */
struct mimc_buf;

/** Maximum UID length in bytes. */
#define MIMC_EMUL_UID_MAX 10U
/** Maximum ATS length in bytes. */
#define MIMC_EMUL_ATS_MAX 32U
/** FeliCa IDm length in bytes (tech F). */
#define MIMC_EMUL_FELICA_IDM_LEN 8U
/** FeliCa PMm length in bytes (tech F). */
#define MIMC_EMUL_FELICA_PMM_LEN 8U
/** SENSB_RES after the 0x50 byte: PUPI 4, application data 4, protocol info 3 or 4. */
#define MIMC_EMUL_ATQB_MAX 12U

/** Kind of event a host passes to a listener. */
enum mimc_emul_event_type {
	/** POLL hosts only: the field is on and the guard time has passed. A listener ignores it. */
	MIMC_EMUL_EV_POLLER_READY,
	/** A reader's field appeared. */
	MIMC_EMUL_EV_FIELD_ON,
	/** The reader's field is gone. */
	MIMC_EMUL_EV_FIELD_OFF,
	/** The reader selected the emulated card. */
	MIMC_EMUL_EV_ACTIVATED,
	/** A frame arrived; see mimc_emul_event.rx. */
	MIMC_EMUL_EV_RX,
	/** The session ended for any reason other than a callback returning STOP. Emitted
	 *  exactly once, last; the return value is ignored.
	 */
	MIMC_EMUL_EV_ABORTED
};

/** One event of an emulation session. */
struct mimc_emul_event {
	/** Which event this is. */
	enum mimc_emul_event_type type;
	/** RX only: the received frame, valid during the call. NULL otherwise. */
	const struct mimc_buf *rx;
	/** The session's tech. Set on every event. */
	enum mimc_tech tech;
};

/** Callback called once per event of a session.
 *
 *  @param ev   borrowed; valid during the call only
 *  @param ctx  the host's context
 *  @return CONTINUE, RESET, STOP or SLEEP (SLEEP: card halted, keep waiting; RESET: card back
 *          to IDLE); ignored for MIMC_EMUL_EV_ABORTED
 */
typedef enum mimc_step (*mimc_emul_cb)(const struct mimc_emul_event *ev, void *ctx);

/** Identity an emulating radio presents, and what the listener may read of the radio. */
struct mimc_emul_params {
	/** Tech to emulate. */
	enum mimc_tech tech;
	/** Tech A: the UID to present, where MIMC_RADIO_F_LISTEN_SET_UID is set. */
	uint8_t uid[MIMC_EMUL_UID_MAX];
	/** Tech A: UID length in bytes, 4, 7 or 10 (must be in caps.listen_uid_sizes); 0 for B
	 *  and F.
	 */
	uint8_t uid_len;
	/** Tech A: ATQA to present. */
	uint8_t atqa[2];
	/** Tech A: SAK to present. */
	uint8_t sak;
	/** ATS to present where the radio can set it; ats_len 0 = none. */
	uint8_t ats[MIMC_EMUL_ATS_MAX];
	/** Length of @c ats in bytes. */
	uint8_t ats_len;
	/** Exactly one MIMC_LEVEL_* bit, advertised in the radio's listen caps for @c tech: the
	 *  level at which frames are delivered (RX) and sent (mimc_emul_send) after activation.
	 *  Chosen by the listener, so it is not reported on ACTIVATED.
	 */
	uint8_t level;
	/** Tech F only: the identity the chip answers SENSF_REQ with when
	 *  MIMC_RADIO_F_LISTEN_HW_ANTICOLL is set. uid_len must be 0.
	 */
	uint8_t idm[MIMC_EMUL_FELICA_IDM_LEN];
	/** Tech F: the PMm the chip answers with. */
	uint8_t pmm[MIMC_EMUL_FELICA_PMM_LEN];
	/** Tech F: the system code the chip answers with. */
	uint16_t system_code;
	/** Tech A at level RAW only: after ACTIVATED, received frames carry their parity bits
	 *  unchecked and mimc_emul_send() uses the parity bits of tx as given. Needs
	 *  MIMC_RADIO_F_LISTEN_RAW_CUSTOM_PARITY.
	 */
	bool custom_parity;
	/** Tech B at level APDU only: the ATQB after its 0x50 byte (PUPI 4, application data 4,
	 *  protocol info 3) that a chip with MIMC_RADIO_F_LISTEN_HW_ANTICOLL answers REQB/WUPB
	 *  with before it runs ATTRIB and ISO-DEP itself. uid_len stays 0 (B has no NFCID1).
	 *  atqb_len 0 everywhere else.
	 */
	uint8_t atqb[MIMC_EMUL_ATQB_MAX];
	/** Length of @c atqb in bytes. */
	uint8_t atqb_len;
	/** The radio's caps, as data. The host fills it (from mimc_radio_caps()) after the listener's begin and before the first event, and
	 *  sets @c caps_set. A listener's begin leaves both zero and keeps a pointer to these
	 *  params, which therefore outlive the session; while @c caps_set is false a listener uses
	 *  the build's default frame size.
	 */
	struct mimc_radio_caps caps;
	/** True once the host filled @c caps. */
	bool caps_set;
};

/** Send a listener reply. Defined once, in mimc_emul.c, and answers -EPERM: no host of this
 *  build sends through it (the stack's profile takes the reply from the listener's capture).
 *
 *  @param tx  borrowed
 *  @return 0, or a negative errno: -ECANCELED once the session is stopping, -EPERM outside the
 *          host's callback or in a session that does not emulate, and the radio's own error
 *  @note Thread: the host's callback only.
 */
int mimc_emul_send(const struct mimc_buf *tx);

#ifdef __cplusplus
}
#endif

#endif /* PROTOCOLS_MIMC_EMUL_H_ */
