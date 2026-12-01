/*
 * Derived from Flipper Zero firmware (GPL-3.0-only; its file has no copyright line):
 * lib/nfc/protocols/mf_ultralight/mf_ultralight_listener.h
 * Modified by Majid Ahmed, 2026: ported to Zephyr and zephyr-nfc-stack.
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-only
 */

/** @file mf_ultralight_listener.h
 *  MIFARE Ultralight / NTAG21x card emulation on top of the iso14443_3a
 *  listener. mf_ultralight_listener_step() is the whole body of a LISTEN
 *  session callback: it filters the event through the 3A listener, answers
 *  the Ultralight command set from the caller's card model and returns the
 *  command for the session. The context and the model are caller-owned;
 *  the step never sleeps and blocks only in mimc_emul_send.
 *  See API.md.
 */

#ifndef MIMC_PROTOCOLS_MF_ULTRALIGHT_MF_ULTRALIGHT_LISTENER_H_
#define MIMC_PROTOCOLS_MF_ULTRALIGHT_MF_ULTRALIGHT_LISTENER_H_

#include <errno.h>
#include <stdbool.h>
#include <stdint.h>

#include <mimc/protocols/mf_ultralight.h>

#include "protocols/mimc_emul.h"
#include "util/mimc_crc.h"
#include "protocols/iso14443_3a/iso14443_3a_listener.h"

#ifdef __cplusplus
extern "C" {
#endif

/** Extra Ultralight commands answered by the listener (the reader's set is in
 *  mf_ultralight.h). */
#define MF_UL_CMD_FAST_READ  0x3AU
#define MF_UL_CMD_COMP_WRITE 0xA0U
#define MF_UL_CMD_INCR_CNT   0xA5U

/** Most pages one FAST_READ may return: the reply plus its CRC_A must fit the
 *  3A tx buffer (Flipper allows 64 pages = 256 B, which overflows a 256 B
 *  buffer once the CRC is added; R2a §F.6). A longer range is NAKed. */
#define MF_UL_FAST_READ_MAX_PAGES \
	((CONFIG_MIMC_ISO14443_3A_BUF_SIZE - MIMC_CRC_A_SIZE) / MF_UL_PAGE_SIZE)

/** Listener state (struct mf_ultralight_listener.state). */
#define MF_UL_LISTENER_IDLE   0U /**< not selected: field off, HLTA (halted), or after a NAK (IDLE) */
#define MF_UL_LISTENER_ACTIVE 1U /**< selected by the reader: frames are answered */
/** Refused by begin (fail closed): the type's protection pages (CFG0..PACK;
 *  UL-C: pages 42..47) do not fit the model (CONFIG_MIMC_MF_ULTRALIGHT_MAX_PAGES
 *  or card->pages_total). No frame is ever answered; ACTIVATED does not wake it. */
#define MF_UL_LISTENER_OFF    2U

struct mf_ultralight_listener {
	/* caller-owned; set by begin */
	struct iso14443_3a_listener iso;   /**< 3A filter; replies are built in iso.tx */
	struct mf_ultralight_data *card;   /**< borrowed: answered from, changed by writes */
	uint8_t state;                     /**< MF_UL_LISTENER_* */
	bool dirty;          /**< the card model changed (write, counter, auth attempts) */
	bool authenticated;  /**< PWD_AUTH or 3DES passed since the last selection */
	/** Set by the host after begin on a radio that sends no 4-bit frame: every command whose
	 *  answer is an ACK (WRITE, COMPATIBILITY_WRITE, INCR_CNT, SECTOR_SELECT) is refused
	 *  before it changes anything. */
	bool no_ack;
	/* private run state (do not touch) */
	uint32_t features;   /**< MF_UL_F_* of card->type */
	uint16_t pages;      /**< pages answered: min(pages_total, MAX_PAGES) */
	uint8_t composite;   /**< second part expected: none, COMP_WRITE, UL-C AUTH, sector */
	uint16_t comp_page;  /**< COMP_WRITE target page (physical) */
	uint8_t sector;      /**< selected NTAG I2C sector (0 or 3); 0 after IDLE */
	bool mimc_cnt_done;   /**< NTAG21x NFC counter already counted in this field */
	uint8_t rndb[8];     /**< UL-C RndB; zero outside a handshake (wiped on IDLE) */
	uint8_t encb[8];     /**< UL-C ek(RndB): the step-2 IV; wiped on IDLE */
};

/** Prepare @p l and the listen parameters (tech A, the card's UID/ATQA/SAK,
 *  @p level) for the session start. dirty and authenticated are cleared. Thread: any.
 *  Fail closed: if the type's access pages do not fit the answered pages
 *  (min(pages_total, MAX_PAGES)), l->state is MF_UL_LISTENER_OFF and the card
 *  never answers; otherwise MF_UL_LISTENER_IDLE.
 *  @return 0; -ENOTSUP the type fails closed (MF_UL_LISTENER_OFF): the caller
 *          should not start the session
 *  @param l           caller-owned, filled; must outlive the session
 *  @param card        borrowed; must outlive the session. Its pages, counters
 *                     and auth_attempts are changed by the reader's commands
 *  @param level       MIMC_LEVEL_RAW or MIMC_LEVEL_FRAME
 *  @param params_out  caller-owned, filled; must outlive the session */
int mf_ultralight_listener_begin(struct mf_ultralight_listener *l, struct mf_ultralight_data *card,
				 uint8_t level, struct mimc_emul_params *params_out);

/** Handle one event of the stack's listen session: the card's LISTEN session callback body. Thread:
 *  worker only.
 *  @return MIMC_STEP_CONTINUE (wait for the next event); MIMC_STEP_RESET after a
 *          NAK, AUTH_NAK, an unanswered command or a bad frame (the card is
 *          back to IDLE: listening restarts and it answers REQA);
 *          MIMC_STEP_SLEEP after HLTA or field off (the card is halted: only
 *          WUPA or a field cycle wakes it). Frames are ignored until the next
 *          ACTIVATED
 *  @param ev borrowed */
enum mimc_step mf_ultralight_listener_step(struct mf_ultralight_listener *l,
					     const struct mimc_emul_event *ev);

#ifdef __cplusplus
}
#endif

#endif /* MIMC_PROTOCOLS_MF_ULTRALIGHT_MF_ULTRALIGHT_LISTENER_H_ */
