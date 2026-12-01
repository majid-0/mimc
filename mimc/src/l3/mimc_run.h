/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/** @file mimc_run.h
 *  The session runner on zephyr-nfc-stack radios: one stack instance per radio of the
 *  devicetree aliases nfc-radio0..3 whose node is an nfc-stack chip (a reader that polls,
 *  or the NFCT that emulates a card), and one thread per running session that pumps
 *  nfcs_process() and hands each target found (activated by the stack, or chosen by the job
 *  among the candidates of a poll), or each card emulation event, to a job.
 *
 *  Private to `mimc/src/l3` and the family files that run on it; not part of the
 *  application API.
 */

#ifndef MIMC_L3_MIMC_RUN_H_
#define MIMC_L3_MIMC_RUN_H_

#include <stdbool.h>
#include <stddef.h>

#include <zephyr/device.h>

#include <nfc_stack/stack.h>
#include <nfc_stack/types.h>

#include <mimc/mimc_types.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Called on the runner thread for each target found (activated).
 *  The target is released (NFCS_RELEASE_DROP) after the call, so a later session finds
 *  the same card again.
 *  @param stack   the radio's stack; nfcs_rw_* may be called on it during the call
 *  @param target  borrowed; valid during the call
 *  @param ctx     the job's ctx
 *  @return MIMC_STEP_STOP to end the session, any other value to poll on
 */
typedef enum mimc_step (*mimc_run_target_fn)(struct nfcs_stack *stack,
					     const struct nfcs_target *target, void *ctx);

/** Called on the runner thread once, when the session ends other than by its job's
 *  MIMC_STEP_STOP: @p err -ECANCELED after mimc_run_stop(), else the stack's error
 *  (<nfc_stack/errors.h>): -EIO when the stack went to FAULT again after its one restart
 *  (nfcs_stop() then nfcs_start()), or the error of that restart's nfcs_start().
 */
typedef void (*mimc_run_end_fn)(int err, void *ctx);

/** Called on the runner thread for each card emulation event (NFCS_EVT_FIELD,
 *  NFCS_EVT_CE_ACTIVATED, NFCS_EVT_CE_DEACTIVATED) of a listen job. It must return at
 *  once: the reader's next frame waits for the pump.
 *  @return MIMC_STEP_STOP to end the session, any other value to listen on
 */
typedef enum mimc_step (*mimc_run_ce_fn)(const struct nfcs_event *ev, void *ctx);

struct nfcs_rf;

/** Called once on the runner thread for a job that drives the radio itself, with the
 *  radio claimed whole (rf.h nfcs_rf_claim()) and no stack started on it. It returns when
 *  its work is done or a call on @p rf returned -ECANCELED (mimc_run_stop() aborts the
 *  radio). The radio is released after the call.
 *  @return MIMC_STEP_STOP when the job delivered its result, any other value otherwise
 *          (the end function is called then)
 */
typedef enum mimc_step (*mimc_run_rf_fn)(const struct nfcs_rf *rf, void *ctx);

/** Most candidates the runner reads for one call of a #mimc_run_choose_fn. */
#define MIMC_RUN_CANDIDATES_MAX 4U

/** Called on the runner thread with the targets one poll found, before any is activated,
 *  for a poll job that sets @c on_choose (the stack then polls with
 *  NFCS_DISCOVERY_SELECT_MANUAL). The job picks the one to activate.
 *  @param cands     borrowed during the call; the candidates of the poll
 *  @param n         entries at @p cands, at most MIMC_RUN_CANDIDATES_MAX
 *  @param total     how many targets the poll found (above @p n when it found more than
 *                   the runner reads)
 *  @param index     in: @p n (none). Out: the candidate to activate
 *  @param protocol  in: mimc_run_protocol_of(&cands[0]). Out: the protocol to activate
 *                   the candidate with, one it offers
 *  @param ctx       the job's ctx
 *  @return MIMC_STEP_STOP: the session ends, nothing is activated and on_end is not
 *          called (as for a STOP from on_target). Any other value with @p index below
 *          @p n: that candidate is activated and on_target is called with it, then it is
 *          released as for any target. Any other value with @p index at @p n or above:
 *          nothing is activated and the poll goes on.
 */
typedef enum mimc_step (*mimc_run_choose_fn)(const struct nfcs_candidate *cands, size_t n,
					     size_t total, size_t *index,
					     enum nfcs_protocol *protocol, void *ctx);

/** Called on the runner thread each time a round passed with no target (a poll job's
 *  optional @c on_idle). The stack does not report an empty poll, so the runner counts time:
 *  a round is as long as the stack needs for one poll over the technologies of
 *  mimc_nfcs_poll_techs() and the pause before the next (CONFIG_NFC_STACK_DIGITAL_POLL_PERIOD_MS
 *  plus 100 ms on a radio with an rf.h handle, CONFIG_MIMC_NFCS_NCI_ROUND_MS on one reached
 *  through the NCI backend), so the stack has looked at least once in every round. The clock
 *  starts when nfcs_start() has returned and starts again after every target, candidate list,
 *  select and restart of the stack: time spent in a job callback never counts as a round.
 *  @param ctx  the job's ctx
 *  @return MIMC_STEP_STOP to end the session (as a STOP from on_target: no on_end), any
 *          other value to poll on
 */
typedef enum mimc_step (*mimc_run_idle_fn)(void *ctx);

/** One session's job. Borrowed until mimc_run_stop() returns.
 *  A poll job has @c listen NULL and @c on_target set, and may set @c on_choose and
 *  @c on_idle; a listen job has @c listen and @c on_ce set.
 */
struct mimc_run_job {
	mimc_run_idle_fn on_idle;              /**< poll job: NULL counts no round; not with listen
						    or on_rf */
	mimc_run_choose_fn on_choose;          /**< poll job: NULL activates the first target the
						    stack finds itself; not with listen or on_rf */
	mimc_run_target_fn on_target;          /**< poll job: never NULL */
	mimc_run_rf_fn on_rf;                  /**< radio job: the other two NULL */
	mimc_run_ce_fn on_ce;                  /**< listen job: never NULL */
	const struct nfcs_ce_profile *listen;  /**< the card to emulate; NULL to poll */
	mimc_run_end_fn on_end;                /**< never NULL */
	void *ctx;                             /**< passed to all three */
};

/** @return the radio handle (rf.h) of @p radio for a job that claims it whole and for
 *  its capability queries, or NULL when the radio has none here (a controller the stack
 *  reaches through its NCI backend only). Thread: any. */
const struct nfcs_rf *mimc_run_rf(const struct device *radio);

/** @return true when @p radio is an nfc-stack radio of this build. Thread: any. */
bool mimc_run_is_radio(const struct device *radio);

/** @return true when @p radio sends no 4-bit frame as a card, so a reader of a card emulated
 *  on it gets no ACK and no NAK. No radio of the pinned stack is one (the ST25R3916 family sends
 *  them since stack 4cd7e91); the stack has no query for it. Thread: any. */
bool mimc_run_no_ack(const struct device *radio);

/** Fill @p out with the capabilities of @p radio. With an rf.h handle: from its capability
 *  queries (nfcs_rf_tiers(), nfcs_rf_has(), nfcs_rf_limit()): tiers as levels (RF as RAW,
 *  FRAME as FRAME, ISO_DEP as APDU), the features that have a stack feature, the largest frame
 *  over the technologies the radio serves, the UID sizes under the largest NFCID1; a level or
 *  flag the stack does not state is 0. Without one (a controller the stack reaches through its
 *  NCI backend only, which has no public capability query): what the backend does at the pin,
 *  one table in mimc_run.c: poll NFC-A at FRAME and APDU (CLASSIC_CMD with the chip's TAG-CMD
 *  interface), NFC-B at FRAME and APDU and NFC-F and NFC-V at FRAME where a session polls them
 *  (mimc_nfcs_poll_techs_nci()), listen NFC-A at APDU with the UID sizes 4, 7 and 10 and the stack's
 *  ATS, listen NFC-B at APDU (the stack's ISO-DEP card on NFC-B, NFCS_CE_APDU_B_DEFINE: a 4B card,
 *  nothing at FRAME or RAW), the largest APDU of the stack's APDU card, no listen on NFC-F or
 *  NFC-V. Touches no chip.
 *  @param radio  borrowed
 *  @param out    caller-owned, filled on 0; not NULL (mimc_radio_caps() checks it)
 *  @return 0; -ENOTSUP @p radio is no nfc-stack radio of this build
 *  Thread: any. */
int mimc_run_caps(const struct device *radio, struct mimc_radio_caps *out);

/** @return true when the caller is a runner thread. Thread: any. */
bool mimc_run_is_runner(void);

/** The protocol the runner activates @p c with unless the job's on_choose says another:
 *  the one the stack's own automatic activation takes (its digital backend activates ISO-DEP
 *  when the target offers it, else Type 2; its NCI backend reports one protocol per
 *  candidate): ISO-DEP if @p c offers it, else the vendor protocol, else Type 2, else the
 *  lowest protocol in @c c->protocols, NFCS_PROTO_NONE when it offers none.
 *  @return the protocol. Thread: any. */
enum nfcs_protocol mimc_run_protocol_of(const struct nfcs_candidate *c);

/** Start a session on @p radio: start the stack on a new runner thread, poll NFC-A, and NFC-B
 *  and NFC-F too where their families are built (CONFIG_MIMC_ISO14443_3B, CONFIG_MIMC_FELICA)
 *  and the stack polls them (CONFIG_NFC_STACK_POLL_B, CONFIG_NFC_STACK_POLL_F); a backend that
 *  refuses those with -ENOTSUP polls NFC-A alone. A job with on_choose polls with manual
 *  selection. A listen job starts card emulation of the job's profile instead. A listen job returns once nfcs_start() has
 *  answered, with its error if it refused (then no job call is made).
 *  @return 0; -EINVAL NULL argument or not an nfc-stack radio, or on_choose set with
 *          listen or on_rf; -ENODEV radio not ready;
 *          -EBUSY a session runs on @p radio, or called from a runner thread; a listen
 *          job: nfcs_start()'s error
 *  @note Thread: not a runner thread, not ISR.
 */
int mimc_run_start(const struct device *radio, const struct mimc_run_job *job);

/** Stop the session on @p radio and join its thread; no job call after this returns, and
 *  no stack runs on @p radio (the stack lets the radio sleep only while it is stopped).
 *  A session that ended by itself was stopped by its runner thread already. A radio with
 *  no session is a no-op.
 *  @return 0; -EINVAL @p radio is not an nfc-stack radio; -EDEADLK called from a runner
 *          thread (nothing done); else the error of the nfcs_stop() that stopped the
 *          session's stack, logged: -EIO a clean-up step failed (nfcs_last_fault()), or the
 *          radio's release that this stop left owed to the runner failed; the session is
 *          stopped and joined all the same but the chip may not be idle
 *  @note Thread: not a runner thread, not ISR.
 */
int mimc_run_stop(const struct device *radio);

#ifdef __cplusplus
}
#endif

#endif /* MIMC_L3_MIMC_RUN_H_ */
