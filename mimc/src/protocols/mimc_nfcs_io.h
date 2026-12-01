/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/** @file mimc_nfcs_io.h
 *  The target as a card family on zephyr-nfc-stack reaches it: one command and its answer
 *  through an exchange function of the stack's own type (nfcs_exchange_fn, xfer.h). In a
 *  session the exchange is nfcs_rw_exchange() on the active target (mimc_nfcs_io_of_stack());
 *  a test hands in a scripted card or a card on another radio instead, so the family code a
 *  test runs is the code a session runs.
 *
 *  Every call: thread of the caller (the session runner in a session), blocking for its
 *  exchanges. Private to `mimc/src`; not part of the application API.
 */

#ifndef MIMC_PROTOCOLS_MIMC_NFCS_IO_H_
#define MIMC_PROTOCOLS_MIMC_NFCS_IO_H_

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <zephyr/kernel.h>

#include <nfc_stack/stack.h>
#include <nfc_stack/xfer.h>

#ifdef __cplusplus
extern "C" {
#endif

/** One active target. Caller-owned; the pointers are borrowed for the target's life. */
struct mimc_nfcs_io {
	/** One command and its answer; the return codes are those of errors.h and rw.h. */
	nfcs_exchange_fn xchg;
	/** Context of @c xchg. */
	void *ctx;
	/** Largest command for one exchange (struct nfcs_target max_xfer). */
	size_t max_xfer;
	/** Brings an ISO-DEP target that an exchange left out of step (xfer.h) back, in place: the
	 *  stack's nfcs_rw_reactivate(). NULL: no recovery (a scripted card). Returns as that call
	 *  does.
	 */
	int (*recover)(void *ctx);
};

/** True when @p err of a call on the stack ends the session: -ECANCELED (nfcs_stop() ended
 *  the call), -EIO (the chip misbehaved: the stack is in FAULT) and -EBUSY (the state does not
 *  allow the call: FAULT, or the stack stopped; errors.h). A family stops at once and returns
 *  @p err as it is, so that the session runner sees it. Every other code is the card's.
 *  -EPERM (a call from the wrong context) is not here: a family runs on the pump (the
 *  runner thread that called nfcs_start()), so the stack never gives it; a caller-context
 *  bug would show as the card's answer. The families' own -EPERM (another card) comes from
 *  their UID checks, not from a stack call.
 *  Header-only: the Classic engine's links use it in builds without the session runner.
 */
static inline bool mimc_nfcs_ends(int err)
{
	return (err == -ECANCELED) || (err == -EIO) || (err == -EBUSY);
}

/** @p sens_res of a type A listen identity from the stored @p atqa, both in on-air order. The
 *  UID-size bits (b8 and b7 of byte 1; Digital 2.3 section 6.6.3) are those of @p uid_len, 4, 7
 *  or 10 as the caller has checked, and every other bit is the stored one: the stack refuses an
 *  identity whose size bits disagree with its UID (rf.h, struct nfcs_listen_a).
 */
static inline void mimc_nfcs_sens_res(uint8_t sens_res[2], const uint8_t atqa[2], uint8_t uid_len)
{
	uint8_t size = 0x00U; /* 4 bytes */

	if (uid_len == 7U) {
		size = 0x40U;
	} else if (uid_len == 10U) {
		size = 0x80U;
	} else {
		/* 4 bytes */
	}
	sens_res[0] = (uint8_t)((atqa[0] & 0x3FU) | size);
	sens_res[1] = atqa[1];
}

/** Wait for one ISO-DEP response message: the budget the stack's own Type 4 tag layer
 *  gives each command (rw.h, "How long an NDEF call takes").
 */
#define MIMC_NFCS_APDU_TIMEOUT_MS 5000

/** Status byte of a native command answer ("data 91 xx") meaning more frames follow. */
#define MIMC_NFCS_NATIVE_MORE 0xAFU

/** @p io for @p target, the active target of @p stack: exchanges through nfcs_rw_exchange(). */
void mimc_nfcs_io_of_stack(struct mimc_nfcs_io *io, struct nfcs_stack *stack,
			   const struct nfcs_target *target);

/** One ISO-DEP command message and its response message.
 *  @param capdu  borrowed, @p n bytes (at least 1)
 *  @param rapdu  caller-owned, @p cap bytes; filled with the response, its status word last
 *  @param len    out: bytes of the response
 *  @return 0; -EBADMSG a response shorter than its status word; the exchange's errors
 *          (xfer.h) as they are, -EMSGSIZE for a response over @p cap
 */
int mimc_nfcs_apdu(const struct mimc_nfcs_io *io, const uint8_t *capdu, size_t n, uint8_t *rapdu,
		   size_t cap, size_t *len);

/** Status word of a response: its last two bytes. @p len is at least 2. */
uint16_t mimc_nfcs_sw(const uint8_t *rapdu, size_t len);

/** One native command of the DESFire family ISO-wrapped ("90 cmd 00 00 [Lc args] 00"),
 *  its "91 AF" continuation frames sent and their data assembled into @p dst. Data past
 *  @p cap is counted and not kept.
 *  @param args    borrowed, @p n bytes (at most 255); NULL when @p n is 0
 *  @param dst     caller-owned, @p cap bytes; NULL when @p cap is 0
 *  @param total   out: data bytes of every frame
 *  @param status  out: status byte of the last frame (the SW2 of "91 xx")
 *  @param once    true: the first frame only, even when it is "91 AF" (an authentication
 *                 step)
 *  @return 0; -ENOMSG an answer that is not "data 91 xx" (an ISO 7816 status word: the
 *          card does not take the command wrapped); -EBADMSG more than 64 frames, or an
 *          answer shorter than its status; -EINVAL @p n over 255; the exchange's errors
 */
int mimc_nfcs_native(const struct mimc_nfcs_io *io, uint8_t cmd, const uint8_t *args, size_t n,
		     uint8_t *dst, size_t cap, size_t *total, uint8_t *status, bool once);

#ifdef __cplusplus
}
#endif

#endif /* MIMC_PROTOCOLS_MIMC_NFCS_IO_H_ */
