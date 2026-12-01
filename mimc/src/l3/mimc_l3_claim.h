/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/** @file mimc_l3_claim.h
 *  The per-role session claim (one poll, one listen) that every L3 session takes,
 *  on a zephyr-nfc-stack radio. It reaches no session file, so every session includes it.
 *
 *  Private to `mimc/src/l3`; not part of the application API. See API.md.
 */

#ifndef MIMC_L3_MIMC_L3_CLAIM_H_
#define MIMC_L3_MIMC_L3_CLAIM_H_

#include <stdint.h>

#include <zephyr/device.h>

#include <mimc/mimc_types.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Who holds a role's claim (the values of mimc_l3_owner()). The poll role is held by
 *  the poller, the scanner, the writer or the admin session; the listen role by the
 *  listener.
 */
#define MIMC_L3_OWNER_NONE     0U
#define MIMC_L3_OWNER_POLLER   1U
#define MIMC_L3_OWNER_SCANNER  2U
#define MIMC_L3_OWNER_LISTENER 3U
#define MIMC_L3_OWNER_WRITER   4U
#define MIMC_L3_OWNER_ADMIN    5U

/** Lock @p role's claim (a mutex: start and stop of one role are serialised,
 *  so a stop never races a start).
 *  Pair every call with mimc_l3_unlock().
 *  @param role  the claim to lock
 *  @note Thread: not worker, not ISR.
 */
void mimc_l3_lock(enum mimc_role role);

/** Unlock @p role's claim.
 *  @param role  the claim to unlock
 *  @note Thread: the thread that locked it.
 */
void mimc_l3_unlock(enum mimc_role role);

/** With the role locked: the claim's owner.
 *  @param role  the claim to read
 *  @return NFC_L3_OWNER_*; MIMC_L3_OWNER_NONE when the claim is free
 */
uint8_t mimc_l3_owner(enum mimc_role role);

/** With the role locked: the claim's session radio.
 *  @param role  the claim to read
 *  @return the radio of the session holding the claim; NULL when the claim is free
 */
const struct device *mimc_l3_radio(enum mimc_role role);

/** With the role locked: set the owner and radio (NONE and NULL release it).
 *  @param role   the claim to set
 *  @param owner  NFC_L3_OWNER_*
 *  @param radio  borrowed; the session's radio, or NULL with MIMC_L3_OWNER_NONE
 */
void mimc_l3_set(enum mimc_role role, uint8_t owner, const struct device *radio);

/** Begin a session start: lock @p role's claim and refuse a claimed role.
 *  The claim is locked on return whatever the result; every path must end in
 *  mimc_l3_session_close().
 *  @param role  the claim to take
 *  @return 0 the role is free; -EBUSY a session holds it
 *  @note Thread: not worker, not ISR.
 */
int mimc_l3_session_open(enum mimc_role role);

/** End a session start begun with mimc_l3_session_open(): on @p ret 0 record the
 *  owner and radio, then unlock the claim.
 *  @param role   the claim taken by mimc_l3_session_open()
 *  @param owner  MIMC_L3_OWNER_* of the new session, used when @p ret is 0
 *  @param radio  borrowed; the session's radio, used when @p ret is 0
 *  @param ret    the start's result
 *  @return @p ret
 */
int mimc_l3_session_close(enum mimc_role role, uint8_t owner, const struct device *radio,
			  int ret);

#ifdef __cplusplus
}
#endif

#endif /* MIMC_L3_MIMC_L3_CLAIM_H_ */
