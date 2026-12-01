/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/** @file slix_nfcs.h
 *  NXP SLIX on a zephyr-nfc-stack NFC-V target: the read run straight through on one
 *  target over struct mimc_nfcs_io. The
 *  ISO/IEC 15693-3 read (iso15693_3_nfcs.h), then by the type the UID gives: GET NXP SYSTEM
 *  INFORMATION on a SLIX2, READ SIGNATURE on a SLIX2 or a SLIX-S. It is replay
 *  only: the signature is stored as read and never verified, and no command that carries or
 *  randomises a password is built (checker R8).
 *
 *  Thread: the caller's (the session runner in a session), blocking for its exchanges.
 *  Private to `mimc/src`; not part of the application API.
 */

#ifndef MIMC_PROTOCOLS_SLIX_SLIX_NFCS_H_
#define MIMC_PROTOCOLS_SLIX_SLIX_NFCS_H_

#include <stdbool.h>

#include <mimc/protocols/slix.h>

#include "protocols/mimc_nfcs_io.h"

#ifdef __cplusplus
extern "C" {
#endif

/** Read the active NFC-V target into @p d, whose ISO15693-3 @c uid the caller has set
 *  (iso15693_3_nfcs_uid()); every other field is set here. A UID that is not an NXP SLIX one
 *  is refused before anything is sent. An NXP command that is refused, silent or malformed
 *  leaves its part of the model empty and does not fail the read (the commands are optional).
 *  @return 0, also a partial card; -ENODEV the UID is not a SLIX one; the errors of the stack
 *          that end the session (mimc_nfcs_ends()) as they are
 */
int slix_nfcs_read(const struct mimc_nfcs_io *io, struct slix_data *d);

/** Whether the listener would begin the model @p d in privacy mode: the flag is set and the type
 *  has the privacy password (a type without it ignores the flag). On the stack the radio answers
 *  INVENTORY itself from the identity of the profile, so such a card would be found and then
 *  refuse every standard command: it is not emulated (-ENOTSUP). A card a reader puts into
 *  privacy mode during a session is not affected: the model keeps the flag and the next start is
 *  refused.
 *  @return true the card is saved in privacy mode and is not emulated on the stack
 */
bool slix_nfcs_listen_refused(const struct slix_data *d);

#ifdef __cplusplus
}
#endif

#endif /* MIMC_PROTOCOLS_SLIX_SLIX_NFCS_H_ */
