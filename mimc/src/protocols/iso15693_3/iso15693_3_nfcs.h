/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/** @file iso15693_3_nfcs.h
 *  ISO/IEC 15693-3 on a zephyr-nfc-stack NFC-V target: the read run straight through on one
 *  target over struct mimc_nfcs_io. The
 *  stack finds the card (INVENTORY) and gives its UID; this layer sends GET SYSTEM
 *  INFORMATION, READ MULTIPLE BLOCKS (READ SINGLE BLOCK for the blocks a card will not give
 *  at once) and GET MULTIPLE BLOCK SECURITY STATUS, every request addressed
 *  (iso15693_3/API.md "Reader flow"). A frame is one command or answer without its CRC_V, which
 *  the stack's backend adds and checks.
 *
 *  One call per target; no re-activation here: the stack ends the call with the transport
 *  error, and the session takes the next target.
 *
 *  Thread: the caller's (the session runner in a session), blocking for its exchanges.
 *  Private to `mimc/src`; not part of the application API.
 */

#ifndef MIMC_PROTOCOLS_ISO15693_3_ISO15693_3_NFCS_H_
#define MIMC_PROTOCOLS_ISO15693_3_ISO15693_3_NFCS_H_

#include <stddef.h>
#include <stdint.h>

#include <nfc_stack/stack.h>

#include <mimc/protocols/iso15693_3.h>

#include "protocols/mimc_nfcs_io.h"

#ifdef __cplusplus
extern "C" {
#endif

/** Most data bytes one read asks for on the stack: what the stack's own Type 5 layer reads
 *  in one exchange (64), a frame well within the 127 bytes the ST25R3916 holds with its CRC
 *  and the 254 of the PN7160. (Half of ISO15693_3_READ_CHUNK_MAX, the most one READ MULTIPLE
 *  BLOCKS may ask for.)
 */
#define ISO15693_3_NFCS_READ_MAX 64U

/** The UID of an NFC-V target in model order (E0 first): the stack keeps it as INVENTORY_RES
 *  carries it, least significant byte first.
 *  @param target  borrowed
 *  @param uid     caller-owned, ISO15693_3_UID_LEN bytes; written on 0
 *  @return 0; -ENODEV @p target is not an NFC-V target, its identifier is not 8 bytes, or its
 *          last byte is not E0
 */
int iso15693_3_nfcs_uid(const struct nfcs_target *target, uint8_t uid[ISO15693_3_UID_LEN]);

/** Read the active NFC-V target into @p d, whose @c uid the caller has set
 *  (iso15693_3_nfcs_uid()); every other field is set here. A card whose GET SYSTEM
 *  INFORMATION is refused, silent or malformed is the UID alone; one larger than the build,
 *  or that stops answering or refuses a block, is partial (blocks_read < block_count); the
 *  lock bits cannot be read and stay false.
 *  @return 0, also a partial card or the UID alone; the errors of the stack that end the
 *          session (mimc_nfcs_ends()) as they are
 */
int iso15693_3_nfcs_read(const struct mimc_nfcs_io *io, struct iso15693_3_data *d);

/** One addressed request to the card of @p d and its answer, for the child (SLIX): flags,
 *  @p cmd, [@p mfg of a custom command,] UID, @p params; the answer is the bytes after its
 *  flags.
 *  @param mfg     manufacturer code of a custom command (@p cmd at or above
 *                 ISO15693_3_CMD_CUSTOM_START), else ignored
 *  @param rsp     caller-owned, @p cap bytes; the answer's data, filled on 0
 *  @param n       out: bytes at @p rsp
 *  @param err     out: the card's error code, 0 when it answered without error
 *  @return 0 (see @p err); -EBADMSG an answer without flags or not whole bytes; -EMSGSIZE
 *          one that does not fit @p cap; the exchange's errors (xfer.h) as they are
 */
int iso15693_3_nfcs_request(const struct mimc_nfcs_io *io, const struct iso15693_3_data *d,
			    uint8_t cmd, uint8_t mfg, const uint8_t *params, size_t params_len,
			    uint8_t *rsp, size_t cap, size_t *n, uint8_t *err);

#ifdef __cplusplus
}
#endif

#endif /* MIMC_PROTOCOLS_ISO15693_3_ISO15693_3_NFCS_H_ */
