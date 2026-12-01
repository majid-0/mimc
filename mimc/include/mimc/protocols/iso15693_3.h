/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/** @file iso15693_3.h
 *  ISO/IEC 15693-3 card model (vicinity card, tech V) and the frame helpers
 *  both the reader and the card side use (L2 data model, public). Root
 *  protocol (parent of SLIX). Every function is thread any. The UID is kept
 *  most significant byte first (E0 first, as the ".nfc" file); on the air it
 *  travels least significant byte first. The ".nfc" loader, the reader and
 *  the card-emulation filter are private (mimc/src/protocols/iso15693_3/).
 *  See mimc/src/protocols/iso15693_3/API.md.
 */

#ifndef MIMC_PROTOCOLS_ISO15693_3_H_
#define MIMC_PROTOCOLS_ISO15693_3_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

struct mimc_buf;

/** Sizes, in bytes unless stated.
 *  @ingroup nfc_proto_iso15693_3
 */
#define ISO15693_3_UID_LEN         8U   /**< UID length */
#define ISO15693_3_REQ_MAX         127U /**< longest V frame sent, decoded, CRC included */
#define ISO15693_3_READ_CHUNK_MAX  128U /**< most data bytes one READ MULTIPLE BLOCKS asks for */

/** Host wait for a V frame in ms (t1 = 4320/fc plus air, which the backend adds).
 *  @ingroup nfc_proto_iso15693_3
 */
#define ISO15693_3_FWT_FRAME_MS    5U
/** Host wait for a V frame at FRAME level, in ms. At RAW the wait bounds the
 *  START of the reply; at FRAME the chip hands the frame over only when it is
 *  complete, so the wait covers all of it: the largest reply is 1 flags +
 *  128 data + 2 CRC16 = 131 B = 1048 bit at 26.48 kbit/s (high data rate, one
 *  subcarrier) = 39.6 ms, plus SOF/EOF and t1 (~0.4 ms), plus the 5 ms floor,
 *  rounded up: 50 ms. The backend adds its own margin on top of this value.
 *  Hardware status: docs/hardware/SUPPORT.md.
 *  @ingroup nfc_proto_iso15693_3
 */
#define ISO15693_3_FRAME_REPLY_MS  50U

/** Largest block size in bytes.
 *  @ingroup nfc_proto_iso15693_3
 */
#define ISO15693_3_BLOCK_SIZE_MAX  32U

/** Request flags (ISO/IEC 15693-3 7.3).
 *  @ingroup nfc_proto_iso15693_3
 */
#define ISO15693_3_FLAG_DATA_RATE  0x02U /**< high data rate */
#define ISO15693_3_FLAG_INVENTORY  0x04U /**< inventory request */
#define ISO15693_3_FLAG_SELECT     0x10U /**< non-inventory: selected mode */
#define ISO15693_3_FLAG_AFI        0x10U /**< inventory: AFI byte follows */
#define ISO15693_3_FLAG_ADDRESS    0x20U /**< non-inventory: UID follows the command */
#define ISO15693_3_FLAG_ONE_SLOT   0x20U /**< inventory: 1 slot */
#define ISO15693_3_FLAG_OPTION     0x40U /**< option flag */
/** Flags of the requests the poller sends.
 *  @ingroup nfc_proto_iso15693_3
 */
#define ISO15693_3_FLAGS_INVENTORY                                                         \
	(ISO15693_3_FLAG_DATA_RATE | ISO15693_3_FLAG_INVENTORY | ISO15693_3_FLAG_ONE_SLOT)
/** Flags of an addressed request. @ingroup nfc_proto_iso15693_3 */
#define ISO15693_3_FLAGS_ADDRESSED (ISO15693_3_FLAG_DATA_RATE | ISO15693_3_FLAG_ADDRESS)

/** Response flag: the card answered with an error code.
 *  @ingroup nfc_proto_iso15693_3
 */
#define ISO15693_3_RESP_FLAG_ERROR 0x01U

/** Command codes.
 *  @ingroup nfc_proto_iso15693_3
 */
#define ISO15693_3_CMD_INVENTORY           0x01U /**< INVENTORY */
#define ISO15693_3_CMD_STAY_QUIET          0x02U /**< STAY QUIET */
#define ISO15693_3_CMD_READ_BLOCK          0x20U /**< READ SINGLE BLOCK */
#define ISO15693_3_CMD_WRITE_BLOCK         0x21U /**< WRITE SINGLE BLOCK */
#define ISO15693_3_CMD_LOCK_BLOCK          0x22U /**< LOCK BLOCK */
#define ISO15693_3_CMD_READ_MULTI          0x23U /**< READ MULTIPLE BLOCKS */
#define ISO15693_3_CMD_WRITE_MULTI         0x24U /**< WRITE MULTIPLE BLOCKS */
#define ISO15693_3_CMD_SELECT              0x25U /**< SELECT */
#define ISO15693_3_CMD_RESET_TO_READY      0x26U /**< RESET TO READY */
#define ISO15693_3_CMD_WRITE_AFI           0x27U /**< WRITE AFI */
#define ISO15693_3_CMD_LOCK_AFI            0x28U /**< LOCK AFI */
#define ISO15693_3_CMD_WRITE_DSFID         0x29U /**< WRITE DSFID */
#define ISO15693_3_CMD_LOCK_DSFID          0x2AU /**< LOCK DSFID */
#define ISO15693_3_CMD_GET_SYSTEM_INFO     0x2BU /**< GET SYSTEM INFORMATION */
#define ISO15693_3_CMD_GET_BLOCKS_SECURITY 0x2CU /**< GET MULTIPLE BLOCK SECURITY STATUS */
#define ISO15693_3_CMD_CUSTOM_START        0xA0U /**< first custom command code */
#define ISO15693_3_MFG_NXP                 0x04U /**< NXP manufacturer code */

/** Error codes of an error response.
 *  @ingroup nfc_proto_iso15693_3
 */
#define ISO15693_3_ERR_NOT_SUPPORTED  0x01U /**< command not supported */
#define ISO15693_3_ERR_FORMAT         0x02U /**< command not recognised (format error) */
#define ISO15693_3_ERR_UNKNOWN        0x0FU /**< unknown error */
#define ISO15693_3_ERR_BLOCK_NA       0x10U /**< block not available */
#define ISO15693_3_ERR_ALREADY_LOCKED 0x11U /**< block already locked */
#define ISO15693_3_ERR_LOCKED         0x12U /**< block locked, cannot be changed */

/** GET SYSTEM INFO information flags.
 *  @ingroup nfc_proto_iso15693_3
 */
#define ISO15693_3_SYSINFO_DSFID  0x01U /**< DSFID present */
#define ISO15693_3_SYSINFO_AFI    0x02U /**< AFI present */
#define ISO15693_3_SYSINFO_MEMORY 0x04U /**< memory size present */
#define ISO15693_3_SYSINFO_IC_REF 0x08U /**< IC reference present */

/** ISO 15693-3 card model. Caller-owned; no heap.
 *  @ingroup nfc_proto_iso15693_3
 */
struct iso15693_3_data {
	uint8_t uid[ISO15693_3_UID_LEN]; /**< UID, E0 first */
	uint8_t dsfid, afi, ic_ref;
	bool has_dsfid, has_afi, has_ic_ref;
	bool lock_dsfid, lock_afi;
	uint16_t block_count;  /**< the card's size in blocks; 0: not known */
	uint8_t block_size;    /**< bytes per block, 1..32 */
	/** Blocks held in data[] and security[]: block_count unless the card is
	 *  larger than this build or stopped answering (a partial card). */
	uint16_t blocks_read;
	uint8_t data[CONFIG_MIMC_ISO15693_3_DATA_MAX]; /**< block data, block-major */
	uint8_t security[CONFIG_MIMC_ISO15693_3_MAX_BLOCKS]; /**< per block, bit 0: locked */
};

/** @var iso15693_3_data::dsfid
 *  DSFID, valid only if has_dsfid is set.
 */
/** @var iso15693_3_data::has_dsfid
 *  The card reported a DSFID.
 */
/** @var iso15693_3_data::lock_dsfid
 *  The DSFID is locked.
 */
/** @var iso15693_3_data::afi
 *  AFI, valid only if has_afi is set.
 */
/** @var iso15693_3_data::ic_ref
 *  IC reference, valid only if has_ic_ref is set.
 */
/** @var iso15693_3_data::has_afi
 *  The card reported an AFI.
 */
/** @var iso15693_3_data::has_ic_ref
 *  The card reported an IC reference.
 */
/** @var iso15693_3_data::lock_afi
 *  The AFI is locked.
 */

/** Zero every field.
 *  @param d  caller-owned, filled
 *  @note Thread: any.
 *  @ingroup nfc_proto_iso15693_3
 */
void iso15693_3_reset(struct iso15693_3_data *d);

/** Compare two card models: every field and the first blocks_read blocks
 *  (data and security) equal.
 *  @param a  borrowed
 *  @param b  borrowed
 *  @return true if equal
 *  @note Thread: any.
 *  @ingroup nfc_proto_iso15693_3
 */
bool iso15693_3_is_equal(const struct iso15693_3_data *a, const struct iso15693_3_data *b);

/** Build a request into @p tx: flags, @p cmd, then (a custom command, cmd >=
 *  ISO15693_3_CMD_CUSTOM_START: params[0] is the manufacturer code and goes
 *  first) the UID if @p uid is not NULL (reversed, LSB first; the caller sets
 *  ISO15693_3_FLAG_ADDRESS), then the rest of @p params, then CRC_B.
 *  @param tx      caller-owned, reset then filled
 *  @param flags   request flags (ISO15693_3_FLAG_*)
 *  @param cmd     command code
 *  @param uid     borrowed, ISO15693_3_UID_LEN bytes in model order, or NULL
 *  @param params  borrowed, @p n bytes, or NULL when @p n is 0
 *  @param n       length of @p params in bytes
 *  @return 0; -EMSGSIZE the frame would exceed ISO15693_3_REQ_MAX with its
 *          CRC, or does not fit @p tx; -EINVAL a custom command without
 *          params[0], or @p params NULL with @p n above 0
 *  @note Thread: any.
 *  @ingroup nfc_proto_iso15693_3
 */
int iso15693_3_req_build(struct mimc_buf *tx, uint8_t flags, uint8_t cmd, const uint8_t *uid,
			 const uint8_t *params, size_t n);

/** Split a response frame (flags, payload, CRC_B).
 *  @param rx       borrowed
 *  @param err      caller-owned, filled on 0: 0 if the card answered without
 *                  error, else its error code (ISO15693_3_ERR_UNKNOWN if the
 *                  frame gave none or 0)
 *  @param payload  caller-owned, filled on 0: the bytes after the flags
 *                  (pointing into @p rx), or NULL when @p err is not 0
 *  @param n        caller-owned, filled on 0: the payload length in bytes
 *  @return 0 the frame is well formed (see @p err); -EIO bad CRC_B; -EBADMSG
 *          shorter than flags + CRC, or not whole bytes
 *  @note Thread: any.
 *  @ingroup nfc_proto_iso15693_3
 */
int iso15693_3_rsp_parse(const struct mimc_buf *rx, uint8_t *err, const uint8_t **payload,
			 size_t *n);

#ifdef __cplusplus
}
#endif

#endif /* MIMC_PROTOCOLS_ISO15693_3_H_ */
