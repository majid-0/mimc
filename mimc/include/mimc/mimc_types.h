/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/** @file mimc_types.h
 *  Shared NFC types: technologies, roles, frame levels, session steps, radio capabilities.
 *
 *  Plain types and constants, usable from any thread. The capability flags and
 *  struct mimc_radio_caps are what mimc_radio_caps() returns.
 *
 *  @ingroup nfc_api_device
 */

#ifndef MIMC_NFC_TYPES_H_
#define MIMC_NFC_TYPES_H_

#include <stdbool.h>
#include <stdint.h>
#include <zephyr/sys/util.h>

#ifdef __cplusplus
extern "C" {
#endif

/** RF technology. MIMC_TECH_COUNT is the number of technologies, not a value.
 *  @ingroup nfc_api_device
 */
enum mimc_tech {
	MIMC_TECH_A,     /**< ISO/IEC 14443 type A */
	MIMC_TECH_B,     /**< ISO/IEC 14443 type B */
	MIMC_TECH_F,     /**< FeliCa (NFC-F) */
	MIMC_TECH_V,     /**< ISO/IEC 15693 (NFC-V) */
	MIMC_TECH_COUNT  /**< number of technologies, not a value */
};

/** Radio role.
 *  @ingroup nfc_api_device
 */
enum mimc_role {
	MIMC_ROLE_POLL,  /**< reader: the radio drives the field */
	MIMC_ROLE_LISTEN /**< card emulation: the radio answers a reader's field */
};

/** Abstraction levels a radio can serve. Used as uint8_t bitmasks in mimc_radio_caps.
 *  @{
 */
#define MIMC_LEVEL_RAW ((uint8_t)BIT(0))         /**< bit-exact frames, stack does CRC */
#define MIMC_LEVEL_FRAME ((uint8_t)BIT(1))       /**< the chip activated the card and handles CRC */
#define MIMC_LEVEL_APDU ((uint8_t)BIT(2))        /**< the chip handles the ISO-DEP blocks */
#define MIMC_LEVEL_CLASSIC_CMD ((uint8_t)BIT(3)) /**< chip-side Classic auth and commands */
/** @} */

/** @name Feature flags (mimc_radio_caps.features)
 *  @ingroup nfc_api_radio
 *  @{
 */
/** Listen: the caller sets the UID the radio presents. */
#define MIMC_RADIO_F_LISTEN_SET_UID ((uint32_t)BIT(0))
/** Listen: the radio itself answers the anticollision of a type A card. */
#define MIMC_RADIO_F_LISTEN_HW_ANTICOLL ((uint32_t)BIT(1))
/** Poll: a card the poller halted (HLTA) is selected again in the same field.
 *  Without it that card answers only after the field is cycled.
 */
#define MIMC_RADIO_F_POLL_WAKES_HALTED ((uint32_t)BIT(2))
/** Listen: the radio presents the card's ATS (the chip answers RATS). Needed for an
 *  APDU-level listener.
 */
#define MIMC_RADIO_F_LISTEN_SET_ATS ((uint32_t)BIT(3))
/** Poll A at RAW: the caller's parity bits go out as given and received parity bits
 *  are returned unchecked. Needed for Crypto1 frames.
 */
#define MIMC_RADIO_F_RAW_CUSTOM_PARITY ((uint32_t)BIT(4))
/** Listen A at RAW: the caller's parity bits are honoured. */
#define MIMC_RADIO_F_LISTEN_RAW_CUSTOM_PARITY ((uint32_t)BIT(5))
/** Poll: low-power card detection is supported. */
#define MIMC_RADIO_F_POLL_LPCD ((uint32_t)BIT(6))
/** @} */

/** @name listen_uid_sizes bits (mimc_radio_caps)
 *  Single, double, triple size UID.
 *  @ingroup nfc_api_radio
 *  @{
 */
#define MIMC_RADIO_UID_SIZE_4   ((uint8_t)BIT(0)) /**< 4-byte (single size) UID */
#define MIMC_RADIO_UID_SIZE_7   ((uint8_t)BIT(1)) /**< 7-byte (double size) UID */
#define MIMC_RADIO_UID_SIZE_10  ((uint8_t)BIT(2)) /**< 10-byte (triple size) UID */
/** Every size: 4, 7 and 10 bytes. */
#define MIMC_RADIO_UID_SIZE_ALL                                                                    \
	((uint8_t)(MIMC_RADIO_UID_SIZE_4 | MIMC_RADIO_UID_SIZE_7 | MIMC_RADIO_UID_SIZE_10))
/** @} */

/** What a session callback tells the session to do next. Returned by the public session
 *  callbacks (mimc_poller.h, mimc_listener.h).
 *  @ingroup nfc_api_device
 */
enum mimc_step {
	/** Poll: next POLLER_READY round. Listen: wait for the next event. */
	MIMC_STEP_CONTINUE,
	/** Poll: field off, RESET_BACKOFF_MS, field on. Listen: the card is back
	 *  to IDLE (after a NAK, silence or a bad frame): listen_stop, then
	 *  listen_start, so it answers REQA again. */
	MIMC_STEP_RESET,
	/** End the session without ABORTED. */
	MIMC_STEP_STOP,
	/** Listen: the card is halted (ISO 14443-3 HALT, after HLTA or field
	 *  off). Wait for the next event, like CONTINUE; listening is not
	 *  restarted, so the card answers only WUPA or a field cycle. (Not
	 *  the Flipper Zero firmware's Sleep, which is ST25R GOTO_SENSE = IDLE, i.e. our RESET.)
	 *  Poll: same as RESET. */
	MIMC_STEP_SLEEP
};

/** What a radio can do, as mimc_radio_caps() reports it.
 *
 *  Filled from what the radio layer under the radio states. A bit or a level it does not
 *  state is 0: 0 means "not offered or not stated", never "refused".
 *  @ingroup nfc_api_radio
 */
struct mimc_radio_caps {
	/** Per technology bitmask of MIMC_LEVEL_*; 0 = unsupported. */
	uint8_t poll[MIMC_TECH_COUNT];
	/** Per technology bitmask of MIMC_LEVEL_*; 0 = unsupported. */
	uint8_t listen[MIMC_TECH_COUNT];
	/** Bitmask of MIMC_RADIO_F_* flags. */
	uint32_t features;
	/** Largest frame in bytes, over the technologies the radio serves. For a radio of rf.h that
	 *  listens on NFC-A it is at most the frame the stack's ISO-DEP card receives (the smaller of
	 *  CONFIG_NFC_STACK_CE_FRAME_MAX and the radio's NFC-A frame): the most an emulated ISO-DEP
	 *  card of type A announces in T0 there (a card with a smaller FSCI announces its own).
	 */
	uint16_t max_frame;
	/** Listen: the UID sizes the radio can present, a bitmask of MIMC_RADIO_UID_SIZE_*.
	 *  0 = every size (4, 7 and 10 bytes), also for a radio with no type A listen.
	 */
	uint8_t listen_uid_sizes;
};

/** Tell whether @p caps refuse to listen with a @p uid_len byte UID.
 *
 *  It is refused when @p uid_len is a size a radio can present (4, 7 or 10) and a non-zero
 *  caps->listen_uid_sizes leaves it out. Other lengths are not judged here.
 *
 *  @param caps     borrowed
 *  @param uid_len  UID length in bytes
 *  @return true if the radio cannot present a UID of that size; false otherwise and for a
 *          length other than 4, 7 or 10
 *  @note Thread: any.
 *  @ingroup nfc_api_radio
 */
static inline bool mimc_radio_listen_uid_refused(const struct mimc_radio_caps *caps,
						 uint8_t uid_len)
{
	uint8_t bit = 0U;

	if (uid_len == 4U) {
		bit = MIMC_RADIO_UID_SIZE_4;
	} else if (uid_len == 7U) {
		bit = MIMC_RADIO_UID_SIZE_7;
	} else if (uid_len == 10U) {
		bit = MIMC_RADIO_UID_SIZE_10;
	} else {
		bit = 0U;
	}
	return (bit != 0U) && (caps->listen_uid_sizes != 0U) &&
	       ((caps->listen_uid_sizes & bit) == 0U);
}

#ifdef __cplusplus
}
#endif

#endif /* MIMC_NFC_TYPES_H_ */
