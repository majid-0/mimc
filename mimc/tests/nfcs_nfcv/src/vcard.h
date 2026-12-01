/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/** @file vcard.h
 *  A small ISO/IEC 15693-3 / NXP SLIX card, test-only: the frame function of a card model of
 *  zephyr-nfc-stack's test support (<nfc_stack/test/card_model.h>), whose frames are without
 *  CRC_V. It is an independent card, not mimc's listener (mimc's own card, hosted behind the
 *  frame kind of the stack, is the other card the cases use: main.c own_frame()), so a fault the
 *  listener would never produce (a refused command, silence, an error at a block, a short
 *  signature) can be set. Every request must be addressed to this card's UID in on-air order; a
 *  request that is not is counted and not answered. Faults are plain fields the test sets.
 */

#ifndef MIMC_TESTS_NFCS_NFCV_VCARD_H_
#define MIMC_TESTS_NFCS_NFCV_VCARD_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <nfc_stack/test/card_model.h>

#include <mimc/protocols/slix.h>

struct vcard {
	uint8_t uid[ISO15693_3_UID_LEN]; /**< model order (E0 first) */
	const uint8_t *mem;              /**< blocks * bs bytes */
	const uint8_t *sec;              /**< one security status byte per block */
	uint16_t blocks;
	uint8_t bs;
	bool has_dsfid, has_afi, has_ic;
	uint8_t dsfid, afi, ic;
	uint8_t nxp[7];  /**< GET NXP SYSTEM INFORMATION: pointer, condition, lock, 4 feature bytes */
	uint8_t sig[SLIX_SIGNATURE_LEN];
	bool nxp_info;   /**< answers GET NXP SYSTEM INFORMATION (SLIX2) */
	bool has_sig;    /**< answers READ SIGNATURE (SLIX2, SLIX-S) */
	bool short_sig;  /**< READ SIGNATURE answers half of the signature */
	/* faults, by command code: an error code the card answers instead (0: none) */
	uint8_t refuse[256];
	/* silence, by command code */
	bool silent[256];
	/** Reads that touch a block at or above this one answer error 10. */
	uint16_t fail_from;
	/* what the card saw */
	uint8_t seen[256];     /**< requests per command code (saturating) */
	uint32_t total;        /**< every request that reached the card */
	uint32_t unaddressed;  /**< requests not addressed to this card */
};

/** Reset @p c to a card of @p blocks blocks of @p bs bytes at @p mem and @p sec with the UID
 *  @p uid (model order), every fault off.
 */
void vcard_init(struct vcard *c, const uint8_t uid[ISO15693_3_UID_LEN], const uint8_t *mem,
		const uint8_t *sec, uint16_t blocks, uint8_t bs);

/** The card's frame function (nfcs_card_model_frame_fn); @p user is the struct vcard. */
enum nfcs_card_model_action vcard_frame(void *user, const uint8_t *cmd, size_t cmd_len,
					uint8_t *rsp, size_t rsp_cap, size_t *rsp_bits);

#endif /* MIMC_TESTS_NFCS_NFCV_VCARD_H_ */
