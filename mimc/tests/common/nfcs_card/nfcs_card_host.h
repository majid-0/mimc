/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/** @file nfcs_card_host.h
 *  A mimc listener as the logic of a card model of zephyr-nfc-stack's test support
 *  (<nfc_stack/test/card_model.h>), test-only: the card model hands the listener each command
 *  (an APDU, or a frame without CRC_A) as an RX event and sends the reply the listener
 *  built, taken from its 3A filter (iso14443_3a_listener.capture) instead of being sent by
 *  the stack. An ISO-DEP card is stepped at APDU level (the card model runs ISO-DEP), a Type 2
 *  family card at FRAME level (the card model adds and checks CRC_A). Field on and off and the
 *  activation reach the listener as the events of the same name.
 *
 *  Thread: set up on the test thread; the listener then runs in the thread that drives the
 *  emulated chip, inside the emulator, with its lock held (no blocking).
 */

#ifndef MIMC_TESTS_COMMON_NFCS_CARD_NFCS_CARD_HOST_H_
#define MIMC_TESTS_COMMON_NFCS_CARD_NFCS_CARD_HOST_H_

#include <stdbool.h>
#include <stdint.h>

#include <nfc_stack/test/card_model.h>

#include <mimc/protocols/iso14443_4a.h>

#include "protocols/mimc_emul.h"
#include "protocols/iso14443_3a/iso14443_3a_listener.h"
#include "util/mimc_buf.h"

/** Longest frame or APDU a hosted listener answers. */
#define NFCS_CARD_HOST_MAX 300U

/** A mimc listener as the logic of a card model. Fill with nfcs_card_host_init(). */
struct nfcs_card_host {
	struct nfcs_card_model card;
	struct nfcs_card_model_a id;
	mimc_emul_cb cb;
	void *ctx;
	struct iso14443_3a_listener *iso;
	struct mimc_buf cap;
	struct mimc_buf rx;
	uint8_t cap_data[NFCS_CARD_HOST_MAX];
	uint8_t cap_parity[DIV_ROUND_UP(NFCS_CARD_HOST_MAX, 8U)];
	uint8_t rx_data[NFCS_CARD_HOST_MAX];
	uint8_t rx_parity[DIV_ROUND_UP(NFCS_CARD_HOST_MAX, 8U)];
};

/** Make @p h a card model whose logic is the listener behind @p cb / @p ctx, already begun,
 *  whose 3A filter is @p iso; its identity from @p d (UID, ATQA, SAK and, for an ISO-DEP
 *  card, FSCI, FWI and the historical bytes of d->ats). @p apdu: an ISO-DEP card (listener
 *  begun at MIMC_LEVEL_APDU), else a frame card (MIMC_LEVEL_FRAME). Asserts on errors.
 */
void nfcs_card_host_init(struct nfcs_card_host *h, const struct iso14443_4a_data *d, bool apdu,
			 struct iso14443_3a_listener *iso, mimc_emul_cb cb, void *ctx);

#endif /* MIMC_TESTS_COMMON_NFCS_CARD_NFCS_CARD_HOST_H_ */
