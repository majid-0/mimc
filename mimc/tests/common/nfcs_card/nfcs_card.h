/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/** @file nfcs_card.h
 *  Card families on zephyr-nfc-stack, against modelled cards on its emulated chips
 *  (test-only). A card is a card model of nfc-stack's test support
 *  (<nfc_stack/test/card_model.h>) on the antenna of an emulated reader: the ST25R3916B on
 *  the emulated SPI bus or the PN7160 on the emulated I2C bus (common/boards/nfcs_emul.overlay).
 *  nfcs_card_run() starts an nfc-stack session on that reader, waits for the card and hands
 *  the family call under test the target's struct mimc_nfcs_io as a session fills it
 *  (mimc_nfcs_io_of_stack()): the code under test is the code a session runs, the frames go
 *  through the stack, its backend and the emulated chip to the card.
 *
 *  The card's logic is mimc's own listener (ntag424_listener, mf_desfire_listener,
 *  mf_ultralight_listener...) hosted by the card model (nfcs_card_host.h).
 *
 *  Thread: test thread; the listener runs in the thread that drives the chip, inside the
 *  emulator (no blocking).
 */

#ifndef MIMC_TESTS_COMMON_NFCS_CARD_NFCS_CARD_H_
#define MIMC_TESTS_COMMON_NFCS_CARD_NFCS_CARD_H_

#include <stdint.h>

#include <nfc_stack/test/card_model.h>

#include <mimc/protocols/iso14443_4a.h>

#include "nfcs_card_host.h"
#include "protocols/mimc_nfcs_io.h"

/** The emulated readers of the image. */
enum nfcs_card_reader {
	NFCS_CARD_ST25R,
	NFCS_CARD_PN7160,
	NFCS_CARD_READERS,
};

/** Name of @p rd, for messages. */
const char *nfcs_card_reader_name(enum nfcs_card_reader rd);

/** The family call under test: runs with the target active. Its return is kept. */
typedef int (*nfcs_card_fn)(const struct mimc_nfcs_io *io, void *arg);

/** What one run saw. */
struct nfcs_card_result {
	int found;                   /**< 0: the reader found the card and @c fn ran */
	int ret;                     /**< @c fn's return */
	uint32_t commands;           /**< commands the card took (APDUs or frames) */
	struct iso14443_4a_data act; /**< the target's identity: 3A part and ATS */
};

/** Put @p card on the antenna of @p rd, start a session polling NFC-A, wait for the card,
 *  run @p fn(io, @p arg) on it, stop and take the card off. Asserts on harness errors;
 *  @p out is filled.
 */
void nfcs_card_run(enum nfcs_card_reader rd, struct nfcs_card_model *card, nfcs_card_fn fn,
		   void *arg, struct nfcs_card_result *out);

#endif /* MIMC_TESTS_COMMON_NFCS_CARD_NFCS_CARD_H_ */
