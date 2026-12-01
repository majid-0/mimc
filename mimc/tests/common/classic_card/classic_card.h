/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/** @file classic_card.h
 *  A MIFARE Classic card in the field of zephyr-nfc-stack's emulated ST25R3916B (test-only).
 *  mimc's Classic card engine (mfc_card_*) answers the frames of the chip's emulator through a
 *  front end (front.h) registered as a listener of the emulator's own test interface
 *  (st_card.h): no card model of the stack's test support does this, as a Classic card needs
 *  the parity bits of every frame. Rule T5 of docs/contracts/TEST_RULES.md names the places that
 *  use it. Do not call classic_card_clear() where a card model of the stack's test support was
 *  placed on the same chip: it removes every listener of the emulator, the model's included.
 *
 *  Thread: test thread; the card answers inside the emulator, in the thread that drives the chip.
 */

#ifndef MIMC_TESTS_COMMON_CLASSIC_CARD_CLASSIC_CARD_H_
#define MIMC_TESTS_COMMON_CLASSIC_CARD_CLASSIC_CARD_H_

#include <zephyr/drivers/emul.h>

#include "front.h"
#include "protocols/mf_classic/mf_classic_nfcs.h"

/** One Classic card in a field: the engine, its front end and its identity. */
struct classic_card {
	struct mfc_card card;
	struct front fe;
	struct nfcs_listen_a id;
};

/** Put the card @p model describes in the field of @p chip (an emulated ST25R3916B, `EMUL_DT_GET`
 *  of its node). @p model and @p c stay in use until the card is taken away. The cards in the
 *  field are not touched. @return 0, or what mfc_card_begin() or the emulator gives.
 */
int classic_card_place(const struct emul *chip, struct classic_card *c,
		       struct mf_classic_data *model);

/** Take every listener out of the field of @p chip (the Classic card and any card model). */
void classic_card_clear(const struct emul *chip);

#endif /* MIMC_TESTS_COMMON_CLASSIC_CARD_CLASSIC_CARD_H_ */
