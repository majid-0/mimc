/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/** @file bench_card.h
 *  A struct mimc_card as a card on the antenna of an emulated reader of the bench
 *  (boards/overlays/nfcs_bench.overlay), test-only. A type A frame card (Ultralight, NTAG, 3A)
 *  and an NFC-V card go through nfcs_card_dev.h; what that one does not present is added here: an
 *  ISO-DEP type A card (Type 4, DESFire, EMV, Aliro, MIFARE Plus, plain 4A), whose listener is
 *  begun at APDU level and answers each command APDU of the card model (the model runs the
 *  ISO-DEP blocks). The card's own listener is the logic, as in the old tests' listener on a
 *  second radio; its writes land in the device it borrows.
 *
 *  Thread: set up on the test thread; the listener then runs in the thread that drives the
 *  emulated chip, inside the emulator (no blocking).
 */

#ifndef MIMC_TESTS_COMMON_BENCH_CARD_BENCH_CARD_H_
#define MIMC_TESTS_COMMON_BENCH_CARD_BENCH_CARD_H_

#include <stdint.h>

#include <zephyr/device.h>

#include <mimc/mimc_device.h>

#include "nfcs_card_dev.h"

/** A card on an antenna. Zero it once; bench_card_place() sets it up. */
struct bench_card {
	struct nfcs_card_dev d;
};

/** Put @p dev on the antenna of @p antenna in place of the cards there. @p silent_at: from this
 *  activation on the card answers nothing, as a card that leaves the field (0: it never does).
 *  @return 0; -ENOTSUP the device has no listener or is of a kind no model presents (NFC-F; an
 *          NFC-B card); -EINVAL its listener refuses the model; the card model's place errors
 */
int bench_card_place(struct bench_card *b, const struct device *antenna, struct mimc_card *dev,
		     uint32_t silent_at);

/** Take the card off @p antenna and wipe the listener's session. Safe when not placed. */
void bench_card_remove(struct bench_card *b, const struct device *antenna);

/** Activations of the card since it was placed (what the reader selected it for). */
uint32_t bench_card_activations(const struct bench_card *b);

/** Field-on events the card saw since it was placed. */
uint32_t bench_card_field_ons(const struct bench_card *b);

#endif /* MIMC_TESTS_COMMON_BENCH_CARD_BENCH_CARD_H_ */
