/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/** @file nfcs_card_dev.h
 *  A struct mimc_card as a card model of zephyr-nfc-stack's test support
 *  (<nfc_stack/test/card_model.h>) on the antenna of an emulated reader, test-only: the card's
 *  own listener (the one its protocol registers, mimc_protocol_listen_ops_of()) is begun on the
 *  device and answers each frame the reader sends. A type A frame card (Ultralight, NTAG, 3A) is
 *  presented as the stack's frame kind, an NFC-V card (ISO 15693-3, SLIX) as its NFC-V frame
 *  kind: the listener sees the frame as its protocol has it (no CRC_A, a CRC_B put back for
 *  NFC-V), and its reply is taken from the capture of its filter. Writes of the reader land in
 *  the device, which the listener borrows.
 *
 *  The service suite's card (mimc/tests/svc).
 *  nfcs_card_host.h is the lower level (one listener, set up by the test); this one takes any
 *  device of those two kinds and counts what the reader did.
 *
 *  Thread: set up on the test thread; the listener then runs in the thread that drives the
 *  emulated chip, inside the emulator (no blocking).
 */

#ifndef MIMC_TESTS_COMMON_NFCS_CARD_NFCS_CARD_DEV_H_
#define MIMC_TESTS_COMMON_NFCS_CARD_NFCS_CARD_DEV_H_

#include <stdbool.h>
#include <stdint.h>

#include <zephyr/device.h>
#include <zephyr/sys/atomic.h>

#include <nfc_stack/test/card_model.h>

#include <mimc/mimc_device.h>

#include "protocols/mimc_emul.h"
#include "protocols/mimc_protocol_listen.h"
#include "protocols/mimc_protocol_listen_ctx.h"
#include "util/mimc_buf.h"

/** Longest frame a hosted listener answers (with the CRC of NFC-V). */
#define NFCS_CARD_DEV_MAX 300U

/** A device as a card on an antenna. Zero it, then nfcs_card_dev_place(). */
struct nfcs_card_dev {
	struct nfcs_card_model card;
	union mimc_l3_listen_ctx ctx;
	const struct mimc_protocol_listen_ops *ops;
	struct mimc_emul_params params;
	enum mimc_tech tech;
	bool placed;
	uint32_t silent_at;   /**< the card is silent from this activation on (0: never) */
	atomic_t field_ons;   /**< field-on events the card saw */
	atomic_t activations; /**< activations (selected: the reader's ACTIVATED) the card saw */
	struct mimc_buf rx;
	struct mimc_buf cap;
	uint8_t rx_data[NFCS_CARD_DEV_MAX];
	uint8_t rx_parity[DIV_ROUND_UP(NFCS_CARD_DEV_MAX, 8U)];
	uint8_t cap_data[NFCS_CARD_DEV_MAX];
	uint8_t cap_parity[DIV_ROUND_UP(NFCS_CARD_DEV_MAX, 8U)];
};

/** Begin the listener of @p dev (borrowed for as long as it is placed) and put it on the antenna
 *  of @p antenna in place of the cards there. @p silent_at: from this activation on the card
 *  answers nothing, as a card that leaves the field (0: it never does).
 *  @return 0; -ENOTSUP the device has no listener, or is of a kind this host does not present;
 *          -EINVAL its listener refuses the model; the card model's place errors
 */
int nfcs_card_dev_place(struct nfcs_card_dev *d, const struct device *antenna,
			struct mimc_card *dev, uint32_t silent_at);

/** Take the card off @p antenna and wipe the listener's session. Safe when not placed. */
void nfcs_card_dev_remove(struct nfcs_card_dev *d, const struct device *antenna);

#endif /* MIMC_TESTS_COMMON_NFCS_CARD_NFCS_CARD_DEV_H_ */
