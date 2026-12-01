/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/** @file t4_wire.h
 *  A scripted wire between mimc's Type 4 reader or writer and a Type 4 card (test-only): the
 *  card is mimc's own Type 4 listener hosted as the stack's APDU profile (nfcs_listen_air.h), the
 *  wire logs every command, can lose the Nth one, replace the Nth answer or its status word. The
 *  reader or writer is the code a session runs, handed a struct mimc_nfcs_io whose exchange is
 *  this wire.
 */

#ifndef MIMC_TESTS_NFCS_FAMILIES_SRC_T4_WIRE_H_
#define MIMC_TESTS_NFCS_FAMILIES_SRC_T4_WIRE_H_

#include <stddef.h>
#include <stdint.h>

#include <nfc_stack/xfer.h>

#include <mimc/mimc_device.h>

#include "nfcs_listen_air.h"
#include "protocols/mimc_nfcs_io.h"

#define T4W_LOG 64U /* commands kept in the log */
#define T4W_CMD 16U /* bytes of each kept */
#define T4W_OV  3U  /* answers that can be replaced */

struct t4_logged {
	uint8_t b[T4W_CMD];
	uint16_t len; /* the command's length on the wire */
};

/** An answer that replaces the card's: @c data is the whole R-APDU, status word included. */
struct t4_override {
	uint32_t at; /* 1-based index of the command; 0: unused */
	uint8_t data[40];
	size_t len;
};

struct t4_wire {
	struct nfcs_listen_air air;       /**< the card: set @c air.profile */
	uint32_t n;                       /**< commands sent so far */
	struct t4_logged log[T4W_LOG];
	uint32_t fail_at;                 /**< 1-based: this command is lost, @c fail_err returned */
	int fail_err;
	uint32_t sw_first;                /**< the status word of the answers first..last is @c sw */
	uint32_t sw_last;
	uint16_t sw;
	struct t4_override ov[T4W_OV];
	struct mimc_nfcs_io io;           /**< the io of the reader: its exchange is this wire */
};

/** Zero @p w and bind its io to it, with the target's limit @p max_xfer. */
void t4_wire_init(struct t4_wire *w, size_t max_xfer);

/** The exchange of a struct mimc_nfcs_io whose @c ctx is a struct t4_wire. */
int t4_wire_xchg(void *ctx, struct nfcs_xfer *x);

/** Command @p i (1-based) of the log starts with @p n bytes @p want and is @p len bytes long. */
void t4_wire_expect(const struct t4_wire *w, uint32_t i, const uint8_t *want, size_t n,
		    size_t len);

/** Commands of the log with INS @p ins. */
uint32_t t4_wire_count(const struct t4_wire *w, uint8_t ins);

/** The first command with INS @p ins at or after command @p from (1-based): its index, 0 when
 *  none.
 */
uint32_t t4_wire_find(const struct t4_wire *w, uint8_t ins, uint32_t from);

/** Fill @p card as a Type 4 card of the default model holding the message @p msg of @p n bytes
 *  (open locks, the defaults of a model read from a card).
 */
void t4_wire_card(struct mimc_card *card, const uint8_t *msg, size_t n);

/** Put @p card on the wire: its profile (mimc_nfcs_listen_profile()) answers the commands. */
void t4_wire_start(struct t4_wire *w, const struct mimc_card *card);

/** The reader lets go of @p card: what it wrote goes back to the card model. */
void t4_wire_let_go(struct mimc_card *card);

#endif /* MIMC_TESTS_NFCS_FAMILIES_SRC_T4_WIRE_H_ */
