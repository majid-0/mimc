/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* A Classic card front end at frame level for test equipment that hands over frames as
 * bits and parity bits (front.c): ISO/IEC 14443-3 type A states and activation, then
 * mfc_card_frame() for every frame after selection. */

#ifndef MIMC_TESTS_COMMON_CLASSIC_CARD_FRONT_H_
#define MIMC_TESTS_COMMON_CLASSIC_CARD_FRONT_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "protocols/mf_classic/mf_classic_nfcs.h"

struct front {
	struct mfc_card *card;
	const struct mf_classic_data *model;
	int state;
	uint32_t frames;
	/** Set by the test: the card is gone for good once it answered the read-back of the first
	 *  block it was written (the frame after the data part of the first write). */
	bool gone_after_first_block;
	int gone_stage; /* 0 not yet written, 1 written: the next answer is the read-back, 2 gone */
	/** Set by the test: after every @c gap_every selections, the card is away for the next
	 *  @c gap_len activation requests (REQA / WUPA unanswered), @c gaps times in all. */
	uint32_t gap_every;
	uint32_t gap_len;
	uint32_t gaps;
	uint32_t selects;  /* selections so far */
	uint32_t gap_left; /* activation requests still unanswered in this gap */
};

void front_init(struct front *f, struct mfc_card *card, const struct mf_classic_data *model);
void front_field(struct front *f, bool on);

/** One frame: @p bits data bits (a short frame below 8), parity bit i at bit i % 8 of
 *  par[i / 8]. @return true and the answer in @p rsp / @p rpar / *rbits, or false (silent) */
bool front_frame(struct front *f, const uint8_t *cmd, const uint8_t *par, size_t bits,
		 uint8_t *rsp, uint8_t *rpar, size_t cap, size_t *rbits);

#endif /* MIMC_TESTS_COMMON_CLASSIC_CARD_FRONT_H_ */
