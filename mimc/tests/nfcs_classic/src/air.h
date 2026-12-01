/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* A test air with no radio between the Classic RF link and the card emulation (air.c). */

#ifndef MIMC_TESTS_NFCS_CLASSIC_AIR_H_
#define MIMC_TESTS_NFCS_CLASSIC_AIR_H_

#include "protocols/mf_classic/mf_classic_nfcs.h"

struct test_air {
	struct mfc_rf_io io;
	struct mfc_card *card;
	struct mf_classic_data *model;
	int state;
	uint8_t level; /**< cascade level of the selection in progress */
	uint32_t frames;
	uint32_t answers;
	uint32_t fields;
	uint32_t silent_after; /**< the card stops answering after this many answers; 0: never */
};

void test_air_init(struct test_air *a, struct mfc_card *card, struct mf_classic_data *model);

#endif /* MIMC_TESTS_NFCS_CLASSIC_AIR_H_ */
