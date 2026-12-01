/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* A Classic card front end in the emulated ST25R3916B's field (st_card.c). */

#ifndef MIMC_TESTS_COMMON_CLASSIC_CARD_ST_CARD_H_
#define MIMC_TESTS_COMMON_CLASSIC_CARD_ST_CARD_H_

#include <zephyr/drivers/emul.h>

#include "front.h"
#include "st25r3916_emul.h"

/** Put @p fe in @p chip's field. @return st25r3916_emul_listener_add()'s result */
int st_card_attach(const struct emul *chip, struct front *fe);

#endif /* MIMC_TESTS_COMMON_CLASSIC_CARD_ST_CARD_H_ */
