/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* A MIFARE Classic card in the field of the emulated ST25R3916B (classic_card.h). */

#include "classic_card.h"
#include "st25r3916_emul.h"
#include "st_card.h"

int classic_card_place(const struct emul *chip, struct classic_card *c,
		       struct mf_classic_data *model)
{
	int ret = mfc_card_begin(&c->card, model, &c->id);

	if (ret == 0) {
		front_init(&c->fe, &c->card, model);
		ret = st_card_attach(chip, &c->fe);
	}
	return ret;
}

void classic_card_clear(const struct emul *chip)
{
	st25r3916_emul_listeners_clear(chip);
}
