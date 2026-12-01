/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/** @file read_view.h
 *  What a reader can learn from an emulated card, for the models where it is less than the
 *  model (test-only, header only: the pair suites do not link card_io.c). Each helper takes
 *  the expected card, a copy of the emulated one, and clears what no command gives.
 */

#ifndef MIMC_TESTS_COMMON_CARD_IO_READ_VIEW_H_
#define MIMC_TESTS_COMMON_CARD_IO_READ_VIEW_H_

#include <string.h>

#include <zephyr/ztest.h>

#include <mimc/protocols/felica.h>
#include <mimc/protocols/slix.h>

#include "protocols/felica/felica_listener.h"

/** @p want is a copy of the FeliCa card @p card: the PMm the listener presents, and no key
 *  version asked for.
 */
static inline void read_view_felica(struct felica_data *want, const struct felica_data *card)
{
	static struct felica_listener l;
	static struct felica_data copy;
	static struct mimc_emul_params params;

	copy = *card;
	zassert_ok(felica_listener_begin(&l, &copy, MIMC_LEVEL_RAW, &params));
	(void)memcpy(want->pmm, l.pmm_presented, FELICA_PMM_LEN);
	for (uint8_t i = 0U; i < want->system_count; i++) {
		want->system[i].key_version = FELICA_KEY_VERSION_UNKNOWN;
		for (uint8_t j = 0U; j < want->system[i].area_count; j++) {
			want->system[i].area[j].key_version = FELICA_KEY_VERSION_UNKNOWN;
		}
		for (uint8_t j = 0U; j < want->system[i].service_count; j++) {
			want->system[i].service[j].key_version = FELICA_KEY_VERSION_UNKNOWN;
		}
	}
}

/** @p s is a copy of the SLIX card: a reader never sends a password, so it learns neither the
 *  capabilities, nor the passwords (the privacy and destroy ones read as 0F), nor the privacy
 *  flag.
 */
static inline void read_view_slix(struct slix_data *s)
{
	s->capabilities = SLIX_CAP_DEFAULT;
	s->password_set = 0U;
	(void)memset(s->password, 0, sizeof(s->password));
	(void)memset(s->password[SLIX_PWD_PRIVACY], 0x0F, SLIX_PASSWORD_LEN);
	(void)memset(s->password[SLIX_PWD_DESTROY], 0x0F, SLIX_PASSWORD_LEN);
	s->privacy = false;
}

#endif /* MIMC_TESTS_COMMON_CARD_IO_READ_VIEW_H_ */
