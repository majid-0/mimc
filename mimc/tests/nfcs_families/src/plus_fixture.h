/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* A saved MIFARE Plus SL3 card and the key rows of the listen-session cases that start it with
 * keys (sess_listen_keys.c, test_listen_session.c). Only in a build with
 * CONFIG_MIMC_MF_PLUS_EMULATION. The keys are made-up constants of the suite.
 */

#ifndef MIMC_TESTS_NFCS_FAMILIES_PLUS_FIXTURE_H_
#define MIMC_TESTS_NFCS_FAMILIES_PLUS_FIXTURE_H_

#include <stdint.h>
#include <string.h>

#include <mimc/mimc_auth.h>
#include <mimc/mimc_device.h>

#if defined(CONFIG_MIMC_MF_PLUS_EMULATION)

/** One row: @p key for @p block, scoped to @p u of @p u_len bytes (NULL, 0: every card). */
static inline void plus_row(struct mimc_mfp_key *k, const uint8_t *key, uint16_t block,
			    const uint8_t *u, uint8_t u_len)
{
	(void)memset(k, 0, sizeof(*k));
	(void)memcpy(k->key, key, sizeof(k->key));
	k->block = block;
	if (u != NULL) {
		(void)memcpy(k->uid, u, u_len);
		k->uid_len = u_len;
	}
}

/** A saved Plus 2K card at SL3 with the UID @p u of @p u_len bytes (4, 7 or 10): the model the
 *  stack's APDU card presents; its block store is not read by these cases.
 */
static inline void plus_card(struct mimc_card *c, const uint8_t *u, uint8_t u_len)
{
	struct mf_plus_data *d = &c->data.mf_plus;

	mimc_card_reset(c);
	c->protocol = MIMC_PROTOCOL_MF_PLUS;
	mf_plus_reset(d);
	d->iso14443_4a.iso14443_3a.uid_len = u_len;
	(void)memcpy(d->iso14443_4a.iso14443_3a.uid, u, u_len);
	d->iso14443_4a.iso14443_3a.atqa[0] = (u_len == 4U) ? 0x04U : ((u_len == 7U) ? 0x44U : 0x84U);
	d->iso14443_4a.iso14443_3a.sak = 0x20U;
	d->iso14443_4a.ats[0] = 0x01U;
	d->iso14443_4a.ats_len = 1U;
	d->version[0] = 0x04U;
	d->version[1] = 0x02U;
	d->version[2] = 0x02U;
	d->version[3] = 0x11U;
	d->version[5] = 0x16U;
	d->version[6] = 0x05U;
	d->type = (uint8_t)MF_PLUS_TYPE_EV1;
	d->size = (uint8_t)MF_PLUS_SIZE_2K;
	d->sl = MF_PLUS_SL3;
	d->blocks_total = 128U;
}

#endif /* CONFIG_MIMC_MF_PLUS_EMULATION */

#endif /* MIMC_TESTS_NFCS_FAMILIES_PLUS_FIXTURE_H_ */
