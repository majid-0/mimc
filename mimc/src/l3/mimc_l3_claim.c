/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* L3 role claims: one per role, taken by every session start (on a
 * zephyr-nfc-stack radio) and released by its stop.
 */

#include <errno.h>
#include <stddef.h>
#include <stdint.h>

#include <zephyr/device.h>
#include <zephyr/kernel.h>
#include <zephyr/sys/__assert.h>

#include <mimc/mimc_types.h>

#include "l3/mimc_l3_claim.h"

#define ROLE_COUNT 2U

/* One claim per role: poll (index MIMC_ROLE_POLL), listen (MIMC_ROLE_LISTEN).
 * owner/radio are read and written only with the role's mutex held. */
static K_MUTEX_DEFINE(poll_lock);
static K_MUTEX_DEFINE(listen_lock);
static uint8_t claim_owner[ROLE_COUNT];
static const struct device *claim_radio[ROLE_COUNT];

static struct k_mutex *role_lock(enum mimc_role role)
{
	return (role == MIMC_ROLE_POLL) ? &poll_lock : &listen_lock;
}

static size_t role_index(enum mimc_role role)
{
	return (role == MIMC_ROLE_POLL) ? 0U : 1U;
}

void mimc_l3_lock(enum mimc_role role)
{
	/* K_FOREVER cannot time out; a held lock is only ever a start or a
	 * stop (join) in progress. */
	const int ret = k_mutex_lock(role_lock(role), K_FOREVER);

	__ASSERT_NO_MSG(ret == 0);
	ARG_UNUSED(ret);
}

void mimc_l3_unlock(enum mimc_role role)
{
	const int ret = k_mutex_unlock(role_lock(role));

	__ASSERT_NO_MSG(ret == 0);
	ARG_UNUSED(ret);
}

uint8_t mimc_l3_owner(enum mimc_role role)
{
	return claim_owner[role_index(role)];
}

const struct device *mimc_l3_radio(enum mimc_role role)
{
	return claim_radio[role_index(role)];
}

void mimc_l3_set(enum mimc_role role, uint8_t owner, const struct device *radio)
{
	claim_owner[role_index(role)] = owner;
	claim_radio[role_index(role)] = radio;
}

int mimc_l3_session_open(enum mimc_role role)
{
	mimc_l3_lock(role);
	return (mimc_l3_owner(role) != MIMC_L3_OWNER_NONE) ? -EBUSY : 0;
}

int mimc_l3_session_close(enum mimc_role role, uint8_t owner, const struct device *radio, int ret)
{
	if (ret == 0) {
		mimc_l3_set(role, owner, radio);
	}
	mimc_l3_unlock(role);
	return ret;
}
