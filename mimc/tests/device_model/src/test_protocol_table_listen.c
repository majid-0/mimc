/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* The listen hooks of the protocol table (no radio): every built protocol with listen levels
 * has listen ops with a begin and a step, a dirty hook exactly where a reader can change the
 * model, and a wipe hook exactly for the Plus session keys; a protocol that is not built has
 * none, nor has a 3B, ISO 15693 or SLIX card in a build without its emulation option. L3 dispatches through them, so a missing row is a protocol that silently stops being
 * emulated.
 */

#include <stddef.h>
#include <stdint.h>

#include <zephyr/sys/util.h>
#include <zephyr/ztest.h>

#include <mimc/mimc_protocol.h>

#include "protocols/mimc_protocol_listen.h"
#include "protocols/mimc_protocols.h"

struct row {
	uint8_t protocol;
	bool dirty; /* a reader write can change the model */
	bool wipe;  /* session keys to wipe after the join */
};

static const struct row rows[] = {
	{MIMC_PROTOCOL_ISO14443_3A, false, false},
#if defined(CONFIG_MIMC_MF_ULTRALIGHT)
	{MIMC_PROTOCOL_MF_ULTRALIGHT, true, false},
#endif
#if defined(CONFIG_MIMC_ISO14443_4A)
	{MIMC_PROTOCOL_ISO14443_4A, false, false},
#endif
#if defined(CONFIG_MIMC_TYPE4)
	{MIMC_PROTOCOL_TYPE4, true, false},
#endif
#if defined(CONFIG_MIMC_MF_DESFIRE)
	{MIMC_PROTOCOL_MF_DESFIRE, true, false},
#endif
#if defined(CONFIG_MIMC_EMV)
	{MIMC_PROTOCOL_EMV, false, false},
#endif
#if defined(CONFIG_MIMC_ALIRO)
	{MIMC_PROTOCOL_ALIRO, false, false},
#endif
#if defined(CONFIG_MIMC_MF_CLASSIC)
	{MIMC_PROTOCOL_MF_CLASSIC, true, false},
#endif
#if defined(CONFIG_MIMC_ISO14443_3B_EMULATION)
	{MIMC_PROTOCOL_ISO14443_3B, false, false},
#endif
#if defined(CONFIG_MIMC_ISO14443_4B)
	{MIMC_PROTOCOL_ISO14443_4B, false, false},
#endif
#if defined(CONFIG_MIMC_FELICA)
	{MIMC_PROTOCOL_FELICA, true, false},
#endif
#if defined(CONFIG_MIMC_ISO15693_3_EMULATION)
	{MIMC_PROTOCOL_ISO15693_3, true, false},
#endif
#if defined(CONFIG_MIMC_SLIX) && defined(CONFIG_MIMC_ISO15693_3_EMULATION)
	{MIMC_PROTOCOL_SLIX, true, false},
#endif
#if defined(CONFIG_MIMC_MF_PLUS)
	/* The Plus listener serves a model only with the emulation option. */
	{MIMC_PROTOCOL_MF_PLUS, IS_ENABLED(CONFIG_MIMC_MF_PLUS_EMULATION),
	 IS_ENABLED(CONFIG_MIMC_MF_PLUS_EMULATION)},
#endif
#if defined(CONFIG_MIMC_NTAG424)
	{MIMC_PROTOCOL_NTAG424, true, false},
#endif
};

/* Fails if a built protocol with listen levels has no listen ops, if begin or step is missing,
 * if the dirty or wipe hooks differ from the table, or if a protocol that is not built has
 * ops.
 */
ZTEST(device_protocol_table_listen, test_listen_table_covers_every_emulatable_protocol)
{
	uint32_t seen = 0U;

	for (size_t i = 0U; i < ARRAY_SIZE(rows); i++) {
		const struct mimc_protocol_listen_ops *ops =
			mimc_protocol_listen_ops_of(rows[i].protocol);
		const struct mimc_protocol_info *info = mimc_protocol_info(rows[i].protocol);
		bool listens = false;

		zassert_not_null(info, "protocol %u built", rows[i].protocol);
		for (size_t t = 0U; t < MIMC_TECH_COUNT; t++) {
			listens = listens || (info->listen_levels[t] != 0U);
		}
		zassert_true(listens, "protocol %u listens", rows[i].protocol);
		zassert_not_null(ops, "protocol %u has listen ops", rows[i].protocol);
		zassert_not_null(ops->begin, "protocol %u begin", rows[i].protocol);
		zassert_not_null(ops->step, "protocol %u step", rows[i].protocol);
		zassert_equal(ops->dirty != NULL, rows[i].dirty, "protocol %u dirty",
			      rows[i].protocol);
		zassert_equal(ops->wipe != NULL, rows[i].wipe, "protocol %u wipe",
			      rows[i].protocol);
		seen |= BIT(rows[i].protocol);
	}
	for (uint8_t p = 0U; p < MIMC_PROTOCOL_COUNT; p++) {
		zassert_equal(mimc_protocol_listen_ops_of(p) != NULL, (seen & BIT(p)) != 0U,
			      "protocol %u: ops exactly for the built protocols", p);
	}
	zassert_is_null(mimc_protocol_listen_ops_of(MIMC_PROTOCOL_COUNT), "out of range");
}

ZTEST_SUITE(device_protocol_table_listen, NULL, NULL, NULL, NULL, NULL);
