/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* Tier 1: the protocol table (public names, private per-protocol info). */

#include <zephyr/ztest.h>

#include <mimc/mimc_device.h>
#include <mimc/mimc_protocol.h>
#include <mimc/mimc_types.h>

#include "protocols/mimc_protocols.h"
#include "isodep_fixtures.h"
#include "proto_fixtures.h"
#include "protocols/mimc_protocols_test_support.h"

/* Fails if a name differs from the Flipper Zero firmware's protocol_name. */
ZTEST(protocol_table, test_names)
{
	/* One source: the table, the .nfc loaders and the "NTAG/Ultralight
	 * type" key all use these macros; they must stay the Flipper Zero firmware's names. */
	zassert_str_equal(MIMC_PROTOCOL_NAME_ISO14443_3A, "ISO14443-3A");
	zassert_str_equal(MIMC_PROTOCOL_NAME_MF_ULTRALIGHT, "NTAG/Ultralight");
	zassert_str_equal(mimc_protocol_name(MIMC_PROTOCOL_ISO14443_3A),
			  MIMC_PROTOCOL_NAME_ISO14443_3A);
#if defined(CONFIG_MIMC_MF_ULTRALIGHT)
	zassert_str_equal(mimc_protocol_name(MIMC_PROTOCOL_MF_ULTRALIGHT),
			  MIMC_PROTOCOL_NAME_MF_ULTRALIGHT);
#else
	/* Not in this build: unknown, as for a bad value. */
	zassert_is_null(mimc_protocol_name(MIMC_PROTOCOL_MF_ULTRALIGHT));
#endif
}

/* Fails if a value outside the table gets a name. */
ZTEST(protocol_table, test_name_invalid_is_null)
{
	zassert_is_null(mimc_protocol_name(MIMC_PROTOCOL_COUNT));
	zassert_is_null(mimc_protocol_name(MIMC_PROTOCOL_INVALID));
	zassert_is_null(mimc_protocol_info(MIMC_PROTOCOL_COUNT));
	zassert_is_null(mimc_protocol_info(MIMC_PROTOCOL_INVALID));
}

/* Fails if the 3A row is not a root protocol on tech A with HW anticollision. */
ZTEST(protocol_table, test_info_iso14443_3a)
{
	const struct mimc_protocol_info *i = mimc_protocol_info(MIMC_PROTOCOL_ISO14443_3A);

	zassert_not_null(i);
	zassert_equal_ptr(i->name, mimc_protocol_name(MIMC_PROTOCOL_ISO14443_3A));
	zassert_equal(i->parent, MIMC_PROTOCOL_INVALID);
	zassert_equal(i->poll_levels[MIMC_TECH_A],
		      MIMC_LEVEL_RAW | MIMC_LEVEL_FRAME | MIMC_LEVEL_APDU);
	zassert_equal(i->listen_levels[MIMC_TECH_A], MIMC_LEVEL_RAW | MIMC_LEVEL_FRAME);
	zassert_equal(i->listen_features, MIMC_RADIO_F_LISTEN_HW_ANTICOLL);
	zassert_equal(i->poll_levels[MIMC_TECH_B], 0U);
	zassert_equal(i->listen_levels[MIMC_TECH_V], 0U);
}

/* Fails if the Ultralight row does not name 3A as its parent. */
ZTEST(protocol_table, test_info_mf_ultralight)
{
	const struct mimc_protocol_info *i = mimc_protocol_info(MIMC_PROTOCOL_MF_ULTRALIGHT);

#if defined(CONFIG_MIMC_MF_ULTRALIGHT)
	zassert_not_null(i);
	zassert_equal_ptr(i->name, mimc_protocol_name(MIMC_PROTOCOL_MF_ULTRALIGHT));
	zassert_equal(i->parent, MIMC_PROTOCOL_ISO14443_3A);
	zassert_equal(i->poll_levels[MIMC_TECH_A], MIMC_LEVEL_RAW | MIMC_LEVEL_FRAME);
	zassert_equal(i->listen_levels[MIMC_TECH_A], MIMC_LEVEL_RAW | MIMC_LEVEL_FRAME);
	zassert_equal(i->listen_features, MIMC_RADIO_F_LISTEN_HW_ANTICOLL);
	zassert_equal(i->poll_levels[MIMC_TECH_F], 0U);
#else
	zassert_is_null(i);
#endif
}

/* Fails if the ISO-DEP ids move, or a row of an enabled ISO-DEP protocol is
 * missing (built() is true for ids 2..6 when their Kconfig is on).
 */
static bool isodep_enabled(uint8_t p)
{
	bool on;

	switch (p) {
	case MIMC_PROTOCOL_ISO14443_4A:
		on = IS_ENABLED(CONFIG_MIMC_ISO14443_4A);
		break;
	case MIMC_PROTOCOL_TYPE4:
		on = IS_ENABLED(CONFIG_MIMC_TYPE4);
		break;
	case MIMC_PROTOCOL_MF_DESFIRE:
		on = IS_ENABLED(CONFIG_MIMC_MF_DESFIRE);
		break;
	case MIMC_PROTOCOL_EMV:
		on = IS_ENABLED(CONFIG_MIMC_EMV);
		break;
	default:
		on = IS_ENABLED(CONFIG_MIMC_ALIRO);
		break;
	}
	return on;
}

ZTEST(protocol_table, test_protocol_count_and_isodep_built)
{
	static const char *const names[] = {
		MIMC_PROTOCOL_NAME_ISO14443_4A, MIMC_PROTOCOL_NAME_TYPE4,
		MIMC_PROTOCOL_NAME_MF_DESFIRE, MIMC_PROTOCOL_NAME_EMV, MIMC_PROTOCOL_NAME_ALIRO,
	};

	zassert_equal(MIMC_PROTOCOL_ISO14443_4A, 2U);
	zassert_equal(MIMC_PROTOCOL_TYPE4, 3U);
	zassert_equal(MIMC_PROTOCOL_MF_DESFIRE, 4U);
	zassert_equal(MIMC_PROTOCOL_EMV, 5U);
	zassert_equal(MIMC_PROTOCOL_ALIRO, 6U);
	zassert_str_equal(MIMC_PROTOCOL_NAME_ISO14443_4A, "ISO14443-4A");
	zassert_str_equal(MIMC_PROTOCOL_NAME_TYPE4, "Type 4 Tag");
	zassert_str_equal(MIMC_PROTOCOL_NAME_MF_DESFIRE, "Mifare DESFire");
	zassert_str_equal(MIMC_PROTOCOL_NAME_EMV, "EMV");
	zassert_str_equal(MIMC_PROTOCOL_NAME_ALIRO, "Aliro");
	for (uint8_t p = MIMC_PROTOCOL_ISO14443_4A; p <= MIMC_PROTOCOL_ALIRO; p++) {
		const struct mimc_protocol_info *i = mimc_protocol_info(p);

		if (!isodep_enabled(p)) {
			zassert_is_null(i, "protocol %u", (unsigned int)p);
			continue;
		}
		zassert_not_null(i, "protocol %u", (unsigned int)p);
		zassert_str_equal(mimc_protocol_name(p), names[p - MIMC_PROTOCOL_ISO14443_4A]);
		zassert_equal(i->parent, (p == MIMC_PROTOCOL_ISO14443_4A)
						 ? MIMC_PROTOCOL_ISO14443_3A
						 : MIMC_PROTOCOL_ISO14443_4A);
		zassert_equal(i->poll_levels[MIMC_TECH_A],
			      MIMC_LEVEL_RAW | MIMC_LEVEL_FRAME | MIMC_LEVEL_APDU);
		zassert_equal(i->listen_levels[MIMC_TECH_A],
			      MIMC_LEVEL_RAW | MIMC_LEVEL_FRAME | MIMC_LEVEL_APDU);
		zassert_equal(i->listen_features, MIMC_RADIO_F_LISTEN_HW_ANTICOLL);
	}
}

/* Fails if the protocol ids, the count or the names change, or if a
 * protocol is not built once its Kconfig is on.
 */
ZTEST(protocol_table, test_protocol_count_and_more_protocols_built)
{
	zassert_equal(MIMC_PROTOCOL_COUNT, 15U);
	zassert_equal(MIMC_PROTOCOL_MF_CLASSIC, 7U);
	zassert_equal(MIMC_PROTOCOL_ISO14443_3B, 8U);
	zassert_equal(MIMC_PROTOCOL_ISO14443_4B, 9U);
	zassert_equal(MIMC_PROTOCOL_FELICA, 10U);
	zassert_equal(MIMC_PROTOCOL_ISO15693_3, 11U);
	zassert_equal(MIMC_PROTOCOL_SLIX, 12U);
	zassert_equal(MIMC_PROTOCOL_MF_PLUS, 13U);
	zassert_equal(MIMC_PROTOCOL_NTAG424, 14U);
	zassert_str_equal(MIMC_PROTOCOL_NAME_MF_CLASSIC, "Mifare Classic");
	zassert_str_equal(MIMC_PROTOCOL_NAME_ISO14443_3B, "ISO14443-3B");
	zassert_str_equal(MIMC_PROTOCOL_NAME_ISO14443_4B, "ISO14443-4B");
	zassert_str_equal(MIMC_PROTOCOL_NAME_FELICA, "FeliCa");
	zassert_str_equal(MIMC_PROTOCOL_NAME_ISO15693_3, "ISO15693-3");
	zassert_str_equal(MIMC_PROTOCOL_NAME_SLIX, "SLIX");
	zassert_str_equal(MIMC_PROTOCOL_NAME_MF_PLUS, "Mifare Plus");
	zassert_str_equal(MIMC_PROTOCOL_NAME_NTAG424, "NTAG 424 DNA");
	for (uint8_t p = MIMC_PROTOCOL_MF_CLASSIC; p <= MIMC_PROTOCOL_SLIX; p++) {
		zassert_not_null(mimc_protocol_name(p), "protocol %u", (unsigned int)p);
		zassert_equal_ptr(mimc_protocol_info(p), mimc_protocol_row(p), "protocol %u",
				  (unsigned int)p);
		zassert_str_equal(mimc_protocol_name(p), mimc_protocol_row(p)->name);
	}
#if defined(CONFIG_MIMC_MF_PLUS)
	zassert_str_equal(mimc_protocol_name(MIMC_PROTOCOL_MF_PLUS),
			  MIMC_PROTOCOL_NAME_MF_PLUS);
	zassert_equal_ptr(mimc_protocol_info(MIMC_PROTOCOL_MF_PLUS),
			  mimc_protocol_row(MIMC_PROTOCOL_MF_PLUS));
	zassert_equal(mimc_protocol_row(MIMC_PROTOCOL_MF_PLUS)->parent,
		      MIMC_PROTOCOL_ISO14443_4A);
#else
	zassert_is_null(mimc_protocol_name(MIMC_PROTOCOL_MF_PLUS));
#endif
#if defined(CONFIG_MIMC_NTAG424)
	zassert_str_equal(mimc_protocol_name(MIMC_PROTOCOL_NTAG424),
			  MIMC_PROTOCOL_NAME_NTAG424);
	zassert_equal_ptr(mimc_protocol_info(MIMC_PROTOCOL_NTAG424),
			  mimc_protocol_row(MIMC_PROTOCOL_NTAG424));
	zassert_equal(mimc_protocol_row(MIMC_PROTOCOL_NTAG424)->parent,
		      MIMC_PROTOCOL_ISO14443_4A);
#else
	zassert_is_null(mimc_protocol_name(MIMC_PROTOCOL_NTAG424));
#endif
	zassert_is_null(mimc_protocol_row(MIMC_PROTOCOL_COUNT));
	zassert_is_null(mimc_protocol_row(MIMC_PROTOCOL_INVALID));
}

/* Fails if a registry row of those protocols differs from the
 * Classic row needs custom parity at RAW and polls RAW or CLASSIC_CMD; every
 * other new protocol is RAW on its own tech; only Classic sets poll_raw_features.
 */
ZTEST(protocol_table, test_more_protocols_registry_rows)
{
	const struct mimc_protocol_info *c = mimc_protocol_row(MIMC_PROTOCOL_MF_CLASSIC);
	const struct mimc_protocol_info *r;

	zassert_not_null(c);
	zassert_not_equal(c->poll_raw_features, 0U);
	zassert_equal(c->poll_raw_features, MIMC_RADIO_F_RAW_CUSTOM_PARITY);
	zassert_equal(c->parent, MIMC_PROTOCOL_ISO14443_3A);
	zassert_equal(c->poll_levels[MIMC_TECH_A], MIMC_LEVEL_RAW | MIMC_LEVEL_CLASSIC_CMD);
	zassert_equal(c->listen_levels[MIMC_TECH_A], MIMC_LEVEL_RAW);
	zassert_equal(c->listen_features, MIMC_RADIO_F_LISTEN_HW_ANTICOLL |
						  MIMC_RADIO_F_LISTEN_SET_UID |
						  MIMC_RADIO_F_LISTEN_RAW_CUSTOM_PARITY);

	r = mimc_protocol_row(MIMC_PROTOCOL_ISO14443_3B);
	zassert_equal(r->parent, MIMC_PROTOCOL_INVALID);
	/* the PN7160 polls B at FRAME and APDU */
	zassert_equal(r->poll_levels[MIMC_TECH_B],
		      MIMC_LEVEL_RAW | MIMC_LEVEL_FRAME | MIMC_LEVEL_APDU);
	zassert_equal(r->listen_levels[MIMC_TECH_B], MIMC_LEVEL_RAW);
	r = mimc_protocol_row(MIMC_PROTOCOL_ISO14443_4B);
	zassert_equal(r->parent, MIMC_PROTOCOL_ISO14443_3B);
	/* the PN7160 polls B at FRAME and APDU */
	zassert_equal(r->poll_levels[MIMC_TECH_B],
		      MIMC_LEVEL_RAW | MIMC_LEVEL_FRAME | MIMC_LEVEL_APDU);
	zassert_equal(r->listen_levels[MIMC_TECH_B], MIMC_LEVEL_RAW | MIMC_LEVEL_APDU);
	r = mimc_protocol_row(MIMC_PROTOCOL_FELICA);
	zassert_equal(r->parent, MIMC_PROTOCOL_INVALID);
	/* the PN7160 polls F at FRAME */
	zassert_equal(r->poll_levels[MIMC_TECH_F], MIMC_LEVEL_RAW | MIMC_LEVEL_FRAME);
	zassert_equal(r->listen_levels[MIMC_TECH_F], MIMC_LEVEL_RAW);
	zassert_equal(r->listen_features, 0U);
	r = mimc_protocol_row(MIMC_PROTOCOL_ISO15693_3);
	zassert_equal(r->parent, MIMC_PROTOCOL_INVALID);
	zassert_equal(r->poll_levels[MIMC_TECH_V], MIMC_LEVEL_RAW | MIMC_LEVEL_FRAME);
	zassert_equal(r->listen_levels[MIMC_TECH_V], MIMC_LEVEL_RAW);
	r = mimc_protocol_row(MIMC_PROTOCOL_SLIX);
	zassert_equal(r->parent, MIMC_PROTOCOL_ISO15693_3);
	zassert_equal(r->poll_levels[MIMC_TECH_V], MIMC_LEVEL_RAW | MIMC_LEVEL_FRAME);
	for (uint8_t p = MIMC_PROTOCOL_ISO14443_3B; p < MIMC_PROTOCOL_COUNT; p++) {
		zassert_equal(mimc_protocol_row(p)->poll_raw_features, 0U);
	}
	for (uint8_t p = MIMC_PROTOCOL_ISO14443_3A; p < MIMC_PROTOCOL_MF_CLASSIC; p++) {
		zassert_equal(mimc_protocol_row(p)->poll_raw_features, 0U);
	}
}

/* Fails if a Plus or NTAG 424 DNA model does not reset, copy or compare through the
 * device dispatch. */
ZTEST(protocol_table, test_scaffold_plus_and_424_models)
{
#if defined(CONFIG_MIMC_MF_PLUS)
	static struct mf_plus_data plus_a;
	static struct mf_plus_data plus_b;
	static struct mimc_card plus_dev_a;
	static struct mimc_card plus_dev_b;
#endif
#if defined(CONFIG_MIMC_NTAG424)
	static struct ntag424_data n424_a;
	static struct ntag424_data n424_b;
	static struct mimc_card n424_dev_a;
	static struct mimc_card n424_dev_b;
#endif

#if defined(CONFIG_MIMC_MF_PLUS)
	mf_plus_reset(&plus_a);
	mf_plus_reset(&plus_b);
	zassert_true(mf_plus_is_equal(&plus_a, &plus_b));
	plus_b.iso14443_4a.iso14443_3a.uid_len = 4U;
	plus_b.iso14443_4a.iso14443_3a.uid[0] = 0x01U;
	zassert_false(mf_plus_is_equal(&plus_a, &plus_b));
	mf_plus_copy(&plus_a, &plus_b);
	zassert_true(mf_plus_is_equal(&plus_a, &plus_b));

	mimc_card_reset(&plus_dev_a);
	mimc_card_reset(&plus_dev_b);
	plus_dev_a.protocol = MIMC_PROTOCOL_MF_PLUS;
	plus_dev_b.protocol = MIMC_PROTOCOL_MF_PLUS;
	mf_plus_reset(&plus_dev_a.data.mf_plus);
	mf_plus_reset(&plus_dev_b.data.mf_plus);
	zassert_true(mimc_card_is_equal(&plus_dev_a, &plus_dev_b));
	plus_dev_b.data.mf_plus.iso14443_4a.iso14443_3a.uid_len = 4U;
	plus_dev_b.data.mf_plus.iso14443_4a.iso14443_3a.uid[0] = 0x02U;
	zassert_false(mimc_card_is_equal(&plus_dev_a, &plus_dev_b));
#endif
#if defined(CONFIG_MIMC_NTAG424)
	ntag424_reset(&n424_a);
	ntag424_reset(&n424_b);
	zassert_true(ntag424_is_equal(&n424_a, &n424_b));
	n424_b.iso14443_4a.iso14443_3a.uid_len = 4U;
	n424_b.iso14443_4a.iso14443_3a.uid[0] = 0x01U;
	zassert_false(ntag424_is_equal(&n424_a, &n424_b));
	ntag424_copy(&n424_a, &n424_b);
	zassert_true(ntag424_is_equal(&n424_a, &n424_b));

	mimc_card_reset(&n424_dev_a);
	mimc_card_reset(&n424_dev_b);
	n424_dev_a.protocol = MIMC_PROTOCOL_NTAG424;
	n424_dev_b.protocol = MIMC_PROTOCOL_NTAG424;
	ntag424_reset(&n424_dev_a.data.ntag424);
	ntag424_reset(&n424_dev_b.data.ntag424);
	zassert_true(mimc_card_is_equal(&n424_dev_a, &n424_dev_b));
	n424_dev_b.data.ntag424.iso14443_4a.iso14443_3a.uid_len = 4U;
	n424_dev_b.data.ntag424.iso14443_4a.iso14443_3a.uid[0] = 0x02U;
	zassert_false(mimc_card_is_equal(&n424_dev_a, &n424_dev_b));
#endif
}

/* Fails if the fixture skeleton stops compiling or returns a fixture
 * for an empty list. */
ZTEST(protocol_table, test_more_protocols_fixture_empty_list_is_null)
{
	zassert_is_null(proto_fixture_get("none"));
	zassert_is_null(proto_fixture_get(NULL));
}

/* Fails if the empty-list fixture lookup stops returning NULL (also keeps
 * the isodep_fixtures skeleton compiling). */
ZTEST(protocol_table, test_isodep_fixture_empty_list_is_null)
{
	zassert_is_null(isodep_fixture_get("none"));
	zassert_is_null(isodep_fixture_get(NULL));
}

ZTEST_SUITE(protocol_table, NULL, NULL, NULL, NULL, NULL);
