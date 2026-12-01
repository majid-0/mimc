/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* Tier 1: the Classic, 15693, SLIX, FeliCa and 3B/4B protocols in struct mimc_card: the
 * union stays Ultralight-sized at the defaults, mimc_card_uid gives the
 * PUPI / IDm / UID of the protocols that have no 3A part, is_equal dispatches to
 * every protocol, and the six names are built. */

#include <string.h>

#include <zephyr/ztest.h>

#include <mimc/mimc_device.h>
#include <mimc/mimc_protocol.h>

#include "protocols/mimc_protocols.h"

static struct mimc_card dev_a;
static struct mimc_card dev_b;

static const struct iso14443_3a_data card_3a = {
	.uid = {0x04U, 0xA1U, 0xB2U, 0xC3U},
	.uid_len = 4U,
	.atqa = {0x04U, 0x00U},
	.sak = 0x08U,
};

/* The UID bytes of the protocol-@p p card in @p dev and their length. */
static uint8_t *uid_of(struct mimc_card *dev, uint8_t p, size_t *len)
{
	uint8_t *u = NULL;

	*len = 0U;
	switch (p) {
	case MIMC_PROTOCOL_MF_CLASSIC:
		u = dev->data.mf_classic.iso14443_3a.uid;
		*len = dev->data.mf_classic.iso14443_3a.uid_len;
		break;
	case MIMC_PROTOCOL_ISO14443_3B:
		u = dev->data.iso14443_3b.pupi;
		*len = ISO14443_3B_PUPI_LEN;
		break;
	case MIMC_PROTOCOL_ISO14443_4B:
		u = dev->data.iso14443_4b.iso14443_3b.pupi;
		*len = ISO14443_3B_PUPI_LEN;
		break;
	case MIMC_PROTOCOL_FELICA:
		u = dev->data.felica.idm;
		*len = FELICA_IDM_LEN;
		break;
	case MIMC_PROTOCOL_ISO15693_3:
		u = dev->data.iso15693_3.uid;
		*len = ISO15693_3_UID_LEN;
		break;
	case MIMC_PROTOCOL_SLIX:
		u = dev->data.slix.iso15693_3.uid;
		*len = ISO15693_3_UID_LEN;
		break;
	default:
		break;
	}
	return u;
}

/* An empty card of protocol @p p whose UID bytes are 0x11.. */
static void as_more_protocols(struct mimc_card *dev, uint8_t p)
{
	size_t len = 0U;
	uint8_t *u;

	mimc_card_reset(dev);
	dev->protocol = p;
	switch (p) {
	case MIMC_PROTOCOL_MF_CLASSIC:
		mf_classic_reset(&dev->data.mf_classic);
		dev->data.mf_classic.iso14443_3a = card_3a;
		dev->data.mf_classic.type = MF_CLASSIC_1K;
		dev->data.mf_classic.blocks_total = 64U;
		break;
	case MIMC_PROTOCOL_ISO14443_3B:
		iso14443_3b_reset(&dev->data.iso14443_3b);
		break;
	case MIMC_PROTOCOL_ISO14443_4B:
		iso14443_4b_reset(&dev->data.iso14443_4b);
		break;
	case MIMC_PROTOCOL_FELICA:
		felica_reset(&dev->data.felica);
		break;
	case MIMC_PROTOCOL_ISO15693_3:
		iso15693_3_reset(&dev->data.iso15693_3);
		break;
	case MIMC_PROTOCOL_SLIX:
		slix_reset(&dev->data.slix);
		break;
	default:
		break;
	}
	if (p != MIMC_PROTOCOL_MF_CLASSIC) {
		u = uid_of(dev, p, &len);
		for (size_t i = 0U; i < len; i++) {
			u[i] = (uint8_t)(0x11U + i);
		}
	}
}

/* A byte of @p p's own data, changed in @p dev (not its UID). */
static void touch_own(struct mimc_card *dev, uint8_t p)
{
	switch (p) {
	case MIMC_PROTOCOL_MF_CLASSIC:
		dev->data.mf_classic.block[1][0] = 0x5AU;
		dev->data.mf_classic.block_read[0] |= 0x02U;
		break;
	case MIMC_PROTOCOL_ISO14443_3B:
		dev->data.iso14443_3b.app_data[0] = 0x77U;
		break;
	case MIMC_PROTOCOL_ISO14443_4B:
		dev->data.iso14443_4b.iso14443_3b.proto_info[1] = 0x71U;
		break;
	case MIMC_PROTOCOL_FELICA:
		dev->data.felica.pmm[0] = 0x03U;
		break;
	case MIMC_PROTOCOL_ISO15693_3:
		dev->data.iso15693_3.dsfid = 0x42U;
		dev->data.iso15693_3.has_dsfid = true;
		break;
	case MIMC_PROTOCOL_SLIX:
		dev->data.slix.protection_pointer = 0x10U;
		break;
	default:
		break;
	}
}

/* fails if one of those models grows the union past Ultralight at the
 * defaults (every existing qemu image would grow). */
ZTEST(device_more_protocols, test_union_at_defaults_is_ultralight_sized)
{
#if defined(CONFIG_MIMC_MF_ULTRALIGHT)
	TC_PRINT("union %u: UL %u Classic %u 3B %u 4B %u FeliCa %u 15693 %u SLIX %u\n",
		 (unsigned int)sizeof(union mimc_protocol_data),
		 (unsigned int)sizeof(struct mf_ultralight_data),
		 (unsigned int)sizeof(struct mf_classic_data),
		 (unsigned int)sizeof(struct iso14443_3b_data),
		 (unsigned int)sizeof(struct iso14443_4b_data),
		 (unsigned int)sizeof(struct felica_data),
		 (unsigned int)sizeof(struct iso15693_3_data),
		 (unsigned int)sizeof(struct slix_data));
	zassert_equal(sizeof(union mimc_protocol_data), sizeof(struct mf_ultralight_data));
#else
	ztest_test_skip();
#endif
}

/* Fails if mimc_card_uid does not give each such protocol's own UID: the
 * PUPI, the IDm, the 15693 UID, or Classic's 3A UID. */
ZTEST(device_more_protocols, test_uid_of_every_more_protocols_protocol)
{
	static const uint8_t want_len[] = {4U, 4U, 4U, 8U, 8U, 8U};

	for (uint8_t p = MIMC_PROTOCOL_MF_CLASSIC; p <= MIMC_PROTOCOL_SLIX; p++) {
		size_t len = 0U;
		size_t own_len = 0U;
		const uint8_t *uid;

		as_more_protocols(&dev_a, p);
		uid = mimc_card_uid(&dev_a, &len);
		zassert_equal_ptr(uid, uid_of(&dev_a, p, &own_len), "protocol %u", p);
		zassert_equal(len, want_len[p - MIMC_PROTOCOL_MF_CLASSIC], "protocol %u", p);
	}
}

/* Fails if is_equal does not dispatch to each such protocol: equal copies,
 * a change in the UID, in the protocol's own data, and the same bytes under
 * another protocol id. */
ZTEST(device_more_protocols, test_is_equal_dispatch_all_protocols)
{
	for (uint8_t p = MIMC_PROTOCOL_MF_CLASSIC; p <= MIMC_PROTOCOL_SLIX; p++) {
		size_t len = 0U;

		as_more_protocols(&dev_a, p);
		as_more_protocols(&dev_b, p);
		zassert_true(mimc_card_is_equal(&dev_a, &dev_b), "protocol %u equal", p);
		dev_b.dirty = true;
		zassert_true(mimc_card_is_equal(&dev_a, &dev_b), "protocol %u dirty", p);

		uid_of(&dev_b, p, &len)[0] ^= 0x01U;
		zassert_false(mimc_card_is_equal(&dev_a, &dev_b), "protocol %u uid", p);

		as_more_protocols(&dev_b, p);
		touch_own(&dev_b, p);
		zassert_false(mimc_card_is_equal(&dev_a, &dev_b), "protocol %u own data", p);

		dev_b = dev_a;
		dev_b.protocol = (p == MIMC_PROTOCOL_SLIX) ? MIMC_PROTOCOL_MF_CLASSIC
							  : (uint8_t)(p + 1U);
		zassert_false(mimc_card_is_equal(&dev_a, &dev_b), "protocol %u vs %u", p,
			      dev_b.protocol);
	}
}

/* Fails if the six protocols are not built: name, info
 * row identical to the ungated row, and ids outside the table still NULL. */
ZTEST(device_more_protocols, test_protocol_names_more_protocols)
{
	static const char *const names[] = {
		MIMC_PROTOCOL_NAME_MF_CLASSIC, MIMC_PROTOCOL_NAME_ISO14443_3B,
		MIMC_PROTOCOL_NAME_ISO14443_4B, MIMC_PROTOCOL_NAME_FELICA,
		MIMC_PROTOCOL_NAME_ISO15693_3, MIMC_PROTOCOL_NAME_SLIX,
	};

	for (uint8_t p = MIMC_PROTOCOL_MF_CLASSIC; p <= MIMC_PROTOCOL_SLIX; p++) {
		zassert_str_equal(mimc_protocol_name(p), names[p - MIMC_PROTOCOL_MF_CLASSIC],
				  "protocol %u", p);
		zassert_equal_ptr(mimc_protocol_info(p), mimc_protocol_row(p), "protocol %u", p);
	}
	zassert_is_null(mimc_protocol_name(MIMC_PROTOCOL_COUNT));
	zassert_is_null(mimc_protocol_name(MIMC_PROTOCOL_INVALID));
}

/* Fails if a text bound is not counted for the six names: the
 * MIMC_PROTOCOL_TYPES_P5_LEN of this build is the sum of its names. */
ZTEST(device_more_protocols, test_types_more_protocols_len_counts_the_six_names)
{
	size_t want = 0U;

	for (uint8_t p = MIMC_PROTOCOL_MF_CLASSIC; p <= MIMC_PROTOCOL_SLIX; p++) {
		want += 2U + strlen(mimc_protocol_name(p));
	}
	zassert_equal(want, MIMC_PROTOCOL_TYPES_P5_LEN);
}

static void before(void *fixture)
{
	ARG_UNUSED(fixture);
	(void)memset(&dev_a, 0xA5, sizeof(dev_a));
	(void)memset(&dev_b, 0x5A, sizeof(dev_b));
}

ZTEST_SUITE(device_more_protocols, NULL, NULL, before, NULL, NULL);
