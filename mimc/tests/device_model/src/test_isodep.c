/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* Tier 1: the ISO-DEP family in struct mimc_card: the
 * union stays Ultralight-sized at the defaults, the UID is each
 * protocol's 3A part and is_equal dispatches to every protocol. */

#include <string.h>

#include <zephyr/ztest.h>

#include <mimc/mimc_device.h>

static struct mimc_card dev_a;
static struct mimc_card dev_b;

static const struct iso14443_3a_data card_3a = {
	.uid = {0x04U, 0xA1U, 0xB2U, 0xC3U, 0xD4U, 0xE5U, 0xF6U},
	.uid_len = 7U,
	.atqa = {0x44U, 0x00U},
	.sak = 0x20U,
};

/* The 3A part of @p dev for the ISO-DEP protocol @p p (NULL otherwise). */
static struct iso14443_3a_data *base_of(struct mimc_card *dev, uint8_t p)
{
	struct iso14443_3a_data *a = NULL;

	switch (p) {
	case MIMC_PROTOCOL_ISO14443_4A:
		a = &dev->data.iso14443_4a.iso14443_3a;
		break;
	case MIMC_PROTOCOL_TYPE4:
		a = &dev->data.type4.iso14443_4a.iso14443_3a;
		break;
	case MIMC_PROTOCOL_MF_DESFIRE:
		a = &dev->data.mf_desfire.iso14443_4a.iso14443_3a;
		break;
	case MIMC_PROTOCOL_EMV:
		a = &dev->data.emv.iso14443_4a.iso14443_3a;
		break;
	case MIMC_PROTOCOL_ALIRO:
		a = &dev->data.aliro.iso14443_4a.iso14443_3a;
		break;
	default:
		break;
	}
	return a;
}

/* An empty card of protocol @p p with the 3A identity above and a TL 1 ATS. */
static void as_isodep(struct mimc_card *dev, uint8_t p)
{
	mimc_card_reset(dev);
	dev->protocol = p;
	switch (p) {
	case MIMC_PROTOCOL_ISO14443_4A:
		iso14443_4a_reset(&dev->data.iso14443_4a);
		break;
	case MIMC_PROTOCOL_TYPE4:
		type4_reset(&dev->data.type4);
		break;
	case MIMC_PROTOCOL_MF_DESFIRE:
		mf_desfire_reset(&dev->data.mf_desfire);
		break;
	case MIMC_PROTOCOL_EMV:
		emv_reset(&dev->data.emv);
		break;
	case MIMC_PROTOCOL_ALIRO:
		aliro_reset(&dev->data.aliro);
		break;
	default:
		break;
	}
	*base_of(dev, p) = card_3a;
}

/* A byte of @p p's own data (not the 4A part), changed in @p dev. */
static void touch_child(struct mimc_card *dev, uint8_t p)
{
	switch (p) {
	case MIMC_PROTOCOL_ISO14443_4A:
		dev->data.iso14443_4a.ats[0] = 0x05U;
		dev->data.iso14443_4a.ats_len = 1U;
		break;
	case MIMC_PROTOCOL_TYPE4:
		dev->data.type4.ndef[0] = 0xD1U;
		dev->data.type4.ndef_read = 1U;
		dev->data.type4.ndef_len = 1U;
		break;
	case MIMC_PROTOCOL_MF_DESFIRE:
		dev->data.mf_desfire.version[0] = 0x04U;
		break;
	case MIMC_PROTOCOL_EMV:
		dev->data.emv.aid[0] = 0xA0U;
		dev->data.emv.aid_len = 1U;
		break;
	case MIMC_PROTOCOL_ALIRO:
		dev->data.aliro.select_rsp[0] = 0x6FU;
		dev->data.aliro.select_len = 1U;
		break;
	default:
		break;
	}
}

/* fails if the ISO-DEP family grows the union past Ultralight at the
 * defaults (every existing qemu image would grow). */
ZTEST(device_isodep, test_union_at_defaults_is_ultralight_sized)
{
#if defined(CONFIG_MIMC_MF_ULTRALIGHT)
	TC_PRINT("union %u: 4A %u, Type 4 %u, DESFire %u, EMV %u, Aliro %u, UL %u\n",
		 (unsigned int)sizeof(union mimc_protocol_data),
		 (unsigned int)sizeof(struct iso14443_4a_data),
		 (unsigned int)sizeof(struct type4_data),
		 (unsigned int)sizeof(struct mf_desfire_data),
		 (unsigned int)sizeof(struct emv_data), (unsigned int)sizeof(struct aliro_data),
		 (unsigned int)sizeof(struct mf_ultralight_data));
	zassert_equal(sizeof(union mimc_protocol_data), sizeof(struct mf_ultralight_data));
#else
	ztest_test_skip();
#endif
}

/* Fails if the device does not see a protocol's UID through its 4A part. */
ZTEST(device_isodep, test_uid_of_every_isodep_protocol)
{
	for (uint8_t p = MIMC_PROTOCOL_ISO14443_4A; p <= MIMC_PROTOCOL_ALIRO; p++) {
		size_t len = 0U;
		const uint8_t *uid;

		as_isodep(&dev_a, p);
		uid = mimc_card_uid(&dev_a, &len);
		zassert_equal_ptr(uid, base_of(&dev_a, p)->uid, "protocol %u", p);
		zassert_equal(len, 7U, "protocol %u", p);
	}
}

/* Fails if is_equal does not dispatch to each protocol: equal copies, a
 * change in the 3A part, a change in the protocol's own data, a different
 * protocol with the same bytes. */
ZTEST(device_isodep, test_is_equal_dispatch_all_protocols)
{
	for (uint8_t p = MIMC_PROTOCOL_ISO14443_4A; p <= MIMC_PROTOCOL_ALIRO; p++) {
		as_isodep(&dev_a, p);
		as_isodep(&dev_b, p);
		zassert_true(mimc_card_is_equal(&dev_a, &dev_b), "protocol %u equal", p);
		dev_b.dirty = true;
		zassert_true(mimc_card_is_equal(&dev_a, &dev_b), "protocol %u dirty", p);

		base_of(&dev_b, p)->uid[0] = 0x05U;
		zassert_false(mimc_card_is_equal(&dev_a, &dev_b), "protocol %u 3A part", p);

		as_isodep(&dev_b, p);
		touch_child(&dev_b, p);
		zassert_false(mimc_card_is_equal(&dev_a, &dev_b), "protocol %u own data", p);

		/* the same bytes under another protocol id */
		dev_b = dev_a;
		dev_b.protocol = (p == MIMC_PROTOCOL_ALIRO) ? MIMC_PROTOCOL_ISO14443_4A
							   : (uint8_t)(p + 1U);
		zassert_false(mimc_card_is_equal(&dev_a, &dev_b), "protocol %u vs %u", p,
			      dev_b.protocol);
	}
}

static void before(void *fixture)
{
	ARG_UNUSED(fixture);
	(void)memset(&dev_a, 0xA5, sizeof(dev_a));
	(void)memset(&dev_b, 0x5A, sizeof(dev_b));
}

ZTEST_SUITE(device_isodep, NULL, NULL, before, NULL, NULL);
