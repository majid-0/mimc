/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* Tier 1: struct mimc_card (one card of any protocol). Pure functions.
 * The devices are static: with Ultralight in the union each is ~1.1 KB. */

#include <string.h>

#include <zephyr/ztest.h>

#include <mimc/mimc_device.h>

static struct mimc_card dev_a;
static struct mimc_card dev_b;

static const struct iso14443_3a_data uid7_card = {
	.uid = {0x04U, 0x11U, 0x22U, 0x33U, 0x44U, 0x55U, 0x66U},
	.uid_len = 7U,
	.atqa = {0x44U, 0x00U},
	.sak = 0x00U,
};

static void before(void *fixture)
{
	ARG_UNUSED(fixture);
	(void)memset(&dev_a, 0xA5, sizeof(dev_a));
	(void)memset(&dev_b, 0x5A, sizeof(dev_b));
}

static void as_3a(struct mimc_card *dev)
{
	mimc_card_reset(dev);
	dev->protocol = MIMC_PROTOCOL_ISO14443_3A;
	dev->data.iso14443_3a = uid7_card;
}

/* Fails if reset leaves the protocol, dirty or any union byte set. */
ZTEST(device_model, test_reset_invalid_and_zeroed)
{
	static const union mimc_protocol_data zero;

	dev_a.dirty = true;
	mimc_card_reset(&dev_a);
	zassert_equal(dev_a.protocol, MIMC_PROTOCOL_INVALID);
	zassert_equal(mimc_card_protocol(&dev_a), MIMC_PROTOCOL_INVALID);
	zassert_false(dev_a.dirty);
	zassert_mem_equal(&dev_a.data, &zero, sizeof(zero));
}

/* Fails if mimc_card_data returns anything but the device's own union. */
ZTEST(device_model, test_data_is_the_union)
{
	as_3a(&dev_a);
	zassert_equal_ptr(mimc_card_data(&dev_a), &dev_a.data);
	zassert_equal(mimc_card_protocol(&dev_a), MIMC_PROTOCOL_ISO14443_3A);
}

/* Fails if an INVALID device reports a UID. */
ZTEST(device_model, test_uid_invalid_is_null)
{
	size_t len = 99U;

	mimc_card_reset(&dev_a);
	zassert_is_null(mimc_card_uid(&dev_a, &len));
	zassert_equal(len, 0U);

	/* A protocol value past the table is treated as INVALID too. */
	dev_a.protocol = MIMC_PROTOCOL_COUNT;
	len = 99U;
	zassert_is_null(mimc_card_uid(&dev_a, &len));
	zassert_equal(len, 0U);
}

/* Fails if the 3A UID is not the 3A data's UID and uid_len. */
ZTEST(device_model, test_uid_3a)
{
	size_t len = 0U;
	const uint8_t *uid;

	as_3a(&dev_a);
	uid = mimc_card_uid(&dev_a, &len);
	zassert_equal_ptr(uid, dev_a.data.iso14443_3a.uid);
	zassert_equal(len, 7U);
	zassert_mem_equal(uid, uid7_card.uid, 7U);
}

/* Fails if the Ultralight UID is not taken from its embedded 3A data. */
ZTEST(device_model, test_uid_ultralight_is_its_3a_part)
{
#if defined(CONFIG_MIMC_MF_ULTRALIGHT)
	size_t len = 0U;
	const uint8_t *uid;

	mimc_card_reset(&dev_a);
	dev_a.protocol = MIMC_PROTOCOL_MF_ULTRALIGHT;
	mf_ultralight_reset(&dev_a.data.mf_ultralight);
	dev_a.data.mf_ultralight.iso14443_3a = uid7_card;
	dev_a.data.mf_ultralight.type = (uint8_t)MF_UL_TYPE_NTAG215;

	uid = mimc_card_uid(&dev_a, &len);
	zassert_equal_ptr(uid, dev_a.data.mf_ultralight.iso14443_3a.uid);
	zassert_equal(len, 7U);
	zassert_mem_equal(uid, uid7_card.uid, 7U);
#else
	ztest_test_skip();
#endif
}

/* Fails if is_equal compares dirty, or memcmp's the union instead of
 * delegating to the protocol (3A ignores UID bytes past uid_len). */
ZTEST(device_model, test_is_equal_same_protocol)
{
	as_3a(&dev_a);
	as_3a(&dev_b);
	zassert_true(mimc_card_is_equal(&dev_a, &dev_b));

	dev_b.dirty = true;
	zassert_true(mimc_card_is_equal(&dev_a, &dev_b), "dirty must be ignored");

	dev_b.data.iso14443_3a.uid[9] = 0xEEU; /* past uid_len */
	zassert_true(mimc_card_is_equal(&dev_a, &dev_b));

	dev_b.data.iso14443_3a.sak = 0x08U;
	zassert_false(mimc_card_is_equal(&dev_a, &dev_b));
}

/* Fails if is_equal ignores the protocol. */
ZTEST(device_model, test_is_equal_different_protocol)
{
	as_3a(&dev_a);
	mimc_card_reset(&dev_b);
	zassert_false(mimc_card_is_equal(&dev_a, &dev_b), "3A vs INVALID");

#if defined(CONFIG_MIMC_MF_ULTRALIGHT)
	/* Same bytes where they overlap, different protocol. */
	mimc_card_reset(&dev_b);
	dev_b.protocol = MIMC_PROTOCOL_MF_ULTRALIGHT;
	dev_b.data.mf_ultralight.iso14443_3a = uid7_card;
	zassert_false(mimc_card_is_equal(&dev_a, &dev_b), "3A vs Ultralight");
#endif
}

/* Fails if two empty devices compare unequal (no card == no card). */
ZTEST(device_model, test_is_equal_both_invalid)
{
	mimc_card_reset(&dev_a);
	mimc_card_reset(&dev_b);
	dev_b.dirty = true;
	zassert_true(mimc_card_is_equal(&dev_a, &dev_b));
}

/* Fails if Ultralight equality skips a page or the 3A part. */
ZTEST(device_model, test_is_equal_ultralight)
{
#if defined(CONFIG_MIMC_MF_ULTRALIGHT)
	mimc_card_reset(&dev_a);
	dev_a.protocol = MIMC_PROTOCOL_MF_ULTRALIGHT;
	dev_a.data.mf_ultralight.iso14443_3a = uid7_card;
	dev_a.data.mf_ultralight.pages_total = 135U;
	dev_a.data.mf_ultralight.page[4][0] = 0x03U;
	dev_b = dev_a;
	zassert_true(mimc_card_is_equal(&dev_a, &dev_b));

	dev_b.data.mf_ultralight.page[CONFIG_MIMC_MF_ULTRALIGHT_MAX_PAGES - 1][3] = 0x01U;
	zassert_false(mimc_card_is_equal(&dev_a, &dev_b), "last page");

	dev_b = dev_a;
	dev_b.data.mf_ultralight.iso14443_3a.uid[0] = 0x05U;
	zassert_false(mimc_card_is_equal(&dev_a, &dev_b), "3A part");
#else
	ztest_test_skip();
#endif
}

/* Fails if the union is not sized by its largest member. Prints the sizes
 * recorded in mimc/src/device/DEFAULTS.md. */
ZTEST(device_model, test_sizes)
{
	TC_PRINT("sizeof(struct mimc_card) = %u, union = %u\n",
		 (unsigned int)sizeof(struct mimc_card),
		 (unsigned int)sizeof(union mimc_protocol_data));
	zassert_true(sizeof(union mimc_protocol_data) >= sizeof(struct iso14443_3a_data));
#if defined(CONFIG_MIMC_MF_ULTRALIGHT)
	zassert_equal(sizeof(union mimc_protocol_data), sizeof(struct mf_ultralight_data));
#else
	/* No Ultralight: the largest ISO-DEP model of this build sizes it. */
	zassert_true(sizeof(union mimc_protocol_data) >= sizeof(struct emv_data));
	zassert_true(sizeof(union mimc_protocol_data) >= sizeof(struct mf_desfire_data));
	zassert_true(sizeof(union mimc_protocol_data) >= sizeof(struct aliro_data));
	zassert_true(sizeof(union mimc_protocol_data) >= sizeof(struct type4_data));
#endif
}

/* Fails if a header-only TU (public_only.c) does not see the same API. */
extern size_t public_only_uid_len(void);
extern const char *public_only_name(void);

ZTEST(device_model, test_public_header_alone)
{
	zassert_equal(public_only_uid_len(), 4U);
	zassert_str_equal(public_only_name(), "ISO14443-3A");
}

ZTEST_SUITE(device_model, NULL, NULL, before, NULL, NULL);
