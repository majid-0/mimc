/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#include <string.h>

#include <zephyr/ztest.h>

#include <mimc/protocols/iso14443_3b.h>
#include "protocols/mimc_protocols_test_support.h"

static const struct iso14443_3b_data sample = {
	.pupi = {0x3A, 0x41, 0x27, 0x10},
	.app_data = {0, 0, 0, 0},
	.proto_info = {0x80, 0x71, 0x85},
};

/* Fails if reset leaves a byte or copy/is_equal misses a field. */
ZTEST(iso14443_3b_model, test_reset_copy_equal)
{
	struct iso14443_3b_data a;
	struct iso14443_3b_data b;
	const struct iso14443_3b_data zero = {0};

	memset(&a, 0xAA, sizeof(a));
	iso14443_3b_reset(&a);
	zassert_true(iso14443_3b_is_equal(&a, &zero));
	iso14443_3b_copy(&b, &sample);
	zassert_true(iso14443_3b_is_equal(&b, &sample));
	for (size_t i = 0U; i < sizeof(b); i++) {
		struct iso14443_3b_data c = sample;

		((uint8_t *)&c)[i] ^= 1U;
		zassert_false(iso14443_3b_is_equal(&c, &sample), "byte %zu", i);
	}
}

/* Fails if FSCI, FWI or the ISO-DEP bit read the wrong nibble or byte. */
ZTEST(iso14443_3b_model, test_proto_info_fields)
{
	struct iso14443_3b_data nodep = sample;

	zassert_true(iso14443_3b_supports_iso_dep(&sample));
	zassert_equal(iso14443_3b_fsci(&sample), 7U);
	zassert_equal(iso14443_3b_fwi(&sample), 8U);
	nodep.proto_info[0] = 0x00U;
	nodep.proto_info[1] = 0x70U;
	nodep.proto_info[2] = 0x00U;
	zassert_false(iso14443_3b_supports_iso_dep(&nodep));
	zassert_equal(iso14443_3b_fwi(&nodep), 0U);
}

ZTEST_SUITE(iso14443_3b_model, NULL, NULL, NULL, NULL, NULL);
