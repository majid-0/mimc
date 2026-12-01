/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* Shared by the ISO-DEP family suites (iso14443_4a, type4,
 * mf_desfire, emv, aliro, nfcs_families). CMakeLists.txt here embeds the
 * ".nfc" files each suite lists in FIXTURE_LIST. Test-only. */

#ifndef MIMC_TESTS_ISODEP_FIXTURES_H_
#define MIMC_TESTS_ISODEP_FIXTURES_H_

#include <stddef.h>

struct isodep_fixture {
	const char *name;
	const char *text; /**< NUL-terminated; len excludes the NUL */
	size_t len;
};

/** @return the embedded fixture called @p name; NULL if @p name is NULL or
 *  the suite did not list it in FIXTURE_LIST */
const struct isodep_fixture *isodep_fixture_get(const char *name);

struct mimc_card;
struct iso14443_4a_data;

/** The 4A part of the ISO-DEP card @p dev (Type 4, DESFire, EMV, Aliro or a plain 4A card).
 *  @p dev is borrowed and must outlive the result.
 */
struct iso14443_4a_data *isodep_part_4a(struct mimc_card *dev);

#endif /* MIMC_TESTS_ISODEP_FIXTURES_H_ */
