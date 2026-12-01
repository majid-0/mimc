/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* Shared by the Classic, 15693, SLIX, FeliCa and 3B/4B suites
 * (mf_classic, iso14443_3b, iso14443_4b, felica, iso15693_3, slix, pair_*).
 * CMakeLists.txt here embeds the ".nfc" files each suite lists in FIXTURE_LIST. Test-only.
 */

#ifndef MIMC_TESTS_P5_FIXTURES_H_
#define MIMC_TESTS_P5_FIXTURES_H_

#include <stddef.h>

struct proto_fixture {
	const char *name;
	const char *text; /**< NUL-terminated; len excludes the NUL */
	size_t len;
};

/** @return the embedded fixture called @p name; NULL if @p name is NULL or
 *  the suite did not list it in FIXTURE_LIST */
const struct proto_fixture *proto_fixture_get(const char *name);

#endif /* MIMC_TESTS_P5_FIXTURES_H_ */
