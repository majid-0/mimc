/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* Shared by the Ultralight suites that load these cards (mimc/tests/nfcs_ultralight, the first)
 * (CMakeLists.txt here embeds the files).
 * The six fixtures load from mimc/tests/fixtures/flipper_ours/ (one copy of each).
 * The six Flipper Ultralight fixtures (mimc/tests/fixtures/ultralight/<name>.nfc)
 * and the generated type-table fixtures (mimc/tests/fixtures/flipper_ours/),
 * embedded at build time, and a test-only loader: mimc_kv + the file's
 * "Version" line + mf_ultralight_load_line. */

#ifndef MIMC_TESTS_MF_ULTRALIGHT_FIXTURES_H_
#define MIMC_TESTS_MF_ULTRALIGHT_FIXTURES_H_

#include <stddef.h>

#include <mimc/protocols/mf_ultralight.h>

enum fixture_id {
	FX_NTAG213_LOCKED,
	FX_NTAG215,
	FX_NTAG216,
	FX_UL11,
	FX_UL21,
	FX_ULC,
	FX_UL_AES,
	FX_UL_I2C_1K,
	FX_NTAG210,
	FX_NTAG212,
	FX_NANO,
#if defined(CONFIG_MIMC_MF_ULTRALIGHT_I2C_2K)
	FX_UL_I2C_PLUS_2K,
#endif
	FX_COUNT
};

struct fixture {
	const char *name;
	const char *text;
	size_t len;
};

extern const struct fixture fixtures[FX_COUNT];

/** Load fixture @p id into @p out (reset first). Lines that are neither 3A
 *  nor Ultralight keys (-ENOENT) are skipped; any other error is returned.
 *  @return 0, or the first error (with the line's key logged) */
int fixture_load(enum fixture_id id, struct mf_ultralight_data *out);

#endif /* MIMC_TESTS_MF_ULTRALIGHT_FIXTURES_H_ */
