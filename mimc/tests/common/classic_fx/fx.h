/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* Test-only: load an embedded ".nfc" fixture into a Classic model, save a model
 * to text. */

#ifndef MIMC_TESTS_MF_CLASSIC_FX_H_
#define MIMC_TESTS_MF_CLASSIC_FX_H_

#include <stddef.h>

#include <mimc/protocols/mf_classic.h>

/** Load fixture @p name strictly (load_line_req + load_check). @return 0 or a negative errno */
int fx_load(const char *name, struct mf_classic_data *d);

/** Load ".nfc" text the same way. */
int fx_load_text(const char *text, size_t len, struct mf_classic_data *d);

/** Save @p d (mf_classic_save) into @p out (NUL-terminated); *n the length. */
int fx_save(const struct mf_classic_data *d, char *out, size_t cap, size_t *n);

#endif /* MIMC_TESTS_MF_CLASSIC_FX_H_ */
