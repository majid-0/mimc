/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* Test-only ".nfc" text helpers for the FeliCa model: the loop the device
 * parser runs (header keys, then felica_load_line_req), and a serializer that
 * writes the device header and felica_save. */

#ifndef MIMC_TESTS_FELICA_LOADER_H_
#define MIMC_TESTS_FELICA_LOADER_H_

#include <stddef.h>

#include <mimc/protocols/felica.h>

/** Load @p text into @p d (reset first). @return 0 or the loader's errno
 *  (-EBADMSG for a refused line or a missing key). */
int fx_load_text(struct felica_data *d, const char *text, size_t len);

/** Load the embedded fixture @p name. @return as fx_load_text; -ENOENT no such fixture */
int fx_load(struct felica_data *d, const char *name);

/** Write the whole file for @p d into @p out (NUL-terminated).
 *  @return its length, or a negative errno */
int fx_save(const struct felica_data *d, char *out, size_t cap);

#endif /* MIMC_TESTS_FELICA_LOADER_H_ */
