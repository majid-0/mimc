/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* Test helpers: ".nfc" text in and out of the Aliro model, as the device
 * parser does it (device/API.md "Long lines"): a line of at most
 * 255 B goes through mimc_kv_parse_line and aliro_load_line_req; a longer one
 * through aliro_load_hex_begin, a hex decode into dst[0..cap) with n
 * saturating at cap + 1, and aliro_load_hex_end. Device-level keys
 * (Filetype, Version, Device type) are handled here. Test-only. */

#ifndef MIMC_TESTS_ALIRO_TEXT_H_
#define MIMC_TESTS_ALIRO_TEXT_H_

#include <stddef.h>

#include <mimc/protocols/aliro.h>

#define ALIRO_TEXT_OUT_MAX 4096U

/** Load @p text into @p d (reset first). @return 0 or the first error */
int aliro_text_load(const char *text, size_t len, struct aliro_data *d);

/** Load the embedded fixture @p name (asserts it exists). */
int aliro_text_load_fixture(const char *name, struct aliro_data *d);

/** The last save: lines joined with '\n'; parts counts sink calls. */
struct aliro_text_out {
	char text[ALIRO_TEXT_OUT_MAX];
	size_t len;
	size_t parts;
	size_t longest_part;
};
extern struct aliro_text_out aliro_text_out;

/** aliro_save into aliro_text_out (emptied first), with the device header
 *  ("Filetype", "Version: 4", "Device type: Aliro", "UID" comment) first.
 *  @return as aliro_save */
int aliro_text_save(const struct aliro_data *d);

#endif /* MIMC_TESTS_ALIRO_TEXT_H_ */
