/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* Shared by the EMV model, file and store cases: the ".nfc" loader driver (whole lines through
 * emv_load_line_req, lines over 255 B through the streaming hooks, as mimc_card_parse_part
 * does) and the saver. Test-only; no radio.
 */

#ifndef MIMC_TESTS_NFCS_APPS_EMV_TEXT_H_
#define MIMC_TESTS_NFCS_APPS_EMV_TEXT_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <mimc/protocols/emv.h>

/** Load @p text the way the device parser does: "Filetype"/"Device type"
 *  skipped, "Version" kept; a line over 255 B streams through
 *  emv_load_hex_begin/_end (two digits a byte, n saturating at cap + 1).
 *  @return 0 or the first error (key printed) */
int emv_test_load(const char *text, size_t len, struct emv_data *d);

/** Load an embedded fixture by name (asserts it exists). */
int emv_test_load_fixture(const char *name, struct emv_data *d);

/** Save @p d (with a device header, as the serializer writes it) into a
 *  static text buffer. @return 0 or the save's error; *text and *len filled.
 *  The longest line seen is in *longest. */
int emv_test_save(const struct emv_data *d, const char **text, size_t *len, size_t *longest);

#endif /* MIMC_TESTS_NFCS_APPS_EMV_TEXT_H_ */
