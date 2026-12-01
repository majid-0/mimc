/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* Helpers of the `nfc` shell commands that the app's tests call directly. */

#ifndef SHELL_NFC_H_
#define SHELL_NFC_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/** The protocol names of a scan event for display. Most specific first, joined
 *  by ", " ("Type 4 Tag, Mifare DESFire"); a tech A card of the 3A or the
 *  NTAG/Ultralight protocol keeps the root-down form ("ISO14443-3A /
 *  NTAG/Ultralight").
 *  @param protocols NFC_PROTOCOL_* values, most specific first
 *  @param n entries in @p protocols  @param out filled, NUL-terminated
 *  @param size bytes in @p out */
void mimc_shell_protocols_text(const uint8_t *protocols, uint8_t n, char *out, size_t size);

/** A keys-file entry for display: the kind, the key as one "*" per digit
 *  (never the digits), then the other tokens. Tokens are split on runs of
 *  space and tab as the keys parser does; an entry with no second token shows
 *  the kind only. @param line entry as written  @param out filled
 *  @param size bytes in @p out */
void mimc_shell_keys_line(const char *line, char *out, size_t size);

/** Mask the card data in one line of an EMV ".nfc" file, in place: in the
 *  values of "PPSE FCI", "Application FCI", "GPO Response" and "Record n"
 *  (BER-TLV as "XX " tokens), the hidden bytes become "**": tag 5A (card
 *  number) but its first 6 and last 4 digits, tags 57 and 9F6B (track 2) and 56
 *  (track 1) but their first 6 digits, and all of 5F20 and 9F0B (name), 5F24
 *  (expiry), 9F1F and 9F20 (discretionary data). Any other line, or a value
 *  that is not hex tokens, is left as it is. @param line not NUL-terminated
 *  @param len chars in @p line */
void mimc_shell_emv_mask_line(char *line, size_t len);

struct shell;
struct mimc_detect_event;

/** Print "<protocols>  UID <uid>" of a scan event. */
void mimc_shell_print_found(const struct shell *sh, const struct mimc_detect_event *ev);

#if defined(CONFIG_ZTEST)
#include <mimc/mimc_writer.h>

/** Test-only: the `nfc write` report path for a saved @p name with @p ev, so
 *  a test can check the messages without a writable card. */
int shell_test_write_report(const struct shell *sh, const char *name,
			    const struct mimc_writer_event *ev, uint32_t secs);

/** Test-only: true when every byte of the shell's key buffer is zero (the keys of the last read,
 *  write or admin were wiped after the session took its copy).
 */
bool shell_test_keys_wiped(void);
#endif

#endif /* SHELL_NFC_H_ */
