/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* Test helpers for ".nfc" text: a growing sink, a line splitter that feeds the
 * push parser, a comparison that ignores '#' lines, and a one-line editor. */

#ifndef MIMC_TESTS_DEVICE_FILE_TEXT_H_
#define MIMC_TESTS_DEVICE_FILE_TEXT_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <mimc/mimc_device.h>

/* The "# Device type can be" list of this build (NFC_PROTOCOL_* order),
 * without the line ending. Every ISO-DEP protocol is on at the defaults. */
#if defined(CONFIG_MIMC_MF_ULTRALIGHT)
#define TEXT_TYPES_UL ", NTAG/Ultralight"
#else
#define TEXT_TYPES_UL ""
#endif
#define TEXT_COMMENT_TYPES                                                                     \
	"# Device type can be ISO14443-3A" TEXT_TYPES_UL                                       \
	", ISO14443-4A, Type 4 Tag, Mifare DESFire, EMV, Aliro, Mifare Classic, ISO14443-3B, " \
	"ISO14443-4B, FeliCa, ISO15693-3, SLIX"

/* Ntag216 (231 pages) saves to ~5.6 KB; a 4K Classic card to 15.3 KB (the
 * .classic256 variant, mps2/an385). */
#if defined(CONFIG_MIMC_MF_CLASSIC_MAX_BLOCKS) && (CONFIG_MIMC_MF_CLASSIC_MAX_BLOCKS >= 256)
#define TEXT_MAX 16384U
#else
#define TEXT_MAX 8192U
#endif

struct text_buf {
	char buf[TEXT_MAX];
	size_t len;
	uint32_t lines;
};

/* Sink: appends the part, and '\n' at eol (lines counts eols); -ENOSPC if it
 * does not fit. Also fails (-EINVAL) on a part that holds '\n', '\r' or NUL.
 * ctx: struct text_buf. */
int text_sink(void *ctx, const char *part, size_t len, bool eol);

void text_reset(struct text_buf *t);

/* Two text buffers shared by the suites (qemu's 64 KB: one pair, not one
 * per suite). A test uses them only for the length of the test. */
extern struct text_buf text_buf_a;
extern struct text_buf text_buf_b;

/* NUL-terminate the text for strstr (asserts len < sizeof(buf)). */
const char *text_cstr(struct text_buf *t);

/* Serialize into @p t (reset first). */
int text_save(const struct mimc_card *dev, struct text_buf *t);

/* Split at '\n' and feed each line (without '\n'; a last line without '\n'
 * too) to mimc_card_parse_line, stopping at the first error; then
 * mimc_card_parse_end. *err_line gets mimc_card_parse_error_line.
 * @return the first error, or parse_end's result */
int text_parse(struct mimc_card *dev, const char *text, size_t len, uint32_t *err_line);

/* As text_parse, through mimc_card_parse_part with the parts contract
 * a line of at most MIMC_DEVICE_LINE_MAX bytes is one part with eol;
 * a longer one is its first MIMC_DEVICE_LINE_MAX bytes, then parts of
 * @p chunk bytes, eol on the last. */
int text_parse_parts(struct mimc_card *dev, const char *text, size_t len, size_t chunk,
		     uint32_t *err_line);

/* Same lines in the same order once '#' lines are dropped. Prints the first
 * difference. */
bool text_same_ignoring_comments(const char *a, size_t na, const char *b, size_t nb);

/* Copy @p text into @p out, replacing the first line that starts with
 * @p prefix by @p repl (a line without '\n'; NULL deletes the line).
 * @return the new length; 0 if no line matched or it did not fit */
size_t text_edit(char *out, size_t cap, const char *text, size_t len, const char *prefix,
		 const char *repl);

#endif /* MIMC_TESTS_DEVICE_FILE_TEXT_H_ */
