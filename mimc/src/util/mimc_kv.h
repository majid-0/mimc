/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/** @file mimc_kv.h
 *  Tokenizer for Flipper ".nfc" key/value text ("Key: value" lines).
 *
 *  No heap and no copies: a struct mimc_kv_line holds views into the caller's
 *  text, valid as long as that text is. Every function is thread: any.
 */

#ifndef MIMC_SRC_UTIL_NFC_KV_H_
#define MIMC_SRC_UTIL_NFC_KV_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** One parsed line. Key and value are views (not NUL-terminated), trimmed of
 *  spaces and tabs. */
struct mimc_kv_line {
	const char *key;    /**< the key view, not NUL-terminated */
	size_t key_len;     /**< bytes in key */
	const char *value;  /**< the value view, not NUL-terminated */
	size_t value_len;   /**< bytes in value */
};

/** Parse one line ("Key: value"), with or without a trailing "\n" / "\r\n".
 *  The key ends at the first ':'; the value may be empty.
 *  @param line  borrowed, @p len bytes; @p out views into it
 *  @param len   bytes in @p line
 *  @param out   caller-owned, filled only on 0
 *  @return 0; -ENODATA a blank or '#' comment line; -EBADMSG there is no ':' or the key is
 *          empty; -EINVAL @p line or @p out is NULL
 *  @note Thread: any.
 */
int mimc_kv_parse_line(const char *line, size_t len, struct mimc_kv_line *out);

/** Cursor over a whole text. */
struct mimc_kv_reader {
	const char *text; /**< the text, borrowed */
	size_t len;       /**< bytes in text */
	size_t pos;       /**< offset of the next line */
};

/** Start reading @p text.
 *  @param r     caller-owned, filled
 *  @param text  borrowed; must outlive the reader and any returned line
 *  @param len   bytes in @p text
 *  @note Thread: any.
 */
void mimc_kv_reader_init(struct mimc_kv_reader *r, const char *text, size_t len);

/** Get the next key/value line, skipping blank and comment lines.
 *  @param r    caller-owned, advanced
 *  @param out  caller-owned, filled only on 0
 *  @return 0; -ENOENT at end of text; -EBADMSG a malformed line (the reader has moved past it,
 *          so the caller may continue); -EINVAL a NULL argument
 *  @note Thread: any.
 */
int mimc_kv_next(struct mimc_kv_reader *r, struct mimc_kv_line *out);

/** Compare a line's key, exact and case-sensitive.
 *  @param l    borrowed
 *  @param key  borrowed, NUL-terminated
 *  @return true if equal
 *  @note Thread: any.
 */
bool mimc_kv_key_is(const struct mimc_kv_line *l, const char *key);

/** Compare a line's value, exact and case-sensitive.
 *  @param l      borrowed
 *  @param value  borrowed, NUL-terminated
 *  @return true if equal; false on a NULL argument
 *  @note Thread: any.
 */
bool mimc_kv_value_is(const struct mimc_kv_line *l, const char *value);

/** Decode a value of space-separated two-digit hex bytes ("04 48 6A").
 *  @param l      borrowed
 *  @param out    caller-owned, @p limit bytes, filled on 0
 *  @param limit  room in @p out, bytes
 *  @param n      caller-owned, receives the byte count
 *  @return 0 (an empty value gives *@p n == 0); -EBADMSG an odd digit count, a non-hex character or
 *          more than @p limit bytes (then @p out and *@p n are left untouched); -EINVAL a NULL
 *  argument
 *  @note Thread: any.
 */
int mimc_kv_hex(const struct mimc_kv_line *l, uint8_t *out, size_t limit, size_t *n);

/** Decode @p len contiguous hex digits ("0A1b2C", either case, no blanks)
 *  into @p len / 2 bytes (the keys file format).
 *  @param s      borrowed, @p len chars (no NUL needed)
 *  @param len    digits in @p s
 *  @param out    caller-owned, @p limit bytes, filled on 0
 *  @param limit  room in @p out, bytes
 *  @return 0 (@p len 0: nothing written); -EBADMSG odd @p len, a non-hex character or more than
 *          @p limit bytes, with @p out untouched; -EINVAL @p s or @p out is NULL
 *  @note Thread: any.
 */
int mimc_kv_hex_contig(const char *s, size_t len, uint8_t *out, size_t limit);

/** Get the value of one hex digit ('0'-'9', 'A'-'F', 'a'-'f').
 *  @param c  the character
 *  @return 0..15, or -1 for any other character
 *  @note Thread: any.
 */
int mimc_kv_hex_digit(char c);

/** Decode an unsigned decimal value, "0".."4294967295" (leading zeros allowed,
 *  no sign, no spaces).
 *  @param l    borrowed
 *  @param out  caller-owned, filled only on 0
 *  @return 0; -EBADMSG empty, a non-digit or above UINT32_MAX; -EINVAL a NULL argument
 *  @note Thread: any.
 */
int mimc_kv_u32(const struct mimc_kv_line *l, uint32_t *out);

/* ---- Writing ".nfc" lines ---- */

/** Longest line the writers build, in bytes, without its line ending. */
#define MIMC_KV_LINE_MAX 255U

/** No index: the key is written as given. */
#define MIMC_KV_NO_INDEX UINT32_MAX

/** Line consumer: a line in one or more parts of @p len bytes (at most
 *  MIMC_KV_LINE_MAX), no '\n', not NUL-terminated, valid during the call only;
 *  @p eol on the last part. The one-line writers below call it once with
 *  @p eol true. Returns 0 or a negative errno (passed back by the writers).
 *  Same type as <mimc/mimc_file.h> mimc_line_sink.
 */
typedef int (*mimc_kv_sink)(void *ctx, const char *part, size_t len, bool eol);

/** Write the line "<key>[ <idx>]: XX XX ..." (uppercase, single spaces).
 *  @param sink  called once with eol true
 *  @param ctx   passed to @p sink
 *  @param key   borrowed, NUL-terminated
 *  @param idx   MIMC_KV_NO_INDEX or the decimal suffix
 *  @param b     borrowed, @p n bytes
 *  @param n     bytes to write
 *  @return 0; -EMSGSIZE the line is longer than MIMC_KV_LINE_MAX (sink not called);
 *          the sink's error
 *  @note Thread: any.
 */
int mimc_kv_write_hex(mimc_kv_sink sink, void *ctx, const char *key, uint32_t idx,
		     const uint8_t *b, size_t n);

/** Write the line "<key>[ <idx>]: <decimal>".
 *  @param sink  called once with eol true
 *  @param ctx   passed to @p sink
 *  @param key   borrowed, NUL-terminated
 *  @param idx   MIMC_KV_NO_INDEX or the decimal suffix
 *  @param v     the value
 *  @return as mimc_kv_write_hex()
 *  @note Thread: any.
 */
int mimc_kv_write_u32(mimc_kv_sink sink, void *ctx, const char *key, uint32_t idx, uint32_t v);

/** Write the line "<key>: <value>".
 *  @param sink   called once with eol true
 *  @param ctx    passed to @p sink
 *  @param key    borrowed, NUL-terminated
 *  @param value  borrowed, NUL-terminated
 *  @return as mimc_kv_write_hex()
 *  @note Thread: any.
 */
int mimc_kv_write_str(mimc_kv_sink sink, void *ctx, const char *key, const char *value);

/** Write the line "# " followed by the @p n strings of @p parts, concatenated.
 *  @param sink   called once with eol true
 *  @param ctx    passed to @p sink
 *  @param parts  borrowed, @p n NUL-terminated strings
 *  @param n      strings in @p parts
 *  @return as mimc_kv_write_hex()
 *  @note Thread: any.
 */
int mimc_kv_write_comment(mimc_kv_sink sink, void *ctx, const char *const *parts, size_t n);

/** Write the line "<key>: XX XX ..." of any length, as parts of at most MIMC_KV_LINE_MAX
 *  bytes: a part never ends inside a byte's two digits (a cut falls
 *  before the blank that precedes a byte); the last part has eol. The parts
 *  joined are exactly the one-line form of mimc_kv_write_hex().
 *  @param sink  called once per part
 *  @param ctx   passed to @p sink
 *  @param key   borrowed, NUL-terminated
 *  @param data  borrowed, @p n bytes
 *  @param n     bytes to write
 *  @return 0; -EMSGSIZE "<key>: " alone is over MIMC_KV_LINE_MAX (sink not called); the sink's
 *          first error (later parts not sent)
 *  @note Thread: any.
 */
int mimc_kv_write_hex_parts(mimc_kv_sink sink, void *ctx, const char *key, const uint8_t *data,
			   size_t n);

#ifdef __cplusplus
}
#endif

#endif /* MIMC_SRC_UTIL_NFC_KV_H_ */
