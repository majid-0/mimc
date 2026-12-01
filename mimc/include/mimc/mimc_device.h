/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/** @file mimc_device.h
 *  One card of any protocol, held in RAM, and its ".nfc" text and file I/O.
 *
 *  The app owns the card (usually static: with Ultralight it is ~1.1 KB, and the ISO-DEP
 *  models fit in that at the defaults). Pollers write into it; listeners change it in
 *  place and report writes through @c dirty. The in-memory functions are thread: any;
 *  the caller serialises access to one device. The file functions (storage) are thread:
 *  not worker.
 *  See mimc/src/device/API.md.
 *
 *  @ingroup nfc_api_device
 */

#ifndef MIMC_NFC_DEVICE_H_
#define MIMC_NFC_DEVICE_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <mimc/mimc_file.h>
#include <mimc/mimc_protocol.h>
#include <mimc/mimc_protocol_list.h>

#ifdef __cplusplus
extern "C" {
#endif

/** The data of one protocol; sized by the largest protocol in this build.
 *  At the default Kconfig the ISO-DEP models fit inside the Ultralight one
 *  (build-asserted in protocols/mimc_protocol_list_size.h), so the union is
 *  Ultralight-sized.
 *  @ingroup nfc_api_device
 */
union mimc_protocol_data {
	MIMC_PROTOCOL_MEMBERS
};

/** One card of any protocol.
 *  @ingroup nfc_api_device
 */
struct mimc_card {
	uint8_t protocol;  /**< MIMC_PROTOCOL_*; selects the union member */
	bool dirty;        /**< a reader wrote to the card during emulation */
	union mimc_protocol_data data; /**< the model of @c protocol */
};

/** Empty the device: protocol MIMC_PROTOCOL_INVALID, dirty false, every union
 *  byte zero.
 *  @param dev  caller-owned, filled
 *  @note Thread: any.
 *  @ingroup nfc_api_device
 */
void mimc_card_reset(struct mimc_card *dev);

/** Get the card's protocol.
 *  @param dev  borrowed
 *  @return dev->protocol (MIMC_PROTOCOL_*)
 *  @note Thread: any.
 *  @ingroup nfc_api_device
 */
uint8_t mimc_card_protocol(const struct mimc_card *dev);

/** Get the card's protocol data.
 *  @param dev  borrowed
 *  @return &dev->data, valid as long as @p dev
 *  @note Thread: any.
 *  @ingroup nfc_api_device
 */
const union mimc_protocol_data *mimc_card_data(const struct mimc_card *dev);

/** Get the card's UID.
 *
 *  The 3A UID (3A, its children, Classic), the PUPI (3B, 4B: 4 bytes), the IDm (FeliCa: 8)
 *  or the 15693 UID (ISO15693-3, SLIX: 8).
 *
 *  @param dev  borrowed
 *  @param len  caller-owned, filled: UID length in bytes, 0 when the result is NULL
 *  @return pointer into @p dev (valid as long as it); NULL if the protocol is
 *          not a protocol of this build (INVALID, out of range)
 *  @note Thread: any.
 *  @ingroup nfc_api_device
 */
const uint8_t *mimc_card_uid(const struct mimc_card *dev, size_t *len);

/** Compare two cards: same protocol and that protocol's is_equal (Flipper nfc_device_is_equal).
 *
 *  @c dirty is not compared. Two INVALID devices are equal (both empty).
 *
 *  @param a  borrowed
 *  @param b  borrowed
 *  @return true if equal, false otherwise
 *  @note Thread: any.
 *  @ingroup nfc_api_device
 */
bool mimc_card_is_equal(const struct mimc_card *a, const struct mimc_card *b);

/* ---- ".nfc" text (Flipper "Flipper NFC device", Version 4) ---- */

/** Push parser state. Caller-owned; fields are internal (read the result
 *  through the functions below).
 *  @ingroup nfc_api_device
 */
struct mimc_card_parser {
	struct mimc_card *dev;  /**< borrowed for the parse */
	struct mimc_file_req req; /**< required-key progress */
	uint32_t version;        /**< file "Version" */
	uint32_t line_no;        /**< lines given so far (1-based after the first) */
	uint32_t error_line;     /**< line of the first error; 0 if none */
	int error;               /**< sticky first error; 0 if none */
	uint8_t state;           /**< header state machine (mimc_device_text.c) */
	/* A long line in parts, internal: */
	uint8_t part;            /**< no long line / skipping / streaming hex */
	uint8_t hex;             /**< hex streamer: next digit expected */
	uint8_t nibble;          /**< the high digit of a byte cut by a part */
	uint8_t key_len;         /**< streaming: bytes in @c key */
	char key[MIMC_DEVICE_KEY_MAX]; /**< streaming: the line's key (a copy) */
	uint8_t *dst;            /**< streaming: the model's bytes (borrowed) */
	size_t cap;              /**< room at @c dst */
	size_t n;                /**< bytes decoded (stops at cap + 1) */
};

/** Start parsing ".nfc" text into @p dev.
 *
 *  @p dev is reset (empty, INVALID) now and stays reset unless mimc_card_parse_end()
 *  returns 0.
 *
 *  @param p    caller-owned, filled
 *  @param dev  caller-owned; borrowed until mimc_card_parse_end() (do not use it in between)
 *  @note Thread: any.
 *  @ingroup nfc_api_device
 */
void mimc_card_parse_begin(struct mimc_card_parser *p, struct mimc_card *dev);

/** Feed one whole line, with or without its "\n" / "\r\n": exactly
 *  mimc_card_parse_part(p, line, len, true).
 *
 *  Comment ("#") and blank lines are skipped; unknown keys after "Device type" are
 *  skipped (as Flipper). After an error every later call returns the same error and the
 *  device stays reset.
 *
 *  @param p     caller-owned
 *  @param line  borrowed for the call (need not be NUL-terminated)
 *  @param len   bytes in @p line
 *  @return 0; -EBADMSG malformed line, bad value, wrong "Filetype", a key
 *          before "Device type", a repeated header key (except a Plus card's protocol key
 *          "Version", which goes to the Plus loader) or a "Page n" out of
 *          order; -ENOTSUP "Version" not 2..4, a "Device type" (Version 4: the exact protocol
 *          name; Versions 2-3 also the legacy names "UID", the Ultralight device names,
 *          "Mifare Classic" and the Flipper Zero firmware's "ISO15693" = ISO15693-3) or an
 *          "NTAG/Ultralight type" this build does not know (an empty one is -EBADMSG), or a
 *          card larger
 *          than this build holds (a "Page n" at or above
 *          CONFIG_MIMC_MF_ULTRALIGHT_MAX_PAGES);
 *          -EMSGSIZE line longer than MIMC_DEVICE_LINE_MAX
 *  @note Thread: any.
 *  @ingroup nfc_api_device
 */
int mimc_card_parse_line(struct mimc_card_parser *p, const char *line, size_t len);

/** Feed a line in parts.
 *
 *  The parts contract (asserted): a part is at most MIMC_DEVICE_LINE_MAX bytes and holds no '\n'
 *  (a whole line in
 *  one part may end in "\n" / "\r\n"); @p eol is on the last part of a line.
 *  A line of at most MIMC_DEVICE_LINE_MAX content bytes comes as one part with
 *  @p eol: exactly mimc_card_parse_line. Nothing is assembled. A longer line
 *  comes in parts, and its first part is its first MIMC_DEVICE_LINE_MAX bytes,
 *  which hold "Key:". Then:
 *  - a comment ("#") of any length, anywhere, is skipped;
 *  - before "Device type" a long line is -EMSGSIZE;
 *  - in the body the protocol's load_hex_begin sees the key in that part
 *    and answers: -ENOENT (a key it does not know, of any length: the line
 *    is skipped, as a short unknown key is),
 *    -EMSGSIZE (a key of its that is never long), or 0 with a buffer: the
 *    key is copied (at most MIMC_DEVICE_KEY_MAX bytes, else -EMSGSIZE) and the
 *    value streams into the model, hex pairs and blanks, a digit may be cut
 *    by a part (one-nibble carry), no line buffer. At eol load_hex_end gets
 *    the byte count n, which stops at cap + 1; when n > cap the first cap
 *    bytes are in place and the protocol decides (-ENOTSUP, or 0 to skip or
 *    truncate and count).
 *
 *  @param p     caller-owned
 *  @param part  borrowed for the call (need not be NUL-terminated); NULL only with @p len 0
 *  @param len   bytes in @p part
 *  @param eol   true on the last part of a line
 *  @return as mimc_card_parse_line; -EMSGSIZE a long line before "Device
 *          type", a first part without "Key:", a streamed key over
 *          MIMC_DEVICE_KEY_MAX, a key the protocol never writes long, or a
 *          whole line in one part over MIMC_DEVICE_LINE_MAX; -EBADMSG a header
 *          key in the body, a bad, lone or third hex digit; the protocol's
 *          load_hex_begin / load_hex_end error (e.g. -ENOTSUP)
 *  @note Thread: any.
 *  @ingroup nfc_api_device
 */
int mimc_card_parse_part(struct mimc_card_parser *p, const char *part, size_t len, bool eol);

/** Finish the parse.
 *
 *  A line whose last part had no eol is finished first. Checks that the header was
 *  complete and that every key the
 *  protocol requires was seen (UID, ATQA, SAK; Ultralight also
 *  Signature, Mifare version, Counter/Tearing 0..2, Pages total, every
 *  "Page n" below Pages total, and with Data format version >= 2 the type
 *  and Pages read; an ISO-DEP protocol its own required keys: the
 *  interface bytes T0 announces, and Type 4, DESFire, EMV and Aliro their
 *  keys as listed in mimc/src/device/API.md).
 *
 *  @param p  caller-owned
 *  @return 0 (the device holds the card, dirty false); the sticky error of
 *          parse_line; -EBADMSG header incomplete or a required key missing
 *          (error line = the last line given). On error @p dev is reset.
 *  @note Thread: any.
 *  @ingroup nfc_api_device
 */
int mimc_card_parse_end(struct mimc_card_parser *p);

/** Get the line of the first parse error.
 *  @param p  borrowed
 *  @return the 1-based line of the first error; 0 if there was none
 *  @note Thread: any.
 *  @ingroup nfc_api_device
 */
uint32_t mimc_card_parse_error_line(const struct mimc_card_parser *p);

/** Write @p dev as Flipper ".nfc" Version 4 text, line by line.
 *
 *  A line is one sink call with eol, or (a long hex value) several parts of at
 *  most MIMC_DEVICE_LINE_MAX bytes, eol on the last. Header, "# Device type can be" (this
 *  build's protocols), "Device type", UID, then the protocol's data. Uppercase hex, single
 *  spaces, no blank lines; the sink adds the line ending (LF).
 *
 *  @param dev   borrowed
 *  @param sink  called synchronously, on the caller's thread
 *  @param ctx   passed to @p sink
 *  @return 0; -EINVAL the device is empty, its Ultralight type is unknown, or its protocol is
 *          not in this
 *          build; -EFBIG an Ultralight card with pages_total above
 *          CONFIG_MIMC_MF_ULTRALIGHT_MAX_PAGES (the same card in a
 *          file is -ENOTSUP on load, which refuses its "Page n" lines);
 *          -EMSGSIZE a one-part line over MIMC_DEVICE_LINE_MAX; a sink error. On
 *          error the sink may have received part of the file: discard it.
 *  @note Thread: any.
 *  @ingroup nfc_api_device
 */
int mimc_card_serialize(const struct mimc_card *dev, mimc_line_sink sink, void *ctx);

/* ---- ".nfc" files in storage (CONFIG_MIMC_STORAGE) ----
 * A card name is [A-Za-z0-9_-]{1,CONFIG_MIMC_STORAGE_NAME_MAX}; "keys" is
 * reserved. One lock serialises every call below from open to close. Each
 * returns -EDEADLK, and does nothing, on a worker thread (a session
 * callback must not block on storage) and when called from inside a list
 * callback or a cat sink (the thread already holds the lock). Thread: not
 * worker, not ISR. */

/** Check a card name against the rule above, as the file functions apply it (an app
 *  can check a name before any radio work).
 *  @param name  borrowed
 *  @return true if @p name is [A-Za-z0-9_-]{1,CONFIG_MIMC_STORAGE_NAME_MAX}
 *          and not "keys"; false otherwise and for NULL
 *  @note Thread: any.
 *  @ingroup nfc_api_device
 */
bool mimc_card_name_valid(const char *name);

/** Save @p dev as ".nfc" text under @p name.
 *
 *  Replaces an old file atomically: on any error the old file (if any) is unchanged and
 *  nothing partial is ever visible.
 *
 *  @param dev   borrowed
 *  @param name  borrowed for the call
 *  @return 0; -EINVAL bad name, empty device or protocol not in this build;
 *          -EFBIG card larger than this build saves (load gives
 *          -ENOTSUP for such a file); -EMSGSIZE as mimc_card_serialize;
 *          -ENOSPC no room; -EIO storage error; -EDEADLK on a worker or re-entry
 *  @note Thread: not worker, not ISR.
 *  @note Needs CONFIG_MIMC_STORAGE.
 *  @ingroup nfc_api_device
 */
int mimc_card_save(const struct mimc_card *dev, const char *name);

/** Load the card @p name into @p dev (strict, as mimc_card_parse_end).
 *
 *  @param dev   caller-owned, filled
 *  @param name  borrowed for the call
 *  @return 0; -EINVAL bad name; -ENOENT no such card; -EBADMSG / -ENOTSUP
 *          as mimc_card_parse_line/end (-ENOTSUP also for a card larger
 *          than this build holds; save gives -EFBIG); -EMSGSIZE a long
 *          line mimc_card_parse_part refuses (the file is read in
 *          parts: long comments and unknown keys are skipped); -EIO;
 *          -EDEADLK on a worker or re-entry, with @p dev untouched. On any
 *          other error @p dev is reset (empty, INVALID).
 *  @note Thread: not worker, not ISR.
 *  @note Needs CONFIG_MIMC_STORAGE.
 *  @ingroup nfc_api_device
 */
int mimc_card_load(struct mimc_card *dev, const char *name);

/** Remove the saved card @p name.
 *  @param name  borrowed for the call
 *  @return 0; -EINVAL bad name; -ENOENT no such card; -EIO; -EDEADLK on a worker or re-entry
 *  @note Thread: not worker, not ISR.
 *  @note Needs CONFIG_MIMC_STORAGE.
 *  @ingroup nfc_api_device
 */
int mimc_card_remove(const char *name);

/** List callback: one card's name and file size.
 *
 *  Runs on the caller's thread WITH THE STORAGE LOCK HELD: a mimc_card_* file function
 *  (save, load, remove, list, cat) called from it returns -EDEADLK and does nothing; copy
 *  the names out and act on them after mimc_card_list returns.
 *
 *  @param name  the card's name, NUL-terminated, valid during the call
 *  @param size  file size in bytes
 *  @param ctx   the ctx given to mimc_card_list()
 *  @return 0 to continue; non-zero stops the walk
 *  @ingroup nfc_api_device
 */
typedef int (*mimc_card_list_cb)(const char *name, size_t size, void *ctx);

/** Call @p cb for each saved card, in no particular order.
 *  @param cb   called on the caller's thread, with the storage lock held
 *  @param ctx  passed to @p cb
 *  @return 0; @p cb's non-zero value; -EINVAL @p cb NULL; -EIO; -EDEADLK
 *          on a worker or re-entry
 *  @note Thread: not worker, not ISR.
 *  @note Needs CONFIG_MIMC_STORAGE.
 *  @ingroup nfc_api_device
 */
int mimc_card_list(mimc_card_list_cb cb, void *ctx);

/** Stream the raw file @p name, comments included, as mimc_line_sink parts.
 *
 *  A line of at most MIMC_DEVICE_LINE_MAX bytes is one call with eol; a longer one comes
 *  in parts, eol on the last; any length. Line endings ("\n", "\r\n") are not passed; a
 *  last line without one gets eol. Runs with the storage lock held: a mimc_card_* file
 *  function called from @p sink returns -EDEADLK and does nothing.
 *
 *  @param name  borrowed for the call
 *  @param sink  called on the caller's thread, with the storage lock held; must not be NULL
 *  @param ctx   passed to @p sink
 *  @return 0; -EINVAL bad name; -ENOENT no such card; @p sink's error,
 *          unchanged; -EIO; -EDEADLK on a worker or re-entry
 *  @note Thread: not worker, not ISR.
 *  @note Needs CONFIG_MIMC_STORAGE.
 *  @ingroup nfc_api_device
 */
int mimc_card_cat(const char *name, mimc_line_sink sink, void *ctx);

#ifdef __cplusplus
}
#endif

#endif /* MIMC_NFC_DEVICE_H_ */
