/*
 * Derived from Flipper Zero firmware (GPL-3.0-only; its file has no copyright line):
 * lib/nfc/protocols/mf_ultralight/mf_ultralight.h
 * Modified by Majid Ahmed, 2026: ported to Zephyr and zephyr-nfc-stack.
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-only
 */

/** @file mf_ultralight_file.h
 *  Private ".nfc" text I/O for the Ultralight model (the model
 *  is public in <mimc/protocols/mf_ultralight.h>, file parsing stays private).
 *  Thread: any. See API.md.
 */

#ifndef MIMC_PROTOCOLS_MF_ULTRALIGHT_MF_ULTRALIGHT_FILE_H_
#define MIMC_PROTOCOLS_MF_ULTRALIGHT_MF_ULTRALIGHT_FILE_H_

#include <stddef.h>
#include <stdint.h>

#include <zephyr/sys/util.h>

#include <mimc/mimc_file.h>
#include <mimc/protocols/mf_ultralight.h>

#include "util/mimc_kv.h"
#include "protocols/mimc_protocols.h"

#ifdef __cplusplus
extern "C" {
#endif

/** Pages of the largest card type this build can hold whole: NTAG I2C
 *  Plus 2K (492) with CONFIG_MIMC_MF_ULTRALIGHT_I2C_2K, else Plus 1K (236;
 *  checked against the type table by mimc/tests/storage_ram
 *  test_largest_ul_text_fits_slot).
 */
#if defined(CONFIG_MIMC_MF_ULTRALIGHT_I2C_2K)
#define MF_UL_PAGES_LARGEST MF_UL_PAGES_I2C_PLUS_2K
#else
#define MF_UL_PAGES_LARGEST 236U
#endif

/** Pages of the largest Ultralight card this build saves from a real card:
 *  MIN(MAX_PAGES, MF_UL_PAGES_LARGEST). A hand-edited file may claim more
 *  pages (up to MAX_PAGES); its save may then exceed a RAM slot (-ENOSPC,
 *  old file kept). */
#define MF_UL_FILE_TEXT_PAGES                                                          \
	(((uint32_t)CONFIG_MIMC_MF_ULTRALIGHT_MAX_PAGES < MF_UL_PAGES_LARGEST)       \
		 ? (uint32_t)CONFIG_MIMC_MF_ULTRALIGHT_MAX_PAGES                      \
		 : MF_UL_PAGES_LARGEST)

/** Bytes (LF line endings) of the whole ".nfc" file mimc_card_serialize
 *  writes for an Ultralight card of @p p pages (p <= 999) at its longest:
 *  659 B of header, 3A and Ultralight keys (10-byte UID, "MIFARE Ultralight
 *  21", every counter and the auth count at their maximum, 3-digit page
 *  counts), plus the ISO-DEP names in the types comment
 *  (MIMC_PROTOCOL_TYPES_LEN), plus "Page n: XX XX XX XX\n" per
 *  page (19 B + the digits of n).
 *  Exact for that worst case (mimc/tests/storage_ram). */
#define MF_UL_FILE_TEXT_MAX(p)                                                         \
	((size_t)659U + MIMC_PROTOCOL_TYPES_LEN + ((size_t)20U * (size_t)(p)) +                                  \
	 (((size_t)(p) > 10U) ? ((size_t)(p) - 10U) : 0U) +                            \
	 (((size_t)(p) > 100U) ? ((size_t)(p) - 100U) : 0U))

#if defined(CONFIG_MIMC_STORAGE_RAM)
/* The RAM slot holds this build's largest saved Ultralight text. The device
 * file asserts the same for every protocol; this one names the 2K cost (the
 * opt-in raises the storage default to 12288).
 */
BUILD_ASSERT(MF_UL_FILE_TEXT_MAX(MF_UL_FILE_TEXT_PAGES) <=
		     (size_t)CONFIG_MIMC_STORAGE_RAM_SLOT_SIZE,
	     "MIMC_STORAGE_RAM_SLOT_SIZE below the largest Ultralight text of this build");
#endif

/** Consume one ".nfc" line. Delegates to iso14443_3a_load_line first, then
 *  handles "Device type" (legacy names such as "NTAG215"; the v4 protocol name
 *  "NTAG/Ultralight" is accepted and leaves the type), "NTAG/Ultralight type",
 *  "Data format version", "Mifare version", "Signature", "Counter n",
 *  "Tearing n", "Pages total" (also sets pages_read, as format version 1 has
 *  no "Pages read"), "Pages read", "Page n", "Failed authentication attempts".
 *  On error @p d is unchanged.
 *  @return 0 consumed; -ENOENT not a 3A or Ultralight key; -EBADMSG bad value;
 *          -ENOSPC "Page n" with n >= CONFIG_MIMC_MF_ULTRALIGHT_MAX_PAGES
 *  @param d  caller-owned, filled on 0
 *  @param l  borrowed
 *  @param version  the file's "Version" (ATQA byte order, see iso14443_3a) */
int mf_ultralight_load_line(struct mf_ultralight_data *d, const struct mimc_kv_line *l,
			    uint32_t version);

/** As mf_ultralight_load_line, and on 0 records the key in @p req (3A bits
 *  from iso14443_3a_load_line_req, then the Ultralight keys). "Page n" must
 *  come in order from 0 (as Flipper reads it: no gap, no repeat): any other
 *  n is -EBADMSG. A repeated scalar key is -EBADMSG (no last-wins), and so is
 *  "Pages read" before "Pages total" (Flipper reads "Pages total" first). All
 *  of these are checked before anything is stored. "Data format version" is
 *  kept in req->format.
 *  @param req caller-owned, updated on 0 */
int mf_ultralight_load_line_req(struct mf_ultralight_data *d, const struct mimc_kv_line *l,
				uint32_t version, struct mimc_file_req *req);

/** Required keys of Flipper mf_ultralight_load(): the 3A keys, Signature,
 *  Mifare version, Counter 0..2, Tearing 0..2, Pages total, "Page n" for
 *  every n < pages_total and, when req->format >= 2, "NTAG/Ultralight type"
 *  and "Pages read".
 *  @return 0, or -EBADMSG if one is missing, or if pages_read > pages_total
 *          (pages 0..pages_read-1 are valid, so a reader would walk past the
 *          loaded pages)  @param req borrowed
 *  @param d borrowed (the loaded pages_total) */
int mf_ultralight_load_check(const struct mimc_file_req *req, const struct mf_ultralight_data *d);

/** Long-line hooks (mimc_card_parse_part). Ultralight has no
 *  streamable key: Flipper writes one 4-byte "Page n" per line and every
 *  other value is short, so begin never streams and end is never reached.
 *  @return -EMSGSIZE for an Ultralight key ("Page n", "Counter n",
 *          "Tearing n", "NTAG/Ultralight type", "Data format version",
 *          "Mifare version", "Signature", "Pages total", "Pages read",
 *          "Failed authentication attempts") or a 3A key: the line is
 *          refused; -ENOENT any other key (the parser skips the line)
 *  @param d borrowed  @param key borrowed  @param dst @param cap untouched
 *  @param req unused */
int mf_ultralight_load_hex_begin(struct mf_ultralight_data *d, const struct mimc_kv_line *key,
				 uint8_t **dst, size_t *cap, struct mimc_file_req *req);

/** See mf_ultralight_load_hex_begin: never reached. @return -EBADMSG */
int mf_ultralight_load_hex_end(struct mf_ultralight_data *d, const struct mimc_kv_line *key,
			       size_t n, struct mimc_file_req *req);

/** Write the Ultralight section (Flipper mf_ultralight_save, data format
 *  version 2): the 3A section, "# NTAG/Ultralight specific data", "Data
 *  format version: 2", "NTAG/Ultralight type", "Signature", "Mifare
 *  version", Counter/Tearing 0..2 interleaved, "Pages total", "Pages read",
 *  "Page 0" .. "Page pages_total-1", "Failed authentication attempts".
 *  @return 0; -EFBIG pages_total > CONFIG_MIMC_MF_ULTRALIGHT_MAX_PAGES (a
 *          Flipper needs every page; nothing is written); -EINVAL unknown
 *          type (nothing is written); the sink's error
 *  @param d borrowed */
int mf_ultralight_save(const struct mf_ultralight_data *d, mimc_line_sink sink, void *ctx);

#ifdef __cplusplus
}
#endif

#endif /* MIMC_PROTOCOLS_MF_ULTRALIGHT_MF_ULTRALIGHT_FILE_H_ */
