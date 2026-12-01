/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/** @file slix_file.h
 *  Private ".nfc" text I/O for the SLIX model. The ISO15693-3
 *  keys are the parent's; the SLIX keys are the Flipper Zero firmware's (slix.c:17-28):
 *  Capabilities, Password Read/Write/Privacy/Destroy/EAS (optional, per
 *  type), Signature, Privacy Mode, Protection Pointer, Protection Condition,
 *  Lock EAS, Lock PPL. Password values are written to and read from the file
 *  only; no function here logs. Thread: any. See API.md.
 */

#ifndef MIMC_PROTOCOLS_SLIX_SLIX_FILE_H_
#define MIMC_PROTOCOLS_SLIX_SLIX_FILE_H_

#include <stddef.h>
#include <stdint.h>

#include <mimc/mimc_file.h>
#include <mimc/protocols/slix.h>

#include "protocols/iso15693_3/iso15693_3_file.h"
#include "util/mimc_kv.h"

#ifdef __cplusplus
extern "C" {
#endif

/** Bytes of the SLIX-specific part of a ".nfc" file (comments included): the
 *  ISO15693-3 section is ISO15693_3_FILE_TEXT_MAX. */
#define SLIX_FILE_TEXT_EXTRA 1100U

/** The text of the largest SLIX card this build keeps whole. */
#define SLIX_FILE_TEXT_MAX (ISO15693_3_FILE_TEXT_MAX + SLIX_FILE_TEXT_EXTRA)

/** Consume one short ".nfc" line: the ISO15693-3 keys through the parent, then
 *  the SLIX keys. A key the model's type does not have (a read password of a
 *  SLIX-L) is consumed and dropped. SLIX keys: "Capabilities" (Default or
 *  AcceptAllPasswords; absent means Default), "Password Read/Write/Privacy/
 *  Destroy/EAS" (4 bytes, optional), "Signature" (32 bytes), "Privacy Mode",
 *  "Protection Pointer", "Protection Condition" (1 byte hex), "Lock EAS" and
 *  "Lock PPL" (true/false). On 0 the key is recorded in @p req. A repeated key,
 *  and the parent's ordering rules, are -EBADMSG.
 *  @return 0 consumed; -ENOENT not a key of this protocol; -EBADMSG bad value
 *  @param d caller-owned  @param l borrowed  @param version unused
 *  @param req caller-owned, updated on 0 */
int slix_load_line_req(struct slix_data *d, const struct mimc_kv_line *l, uint32_t version,
		       struct mimc_file_req *req);

/** @return 0 if the parent's check passes and the UID is a SLIX UID; -EBADMSG
 *  otherwise. @param d borrowed  @param req borrowed */
int slix_load_check(const struct slix_data *d, const struct mimc_file_req *req);

/** Long-line hooks: the parent's (Data Content, Security Status).
 *  @return as iso15693_3_load_hex_begin */
int slix_load_hex_begin(struct slix_data *d, const struct mimc_kv_line *key, uint8_t **dst,
			size_t *cap, struct mimc_file_req *req);

/** @return as iso15693_3_load_hex_end */
int slix_load_hex_end(struct slix_data *d, const struct mimc_kv_line *key, size_t n,
		      struct mimc_file_req *req);

/** Write the ISO15693-3 section, then the SLIX section (Flipper slix_save).
 *  Passwords the model did not get from a file (password_set) are not
 *  written; a signature only if one is held.
 *  @return 0; -EINVAL not a SLIX UID or an inconsistent ISO15693-3 model; the
 *          sink's error
 *  @param d borrowed */
int slix_save(const struct slix_data *d, mimc_line_sink sink, void *ctx);

#ifdef __cplusplus
}
#endif

#endif /* MIMC_PROTOCOLS_SLIX_SLIX_FILE_H_ */
