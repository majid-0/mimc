/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/** @file iso14443_4b_file.h
 *  Private ".nfc" text I/O for the 4B model. A 4B file is the
 *  3B file with "Device type: ISO14443-4B" (F iso14443_4b.c:60-70; the device
 *  header is the device layer's): the keys are the 3B keys, so every function
 *  here is the 3B one. Thread: any. See API.md.
 */

#ifndef MIMC_PROTOCOLS_ISO14443_4B_ISO14443_4B_FILE_H_
#define MIMC_PROTOCOLS_ISO14443_4B_ISO14443_4B_FILE_H_

#include <stddef.h>
#include <stdint.h>

#include <mimc/mimc_file.h>
#include <mimc/protocols/iso14443_4b.h>

#include "util/mimc_kv.h"
#include "protocols/iso14443_3b/iso14443_3b_file.h"

#ifdef __cplusplus
extern "C" {
#endif

/** As iso14443_3b_load_line_req.
 *  @return 0 consumed, -ENOENT not a 3B key, -EBADMSG bad or repeated value
 *  @param d caller-owned, filled on 0  @param l borrowed  @param req updated on 0 */
int iso14443_4b_load_line_req(struct iso14443_4b_data *d, const struct mimc_kv_line *l,
			      struct mimc_file_req *req);

/** As iso14443_3b_load_check. @param req borrowed */
int iso14443_4b_load_check(const struct mimc_file_req *req);

/** As iso14443_3b_save (the section header stays "# ISO14443-3B specific data" as
 *  Flipper writes it: the device header names the type). @param d borrowed
 */
int iso14443_4b_save(const struct iso14443_4b_data *d, mimc_line_sink sink, void *ctx);

/** As iso14443_3b_load_hex_begin: never accepts a key. @return -ENOENT */
int iso14443_4b_load_hex_begin(struct iso14443_4b_data *d, const struct mimc_kv_line *key,
			       uint8_t **dst, size_t *cap, struct mimc_file_req *req);

/** Never reached. @return -EBADMSG */
int iso14443_4b_load_hex_end(struct iso14443_4b_data *d, const struct mimc_kv_line *key, size_t n,
			     struct mimc_file_req *req);

#ifdef __cplusplus
}
#endif

#endif /* MIMC_PROTOCOLS_ISO14443_4B_ISO14443_4B_FILE_H_ */
