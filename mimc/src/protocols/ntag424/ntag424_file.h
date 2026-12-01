/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/** @file ntag424_file.h
 *  Private ".nfc" text I/O for the NTAG 424 DNA model. No 424 key is
 *  defined yet: every hook returns -ENOTSUP. Thread: any. See API.md.
 */

#ifndef MIMC_PROTOCOLS_NTAG424_NTAG424_FILE_H_
#define MIMC_PROTOCOLS_NTAG424_NTAG424_FILE_H_

#include <stddef.h>
#include <stdint.h>

#include <mimc/mimc_file.h>
#include <mimc/protocols/ntag424.h>

#include "util/mimc_kv.h"

#ifdef __cplusplus
extern "C" {
#endif

/** Consume one ".nfc" line.
 *  @return -ENOTSUP (no 424 key is defined)
 *  @param d caller-owned  @param l borrowed  @param req caller-owned */
int ntag424_load_line_req(struct ntag424_data *d, const struct mimc_kv_line *l, uint32_t version,
			  struct mimc_file_req *req);

/** @return -ENOTSUP (no 424 key is required yet)
 *  @param req borrowed  @param d borrowed */
int ntag424_load_check(const struct mimc_file_req *req, const struct ntag424_data *d);

/** @return -ENOTSUP
 *  @param dst @param cap untouched */
int ntag424_load_hex_begin(struct ntag424_data *d, const struct mimc_kv_line *key, uint8_t **dst,
			   size_t *cap, struct mimc_file_req *req);

/** @return -ENOTSUP */
int ntag424_load_hex_end(struct ntag424_data *d, const struct mimc_kv_line *key, size_t n,
			 struct mimc_file_req *req);

/** @return -ENOTSUP
 *  @param d borrowed */
int ntag424_save(const struct ntag424_data *d, mimc_line_sink sink, void *ctx);

#ifdef __cplusplus
}
#endif

#endif /* MIMC_PROTOCOLS_NTAG424_NTAG424_FILE_H_ */
