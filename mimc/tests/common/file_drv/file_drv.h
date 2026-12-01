/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* Test-only ".nfc" line driver for the ISO15693-3 and SLIX loaders: what
 * mimc_card_parse_part does, for one model (header keys are skipped). The
 * loader of a model is an ops table (file_drv_iso15693_3.c, file_drv_slix.c).
 */

#ifndef MIMC_TESTS_COMMON_FILE_DRV_H_
#define MIMC_TESTS_COMMON_FILE_DRV_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <mimc/mimc_file.h>

#include "util/mimc_kv.h"

/** The loader of one model: @p d is its data (struct iso15693_3_data or struct slix_data). */
struct fdrv_ops {
	void (*reset)(void *d);
	int (*load_line_req)(void *d, const struct mimc_kv_line *l, uint32_t version,
			     struct mimc_file_req *req);
	int (*load_hex_begin)(void *d, const struct mimc_kv_line *key, uint8_t **dst, size_t *cap,
			      struct mimc_file_req *req);
	int (*load_hex_end)(void *d, const struct mimc_kv_line *key, size_t n,
			    struct mimc_file_req *req);
	int (*load_check)(const void *d, const struct mimc_file_req *req);
};

struct fdrv {
	void *d;
	const struct fdrv_ops *ops;
	struct mimc_file_req req;
	bool in_line;
	uint8_t *dst;
	size_t cap;
	size_t n;
	bool half;
	uint8_t nib;
	char key[40];
	size_t key_len;
	uint32_t long_lines; /**< lines that came in more than one part */
	uint32_t parts;
};

/** Start loading into @p d (reset), with the loader @p ops. */
void fdrv_begin(struct fdrv *f, void *d, const struct fdrv_ops *ops);

/** Start loading into @p d, an ISO15693-3 model (file_drv_iso15693_3.c). */
struct iso15693_3_data;
void fdrv_begin_iso15693_3(struct fdrv *f, struct iso15693_3_data *d);

/** Start loading into @p d, a SLIX model (file_drv_slix.c). */
struct slix_data;
void fdrv_begin_slix(struct fdrv *f, struct slix_data *d);

/** One part of a line (as mimc_line_sink). @return 0 or the loader's error */
int fdrv_feed(struct fdrv *f, const char *part, size_t len, bool eol);

/** Feed a whole text, long lines in parts of 255. @return 0 or the first error;
 *  then the loader's check.
 */
int fdrv_text(struct fdrv *f, const char *text, size_t len);

/** mimc_line_sink that feeds @p ctx (a struct fdrv). */
int fdrv_sink(void *ctx, const char *part, size_t len, bool eol);

#endif /* MIMC_TESTS_COMMON_FILE_DRV_H_ */
