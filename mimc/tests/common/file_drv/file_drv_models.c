/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* The loaders of the shared ".nfc" line driver (file_drv.h): one ops table and
 * one fdrv_begin_<model> per model, both made by the same macro.
 */

#include <zephyr/sys/util.h>

#include "file_drv.h"
#include "protocols/iso15693_3/iso15693_3_file.h"
#include "protocols/slix/slix_file.h"

#define FDRV_MODEL(NAME, TYPE, PFX, CHECK) \
	static void fdrv_##NAME##_reset(void *d) \
	{ \
		PFX##_reset(d); \
	} \
	static int fdrv_##NAME##_line_req(void *d, const struct mimc_kv_line *l, \
					  uint32_t version, struct mimc_file_req *req) \
	{ \
		return PFX##_load_line_req(d, l, version, req); \
	} \
	static int fdrv_##NAME##_hex_begin(void *d, const struct mimc_kv_line *key, uint8_t **dst, \
					   size_t *cap, struct mimc_file_req *req) \
	{ \
		return PFX##_load_hex_begin(d, key, dst, cap, req); \
	} \
	static int fdrv_##NAME##_hex_end(void *d, const struct mimc_kv_line *key, size_t n, \
					 struct mimc_file_req *req) \
	{ \
		return PFX##_load_hex_end(d, key, n, req); \
	} \
	static int fdrv_##NAME##_check(const void *d, const struct mimc_file_req *req) \
	{ \
		ARG_UNUSED(d); \
		return CHECK; \
	} \
	static const struct fdrv_ops fdrv_##NAME##_ops = { \
		.reset = fdrv_##NAME##_reset, \
		.load_line_req = fdrv_##NAME##_line_req, \
		.load_hex_begin = fdrv_##NAME##_hex_begin, \
		.load_hex_end = fdrv_##NAME##_hex_end, \
		.load_check = fdrv_##NAME##_check, \
	}; \
	void fdrv_begin_##NAME(struct fdrv *f, TYPE *d) \
	{ \
		fdrv_begin(f, d, &fdrv_##NAME##_ops); \
	}

#ifdef CONFIG_MIMC_ISO15693_3
FDRV_MODEL(iso15693_3, struct iso15693_3_data, iso15693_3, iso15693_3_load_check(req))
#endif
#ifdef CONFIG_MIMC_SLIX
FDRV_MODEL(slix, struct slix_data, slix, slix_load_check(d, req))
#endif
