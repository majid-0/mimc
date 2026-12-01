/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* 4B ".nfc" I/O: the 3B keys (UID = PUPI, Application data, Protocol info),
 * F iso14443_4b.c:60-70. */

#include <zephyr/sys/__assert.h>

#include "protocols/iso14443_4b/iso14443_4b_file.h"
#include "protocols/mimc_protocols.h"

int iso14443_4b_load_line_req(struct iso14443_4b_data *d, const struct mimc_kv_line *l,
			      struct mimc_file_req *req)
{
	__ASSERT_NO_MSG((d != NULL) && (l != NULL) && (req != NULL));

	return iso14443_3b_load_line_req(&d->iso14443_3b, l, req);
}

int iso14443_4b_load_check(const struct mimc_file_req *req)
{
	return iso14443_3b_load_check(req);
}

int iso14443_4b_save(const struct iso14443_4b_data *d, mimc_line_sink sink, void *ctx)
{
	__ASSERT_NO_MSG(d != NULL);

	return iso14443_3b_save(&d->iso14443_3b, sink, ctx);
}

int iso14443_4b_load_hex_begin(struct iso14443_4b_data *d, const struct mimc_kv_line *key,
			       uint8_t **dst, size_t *cap, struct mimc_file_req *req)
{
	__ASSERT_NO_MSG(d != NULL);

	return iso14443_3b_load_hex_begin(&d->iso14443_3b, key, dst, cap, req);
}

int iso14443_4b_load_hex_end(struct iso14443_4b_data *d, const struct mimc_kv_line *key, size_t n,
			     struct mimc_file_req *req)
{
	__ASSERT_NO_MSG(d != NULL);

	return iso14443_3b_load_hex_end(&d->iso14443_3b, key, n, req);
}

/* The file hooks of the protocol table (protocols/mimc_protocols.h): adapters
 * from the model union to this protocol's own functions.
 */
static int iso14443_4b_ops_load_line(union mimc_protocol_data *d, const struct mimc_kv_line *l,
				   uint32_t version, struct mimc_file_req *req)
{
	ARG_UNUSED(version);

	return iso14443_4b_load_line_req(&d->iso14443_4b, l, req);
}

static int iso14443_4b_ops_hex_begin(union mimc_protocol_data *d, const struct mimc_kv_line *key,
				     uint8_t **dst, size_t *cap, struct mimc_file_req *req)
{
	return iso14443_4b_load_hex_begin(&d->iso14443_4b, key, dst, cap, req);
}

static int iso14443_4b_ops_hex_end(union mimc_protocol_data *d, const struct mimc_kv_line *key,
				   size_t n, struct mimc_file_req *req)
{
	return iso14443_4b_load_hex_end(&d->iso14443_4b, key, n, req);
}

static int iso14443_4b_ops_check(const struct mimc_file_req *req, union mimc_protocol_data *d)
{
	ARG_UNUSED(d);

	return iso14443_4b_load_check(req);
}

static int iso14443_4b_ops_save(const union mimc_protocol_data *d, mimc_line_sink sink, void *ctx)
{
	return iso14443_4b_save(&d->iso14443_4b, sink, ctx);
}

const struct mimc_protocol_file_ops iso14443_4b_file_ops = {
	.load_line = iso14443_4b_ops_load_line,
	.load_hex_begin = iso14443_4b_ops_hex_begin,
	.load_hex_end = iso14443_4b_ops_hex_end,
	.load_check = iso14443_4b_ops_check,
	.save = iso14443_4b_ops_save,
};
