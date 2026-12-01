/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* ".nfc" keys of the NTAG 424 DNA model. None is defined yet: load and save
 * refuse the card with -ENOTSUP instead of writing a partial file. */

#include <errno.h>

#include <zephyr/sys/util.h>

#include "protocols/ntag424/ntag424_file.h"
#include "protocols/mimc_protocols.h"

int ntag424_load_line_req(struct ntag424_data *d, const struct mimc_kv_line *l, uint32_t version,
			  struct mimc_file_req *req)
{
	ARG_UNUSED(d);
	ARG_UNUSED(l);
	ARG_UNUSED(version);
	ARG_UNUSED(req);

	return -ENOTSUP;
}

int ntag424_load_check(const struct mimc_file_req *req, const struct ntag424_data *d)
{
	ARG_UNUSED(req);
	ARG_UNUSED(d);

	return -ENOTSUP;
}

int ntag424_load_hex_begin(struct ntag424_data *d, const struct mimc_kv_line *key, uint8_t **dst,
			   size_t *cap, struct mimc_file_req *req)
{
	ARG_UNUSED(d);
	ARG_UNUSED(key);
	ARG_UNUSED(dst);
	ARG_UNUSED(cap);
	ARG_UNUSED(req);

	return -ENOTSUP;
}

int ntag424_load_hex_end(struct ntag424_data *d, const struct mimc_kv_line *key, size_t n,
			 struct mimc_file_req *req)
{
	ARG_UNUSED(d);
	ARG_UNUSED(key);
	ARG_UNUSED(n);
	ARG_UNUSED(req);

	return -ENOTSUP;
}

int ntag424_save(const struct ntag424_data *d, mimc_line_sink sink, void *ctx)
{
	ARG_UNUSED(d);
	ARG_UNUSED(ctx);

	return -ENOTSUP;
}

/* The file hooks of the protocol table (protocols/mimc_protocols.h): adapters
 * from the model union to this protocol's own functions.
 */
static int ntag424_ops_load_line(union mimc_protocol_data *d, const struct mimc_kv_line *l,
			       uint32_t version, struct mimc_file_req *req)
{
	return ntag424_load_line_req(&d->ntag424, l, version, req);
}

static int ntag424_ops_hex_begin(union mimc_protocol_data *d, const struct mimc_kv_line *key,
				 uint8_t **dst, size_t *cap, struct mimc_file_req *req)
{
	return ntag424_load_hex_begin(&d->ntag424, key, dst, cap, req);
}

static int ntag424_ops_hex_end(union mimc_protocol_data *d, const struct mimc_kv_line *key,
			       size_t n, struct mimc_file_req *req)
{
	return ntag424_load_hex_end(&d->ntag424, key, n, req);
}

static int ntag424_ops_check(const struct mimc_file_req *req, union mimc_protocol_data *d)
{
	return ntag424_load_check(req, &d->ntag424);
}

static int ntag424_ops_save(const union mimc_protocol_data *d, mimc_line_sink sink, void *ctx)
{
	return ntag424_save(&d->ntag424, sink, ctx);
}

const struct mimc_protocol_file_ops ntag424_file_ops = {
	.load_line = ntag424_ops_load_line,
	.load_hex_begin = ntag424_ops_hex_begin,
	.load_hex_end = ntag424_ops_hex_end,
	.load_check = ntag424_ops_check,
	.save = ntag424_ops_save,
};
