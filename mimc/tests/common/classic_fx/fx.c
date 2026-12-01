/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#include <errno.h>
#include <stdio.h>
#include <string.h>

#include <zephyr/ztest.h>

#include "fx.h"
#include "proto_fixtures.h"
#include "util/mimc_kv.h"
#include "protocols/mf_classic/mf_classic_file.h"

int fx_load_text(const char *text, size_t len, struct mf_classic_data *d)
{
	struct mimc_kv_reader r;
	struct mimc_kv_line l;
	struct mimc_file_req req = {0};
	uint32_t version = 0U;

	mf_classic_reset(d);
	mimc_kv_reader_init(&r, text, len);
	while (mimc_kv_next(&r, &l) == 0) {
		int ret;

		if (mimc_kv_key_is(&l, "Version")) {
			(void)mimc_kv_u32(&l, &version);
			continue;
		}
		ret = mf_classic_load_line_req(d, &l, version, &req);
		if ((ret != 0) && (ret != -ENOENT)) {
			return ret;
		}
	}
	return mf_classic_load_check(&req, d);
}

int fx_load(const char *name, struct mf_classic_data *d)
{
	const struct proto_fixture *f = proto_fixture_get(name);

	zassert_not_null(f, "fixture %s", name);
	return fx_load_text(f->text, f->len, d);
}

struct out {
	char *buf;
	size_t cap;
	size_t n;
};

static int sink(void *ctx, const char *part, size_t len, bool eol)
{
	struct out *o = ctx;
	const size_t need = len + (eol ? 1U : 0U);

	if ((o->n + need + 1U) > o->cap) {
		return -ENOSPC;
	}
	(void)memcpy(&o->buf[o->n], part, len);
	o->n += len;
	if (eol) {
		o->buf[o->n++] = '\n';
	}
	o->buf[o->n] = '\0';
	return 0;
}

int fx_save(const struct mf_classic_data *d, char *out, size_t cap, size_t *n)
{
	struct out o = {.buf = out, .cap = cap, .n = 0U};
	int ret;

	out[0] = '\0';
	/* The device header the model's save does not write. */
	ret = sink(&o, "Filetype: Flipper NFC device", 28U, true);
	if (ret == 0) {
		ret = sink(&o, "Version: 4", 10U, true);
	}
	if (ret == 0) {
		ret = sink(&o, "Device type: Mifare Classic", 27U, true);
	}
	if (ret == 0) {
		char uid[48] = "UID:";
		size_t k = 4U;

		for (uint8_t i = 0U; i < d->iso14443_3a.uid_len; i++) {
			k += (size_t)snprintf(&uid[k], 5U, " %02X", d->iso14443_3a.uid[i]);
		}
		ret = sink(&o, uid, k, true);
	}
	if (ret == 0) {
		ret = mf_classic_save(d, sink, &o);
	}
	*n = o.n;
	return ret;
}
