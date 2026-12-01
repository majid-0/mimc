/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#include <errno.h>
#include <string.h>

#include <mimc/mimc_file.h>

#include "proto_fixtures.h"
#include "protocols/felica/felica_file.h"
#include "loader.h"

int fx_load_text(struct felica_data *d, const char *text, size_t len)
{
	struct mimc_file_req req = {0};
	size_t pos = 0U;
	bool header = true;
	int ret = 0;

	felica_reset(d);
	while ((ret == 0) && (pos < len)) {
		const char *line = &text[pos];
		size_t n = 0U;
		struct mimc_kv_line l;
		int pr;

		while (((pos + n) < len) && (line[n] != '\n')) {
			n++;
		}
		pos += n + 1U;
		pr = mimc_kv_parse_line(line, n, &l);
		if (pr == -ENODATA) {
			continue;
		}
		if (pr == -EBADMSG) {
			ret = felica_load_skip_line(&req);
			continue;
		}
		if (pr != 0) {
			ret = pr;
		} else if (header && (mimc_kv_key_is(&l, "Filetype") || mimc_kv_key_is(&l, "Version") ||
				      mimc_kv_key_is(&l, "Device type"))) {
			/* the device's header keys */
			if (mimc_kv_key_is(&l, "Device type") && !mimc_kv_value_is(&l, "FeliCa")) {
				ret = -EBADMSG;
			}
		} else {
			header = false;
			ret = felica_load_line_req(d, &l, 4U, &req);
			if (ret == -ENOENT) {
				ret = 0;
			}
		}
	}
	if (ret == 0) {
		ret = felica_load_check(&req, d);
	}
	return ret;
}

int fx_load(struct felica_data *d, const char *name)
{
	const struct proto_fixture *f = proto_fixture_get(name);

	return (f == NULL) ? -ENOENT : fx_load_text(d, f->text, f->len);
}

struct out {
	char *b;
	size_t cap;
	size_t n;
};

static int sink(void *ctx, const char *part, size_t len, bool eol)
{
	struct out *o = ctx;

	if ((o->n + len + 2U) > o->cap) {
		return -ENOSPC;
	}
	(void)memcpy(&o->b[o->n], part, len);
	o->n += len;
	if (eol) {
		o->b[o->n] = '\n';
		o->n++;
	}
	o->b[o->n] = '\0';
	return 0;
}

int fx_save(const struct felica_data *d, char *out, size_t cap)
{
	static const char *const c0[1] = {"Device type can be FeliCa"};
	static const char *const c1[1] = {"UID is common for all formats"};
	struct out o = {.b = out, .cap = cap, .n = 0U};
	int ret = mimc_kv_write_str(sink, &o, "Filetype", "Flipper NFC device");

	if (ret == 0) {
		ret = mimc_kv_write_u32(sink, &o, "Version", MIMC_KV_NO_INDEX, 4U);
	}
	if (ret == 0) {
		ret = mimc_kv_write_comment(sink, &o, c0, 1U);
	}
	if (ret == 0) {
		ret = mimc_kv_write_str(sink, &o, "Device type", "FeliCa");
	}
	if (ret == 0) {
		ret = mimc_kv_write_comment(sink, &o, c1, 1U);
	}
	if (ret == 0) {
		ret = mimc_kv_write_hex(sink, &o, "UID", MIMC_KV_NO_INDEX, d->idm, FELICA_IDM_LEN);
	}
	if (ret == 0) {
		ret = felica_save(d, sink, &o);
	}
	return (ret == 0) ? (int)o.n : ret;
}
