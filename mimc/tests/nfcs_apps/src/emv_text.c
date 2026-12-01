/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#include <errno.h>
#include <string.h>

#include <zephyr/ztest.h>

#include <mimc/mimc_device.h>

#include "emv_text.h"
#include "isodep_fixtures.h"
#include "util/mimc_buf.h"
#include "util/mimc_kv.h"
#include "protocols/emv/emv_file.h"

/* ---- loader driver ---- */

static int load_long(struct emv_data *d, const char *line, size_t len, struct mimc_file_req *req)
{
	struct mimc_kv_line key;
	uint8_t *dst = NULL;
	size_t cap = 0U;
	size_t n = 0U;
	size_t colon = 0U;
	int hi = -1;
	int ret;

	while ((colon < MIMC_DEVICE_LINE_MAX) && (line[colon] != ':')) {
		colon++;
	}
	if (colon >= MIMC_DEVICE_LINE_MAX) {
		return -EMSGSIZE;
	}
	key = (struct mimc_kv_line){.key = line, .key_len = colon, .value = &line[colon + 1U],
				   .value_len = 0U};
	ret = emv_load_hex_begin(d, &key, &dst, &cap, req);
	if (ret == -ENOENT) {
		return 0; /* skipped, as the parser does */
	}
	if (ret != 0) {
		return ret;
	}
	for (size_t i = colon + 1U; i < len; i++) {
		const int v = mimc_kv_hex_digit(line[i]);

		if ((line[i] == ' ') || (line[i] == '\r')) {
			if (hi >= 0) {
				return -EBADMSG;
			}
			continue;
		}
		if (v < 0) {
			return -EBADMSG;
		}
		if (hi < 0) {
			hi = v;
		} else {
			if ((dst != NULL) && (n < cap)) {
				dst[n] = (uint8_t)((hi << 4) | v);
			}
			if (n <= cap) {
				n++;
			}
			hi = -1;
		}
	}
	if (hi >= 0) {
		return -EBADMSG;
	}
	return emv_load_hex_end(d, &key, n, req);
}

int emv_test_load(const char *text, size_t len, struct emv_data *d)
{
	struct mimc_file_req req = {0};
	uint32_t version = 0U;
	size_t pos = 0U;
	int ret = 0;

	emv_reset(d);
	while ((ret == 0) && (pos < len)) {
		size_t end = pos;
		size_t n;

		while ((end < len) && (text[end] != '\n')) {
			end++;
		}
		n = end - pos;
		if ((n > 0U) && (text[pos + n - 1U] == '\r')) {
			n--;
		}
		if (n > MIMC_DEVICE_LINE_MAX) {
			ret = (text[pos] == '#') ? 0 : load_long(d, &text[pos], n, &req);
		} else {
			struct mimc_kv_line l;

			ret = mimc_kv_parse_line(&text[pos], n, &l);
			if (ret == -ENODATA) {
				ret = 0;
			} else if (ret != 0) {
				/* as returned */
			} else if (mimc_kv_key_is(&l, "Version")) {
				ret = mimc_kv_u32(&l, &version);
			} else if (mimc_kv_key_is(&l, "Filetype") || mimc_kv_key_is(&l, "Device type")) {
				/* device-level keys */
			} else {
				ret = emv_load_line_req(d, &l, version, &req);
			}
		}
		if (ret != 0) {
			TC_PRINT("line '%.*s' gave %d\n", (int)MIN(n, 40U), &text[pos], ret);
		}
		pos = end + 1U;
	}
	if (ret == 0) {
		ret = emv_load_check(&req, d);
	}
	return ret;
}

int emv_test_load_fixture(const char *name, struct emv_data *d)
{
	const struct isodep_fixture *fx = isodep_fixture_get(name);

	zassert_not_null(fx, "%s", name);
	return emv_test_load(fx->text, fx->len, d);
}

/* ---- save driver ---- */

static struct {
	char text[EMV_FILE_TEXT_MAX + 64U];
	size_t len;
	size_t line;
	size_t longest;
} sv;

static int sink(void *ctx, const char *part, size_t len, bool eol)
{
	ARG_UNUSED(ctx);
	zassert_true(len <= MIMC_KV_LINE_MAX, "part of %u B", (unsigned int)len);
	if ((sv.len + len + 1U) >= sizeof(sv.text)) {
		return -ENOSPC;
	}
	(void)memcpy(&sv.text[sv.len], part, len);
	sv.len += len;
	sv.line += len;
	if (eol) {
		sv.text[sv.len] = '\n';
		sv.len++;
		sv.longest = MAX(sv.longest, sv.line);
		sv.line = 0U;
	}
	return 0;
}

int emv_test_save(const struct emv_data *d, const char **text, size_t *len, size_t *longest)
{
	static const char *const types[1] = {
		"Device type can be ISO14443-3A, ISO14443-3B, ISO14443-4A, ISO14443-4B, "
		"ISO15693-3, FeliCa, NTAG/Ultralight, Mifare Classic, Mifare DESFire, SLIX, "
		"ST25TB, EMV"};
	static const char *const uid_c[1] = {"UID is common for all formats"};
	const struct iso14443_3a_data *a = &d->iso14443_4a.iso14443_3a;
	int ret;

	(void)memset(&sv, 0, sizeof(sv));
	ret = mimc_kv_write_str(sink, NULL, "Filetype", "Flipper NFC device");
	if (ret == 0) {
		ret = mimc_kv_write_u32(sink, NULL, "Version", MIMC_KV_NO_INDEX, 4U);
	}
	if (ret == 0) {
		ret = mimc_kv_write_comment(sink, NULL, types, 1U);
	}
	if (ret == 0) {
		ret = mimc_kv_write_str(sink, NULL, "Device type", "EMV");
	}
	if (ret == 0) {
		ret = mimc_kv_write_comment(sink, NULL, uid_c, 1U);
	}
	if (ret == 0) {
		ret = mimc_kv_write_hex(sink, NULL, "UID", MIMC_KV_NO_INDEX, a->uid, a->uid_len);
	}
	if (ret == 0) {
		ret = emv_save(d, sink, NULL);
	}
	sv.text[sv.len] = '\0';
	*text = sv.text;
	*len = sv.len;
	if (longest != NULL) {
		*longest = sv.longest;
	}
	return ret;
}
