/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* ".nfc" keys of the FeliCa model. Behavioural reference: Flipper
 * lib/nfc/protocols/felica/felica.c:117-525 (load and save, data format
 * versions 1..4). Differences: the lines come one at a time in file order (no
 * seek by key); the model is bounded (items past a Kconfig ceiling are
 * consumed, dropped and counted in d->truncated); "Directory Tree" is not
 * written and its continuation lines are skipped on load. */

#include <errno.h>
#include <string.h>

#include <zephyr/sys/__assert.h>
#include <zephyr/sys/util.h>

#include "protocols/felica/felica_file.h"
#include "protocols/mimc_protocols.h"

#define K_FORMAT "Data format version"
#define K_IDM    "Manufacture id"
#define K_PMM    "Manufacture parameter"

#define REQ_FORMAT     BIT(0)
#define REQ_IDM        BIT(1)
#define REQ_PMM        BIT(2)
#define REQ_UID        BIT(3)
#define REQ_TREE       BIT(4)
#define REQ_BTOTAL     BIT(5)
#define REQ_BREAD      BIT(6)
#define REQ_SYSFOUND   BIT(7)
#define REQ_AREAFOUND  BIT(8)
#define REQ_SVCFOUND   BIT(9)
#define REQ_PUBFOUND   BIT(10)

/* Standard: req->next_index = systems seen (8 bits) | areas of the current
 * system (10) << 8 | services of the current system (10) << 18. Lite: the
 * next "Block n". */
#define CNT_SYS(r)  ((r)->next_index & 0xFFU)
#define CNT_AREA(r) (((r)->next_index >> 8) & 0x3FFU)
#define CNT_SVC(r)  (((r)->next_index >> 18) & 0x3FFU)
#define CNT_MAX     0x3FFU

#define V_MIN 1U
#define V_MAX 4U

/* ---- value scanning (character by character: no memcmp on text) ---- */

static bool tag_at(const struct mimc_kv_line *l, size_t i, const char *tag)
{
	size_t k = 0U;

	while ((tag[k] != '\0') && ((i + k) < l->value_len) && (l->value[i + k] == tag[k])) {
		k++;
	}
	return tag[k] == '\0';
}

/* Position just after the first @p tag in the value; false if absent. */
static bool find_tag(const struct mimc_kv_line *l, const char *tag, size_t *pos)
{
	size_t tl = 0U;
	bool found = false;

	while (tag[tl] != '\0') {
		tl++;
	}
	for (size_t i = 0U; !found && ((i + tl) <= l->value_len); i++) {
		if (tag_at(l, i, tag)) {
			*pos = i + tl;
			found = true;
		}
	}
	return found;
}

/* Exactly @p ndig hex digits at @p pos. */
static bool hex_at(const struct mimc_kv_line *l, size_t pos, size_t ndig, uint32_t *out)
{
	uint32_t v = 0U;
	bool ok = ((pos + ndig) <= l->value_len);

	for (size_t i = 0U; ok && (i < ndig); i++) {
		const int dgt = mimc_kv_hex_digit(l->value[pos + i]);

		if (dgt < 0) {
			ok = false;
		} else {
			v = (v << 4) | (uint32_t)dgt;
		}
	}
	*out = v;
	return ok;
}

static bool tag_hex(const struct mimc_kv_line *l, const char *tag, size_t ndig, uint32_t *out)
{
	size_t pos = 0U;
	bool ok = find_tag(l, tag, &pos);

	if (ok) {
		ok = hex_at(l, pos, ndig, out);
	}
	return ok;
}

/* ---- key scanning ---- */

static bool key_has_prefix(const struct mimc_kv_line *l, const char *pre, size_t *rest)
{
	size_t k = 0U;

	while ((pre[k] != '\0') && (k < l->key_len) && (l->key[k] == pre[k])) {
		k++;
	}
	*rest = k;
	return pre[k] == '\0';
}

/* "<pre><ndig hex digits>" exactly. */
static bool key_hex_index(const struct mimc_kv_line *l, const char *pre, size_t ndig, uint32_t *idx)
{
	size_t r = 0U;
	uint32_t v = 0U;
	bool ok = key_has_prefix(l, pre, &r) && ((l->key_len - r) == ndig);

	for (size_t i = 0U; ok && (i < ndig); i++) {
		const int dgt = mimc_kv_hex_digit(l->key[r + i]);

		if (dgt < 0) {
			ok = false;
		} else {
			v = (v << 4) | (uint32_t)dgt;
		}
	}
	*idx = v;
	return ok;
}

/* "Block <decimal>" (Lite). */
static bool key_block_dec(const struct mimc_kv_line *l, uint32_t *idx)
{
	size_t r = 0U;
	uint32_t v = 0U;
	bool ok = key_has_prefix(l, "Block ", &r) && (l->key_len > r) && ((l->key_len - r) <= 3U);

	for (size_t i = r; ok && (i < l->key_len); i++) {
		if ((l->key[i] < '0') || (l->key[i] > '9')) {
			ok = false;
		} else {
			const uint32_t dg = (uint32_t)l->key[i] - (uint32_t)'0';

			v = (v * 10U) + dg;
		}
	}
	*idx = v;
	return ok;
}

static void trunc_inc(struct felica_data *d)
{
	if (d->truncated < UINT8_MAX) {
		d->truncated++;
	}
}

static int hex_exact(const struct mimc_kv_line *l, uint8_t *out, size_t want)
{
	size_t n = 0U;
	int ret = mimc_kv_hex(l, out, want, &n);

	return ((ret == 0) && (n == want)) ? 0 : -EBADMSG;
}

/* ---- header keys ---- */

static int load_scalar(struct felica_data *d, const struct mimc_kv_line *l,
		       struct mimc_file_req *req, bool *mine)
{
	uint32_t v = 0U;
	int ret = 0;

	*mine = true;
	if (mimc_kv_key_is(l, "UID")) {
		ret = ((req->seen & REQ_UID) != 0U) ? -EBADMSG : hex_exact(l, d->idm, FELICA_IDM_LEN);
		req->seen |= (ret == 0) ? REQ_UID : 0U;
	} else if (mimc_kv_key_is(l, K_FORMAT)) {
		ret = mimc_kv_u32(l, &v);
		if ((ret != 0) || (v < V_MIN) || (v > V_MAX) || ((req->seen & REQ_FORMAT) != 0U)) {
			ret = -EBADMSG;
		} else {
			req->format = v;
			req->seen |= REQ_FORMAT;
		}
	} else if (mimc_kv_key_is(l, K_IDM)) {
		ret = ((req->seen & REQ_IDM) != 0U) ? -EBADMSG : hex_exact(l, d->idm, FELICA_IDM_LEN);
		req->seen |= (ret == 0) ? REQ_IDM : 0U;
	} else if (mimc_kv_key_is(l, K_PMM)) {
		if (((req->seen & (REQ_PMM)) != 0U) || ((req->seen & REQ_FORMAT) == 0U)) {
			ret = -EBADMSG;
		} else {
			ret = hex_exact(l, d->pmm, FELICA_PMM_LEN);
		}
		if (ret == 0) {
			d->workflow = (req->format == 1U) ? FELICA_WORKFLOW_LITE
							  : felica_workflow_by_pmm(d->pmm);
			req->seen |= REQ_PMM;
		}
	} else if (mimc_kv_key_is(l, "IC Type")) {
		ret = 0; /* derived from the PMm */
	} else if (mimc_kv_key_is(l, "Directory Tree")) {
		req->seen |= REQ_TREE;
	} else {
		*mine = false;
	}
	return ret;
}

/* ---- Lite ---- */

static int load_lite(struct felica_data *d, const struct mimc_kv_line *l, struct mimc_file_req *req,
		     bool *mine)
{
	uint32_t v = 0U;
	int ret = 0;

	*mine = true;
	if (mimc_kv_key_is(l, "Blocks total")) {
		ret = mimc_kv_u32(l, &v);
		if ((ret != 0) || ((req->seen & REQ_BTOTAL) != 0U) || (v > FELICA_LITE_BLOCKS)) {
			ret = -EBADMSG;
		} else if (v > (uint32_t)CONFIG_MIMC_FELICA_MAX_BLOCKS) {
			ret = -ENOSPC;
		} else {
			d->blocks_total = (uint8_t)v;
			req->seen |= REQ_BTOTAL;
		}
	} else if (mimc_kv_key_is(l, "Blocks read")) {
		ret = mimc_kv_u32(l, &v);
		if ((ret != 0) || ((req->seen & (REQ_BTOTAL)) == 0U) ||
		    ((req->seen & REQ_BREAD) != 0U) || (v > (uint32_t)d->blocks_total)) {
			ret = -EBADMSG;
		} else {
			d->blocks_read = (uint8_t)v;
			req->seen |= REQ_BREAD;
		}
	} else if (key_block_dec(l, &v)) {
		if (((req->seen & REQ_BTOTAL) == 0U) || (v != req->next_index) ||
		    (v >= (uint32_t)d->blocks_total)) {
			ret = -EBADMSG;
		} else {
			uint8_t b[sizeof(struct felica_block)];

			ret = hex_exact(l, b, sizeof(b));
			if (ret == 0) {
				d->lite[v].sf1 = b[0];
				d->lite[v].sf2 = b[1];
				(void)memcpy(d->lite[v].data, &b[2], FELICA_BLOCK_LEN);
				req->next_index++;
			}
		}
	} else {
		*mine = false;
	}
	return ret;
}

/* ---- Standard ---- */

static struct felica_system *cur_system(struct felica_data *d, const struct mimc_file_req *req)
{
	const uint32_t n = CNT_SYS(req);

	return ((n > 0U) && (n <= (uint32_t)CONFIG_MIMC_FELICA_MAX_SYSTEMS)) ? &d->system[n - 1U]
									       : NULL;
}

static void set_cnt(struct mimc_file_req *req, uint32_t sys, uint32_t area, uint32_t svc)
{
	req->next_index = sys | (area << 8) | (svc << 18);
}

static int load_system(struct felica_data *d, const struct mimc_kv_line *l,
		       struct mimc_file_req *req, uint32_t idx)
{
	uint32_t code = 0U;
	uint32_t kv = FELICA_KEY_VERSION_UNKNOWN;
	int ret = -EBADMSG;
	bool ok = ((req->seen & REQ_SYSFOUND) != 0U) && (idx == CNT_SYS(req)) && (idx < 0xFFU);

	if (ok) {
		ok = hex_at(l, 0U, 4U, &code);
	}
	if (ok && (req->format >= 3U)) {
		ok = tag_hex(l, "Key version ", 4U, &kv);
	}
	if (ok) {
		if (idx < (uint32_t)CONFIG_MIMC_FELICA_MAX_SYSTEMS) {
			struct felica_system *s = &d->system[idx];

			(void)memset(s, 0, sizeof(*s));
			s->code = (uint16_t)code;
			s->key_version = (req->format >= 4U) ? (uint16_t)kv
							     : (uint16_t)FELICA_KEY_VERSION_UNKNOWN;
			d->system_count = (uint8_t)(idx + 1U);
		} else {
			trunc_inc(d);
		}
		set_cnt(req, idx + 1U, 0U, 0U);
		req->seen &= ~(uint32_t)(REQ_AREAFOUND | REQ_SVCFOUND | REQ_PUBFOUND);
		ret = 0;
	}
	return ret;
}

static int load_area(struct felica_data *d, const struct mimc_kv_line *l, struct mimc_file_req *req,
		     uint32_t idx)
{
	struct felica_system *s = cur_system(d, req);
	uint32_t code = 0U;
	uint32_t end = FELICA_KEY_VERSION_UNKNOWN;
	uint32_t first = 0U;
	uint32_t last = 0U;
	uint32_t kv = FELICA_KEY_VERSION_UNKNOWN;
	size_t pos = 0U;
	bool ok = ((req->seen & REQ_AREAFOUND) != 0U) && (idx == CNT_AREA(req)) &&
		  (idx < CNT_MAX) && (CNT_SYS(req) > 0U);

	if (ok) {
		ok = tag_hex(l, "| Code ", 4U, &code);
	}
	if (ok) {
		ok = find_tag(l, "Services #", &pos);
	}
	if (ok) {
		ok = hex_at(l, pos, 3U, &first);
	}
	if (ok) {
		ok = tag_at(l, pos + 3U, "-#");
	}
	if (ok) {
		ok = hex_at(l, pos + 5U, 3U, &last);
	}

	if (ok && (req->format >= 3U)) {
		ok = tag_hex(l, "| End ", 4U, &end);
		if (ok) {
			ok = tag_hex(l, "Key version ", 4U, &kv);
		}
	}
	if (!ok) {
		return -EBADMSG;
	}
	if ((s != NULL) && (idx < (uint32_t)CONFIG_MIMC_FELICA_MAX_AREAS)) {
		s->area[idx].code = (uint16_t)code;
		s->area[idx].end = (uint16_t)end;
		s->area[idx].first = (uint16_t)first;
		s->area[idx].last = (uint16_t)last;
		s->area[idx].key_version = (uint16_t)kv;
		s->area_count = (uint8_t)(idx + 1U);
	} else if (s != NULL) {
		trunc_inc(d);
	} else {
		/* a system this build does not keep */
	}
	set_cnt(req, CNT_SYS(req), idx + 1U, CNT_SVC(req));
	return 0;
}

static int load_service(struct felica_data *d, const struct mimc_kv_line *l,
			struct mimc_file_req *req, uint32_t idx)
{
	struct felica_system *s = cur_system(d, req);
	uint32_t code = 0U;
	uint32_t kv = FELICA_KEY_VERSION_UNKNOWN;
	bool ok = ((req->seen & REQ_SVCFOUND) != 0U) && (idx == CNT_SVC(req)) &&
		  (idx < CNT_MAX) && (CNT_SYS(req) > 0U);

	if (ok) {
		ok = tag_hex(l, "| Code ", 4U, &code);
	}
	if (ok && (req->format >= 3U)) {
		ok = tag_hex(l, "Key version ", 4U, &kv);
	}
	if (!ok) {
		return -EBADMSG;
	}
	if ((s != NULL) && (idx < (uint32_t)CONFIG_MIMC_FELICA_MAX_SERVICES)) {
		s->service[idx].code = (uint16_t)code;
		s->service[idx].attr = (uint8_t)(code & 0x3FU);
		s->service[idx].key_version = (uint16_t)kv;
		s->service_count = (uint8_t)(idx + 1U);
	} else if (s != NULL) {
		trunc_inc(d);
	} else {
		/* a system this build does not keep */
	}
	set_cnt(req, CNT_SYS(req), CNT_AREA(req), idx + 1U);
	return 0;
}

static int load_public(struct felica_data *d, const struct mimc_kv_line *l,
		       struct mimc_file_req *req)
{
	struct felica_system *s = cur_system(d, req);
	uint32_t sc = 0U;
	uint32_t bi = 0U;
	size_t pos = 0U;
	uint8_t data[FELICA_BLOCK_LEN];
	bool ok = ((req->seen & REQ_PUBFOUND) != 0U) && (CNT_SYS(req) > 0U);

	if (ok) {
		ok = tag_hex(l, "Service code ", 4U, &sc);
	}
	if (ok) {
		ok = tag_hex(l, "Block index ", 2U, &bi);
	}
	if (ok) {
		ok = find_tag(l, "Data: ", &pos);
	}

	for (size_t i = 0U; ok && (i < FELICA_BLOCK_LEN); i++) {
		uint32_t b = 0U;

		ok = hex_at(l, pos + (i * 3U), 2U, &b);
		data[i] = (uint8_t)b;
	}
	if (!ok) {
		return -EBADMSG;
	}
	if (s != NULL) {
		if (d->public_count < (uint16_t)CONFIG_MIMC_FELICA_MAX_PUBLIC_BLOCKS) {
			struct felica_public_block *p = &d->pub[d->public_count];

			p->service_code = (uint16_t)sc;
			p->index = (uint8_t)bi;
			p->block.sf1 = 0U;
			p->block.sf2 = 0U;
			(void)memcpy(p->block.data, data, FELICA_BLOCK_LEN);
			d->public_count++;
			s->public_count++;
		} else {
			trunc_inc(d);
		}
	}
	return 0;
}

static int load_standard(struct felica_data *d, const struct mimc_kv_line *l,
			 struct mimc_file_req *req, bool *mine)
{
	uint32_t idx = 0U;
	uint32_t v = 0U;
	int ret = 0;

	*mine = true;
	if (mimc_kv_key_is(l, "System found")) {
		ret = mimc_kv_u32(l, &v);
		if ((ret != 0) || (v == 0U) || (v > 0xFFU) || ((req->seen & REQ_SYSFOUND) != 0U)) {
			ret = -EBADMSG;
		} else {
			req->seen |= REQ_SYSFOUND;
		}
	} else if (mimc_kv_key_is(l, "Area found") || mimc_kv_key_is(l, "Service found") ||
		   mimc_kv_key_is(l, "Public blocks read")) {
		const uint32_t bit = mimc_kv_key_is(l, "Area found")
					     ? REQ_AREAFOUND
					     : (mimc_kv_key_is(l, "Service found") ? REQ_SVCFOUND
										  : REQ_PUBFOUND);

		ret = mimc_kv_u32(l, &v);
		if ((ret != 0) || (CNT_SYS(req) == 0U) || ((req->seen & bit) != 0U)) {
			ret = -EBADMSG;
		} else {
			req->seen |= bit;
		}
	} else if (key_hex_index(l, "System ", 2U, &idx)) {
		ret = load_system(d, l, req, idx);
	} else if (key_hex_index(l, "Area ", 3U, &idx)) {
		ret = load_area(d, l, req, idx);
	} else if (key_hex_index(l, "Service ", 3U, &idx)) {
		ret = load_service(d, l, req, idx);
	} else if (key_hex_index(l, "Block ", 4U, &idx)) {
		ret = load_public(d, l, req);
	} else {
		*mine = false;
	}
	return ret;
}

int felica_load_line_req(struct felica_data *d, const struct mimc_kv_line *l, uint32_t version,
			 struct mimc_file_req *req)
{
	bool mine = false;
	int ret;

	__ASSERT_NO_MSG((d != NULL) && (l != NULL) && (req != NULL));
	ARG_UNUSED(version);

	if (!mimc_kv_key_is(l, "Directory Tree")) {
		req->seen &= ~(uint32_t)REQ_TREE; /* any other key ends the tree text */
	}
	ret = load_scalar(d, l, req, &mine);
	if (!mine) {
		if (d->workflow == FELICA_WORKFLOW_LITE) {
			ret = load_lite(d, l, req, &mine);
		} else if (d->workflow == FELICA_WORKFLOW_STANDARD) {
			ret = load_standard(d, l, req, &mine);
		} else {
			/* UNKNOWN workflow: the section ends after the header keys */
		}
	}
	return mine ? ret : -ENOENT;
}

int felica_load_skip_line(const struct mimc_file_req *req)
{
	__ASSERT_NO_MSG(req != NULL);
	return ((req->seen & REQ_TREE) != 0U) ? 0 : -EBADMSG;
}

int felica_load_check(const struct mimc_file_req *req, const struct felica_data *d)
{
	const uint32_t head = REQ_FORMAT | REQ_IDM | REQ_PMM;
	int ret = 0;

	__ASSERT_NO_MSG((req != NULL) && (d != NULL));

	if ((req->seen & head) != head) {
		ret = -EBADMSG;
	} else if (d->workflow == FELICA_WORKFLOW_LITE) {
		if (((req->seen & (REQ_BTOTAL | REQ_BREAD)) != (REQ_BTOTAL | REQ_BREAD)) ||
		    (req->next_index != (uint32_t)d->blocks_total)) {
			ret = -EBADMSG;
		}
	} else if (d->workflow == FELICA_WORKFLOW_STANDARD) {
		if (((req->seen & REQ_SYSFOUND) == 0U) || (CNT_SYS(req) == 0U)) {
			ret = -EBADMSG;
		}
	} else {
		/* UNKNOWN: header only */
	}
	return ret;
}

int felica_load_hex_begin(struct felica_data *d, const struct mimc_kv_line *key, uint8_t **dst,
			  size_t *cap, struct mimc_file_req *req)
{
	size_t r = 0U;

	ARG_UNUSED(d);
	ARG_UNUSED(dst);
	ARG_UNUSED(cap);
	ARG_UNUSED(req);
	__ASSERT_NO_MSG(key != NULL);

	bool mine = mimc_kv_key_is(key, "UID") || mimc_kv_key_is(key, K_FORMAT) ||
		    mimc_kv_key_is(key, K_IDM) || mimc_kv_key_is(key, K_PMM) ||
		    mimc_kv_key_is(key, "IC Type") || mimc_kv_key_is(key, "Blocks total") ||
		    mimc_kv_key_is(key, "Blocks read") || mimc_kv_key_is(key, "System found") ||
		    mimc_kv_key_is(key, "Area found") || mimc_kv_key_is(key, "Service found") ||
		    mimc_kv_key_is(key, "Public blocks read");

	if (!mine) {
		mine = key_has_prefix(key, "System ", &r);
	}
	if (!mine) {
		mine = key_has_prefix(key, "Area ", &r);
	}
	if (!mine) {
		mine = key_has_prefix(key, "Service ", &r);
	}
	if (!mine) {
		mine = key_has_prefix(key, "Block ", &r);
	}
	return mine ? -EMSGSIZE : -ENOENT;
}

int felica_load_hex_end(struct felica_data *d, const struct mimc_kv_line *key, size_t n,
			struct mimc_file_req *req)
{
	ARG_UNUSED(d);
	ARG_UNUSED(key);
	ARG_UNUSED(n);
	ARG_UNUSED(req);
	return -EBADMSG; /* begin never accepts a key */
}

/* ---- save ---- */

struct sb {
	char b[MIMC_KV_LINE_MAX];
	size_t n;
};

static void sb_str(struct sb *s, const char *t)
{
	for (size_t i = 0U; (t[i] != '\0') && (s->n < (sizeof(s->b) - 1U)); i++) {
		s->b[s->n] = t[i];
		s->n++;
	}
	s->b[s->n] = '\0';
}

static void sb_hex(struct sb *s, uint32_t v, uint32_t digits)
{
	static const char hexd[] = "0123456789ABCDEF";
	char t[9];

	for (uint32_t i = 0U; (i < digits) && (i < 8U); i++) {
		t[i] = hexd[(v >> (4U * (digits - 1U - i))) & 0xFU];
		t[i + 1U] = '\0';
	}
	sb_str(s, t);
}

static int put(mimc_line_sink sink, void *ctx, const char *key, uint32_t idx, uint32_t kdigits,
	       const struct sb *val)
{
	struct sb k = {.n = 0U};

	k.b[0] = '\0';
	sb_str(&k, key);
	sb_hex(&k, idx, kdigits);
	return mimc_kv_write_str(sink, ctx, k.b, val->b);
}

static void attr_text(struct sb *s, uint8_t attr)
{
	const bool pub = ((attr & 0x01U) != 0U);
	const bool purse = ((attr & 0x10U) != 0U);

	sb_str(s, pub ? "| Public  " : "| Private ");
	if (purse) {
		static const char *const sub[4] = {" Direct     |", " Cashback   |",
						   " Decrement  |", " Read Only  |"};

		sb_str(s, "| Purse  |");
		sb_str(s, sub[(attr >> 1) & 0x03U]);
	} else {
		sb_str(s, ((attr & 0x08U) != 0U) ? "| Random |" : "| Cyclic |");
		sb_str(s, ((attr & 0x02U) != 0U) ? " Read Only  |" : " Read/Write |");
	}
}

static int save_lite(const struct felica_data *d, mimc_line_sink sink, void *ctx)
{
	static const char *const c1[1] = {"Felica Lite specific data"};
	int ret = mimc_kv_write_comment(sink, ctx, c1, 1U);

	if (ret == 0) {
		ret = mimc_kv_write_u32(sink, ctx, "Blocks total", MIMC_KV_NO_INDEX,
					d->blocks_total);
	}
	if (ret == 0) {
		ret = mimc_kv_write_u32(sink, ctx, "Blocks read", MIMC_KV_NO_INDEX, d->blocks_read);
	}
	for (uint32_t i = 0U; (ret == 0) && (i < (uint32_t)d->blocks_total); i++) {
		uint8_t b[sizeof(struct felica_block)];

		b[0] = d->lite[i].sf1;
		b[1] = d->lite[i].sf2;
		(void)memcpy(&b[2], d->lite[i].data, FELICA_BLOCK_LEN);
		ret = mimc_kv_write_hex(sink, ctx, "Block", i, b, sizeof(b));
	}
	return ret;
}

static int save_system(const struct felica_data *d, uint32_t si, uint32_t pub_base,
		       mimc_line_sink sink, void *ctx)
{
	const struct felica_system *s = &d->system[si];
	struct sb v = {.n = 0U};
	int ret;

	v.b[0] = '\0';
	sb_hex(&v, s->code, 4U);
	sb_str(&v, " | Key version ");
	sb_hex(&v, s->key_version, 4U);
	sb_str(&v, " |");
	ret = put(sink, ctx, "System ", si, 2U, &v);
	if (ret == 0) {
		ret = mimc_kv_write_u32(sink, ctx, "Area found", MIMC_KV_NO_INDEX, s->area_count);
	}
	for (uint32_t i = 0U; (ret == 0) && (i < (uint32_t)s->area_count); i++) {
		const struct felica_area *a = &s->area[i];

		v.n = 0U;
		v.b[0] = '\0';
		sb_str(&v, "| Code ");
		sb_hex(&v, a->code, 4U);
		sb_str(&v, " | End ");
		sb_hex(&v, a->end, 4U);
		sb_str(&v, " | Services #");
		sb_hex(&v, a->first, 3U);
		sb_str(&v, "-#");
		sb_hex(&v, a->last, 3U);
		sb_str(&v, " | Key version ");
		sb_hex(&v, a->key_version, 4U);
		sb_str(&v, " |");
		ret = put(sink, ctx, "Area ", i, 3U, &v);
	}
	if (ret == 0) {
		ret = mimc_kv_write_u32(sink, ctx, "Service found", MIMC_KV_NO_INDEX,
				       s->service_count);
	}
	for (uint32_t i = 0U; (ret == 0) && (i < (uint32_t)s->service_count); i++) {
		const struct felica_service *sv = &s->service[i];

		v.n = 0U;
		v.b[0] = '\0';
		sb_str(&v, "| Code ");
		sb_hex(&v, sv->code, 4U);
		sb_str(&v, " | Attrib. ");
		sb_hex(&v, sv->attr, 2U);
		sb_str(&v, " ");
		attr_text(&v, sv->attr);
		sb_str(&v, " Key version ");
		sb_hex(&v, sv->key_version, 4U);
		sb_str(&v, " |");
		ret = put(sink, ctx, "Service ", i, 3U, &v);
	}
	if (ret == 0) {
		ret = mimc_kv_write_u32(sink, ctx, "Public blocks read", MIMC_KV_NO_INDEX,
				       s->public_count);
	}
	for (uint32_t i = 0U; (ret == 0) && (i < (uint32_t)s->public_count); i++) {
		const struct felica_public_block *p = &d->pub[pub_base + i];

		v.n = 0U;
		v.b[0] = '\0';
		sb_str(&v, "| Service code ");
		sb_hex(&v, p->service_code, 4U);
		sb_str(&v, " | Block index ");
		sb_hex(&v, p->index, 2U);
		sb_str(&v, " | Data: ");
		for (size_t j = 0U; j < FELICA_BLOCK_LEN; j++) {
			sb_hex(&v, p->block.data[j], 2U);
			sb_str(&v, " ");
		}
		sb_str(&v, "|");
		ret = put(sink, ctx, "Block ", i, 4U, &v);
	}
	return ret;
}

static bool save_fits(const struct felica_data *d)
{
	uint32_t pub = 0U;
	bool ok = (d->blocks_total <= (uint8_t)CONFIG_MIMC_FELICA_MAX_BLOCKS) &&
		  (d->system_count <= (uint8_t)CONFIG_MIMC_FELICA_MAX_SYSTEMS) &&
		  (d->public_count <= (uint16_t)CONFIG_MIMC_FELICA_MAX_PUBLIC_BLOCKS);

	for (uint32_t i = 0U; ok && (i < (uint32_t)d->system_count); i++) {
		const struct felica_system *s = &d->system[i];

		ok = (s->area_count <= (uint8_t)CONFIG_MIMC_FELICA_MAX_AREAS) &&
		     (s->service_count <= (uint8_t)CONFIG_MIMC_FELICA_MAX_SERVICES);
		pub += s->public_count;
	}
	return ok && (pub == (uint32_t)d->public_count);
}

int felica_save(const struct felica_data *d, mimc_line_sink sink, void *ctx)
{
	static const char *const c0[1] = {"FeliCa specific data"};
	int ret;

	__ASSERT_NO_MSG((d != NULL) && (sink != NULL));

	if (!save_fits(d)) {
		return -EFBIG;
	}
	ret = mimc_kv_write_comment(sink, ctx, c0, 1U);
	if (ret == 0) {
		ret = mimc_kv_write_u32(sink, ctx, K_FORMAT, MIMC_KV_NO_INDEX, FELICA_FILE_VERSION);
	}
	if (ret == 0) {
		ret = mimc_kv_write_hex(sink, ctx, K_IDM, MIMC_KV_NO_INDEX, d->idm, FELICA_IDM_LEN);
	}
	if (ret == 0) {
		ret = mimc_kv_write_hex(sink, ctx, K_PMM, MIMC_KV_NO_INDEX, d->pmm, FELICA_PMM_LEN);
	}
	if (ret == 0) {
		ret = mimc_kv_write_str(sink, ctx, "IC Type", felica_ic_name(d));
	}
	if ((ret == 0) && (d->workflow == FELICA_WORKFLOW_LITE)) {
		ret = save_lite(d, sink, ctx);
	} else if ((ret == 0) && (d->workflow == FELICA_WORKFLOW_STANDARD)) {
		static const char *const c1[1] = {"Felica Standard specific data"};
		uint32_t base = 0U;

		ret = mimc_kv_write_comment(sink, ctx, c1, 1U);
		if (ret == 0) {
			ret = mimc_kv_write_u32(sink, ctx, "System found", MIMC_KV_NO_INDEX,
					       d->system_count);
		}
		for (uint32_t i = 0U; (ret == 0) && (i < (uint32_t)d->system_count); i++) {
			ret = save_system(d, i, base, sink, ctx);
			base += d->system[i].public_count;
		}
	} else {
		/* UNKNOWN: header keys only */
	}
	return ret;
}

/* The file hooks of the protocol table (protocols/mimc_protocols.h): adapters
 * from the model union to this protocol's own functions.
 */
static int felica_ops_load_line(union mimc_protocol_data *d, const struct mimc_kv_line *l,
			      uint32_t version, struct mimc_file_req *req)
{
	return felica_load_line_req(&d->felica, l, version, req);
}

static int felica_ops_hex_begin(union mimc_protocol_data *d, const struct mimc_kv_line *key,
				uint8_t **dst, size_t *cap, struct mimc_file_req *req)
{
	return felica_load_hex_begin(&d->felica, key, dst, cap, req);
}

static int felica_ops_hex_end(union mimc_protocol_data *d, const struct mimc_kv_line *key, size_t n,
			      struct mimc_file_req *req)
{
	return felica_load_hex_end(&d->felica, key, n, req);
}

static int felica_ops_check(const struct mimc_file_req *req, union mimc_protocol_data *d)
{
	return felica_load_check(req, &d->felica);
}

static int felica_ops_save(const union mimc_protocol_data *d, mimc_line_sink sink, void *ctx)
{
	return felica_save(&d->felica, sink, ctx);
}

static int felica_ops_skip_line(const struct mimc_file_req *req)
{
	return felica_load_skip_line(req);
}

const struct mimc_protocol_file_ops felica_file_ops = {
	.load_line = felica_ops_load_line,
	.load_hex_begin = felica_ops_hex_begin,
	.load_hex_end = felica_ops_hex_end,
	.load_check = felica_ops_check,
	.save = felica_ops_save,
	.skip_line = felica_ops_skip_line,
};
