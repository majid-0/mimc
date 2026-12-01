/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* FeliCa card emulation. Behavioural reference: Flipper
 * lib/nfc/protocols/felica/felica_listener.c:96-716 and the JIS X 6319-4
 * command formats. Differences:
 * - no authentication, no MAC, no write counter: Read and Write Without
 *   Encryption only, and a Standard card is read-only;
 * - the model is a caller-owned struct and is never changed except by a Lite
 *   write (dirty); the presented PMm (MRT floor) is a copy;
 * - a frame that is not ours (bad CRC_F or LEN, another IDm, unknown command)
 *   is not answered, as a real card;
 * - the replay: a Lite block the reader recorded as not read is answered with
 *   the status flags it was recorded with, and a Standard service the reader
 *   did not read (private) answers A6. */

#include <errno.h>
#include <string.h>

#include <zephyr/sys/__assert.h>
#include <zephyr/sys/util.h>

#include "util/mimc_crc.h"
#include "protocols/felica/felica_frame.h"
#include "protocols/felica/felica_listener.h"
#include "protocols/mimc_protocol_listen.h"

#define RSP_OF(cmd)      ((uint8_t)((cmd) + 1U))
#define SERVICES_MAX     16U
#define WRITE_BLOCKS_MAX 2U
#define LITE_WRITABLE_MAX 0x0EU /* S_PAD0..13 and REG */
#define MRT_FIRST        2U
#define MRT_WIDE         0x48U /* E 1, B 1, A 0: T(1) = 3625 us */
#define SF_ALL           0xFFU
#define SILENT           0xFFU /* parse result: not answered */
#define NODE_FFFF        0xFFFFU
#define KV_LITE          0x0000U
#define REQ_SERVICE_MAX  32U

struct block_ref {
	uint8_t order;
	uint16_t num;
};

struct rw_req {
	uint8_t ns;
	const uint8_t *svc; /* 2 bytes each, little-endian */
	uint8_t nb;
	struct block_ref elem[FELICA_READ_BLOCKS_MAX];
	const uint8_t *data;
	size_t data_n;
};

int felica_listener_begin(struct felica_listener *l, struct felica_data *card, uint8_t level,
			  struct mimc_emul_params *params_out)
{
	int ret = 0;

	__ASSERT_NO_MSG((l != NULL) && (card != NULL) && (params_out != NULL));

	(void)memset(l, 0, sizeof(*l));
	(void)memset(params_out, 0, sizeof(*params_out));
	l->card = card;
	l->tx.data = l->tx_data;
	l->tx.parity = l->tx_par;
	l->tx.capacity = (uint16_t)sizeof(l->tx_data);
	l->state = FELICA_LISTENER_IDLE;

	(void)memcpy(l->pmm_presented, card->pmm, FELICA_PMM_LEN);
	for (size_t i = MRT_FIRST; i < FELICA_PMM_LEN; i++) {
		if (felica_mrt_us(card->pmm[i], 1U) < FELICA_LISTEN_MRT_MIN_US) {
			l->pmm_presented[i] = MRT_WIDE;
		}
	}
	if ((level != MIMC_LEVEL_RAW) ||
	    ((card->workflow != FELICA_WORKFLOW_LITE) &&
	     ((card->workflow != FELICA_WORKFLOW_STANDARD) || (card->system_count == 0U)))) {
		l->state = FELICA_LISTENER_OFF;
		ret = -ENOTSUP;
	}
	params_out->tech = MIMC_TECH_F;
	params_out->level = MIMC_LEVEL_RAW;
	params_out->uid_len = 0U;
	(void)memcpy(params_out->idm, card->idm, FELICA_IDM_LEN);
	(void)memcpy(params_out->pmm, l->pmm_presented, FELICA_PMM_LEN);
	params_out->system_code = (card->workflow == FELICA_WORKFLOW_STANDARD)
					  ? card->system[0].code
					  : (uint16_t)FELICA_SYSTEM_LITE;
	return ret;
}

/* ---- replies ---- */

static void send_reply(struct felica_listener *l, uint8_t cmd, const uint8_t *params, size_t n)
{
	if (felica_frame_build(&l->tx, RSP_OF(cmd), l->card->idm, params, n) == 0) {
		/* A missed response window (-ETIMEDOUT) or a stop: nothing to do, the
		 * reader retries or the session ends. */
		if (l->capture != NULL) {
			(void)mimc_buf_copy(l->capture, &l->tx);
		} else {
			(void)mimc_emul_send(&l->tx);
		}
	}
}

static void send_status(struct felica_listener *l, uint8_t cmd, uint8_t sf1, uint8_t sf2)
{
	const uint8_t par[2] = {sf1, sf2};

	send_reply(l, cmd, par, sizeof(par));
}

static bool is_lite(const struct felica_listener *l)
{
	return l->card->workflow == FELICA_WORKFLOW_LITE;
}

static uint16_t system_code_of(const struct felica_listener *l, uint8_t i)
{
	return is_lite(l) ? (uint16_t)FELICA_SYSTEM_LITE : l->card->system[i].code;
}

static uint8_t systems_of(const struct felica_listener *l)
{
	return is_lite(l) ? 1U : MIN(l->card->system_count, (uint8_t)CONFIG_MIMC_FELICA_MAX_SYSTEMS);
}

/* ---- POLL ---- */

static void on_poll(struct felica_listener *l, const uint8_t *pay, size_t n)
{
	uint8_t par[FELICA_PMM_LEN + 2U];
	size_t k = FELICA_PMM_LEN;
	uint16_t sc;
	bool rd;
	int match;

	if (n != 4U) {
		return;
	}
	sc = (uint16_t)(((uint16_t)pay[0] << 8) | pay[1]);
	rd = (pay[2] == 0x01U);
	match = (sc == FELICA_SYSTEM_ANY) ? 0 : -1;
	for (uint8_t i = 0U; (match < 0) && (i < systems_of(l)); i++) {
		if (system_code_of(l, i) == sc) {
			match = (int)i;
		}
	}
	if (match < 0) {
		return; /* another system: not ours */
	}
	l->sys = (uint8_t)match;
	l->state = FELICA_LISTENER_ACTIVE;
	(void)memcpy(par, l->pmm_presented, FELICA_PMM_LEN);
	if (rd) {
		const uint16_t code = system_code_of(l, l->sys);

		par[k++] = (uint8_t)(code >> 8);
		par[k++] = (uint8_t)(code & 0xFFU);
	}
	send_reply(l, FELICA_CMD_POLL, par, k);
}

/* ---- Read / Write Without Encryption ---- */

/* @return 0, or the SF2 of the error, or SILENT */
static uint8_t parse_rw(const uint8_t *pay, size_t n, bool write, struct rw_req *r, uint8_t *sf1)
{
	const uint8_t nb_max = write ? WRITE_BLOCKS_MAX : FELICA_READ_BLOCKS_MAX;
	size_t pos = 1U;
	uint8_t ret = 0U;

	*sf1 = SF_ALL;
	if (n < 1U) {
		return SILENT;
	}
	r->ns = pay[0];
	if ((r->ns == 0U) || (r->ns > SERVICES_MAX)) {
		return FELICA_SF2_SERVICE_COUNT;
	}
	if (n < (pos + (2U * (size_t)r->ns) + 1U)) {
		return SILENT;
	}
	r->svc = &pay[pos];
	pos += 2U * (size_t)r->ns;
	r->nb = pay[pos];
	pos++;
	if ((r->nb == 0U) || (r->nb > nb_max)) {
		return FELICA_SF2_BLOCK_COUNT;
	}
	for (uint8_t i = 0U; i < r->nb; i++) {
		const size_t need = ((pos < n) && ((pay[pos] & 0x80U) != 0U)) ? 2U : 3U;

		if ((pos >= n) || ((pos + need) > n)) {
			return SILENT;
		}
		r->elem[i].order = pay[pos] & 0x0FU;
		r->elem[i].num = (need == 2U) ? (uint16_t)pay[pos + 1U]
					    : (uint16_t)((uint16_t)pay[pos + 1U] |
							 ((uint16_t)pay[pos + 2U] << 8));
		if (((pay[pos] >> 4) & 0x07U) != 0U) {
			*sf1 = (uint8_t)(1U << i);
			ret = (ret == 0U) ? FELICA_SF2_ACCESS_MODE : ret;
		} else if ((r->elem[i].order >= r->ns) && (ret == 0U)) {
			ret = FELICA_SF2_LIST_ORDER;
		} else {
			/* fine */
		}
		pos += need;
	}
	r->data = &pay[pos];
	r->data_n = n - pos;
	if (write && (r->data_n != ((size_t)r->nb * FELICA_BLOCK_LEN))) {
		return SILENT;
	}
	return ret;
}

static uint16_t svc_code(const struct rw_req *r, uint8_t order)
{
	return (uint16_t)((uint16_t)r->svc[2U * order] | ((uint16_t)r->svc[(2U * order) + 1U] << 8));
}

/* The current system's service with this code, or NULL. */
static const struct felica_service *find_service(const struct felica_listener *l, uint16_t code)
{
	const struct felica_system *s = &l->card->system[l->sys];
	const struct felica_service *found = NULL;

	for (uint8_t i = 0U; (found == NULL) && (i < MIN(s->service_count,
							 (uint8_t)CONFIG_MIMC_FELICA_MAX_SERVICES));
	     i++) {
		if (s->service[i].code == code) {
			found = &s->service[i];
		}
	}
	return found;
}

/* Fetch block @p num of service @p code. @return true with the 16 bytes, or
 * false with @p sf1 @p sf2 set to the status flags of the failure. */
static bool fetch_block(const struct felica_listener *l, uint16_t code, uint16_t num,
			uint8_t bit, uint8_t out[FELICA_BLOCK_LEN], uint8_t *sf1, uint8_t *sf2)
{
	const struct felica_data *d = l->card;
	bool ok = false;

	if (is_lite(l)) {
		const int idx = (num <= 0xFFU) ? felica_lite_index((uint8_t)num) : -1;

		if ((code != FELICA_SERVICE_LITE_RW) && (code != FELICA_SERVICE_LITE_RO)) {
			*sf1 = bit;
			*sf2 = FELICA_SF2_SERVICE_CODE;
		} else if ((idx < 0) || (idx >= (int)MIN(d->blocks_total, (uint8_t)CONFIG_MIMC_FELICA_MAX_BLOCKS))) {
			*sf1 = bit;
			*sf2 = FELICA_SF2_BLOCK_NUMBER;
		} else if ((d->lite[idx].sf1 != 0U) || (d->lite[idx].sf2 != 0U)) {
			*sf1 = d->lite[idx].sf1; /* replay what the reader was told */
			*sf2 = d->lite[idx].sf2;
		} else {
			(void)memcpy(out, d->lite[idx].data, FELICA_BLOCK_LEN);
			ok = true;
		}
	} else {
		const struct felica_service *sv = find_service(l, code);

		if ((sv == NULL) || ((sv->attr & FELICA_ATTR_PUBLIC) == 0U)) {
			*sf1 = bit;
			*sf2 = FELICA_SF2_SERVICE_CODE;
		} else {
			*sf1 = bit;
			*sf2 = FELICA_SF2_BLOCK_NUMBER;
			for (uint16_t i = 0U; !ok && (i < MIN(d->public_count,
							      (uint16_t)CONFIG_MIMC_FELICA_MAX_PUBLIC_BLOCKS));
			     i++) {
				if ((d->pub[i].service_code == code) && (d->pub[i].index == num) &&
				    (d->pub[i].block.sf1 == 0U) && (d->pub[i].block.sf2 == 0U)) {
					(void)memcpy(out, d->pub[i].block.data, FELICA_BLOCK_LEN);
					ok = true;
				}
			}
		}
	}
	return ok;
}

static void on_read(struct felica_listener *l, const uint8_t *pay, size_t n)
{
	struct rw_req r;
	uint8_t data[FELICA_READ_BLOCKS_MAX * FELICA_BLOCK_LEN];
	uint8_t par[3U + (FELICA_READ_BLOCKS_MAX * FELICA_BLOCK_LEN)];
	uint8_t sf1 = 0U;
	uint8_t sf2 = 0U;
	uint8_t err = parse_rw(pay, n, false, &r, &sf1);

	if (err == SILENT) {
		return;
	}
	for (uint8_t i = 0U; (err == 0U) && (i < r.nb); i++) {
		if (!fetch_block(l, svc_code(&r, r.elem[i].order), r.elem[i].num, (uint8_t)(1U << i),
				 &data[i * FELICA_BLOCK_LEN], &sf1, &sf2)) {
			err = (sf2 != 0U) ? sf2 : FELICA_SF2_BLOCK_NUMBER;
			break;
		}
	}
	if (err != 0U) {
		send_status(l, FELICA_CMD_READ, sf1, err);
		return;
	}
	par[0] = 0x00U;
	par[1] = 0x00U;
	par[2] = r.nb;
	(void)memcpy(&par[3], data, (size_t)r.nb * FELICA_BLOCK_LEN);
	send_reply(l, FELICA_CMD_READ, par, 3U + ((size_t)r.nb * FELICA_BLOCK_LEN));
}

static void on_write(struct felica_listener *l, const uint8_t *pay, size_t n)
{
	struct felica_data *d = l->card;
	struct rw_req r;
	uint8_t sf1 = 0U;
	uint8_t err = parse_rw(pay, n, true, &r, &sf1);
	int idx[WRITE_BLOCKS_MAX] = {-1, -1};

	if (err == SILENT) {
		return;
	}
	if (!is_lite(l)) {
		/* A Standard card is read-only here. */
		send_status(l, FELICA_CMD_WRITE, SF_ALL, FELICA_SF2_SERVICE_CODE);
		return;
	}
	for (uint8_t i = 0U; (err == 0U) && (i < r.nb); i++) {
		const uint16_t num = r.elem[i].num;

		idx[i] = (num <= LITE_WRITABLE_MAX) ? felica_lite_index((uint8_t)num) : -1;
		if (svc_code(&r, r.elem[i].order) != FELICA_SERVICE_LITE_RW) {
			sf1 = (uint8_t)(1U << i);
			err = FELICA_SF2_SERVICE_CODE;
		} else if ((idx[i] < 0) || (idx[i] >= (int)MIN(d->blocks_total, (uint8_t)CONFIG_MIMC_FELICA_MAX_BLOCKS))) {
			sf1 = (uint8_t)(1U << i);
			err = FELICA_SF2_BLOCK_NUMBER;
		} else {
			/* writable */
		}
	}
	if (err != 0U) {
		send_status(l, FELICA_CMD_WRITE, sf1, err);
		return;
	}
	for (uint8_t i = 0U; i < r.nb; i++) {
		struct felica_block *b = &d->lite[idx[i]];

		if ((b->sf1 != 0U) || (b->sf2 != 0U)) {
			d->blocks_read++; /* a block the reader could not read is now data */
		}
		b->sf1 = 0U;
		b->sf2 = 0U;
		(void)memcpy(b->data, &r.data[(size_t)i * FELICA_BLOCK_LEN], FELICA_BLOCK_LEN);
	}
	l->dirty = true;
	send_status(l, FELICA_CMD_WRITE, 0U, 0U);
}

/* ---- Request Service / Response / System Code / Search Service Code ---- */

static uint16_t key_version_of(const struct felica_listener *l, uint16_t code)
{
	uint16_t kv = FELICA_KEY_VERSION_UNKNOWN;

	if (is_lite(l)) {
		if ((code == FELICA_SERVICE_LITE_RW) || (code == FELICA_SERVICE_LITE_RO)) {
			kv = KV_LITE;
		}
	} else {
		const struct felica_system *s = &l->card->system[l->sys];

		if (code == NODE_FFFF) {
			kv = s->key_version;
		}
		for (uint8_t i = 0U; i < MIN(s->area_count, (uint8_t)CONFIG_MIMC_FELICA_MAX_AREAS); i++) {
			if (s->area[i].code == code) {
				kv = s->area[i].key_version;
			}
		}
		for (uint8_t i = 0U; i < MIN(s->service_count, (uint8_t)CONFIG_MIMC_FELICA_MAX_SERVICES);
		     i++) {
			if (s->service[i].code == code) {
				kv = s->service[i].key_version;
			}
		}
	}
	return kv;
}

static void on_request_service(struct felica_listener *l, const uint8_t *pay, size_t n)
{
	uint8_t par[1U + (2U * REQ_SERVICE_MAX)];
	const uint8_t cnt = (n >= 1U) ? pay[0] : 0U;

	if ((cnt == 0U) || (cnt > REQ_SERVICE_MAX) || (n != (1U + (2U * (size_t)cnt)))) {
		return;
	}
	par[0] = cnt;
	for (uint8_t i = 0U; i < cnt; i++) {
		const uint16_t code = (uint16_t)((uint16_t)pay[1U + (2U * i)] |
						 ((uint16_t)pay[2U + (2U * i)] << 8));
		const uint16_t kv = key_version_of(l, code);

		par[1U + (2U * i)] = (uint8_t)(kv & 0xFFU);
		par[2U + (2U * i)] = (uint8_t)(kv >> 8);
	}
	send_reply(l, FELICA_CMD_REQUEST_SERVICE, par, 1U + (2U * (size_t)cnt));
}

static void on_request_response(struct felica_listener *l)
{
	const uint8_t par[1] = {0x00U}; /* mode 0 */

	send_reply(l, FELICA_CMD_REQUEST_RESP, par, sizeof(par));
}

static void on_request_system(struct felica_listener *l)
{
	uint8_t par[1U + (2U * (uint32_t)CONFIG_MIMC_FELICA_MAX_SYSTEMS)];
	const uint8_t cnt = systems_of(l);

	par[0] = cnt;
	for (uint8_t i = 0U; i < cnt; i++) {
		const uint16_t code = system_code_of(l, i);

		par[1U + (2U * i)] = (uint8_t)(code >> 8);
		par[2U + (2U * i)] = (uint8_t)(code & 0xFFU);
	}
	send_reply(l, FELICA_CMD_REQUEST_SYSTEM, par, 1U + (2U * (size_t)cnt));
}

/* The @p k-th node of the current system's tree: areas before the services
 * that start in them. @return 1 a service, 2 an area, 0 past the end */
static int node_at(const struct felica_system *s, uint32_t k, uint16_t *code, uint16_t *end)
{
	const uint8_t na = MIN(s->area_count, (uint8_t)CONFIG_MIMC_FELICA_MAX_AREAS);
	const uint8_t ns = MIN(s->service_count, (uint8_t)CONFIG_MIMC_FELICA_MAX_SERVICES);
	uint32_t ai = 0U;
	uint32_t si = 0U;
	uint32_t at = 0U;
	int kind = 0;

	while ((kind == 0) && ((ai < na) || (si < ns))) {
		const bool is_area = (ai < na) && ((si >= ns) || (s->area[ai].first <= si));

		if (at == k) {
			if (is_area) {
				*code = s->area[ai].code;
				*end = s->area[ai].end;
				kind = 2;
			} else {
				*code = s->service[si].code;
				kind = 1;
			}
		}
		if (is_area) {
			ai++;
		} else {
			si++;
		}
		at++;
	}
	return kind;
}

static void on_search(struct felica_listener *l, const uint8_t *pay, size_t n)
{
	uint8_t par[4];
	uint16_t code = NODE_FFFF;
	uint16_t end = 0U;
	uint16_t cursor;
	size_t k = 2U;
	int kind;

	if (is_lite(l) || (n != 2U)) {
		return; /* a Lite card has no tree: not answered */
	}
	cursor = (uint16_t)((uint16_t)pay[0] | ((uint16_t)pay[1] << 8));
	kind = node_at(&l->card->system[l->sys], cursor, &code, &end);
	par[0] = (uint8_t)(code & 0xFFU);
	par[1] = (uint8_t)(code >> 8);
	if (kind == 2) {
		par[2] = (uint8_t)(end & 0xFFU);
		par[3] = (uint8_t)(end >> 8);
		k = 4U;
	}
	send_reply(l, FELICA_CMD_SEARCH_SERVICE, par, k);
}

/* ---- dispatch ---- */

static void on_frame(struct felica_listener *l, const struct mimc_buf *rx)
{
	const uint8_t *pay = NULL;
	size_t n = 0U;
	uint8_t code = 0U;

	if (felica_frame_parse(rx, &code, &pay, &n) != 0) {
		return;
	}
	if (code == FELICA_CMD_POLL) {
		on_poll(l, pay, n);
		return;
	}
	if ((n < FELICA_IDM_LEN) || (memcmp(pay, l->card->idm, FELICA_IDM_LEN) != 0)) {
		return; /* another card's IDm */
	}
	pay = &pay[FELICA_IDM_LEN];
	n -= FELICA_IDM_LEN;
	switch (code) {
	case FELICA_CMD_READ:
		on_read(l, pay, n);
		break;
	case FELICA_CMD_WRITE:
		on_write(l, pay, n);
		break;
	case FELICA_CMD_REQUEST_SERVICE:
		on_request_service(l, pay, n);
		break;
	case FELICA_CMD_REQUEST_RESP:
		if (n == 0U) {
			on_request_response(l);
		}
		break;
	case FELICA_CMD_SEARCH_SERVICE:
		on_search(l, pay, n);
		break;
	case FELICA_CMD_REQUEST_SYSTEM:
		if (n == 0U) {
			on_request_system(l);
		}
		break;
	default:
		break; /* unknown: silent */
	}
}

enum mimc_step felica_listener_step(struct felica_listener *l, const struct mimc_emul_event *ev)
{
	__ASSERT_NO_MSG((l != NULL) && (ev != NULL));

	if (l->state != FELICA_LISTENER_OFF) {
		if (ev->type == MIMC_EMUL_EV_FIELD_OFF) {
			l->state = FELICA_LISTENER_IDLE;
		} else if (ev->type == MIMC_EMUL_EV_ACTIVATED) {
			l->state = FELICA_LISTENER_ACTIVE;
		} else if ((ev->type == MIMC_EMUL_EV_RX) && (ev->rx != NULL)) {
			on_frame(l, ev->rx);
		} else {
			/* nothing to do */
		}
	}
	return MIMC_STEP_CONTINUE;
}

/* The listen hooks L3 reads through protocols/mimc_protocol_listen.h. */
static int felica_listen_begin(void *ctx, struct mimc_card *dev, uint8_t level,
			       struct mimc_emul_params *params)
{
	return felica_listener_begin(ctx, &dev->data.felica, level, params);
}

static enum mimc_step felica_listen_step(void *ctx, const struct mimc_emul_event *ev)
{
	return felica_listener_step(ctx, ev);
}

static bool felica_listen_dirty(const void *ctx)
{
	const struct felica_listener *l = ctx;

	return l->dirty;
}

const struct mimc_protocol_listen_ops felica_listen_ops = {
	.begin = felica_listen_begin,
	.step = felica_listen_step,
	.dirty = felica_listen_dirty,
};
