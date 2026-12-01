/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* The FeliCa card of fcard.h. */

#include <string.h>

#include <zephyr/sys/util.h>

#include <mimc/protocols/felica.h>

#include "fcard.h"

#define RSP_POLL   0x01U
#define RSP_READ   0x07U
#define RSP_SEARCH 0x0BU
#define RSP_SYSTEM 0x0DU
#define SF_OK      0x00U

void fcard_block_data(uint16_t svc, uint8_t num, uint8_t out[16])
{
	for (size_t i = 0U; i < 16U; i++) {
		out[i] = (uint8_t)((uint8_t)svc ^ (uint8_t)((num * 16U) + i));
	}
}

/* The IDm the card answers with now: the card's, or the selected system's. */
static const uint8_t *cur_idm(const struct fcard *c)
{
	return c->per_system_idm ? c->sys_idm[c->cur] : c->idm;
}

static size_t head(const struct fcard *c, uint8_t code, uint8_t *rsp)
{
	rsp[0] = code;
	(void)memcpy(&rsp[1], cur_idm(c), 8U);
	return 9U;
}

static size_t do_poll(struct fcard *c, const uint8_t *cmd, size_t n, uint8_t *rsp)
{
	const uint16_t sc = (uint16_t)(((uint16_t)cmd[1] << 8) | cmd[2]);
	size_t k;

	if (n != 5U) {
		return 0U;
	}
	if (c->lite) {
		if ((sc != FELICA_SYSTEM_ANY) && (sc != FELICA_SYSTEM_LITE)) {
			return 0U;
		}
	} else if (sc == FELICA_SYSTEM_ANY) {
		c->cur = 0U;
	} else {
		uint8_t i = 0U;

		while ((i < c->nsys) && (c->sys[i] != sc)) {
			i++;
		}
		if ((i == c->nsys) || ((int)i == c->silent_sys)) {
			return 0U; /* no such system, or one that does not answer: silence */
		}
		c->cur = i;
	}
	k = head(c, RSP_POLL, rsp);
	(void)memcpy(&rsp[k], c->pmm, 8U);
	k += 8U;
	if (cmd[3] == 0x01U) { /* RC 01: the system code as RD */
		const uint16_t code = c->lite ? FELICA_SYSTEM_LITE : c->sys[c->cur];

		rsp[k++] = (uint8_t)(code >> 8);
		rsp[k++] = (uint8_t)(code & 0xFFU);
	}
	return k;
}

static size_t do_system(struct fcard *c, uint8_t *rsp)
{
	size_t k;

	if (c->lite) {
		return 0U;
	}
	k = head(c, RSP_SYSTEM, rsp);
	rsp[k++] = (uint8_t)(c->nsys + ((c->garble == FCARD_GARBLE_SYSCOUNT) ? 1U : 0U));
	for (uint8_t i = 0U; i < c->nsys; i++) {
		rsp[k++] = (uint8_t)(c->sys[i] >> 8);
		rsp[k++] = (uint8_t)(c->sys[i] & 0xFFU);
	}
	return k;
}

static size_t do_search(struct fcard *c, const uint8_t *p, uint8_t *rsp)
{
	const uint16_t cursor = (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
	size_t k;

	if (c->lite) {
		return 0U;
	}
	k = head(c, RSP_SEARCH, rsp);
	if (cursor >= c->nnodes[c->cur]) {
		rsp[k++] = 0xFFU;
		rsp[k++] = 0xFFU;
	} else {
		const struct fcard_node *nd = &c->node[c->cur][cursor];

		rsp[k++] = (uint8_t)(nd->code & 0xFFU);
		rsp[k++] = (uint8_t)(nd->code >> 8);
		if (nd->area) {
			rsp[k++] = (uint8_t)(nd->end & 0xFFU);
			rsp[k++] = (uint8_t)(nd->end >> 8);
		}
	}
	if (c->garble == FCARD_GARBLE_SEARCH3) {
		rsp[k++] = 0x00U; /* a node of three bytes is neither a service nor an area */
	}
	return k;
}

static size_t read_error(struct fcard *c, uint8_t *rsp, uint8_t sf1, uint8_t sf2)
{
	const size_t k = head(c, RSP_READ, rsp);

	rsp[k] = sf1;
	rsp[k + 1U] = sf2;
	return k + 2U;
}

/* The data of block @p num of @p svc into @p out: false with the status flags in @p sf. */
static bool block_of(const struct fcard *c, uint16_t svc, uint8_t num, uint8_t out[16],
		     uint8_t *sf2, bool multi)
{
	*sf2 = 0xA8U;
	if (c->lite) {
		const int idx = felica_lite_index(num);

		if ((svc != FELICA_SERVICE_LITE_RO) && (svc != FELICA_SERVICE_LITE_RW)) {
			*sf2 = 0xA6U;
			return false;
		}
		if (multi && c->refuse_multi) {
			*sf2 = 0xA2U;
			return false;
		}
		if ((idx < 0) || (idx == c->refuse_index)) {
			return false;
		}
		(void)memcpy(out, c->blocks[idx], 16U);
		return true;
	}
	for (uint8_t i = 0U; i < c->nnodes[c->cur]; i++) {
		const struct fcard_node *nd = &c->node[c->cur][i];

		if (!nd->area && (nd->code == svc)) {
			if ((nd->code & FELICA_ATTR_PUBLIC) == 0U) {
				*sf2 = 0xA6U; /* needs a key */
				return false;
			}
			if (num >= ((c->public_blocks != 0U) ? c->public_blocks : FCARD_PUBLIC_BLK)) {
				return false;
			}
			fcard_block_data(svc, num, out);
			return true;
		}
	}
	*sf2 = 0xA6U;
	return false;
}

static size_t do_read(struct fcard *c, const uint8_t *p, size_t m, uint8_t *rsp)
{
	uint16_t svc;
	uint8_t nb;
	size_t k;

	if ((m < 2U) || (p[0] != 1U) || (m < 4U)) {
		return read_error(c, rsp, 0xFFU, 0xA1U); /* one service only */
	}
	svc = (uint16_t)((uint16_t)p[1] | ((uint16_t)p[2] << 8));
	nb = p[3];
	if ((nb == 0U) || (nb > FELICA_READ_BLOCKS_MAX) || (m != (4U + (2U * nb)))) {
		return read_error(c, rsp, 0xFFU, 0xA2U);
	}
	if (c->reads < FCARD_READS_MAX) {
		c->read_service[c->reads] = svc;
		c->read_blocks[c->reads] = nb;
	}
	c->reads++;
	k = head(c, RSP_READ, rsp);
	rsp[k] = SF_OK;
	rsp[k + 1U] = SF_OK;
	rsp[k + 2U] = nb;
	k += 3U;
	for (uint8_t i = 0U; i < nb; i++) {
		uint8_t sf2 = 0U;

		if ((p[4U + (2U * i)] != 0x80U) ||
		    !block_of(c, svc, p[5U + (2U * i)], &rsp[k], &sf2, nb > 1U)) {
			return read_error(c, rsp, (uint8_t)(1U << i), (sf2 != 0U) ? sf2 : 0xA8U);
		}
		k += 16U;
	}
	if (!c->garble_single || (nb == 1U)) {
		if (c->garble == FCARD_GARBLE_READ_SHORT) {
			k -= 5U;
		} else if (c->garble == FCARD_GARBLE_READ_ODD) {
			rsp[k++] = 0x00U;
		} else {
			/* an honest reply */
		}
	}
	return k;
}

void fcard_make_lite(struct fcard *c, const uint8_t idm[8])
{
	(void)memset(c, 0, sizeof(*c));
	c->lite = true;
	c->silent_cmd = 0xFFU;
	c->silent_sys = -1;
	c->refuse_index = -1;
	(void)memcpy(c->idm, idm, sizeof(c->idm));
	(void)memcpy(c->pmm, (const uint8_t[]){0x00, 0xF0, 0x00, 0x01, 0x43, 0x00, 0xB3, 0x7F}, 8U);
	for (size_t b = 0U; b < FCARD_BLOCKS; b++) {
		for (size_t i = 0U; i < 16U; i++) {
			c->blocks[b][i] = (uint8_t)((b * 16U) + i + 1U);
		}
	}
}

void fcard_make_standard(struct fcard *c, const uint8_t idm[8], bool two_systems)
{
	(void)memset(c, 0, sizeof(*c));
	c->silent_cmd = 0xFFU;
	c->silent_sys = -1;
	c->refuse_index = -1;
	(void)memcpy(c->idm, idm, sizeof(c->idm));
	(void)memcpy(c->pmm, (const uint8_t[]){0x00, 0x20, 0x00, 0x01, 0x43, 0x00, 0xB3, 0x7F}, 8U);
	c->nsys = two_systems ? 2U : 1U;
	c->sys[0] = 0x0003U;
	c->sys[1] = 0x12FCU;
	c->node[0][0] = (struct fcard_node){.code = 0x0000U, .end = 0x03FFU, .area = true};
	c->node[0][1] = (struct fcard_node){.code = 0x0009U};
	c->node[0][2] = (struct fcard_node){.code = 0x0008U};
	c->nnodes[0] = 3U;
	c->node[1][0] = (struct fcard_node){.code = 0x000BU};
	c->nnodes[1] = 1U;
}

void fcard_counters_clear(struct fcard *c)
{
	c->calls = 0U;
	c->last_len = 0U;
	c->reads = 0U;
	c->other_cmds = 0U;
	(void)memset(c->read_service, 0, sizeof(c->read_service));
	(void)memset(c->read_blocks, 0, sizeof(c->read_blocks));
}

void fcard_identity(const struct fcard *c, struct nfcs_card_model_f *id)
{
	const uint16_t code = c->lite ? FELICA_SYSTEM_LITE : c->sys[0];

	(void)memset(id, 0, sizeof(*id));
	id->system_code[0] = (uint8_t)(code >> 8);
	id->system_code[1] = (uint8_t)(code & 0xFFU);
	(void)memcpy(id->nfcid2, c->idm, sizeof(id->nfcid2));	(void)memcpy(id->pad, c->pmm, sizeof(id->pad));
	id->slot = 0U;
}

enum nfcs_card_model_action fcard_frame(void *user, const uint8_t *cmd, size_t cmd_len,
					uint8_t *rsp, size_t rsp_cap, size_t *rsp_bits)
{
	struct fcard *c = user;
	size_t n;

	if ((cmd_len < 2U) || (rsp_cap < 2U) || (cmd[0] != cmd_len)) {
		return NFCS_CARD_MODEL_SILENT;
	}
	n = fcard_handle(c, &cmd[1], cmd_len - 1U, &rsp[1], rsp_cap - 1U);
	if ((n == 0U) || ((n + 1U) > MIN(rsp_cap, 255U))) {
		return NFCS_CARD_MODEL_SILENT;
	}
	rsp[0] = (uint8_t)(n + 1U); /* LEN counts itself */
	*rsp_bits = (n + 1U) * 8U;
	return NFCS_CARD_MODEL_SEND;
}

size_t fcard_handle(struct fcard *c, const uint8_t *cmd, size_t n, uint8_t *rsp, size_t cap)
{
	size_t k = 0U;

	c->calls++;
	c->last_len = MIN(n, sizeof(c->last_cmd));
	(void)memcpy(c->last_cmd, cmd, c->last_len);
	if ((n >= 1U) && (cmd[0] != FELICA_CMD_POLL) && (cmd[0] != FELICA_CMD_REQUEST_SYSTEM) &&
	    (cmd[0] != FELICA_CMD_SEARCH_SERVICE) && (cmd[0] != FELICA_CMD_READ)) {
		c->other_cmds++;
	}
	if (c->silent || (n < 1U) || (cmd[0] == c->silent_cmd) || (cap < 64U)) {
		return 0U;
	}
	if (cmd[0] == FELICA_CMD_POLL) {
		return do_poll(c, cmd, n, rsp);
	}
	/* every other command: the code, the IDm the card answers with now, the parameters */
	if ((n < 9U) || (memcmp(&cmd[1], cur_idm(c), 8U) != 0)) {
		return 0U;
	}
	if (cmd[0] == FELICA_CMD_REQUEST_SYSTEM) {
		k = (n == 9U) ? do_system(c, rsp) : 0U;
	} else if (cmd[0] == FELICA_CMD_SEARCH_SERVICE) {
		k = (n == 11U) ? do_search(c, &cmd[9], rsp) : 0U;
	} else if (cmd[0] == FELICA_CMD_READ) {
		k = do_read(c, &cmd[9], n - 9U, rsp);
	} else {
		k = 0U;
	}
	return k;
}
