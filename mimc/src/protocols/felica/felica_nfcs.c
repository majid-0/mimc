/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* FeliCa on a zephyr-nfc-stack NFC-F target (felica_nfcs.h). The flow is POLL, then for a Lite
 * card Read Without Encryption of the 28 blocks in groups of at most four, for a Standard card
 * Request System Code, per system a POLL with its code, Search Service Code and Read Without
 * Encryption of every public service, over one exchange function. There is no field cycle, no
 * run again after a transport error and no retry after the card's first silence: the exchange's
 * error is returned and the session takes the next target. The command codes sent are 00, 0C, 0A
 * and 06 only: no key, no MAC (R8).
 */

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/kernel.h>
#include <zephyr/sys/__assert.h>
#include <zephyr/sys/util.h>

#include <nfc_stack/stack.h>
#include <nfc_stack/types.h>
#include <nfc_stack/xfer.h>

#include <mimc/protocols/felica.h>

#include "protocols/felica/felica_nfcs.h"
#include "protocols/mimc_nfcs_io.h"

#define POLL_SLOT_US    (2416U + (1U * 1208U)) /* TSN 0: 2416 + (TSN + 1) * 1208 */
#define SEARCH_MAX      1024U /* nodes of one system (JIS X 6319-4: 2^10) */
#define BLOCK_MAX       255U  /* block numbers of the 2-byte list element */
#define SF_OK           0x00U
#define LITE_RO_LO      0x0BU /* service 000B, little-endian on air */
#define LITE_RO_HI      0x00U
#define PMM_REQ_SERVICE 2U
#define PMM_READ        5U
#define PMM_OTHER       7U
#define LITE_TARGET     MIN((uint32_t)FELICA_LITE_BLOCKS, (uint32_t)CONFIG_MIMC_FELICA_MAX_BLOCKS)

/* The longest parameters sent: a Read of four blocks (service count, service, block count, four
 * two-byte elements); the longest command is the code, the IDm and these.
 */
#define PAR_MAX (4U + (2U * FELICA_READ_BLOCKS_MAX))
#define CMD_MAX (1U + FELICA_IDM_LEN + PAR_MAX)

/* The state of one read: the caller's model, the IDm and PMm the card answers with now (a
 * Standard card answers each system with its own IDm), the answer. The runner thread's, one
 * read at a time; off its stack.
 */
struct run {
	const struct mimc_nfcs_io *io;
	struct felica_data *d;
	uint8_t idm[FELICA_IDM_LEN];
	uint8_t pmm[FELICA_PMM_LEN];
	uint8_t rx[FELICA_FRAME_MAX];
};

static struct run run;

int felica_nfcs_idm(const struct nfcs_target *target, uint8_t idm[FELICA_IDM_LEN])
{
	if ((target->tech != NFCS_TECH_F) || (target->protocol != NFCS_PROTO_T3T) ||
	    (target->id_len != FELICA_IDM_LEN)) {
		return -ENODEV;
	}
	(void)memcpy(idm, target->id, FELICA_IDM_LEN);
	return 0;
}

static void trunc_inc(struct felica_data *d)
{
	if (d->truncated < UINT8_MAX) {
		d->truncated++;
	}
}

/* Send one command and check the answer: its code, and (with an IDm in the command) the IDm of
 * the card. @return 0 with the payload after the code (and the IDm); -EBADMSG an answer of
 * another command or card, or not whole bytes; the exchange's errors as they are
 */
static int xchg(struct run *r, uint8_t cmd, bool with_idm, const uint8_t *params, size_t n,
		uint32_t wait_us, const uint8_t **pay, size_t *pn)
{
	uint8_t tx[CMD_MAX];
	size_t k = 0U;
	struct nfcs_xfer x = {0};
	size_t skip = 1U; /* the answer's code */
	int ret;

	__ASSERT_NO_MSG(n <= PAR_MAX);
	tx[k++] = cmd;
	if (with_idm) {
		(void)memcpy(&tx[k], r->idm, FELICA_IDM_LEN);
		k += FELICA_IDM_LEN;
	}
	if (n > 0U) {
		(void)memcpy(&tx[k], params, n);
		k += n;
	}
	x.tx = tx;
	x.tx_len = k;
	x.rx = r->rx;
	x.rx_cap = sizeof(r->rx);
	x.timeout = K_USEC(MAX(wait_us, (uint32_t)FELICA_FWT_FRAME_MS * 1000U));
	ret = r->io->xchg(r->io->ctx, &x);
	if (ret != 0) {
		return ret;
	}
	if ((x.rx_len < 1U) || (x.rx_last_bits != 0U) || (r->rx[0] != (uint8_t)(cmd + 1U))) {
		return -EBADMSG;
	}
	if (with_idm) {
		if ((x.rx_len < (1U + FELICA_IDM_LEN)) ||
		    (memcmp(&r->rx[1], r->idm, FELICA_IDM_LEN) != 0)) {
			return -EBADMSG;
		}
		skip += FELICA_IDM_LEN;
	}
	*pay = &r->rx[skip];
	*pn = x.rx_len - skip;
	return 0;
}

static uint32_t wait_other(const struct run *r)
{
	return MAX(felica_mrt_us(r->pmm[PMM_REQ_SERVICE], 0U), felica_mrt_us(r->pmm[PMM_OTHER], 0U));
}

/* POLL with system code @p sc and request code @p rc. On 0 r->idm and r->pmm are the
 * card's.
 */
static int do_poll(struct run *r, uint16_t sc, uint8_t rc)
{
	const uint8_t par[4] = {(uint8_t)(sc >> 8), (uint8_t)(sc & 0xFFU), rc, 0x00U};
	const uint8_t *pay = NULL;
	size_t pn = 0U;
	int ret = xchg(r, FELICA_CMD_POLL, false, par, sizeof(par), POLL_SLOT_US, &pay, &pn);

	if ((ret == 0) && (pn < (FELICA_IDM_LEN + FELICA_PMM_LEN))) {
		ret = -EBADMSG;
	}
	if (ret == 0) {
		(void)memcpy(r->idm, pay, FELICA_IDM_LEN);
		(void)memcpy(r->pmm, &pay[FELICA_IDM_LEN], FELICA_PMM_LEN);
	}
	return ret;
}

/* ---- Lite ---- */

static int read_lite(struct run *r)
{
	struct felica_data *d = r->d;
	const uint32_t target = LITE_TARGET;
	uint16_t blk = 0U;
	uint16_t single_until = 0U;

	while ((uint32_t)blk < target) {
		uint8_t nb = (uint8_t)MIN((uint32_t)FELICA_READ_BLOCKS_MAX, target - blk);
		uint8_t par[PAR_MAX];
		const uint8_t *pay = NULL;
		size_t pn = 0U;
		size_t k = 0U;
		bool group_ok;
		int ret;

		if (blk < single_until) {
			nb = 1U;
		}
		par[k++] = 1U; /* one service */
		par[k++] = LITE_RO_LO;
		par[k++] = LITE_RO_HI;
		par[k++] = nb;
		for (uint8_t i = 0U; i < nb; i++) {
			par[k++] = 0x80U; /* two-byte list element, access mode 0 */
			par[k++] = felica_lite_number((uint8_t)(blk + i));
		}
		ret = xchg(r, FELICA_CMD_READ, true, par, k, felica_mrt_us(r->pmm[PMM_READ], nb),
			   &pay, &pn);
		if (ret != 0) {
			return ret;
		}
		if (pn < 2U) {
			return -EBADMSG;
		}
		group_ok = (pay[0] == SF_OK) && (pay[1] == SF_OK);
		if (group_ok && ((pn != (3U + ((size_t)nb * FELICA_BLOCK_LEN))) || (pay[2] != nb))) {
			return -EBADMSG; /* "read" with a wrong length or count: garbled */
		}
		if (group_ok) {
			for (uint8_t i = 0U; i < nb; i++) {
				struct felica_block *b = &d->lite[blk + i];

				b->sf1 = SF_OK;
				b->sf2 = SF_OK;
				(void)memcpy(b->data, &pay[3U + ((size_t)i * FELICA_BLOCK_LEN)],
					     FELICA_BLOCK_LEN);
			}
			d->blocks_read = (uint8_t)(d->blocks_read + nb);
			d->blocks_total = (uint8_t)(d->blocks_total + nb);
			blk = (uint16_t)(blk + nb);
		} else if (nb > 1U) {
			/* One block of the group is refused: read them one at a time. */
			single_until = (uint16_t)(blk + nb);
		} else {
			struct felica_block *b = &d->lite[blk];

			(void)memset(b, 0, sizeof(*b));
			b->sf1 = pay[0];
			b->sf2 = pay[1];
			d->blocks_total++;
			blk++;
		}
	}
	if (target < FELICA_LITE_BLOCKS) {
		trunc_inc(d);
	}
	return 0;
}

/* ---- Standard ---- */

/* The tree of system @p s by Search Service Code, from cursor 0 until FFFF, a ceiling or 1024
 * nodes. @p silent: the card does not answer the command at all (no services known).
 */
static int search_tree(struct run *r, struct felica_system *s, bool *silent)
{
	struct felica_data *d = r->d;

	*silent = false;
	for (uint16_t cursor = 0U; cursor < SEARCH_MAX; cursor++) {
		const uint8_t par[2] = {(uint8_t)(cursor & 0xFFU), (uint8_t)(cursor >> 8)};
		const uint8_t *pay = NULL;
		size_t pn = 0U;
		uint16_t code;
		bool area;
		int ret = xchg(r, FELICA_CMD_SEARCH_SERVICE, true, par, sizeof(par), wait_other(r),
			       &pay, &pn);

		if (ret == -ETIMEDOUT) {
			*silent = true; /* a card without Search Service Code */
			return 0;
		}
		if (ret != 0) {
			return ret;
		}
		if ((pn != 2U) && (pn != 4U)) {
			return -EBADMSG; /* a garbled reply is not the end of the tree */
		}
		code = (uint16_t)((uint16_t)pay[0] | ((uint16_t)pay[1] << 8));
		if (code == 0xFFFFU) {
			return 0;
		}
		area = (pn == 4U);
		if (area && (s->area_count < (uint8_t)CONFIG_MIMC_FELICA_MAX_AREAS)) {
			struct felica_area *a = &s->area[s->area_count];

			a->code = code;
			a->end = (uint16_t)((uint16_t)pay[2] | ((uint16_t)pay[3] << 8));
			a->first = s->service_count;
			a->last = 0U;
			a->key_version = FELICA_KEY_VERSION_UNKNOWN;
			s->area_count++;
		} else if (!area && (s->service_count < (uint8_t)CONFIG_MIMC_FELICA_MAX_SERVICES)) {
			struct felica_service *sv = &s->service[s->service_count];

			sv->code = code;
			sv->attr = (uint8_t)(code & 0x3FU);
			sv->key_version = FELICA_KEY_VERSION_UNKNOWN;
			if (s->area_count > 0U) {
				s->area[s->area_count - 1U].last = s->service_count;
			}
			s->service_count++;
		} else {
			trunc_inc(d); /* a ceiling: the rest of the tree is dropped */
			return 0;
		}
	}
	trunc_inc(d);
	return 0;
}

/* One block of the public service @p sv of system @p s. @return 1 a block was kept, 0 no
 * more blocks here, or an error
 */
static int read_public_block(struct run *r, struct felica_system *s,
			     const struct felica_service *sv, uint16_t blk)
{
	struct felica_data *d = r->d;
	const uint8_t par[6] = {1U,
				(uint8_t)(sv->code & 0xFFU),
				(uint8_t)(sv->code >> 8),
				1U,
				0x80U,
				(uint8_t)blk};
	const uint8_t *pay = NULL;
	size_t pn = 0U;
	int ret = xchg(r, FELICA_CMD_READ, true, par, sizeof(par),
		       felica_mrt_us(r->pmm[PMM_READ], 1U), &pay, &pn);

	if (ret != 0) {
		return ret;
	}
	if (pn < 2U) {
		return -EBADMSG;
	}
	if ((pay[0] != SF_OK) || (pay[1] != SF_OK)) {
		return 0; /* status flags other than 00 00: no more blocks here */
	}
	if ((pn != (3U + FELICA_BLOCK_LEN)) || (pay[2] != 1U)) {
		return -EBADMSG; /* "read" with a wrong length or count */
	}
	if (d->public_count >= (uint16_t)CONFIG_MIMC_FELICA_MAX_PUBLIC_BLOCKS) {
		trunc_inc(d); /* one more block exists: the ceiling dropped it */
		return 0;
	}
	{
		struct felica_public_block *b = &d->pub[d->public_count];

		b->service_code = sv->code;
		b->index = (uint8_t)blk;
		b->block.sf1 = SF_OK;
		b->block.sf2 = SF_OK;
		(void)memcpy(b->block.data, &pay[3], FELICA_BLOCK_LEN);
	}
	d->public_count++;
	s->public_count++;
	return 1;
}

/* The blocks of every public service of @p s; a service that needs a key is not read. */
static int read_public(struct run *r, struct felica_system *s)
{
	for (uint8_t i = 0U; i < s->service_count; i++) {
		const struct felica_service *sv = &s->service[i];

		if ((sv->attr & FELICA_ATTR_PUBLIC) == 0U) {
			continue;
		}
		for (uint16_t blk = 0U; blk < BLOCK_MAX; blk++) {
			const int ret = read_public_block(r, s, sv, blk);

			if (ret < 0) {
				return ret;
			}
			if (ret == 0) {
				break;
			}
		}
	}
	return 0;
}

/* One system: a POLL with its code (a silent system is left empty), its tree, its public blocks. */
static int read_system(struct run *r, uint8_t idx)
{
	struct felica_system *s = &r->d->system[idx];
	bool silent = false;
	int ret = do_poll(r, s->code, 0x00U);

	if (ret == -ETIMEDOUT) {
		return 0; /* this system does not answer: leave it empty */
	}
	if (ret == 0) {
		ret = search_tree(r, s, &silent);
	}
	if ((ret == 0) && !silent) {
		ret = read_public(r, s);
	}
	return ret;
}

static int read_standard(struct run *r)
{
	struct felica_data *d = r->d;
	const uint8_t *pay = NULL;
	size_t pn = 0U;
	int ret = xchg(r, FELICA_CMD_REQUEST_SYSTEM, true, NULL, 0U, wait_other(r), &pay, &pn);
	uint8_t n;

	if (ret != 0) {
		return ret;
	}
	n = (pn >= 1U) ? pay[0] : 0U;
	if ((pn < 1U) || (pn < (1U + (2U * (size_t)n)))) {
		return -EBADMSG;
	}
	if (n == 0U) {
		d->workflow = FELICA_WORKFLOW_UNKNOWN;
		return 0;
	}
	for (uint8_t i = 0U; i < n; i++) {
		if (i < (uint8_t)CONFIG_MIMC_FELICA_MAX_SYSTEMS) {
			struct felica_system *s = &d->system[i];

			s->code = (uint16_t)(((uint16_t)pay[1U + (2U * i)] << 8) | pay[2U + (2U * i)]);
			s->key_version = FELICA_KEY_VERSION_UNKNOWN;
			d->system_count = (uint8_t)(i + 1U);
		} else {
			trunc_inc(d);
		}
	}
	for (uint8_t i = 0U; (i < d->system_count) && (ret == 0); i++) {
		ret = read_system(r, i);
	}
	return ret;
}

int felica_nfcs_read(const struct mimc_nfcs_io *io, struct felica_data *d)
{
	uint8_t idm[FELICA_IDM_LEN];
	int ret;

	(void)memcpy(idm, d->idm, sizeof(idm));
	felica_reset(d);
	(void)memcpy(d->idm, idm, sizeof(idm));
	run.io = io;
	run.d = d;
	(void)memcpy(run.idm, idm, sizeof(idm));
	ret = do_poll(&run, FELICA_SYSTEM_ANY, 0x01U);
	if ((ret == 0) && (memcmp(run.idm, idm, sizeof(idm)) != 0)) {
		ret = -ENODEV; /* another card answered */
	}
	if (ret != 0) {
		return ret;
	}
	(void)memcpy(d->pmm, run.pmm, sizeof(d->pmm));
	d->workflow = felica_workflow_by_pmm(d->pmm);
	if (d->workflow == FELICA_WORKFLOW_LITE) {
		ret = read_lite(&run);
	} else if (d->workflow == FELICA_WORKFLOW_STANDARD) {
		ret = read_standard(&run);
	} else {
		ret = 0; /* a card we do not read: IDm and PMm only */
	}
	return ret;
}
