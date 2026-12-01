/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* A small ISO 15693-3 / SLIX card (vcard.h). ISO/IEC 15693-3 clause 10 for the commands, the
 * SL2S2602 datasheet for the NXP ones.
 */

#include <string.h>

#include <zephyr/sys/util.h>

#include "vcard.h"

#define FLAG_ADDRESSED 0x20U
#define FLAG_OPTION    0x40U
#define RSP_ERROR      0x01U

void vcard_init(struct vcard *c, const uint8_t uid[ISO15693_3_UID_LEN], const uint8_t *mem,
		const uint8_t *sec, uint16_t blocks, uint8_t bs)
{
	(void)memset(c, 0, sizeof(*c));
	(void)memcpy(c->uid, uid, ISO15693_3_UID_LEN);
	c->mem = mem;
	c->sec = sec;
	c->blocks = blocks;
	c->bs = bs;
	c->fail_from = UINT16_MAX;
}

/* The UID of an addressed request is on the air as it is in INVENTORY_RES: LSB first. */
static bool is_for_me(const struct vcard *c, const uint8_t *uid_air)
{
	for (size_t i = 0U; i < ISO15693_3_UID_LEN; i++) {
		if (uid_air[i] != c->uid[ISO15693_3_UID_LEN - 1U - i]) {
			return false;
		}
	}
	return true;
}

static enum nfcs_card_model_action reply(size_t n, size_t *rsp_bits)
{
	*rsp_bits = n * 8U;
	return NFCS_CARD_MODEL_SEND;
}

static enum nfcs_card_model_action error(uint8_t *rsp, uint8_t code, size_t *rsp_bits)
{
	rsp[0] = RSP_ERROR;
	rsp[1] = code;
	return reply(2U, rsp_bits);
}

static enum nfcs_card_model_action sysinfo(const struct vcard *c, uint8_t *rsp, size_t *rsp_bits)
{
	size_t n = 0U;
	uint8_t info = 0x04U; /* memory size */

	info |= c->has_dsfid ? 0x01U : 0U;
	info |= c->has_afi ? 0x02U : 0U;
	info |= c->has_ic ? 0x08U : 0U;
	rsp[n++] = 0x00U;
	rsp[n++] = info;
	for (size_t i = 0U; i < ISO15693_3_UID_LEN; i++) {
		rsp[n++] = c->uid[ISO15693_3_UID_LEN - 1U - i];
	}
	if (c->has_dsfid) {
		rsp[n++] = c->dsfid;
	}
	if (c->has_afi) {
		rsp[n++] = c->afi;
	}
	rsp[n++] = (uint8_t)(c->blocks - 1U);
	rsp[n++] = (uint8_t)(c->bs - 1U);
	if (c->has_ic) {
		rsp[n++] = c->ic;
	}
	return reply(n, rsp_bits);
}

/* READ SINGLE BLOCK (@p count 1) and READ MULTIPLE BLOCKS: the data of the blocks. */
static enum nfcs_card_model_action read_blocks(const struct vcard *c, uint16_t first,
					       uint16_t count, uint8_t *rsp, size_t rsp_cap,
					       size_t *rsp_bits)
{
	const size_t len = (size_t)count * c->bs;

	if (((size_t)first + count) > c->blocks) {
		return error(rsp, 0x10U, rsp_bits);
	}
	if ((((size_t)first + count) > c->fail_from) || ((1U + len) > rsp_cap)) {
		return error(rsp, 0x10U, rsp_bits);
	}
	rsp[0] = 0x00U;
	(void)memcpy(&rsp[1], &c->mem[(size_t)first * c->bs], len);
	return reply(1U + len, rsp_bits);
}

static enum nfcs_card_model_action security(const struct vcard *c, uint16_t first, uint16_t count,
					    uint8_t *rsp, size_t *rsp_bits)
{
	if (((size_t)first + count) > c->blocks) {
		return error(rsp, 0x10U, rsp_bits);
	}
	rsp[0] = 0x00U;
	(void)memcpy(&rsp[1], &c->sec[first], count);
	return reply(1U + count, rsp_bits);
}

static enum nfcs_card_model_action nxp(const struct vcard *c, uint8_t cmd, uint8_t *rsp,
				       size_t *rsp_bits)
{
	rsp[0] = 0x00U;
	if ((cmd == SLIX_CMD_GET_NXP_SYSTEM_INFO) && c->nxp_info) {
		(void)memcpy(&rsp[1], c->nxp, sizeof(c->nxp));
		return reply(1U + sizeof(c->nxp), rsp_bits);
	}
	if ((cmd == SLIX_CMD_READ_SIGNATURE) && c->has_sig) {
		const size_t n = c->short_sig ? (sizeof(c->sig) / 2U) : sizeof(c->sig);

		(void)memcpy(&rsp[1], c->sig, n);
		return reply(1U + n, rsp_bits);
	}
	return error(rsp, ISO15693_3_ERR_NOT_SUPPORTED, rsp_bits);
}

enum nfcs_card_model_action vcard_frame(void *user, const uint8_t *cmd, size_t cmd_len,
					uint8_t *rsp, size_t rsp_cap, size_t *rsp_bits)
{
	struct vcard *c = user;
	const uint8_t code = (cmd_len >= 2U) ? cmd[1] : 0U;
	/* flags, cmd, [manufacturer code of a custom command], UID, parameters */
	const size_t uid_at = (code >= ISO15693_3_CMD_CUSTOM_START) ? 3U : 2U;
	const uint8_t *p = &cmd[uid_at + ISO15693_3_UID_LEN];
	const size_t pn = (cmd_len > (uid_at + ISO15693_3_UID_LEN))
				  ? (cmd_len - uid_at - ISO15693_3_UID_LEN)
				  : 0U;

	c->total++;
	if (cmd_len < 2U) {
		return NFCS_CARD_MODEL_SILENT;
	}
	if (c->seen[code] < UINT8_MAX) {
		c->seen[code]++;
	}
	if (((cmd[0] & FLAG_ADDRESSED) == 0U) || (cmd_len < (uid_at + ISO15693_3_UID_LEN)) ||
	    !is_for_me(c, &cmd[uid_at])) {
		c->unaddressed++;
		return NFCS_CARD_MODEL_SILENT;
	}
	if (c->silent[code]) {
		return NFCS_CARD_MODEL_SILENT;
	}
	if (c->refuse[code] != 0U) {
		return error(rsp, c->refuse[code], rsp_bits);
	}
	switch (code) {
	case ISO15693_3_CMD_GET_SYSTEM_INFO:
		return sysinfo(c, rsp, rsp_bits);
	case ISO15693_3_CMD_READ_BLOCK:
		return (pn >= 1U) ? read_blocks(c, p[0], 1U, rsp, rsp_cap, rsp_bits)
				  : error(rsp, ISO15693_3_ERR_FORMAT, rsp_bits);
	case ISO15693_3_CMD_READ_MULTI:
		return (pn >= 2U) ? read_blocks(c, p[0], (uint16_t)(p[1] + 1U), rsp, rsp_cap, rsp_bits)
				  : error(rsp, ISO15693_3_ERR_FORMAT, rsp_bits);
	case ISO15693_3_CMD_GET_BLOCKS_SECURITY:
		return (pn >= 2U) ? security(c, p[0], (uint16_t)(p[1] + 1U), rsp, rsp_bits)
				  : error(rsp, ISO15693_3_ERR_FORMAT, rsp_bits);
	case SLIX_CMD_GET_NXP_SYSTEM_INFO:
	case SLIX_CMD_READ_SIGNATURE:
		return (cmd[2] == ISO15693_3_MFG_NXP)
			       ? nxp(c, code, rsp, rsp_bits)
			       : error(rsp, ISO15693_3_ERR_NOT_SUPPORTED, rsp_bits);
	default:
		return error(rsp, ISO15693_3_ERR_NOT_SUPPORTED, rsp_bits);
	}
}
