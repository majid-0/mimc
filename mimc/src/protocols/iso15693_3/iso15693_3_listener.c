/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* ISO/IEC 15693-3 card emulation, from the standard (10.3 and the
 * command descriptions); Flipper iso15693_3_listener_i.c is the behaviour
 * reference for the command set. Differences: no callbacks (the child's gates
 * are plain data), no EOF-wait for the option flag (the frame is decoded; the
 * reply is sent at once), the quiet state answers addressed requests only (as
 * the standard), a READ MULTIPLE BLOCKS over 128 reply bytes is not answered
 * (as a SLIX2 does), 16-slot inventory rounds are answered at once (the slot
 * EOFs are below the decoded frame). */

#include <errno.h>
#include <string.h>

#include <zephyr/sys/__assert.h>
#include <zephyr/sys/util.h>

#include <mimc/mimc_types.h>

#include "util/mimc_crc.h"
#include "protocols/iso15693_3/iso15693_3_listener.h"
#include "protocols/mimc_protocol_listen.h"

#define IGNORE 0x100 /* handler result: no reply */

#define MFG_BYTE_INDEX   1U /* the manufacturer byte of the model UID: E0 MM ... */
#define SECURITY_LOCKED  0x01U

/* ---- helpers ---- */

static bool uid_matches(const struct iso15693_3_data *c, const uint8_t *air)
{
	bool eq = true;

	for (size_t i = 0U; i < ISO15693_3_UID_LEN; i++) {
		eq = eq && (c->uid[i] == air[ISO15693_3_UID_LEN - 1U - i]);
	}
	return eq;
}

static bool is_locked(const struct iso15693_3_listener *l, uint16_t b)
{
	return (l->card->security[b] & SECURITY_LOCKED) != 0U;
}

static bool gated(const struct iso15693_3_listener *l, uint16_t b, bool write)
{
	const uint8_t area = (b >= l->protect_from) ? (write ? ISO15693_3_PROT_WH
							     : ISO15693_3_PROT_RH)
						    : (write ? ISO15693_3_PROT_WL
							     : ISO15693_3_PROT_RL);
	const bool unlocked = write ? l->write_unlocked : l->read_unlocked;

	return ((l->protect_cond & area) != 0U) && !unlocked;
}

static bool write_gated(const struct iso15693_3_listener *l, uint16_t b)
{
	return gated(l, b, true) || gated(l, b, false);
}

static uint8_t *block_at(struct iso15693_3_listener *l, uint16_t b)
{
	return &l->card->data[(size_t)b * l->card->block_size];
}

static int put(struct iso15693_3_listener *l, const uint8_t *b, size_t n)
{
	return (mimc_buf_append(&l->tx, b, n) == 0) ? 0 : (int)ISO15693_3_ERR_UNKNOWN;
}

static int put_uid(struct iso15693_3_listener *l)
{
	int ret = 0;

	for (size_t i = 0U; (ret == 0) && (i < ISO15693_3_UID_LEN); i++) {
		ret = (mimc_buf_append_byte(&l->tx, l->card->uid[ISO15693_3_UID_LEN - 1U - i]) == 0)
			      ? 0
			      : (int)ISO15693_3_ERR_UNKNOWN;
	}
	return ret;
}

/* ---- command handlers: args after the UID; 0 reply (payload in tx), IGNORE,
 * or an error code ---- */

static int h_inventory(struct iso15693_3_listener *l, const uint8_t *a, size_t n, uint8_t flags)
{
	const struct iso15693_3_data *c = l->card;
	const bool with_afi = ((flags & ISO15693_3_FLAG_AFI) != 0U);
	const size_t off = with_afi ? 1U : 0U;
	size_t mask_len;
	size_t mask_bytes;
	bool match = true;
	int ret = IGNORE;

	if (n < (off + 1U)) {
		return IGNORE;
	}
	mask_len = a[off];
	mask_bytes = (mask_len + 7U) / 8U;
	if ((n != (off + 1U + mask_bytes)) || (mask_len > 64U)) {
		return IGNORE;
	}
	if (with_afi && (a[0] != 0U)) {
		match = c->has_afi && (a[0] == c->afi);
	}
	for (size_t i = 0U; match && (i < mask_len); i++) {
		/* bit i of the UID as sent: byte i / 8 of the LSB-first UID, bit i % 8 */
		const uint8_t air = c->uid[ISO15693_3_UID_LEN - 1U - (i / 8U)];
		const uint8_t want = a[off + 1U + (i / 8U)];

		match = (((air >> (i % 8U)) & 1U) == ((want >> (i % 8U)) & 1U));
	}
	if (match) {
		const uint8_t dsfid = c->has_dsfid ? c->dsfid : 0U;

		ret = put(l, &dsfid, 1U);
		if (ret == 0) {
			ret = put_uid(l);
		}
	}
	return ret;
}

static int h_read_block(struct iso15693_3_listener *l, const uint8_t *a, size_t n, uint8_t flags)
{
	int ret = ISO15693_3_ERR_FORMAT;

	if (n == 1U) {
		ret = ISO15693_3_ERR_BLOCK_NA;
		if (a[0] < l->card->blocks_read) {
			ret = ISO15693_3_ERR_UNKNOWN;
			if (!gated(l, a[0], false)) {
				ret = 0;
				if ((flags & ISO15693_3_FLAG_OPTION) != 0U) {
					ret = put(l, &l->card->security[a[0]], 1U);
				}
				if (ret == 0) {
					ret = put(l, block_at(l, a[0]), l->card->block_size);
				}
			}
		}
	}
	return ret;
}

static int h_write_block(struct iso15693_3_listener *l, const uint8_t *a, size_t n,
			 uint8_t flags)
{
	int ret = ISO15693_3_ERR_FORMAT;

	ARG_UNUSED(flags);
	if (n == (1U + (size_t)l->card->block_size)) {
		ret = ISO15693_3_ERR_BLOCK_NA;
		if (a[0] < l->card->blocks_read) {
			if (is_locked(l, a[0])) {
				ret = ISO15693_3_ERR_LOCKED;
			} else if (write_gated(l, a[0])) {
				ret = ISO15693_3_ERR_UNKNOWN;
			} else {
				(void)memcpy(block_at(l, a[0]), &a[1], l->card->block_size);
				l->dirty = true;
				ret = 0;
			}
		}
	}
	return ret;
}

static int h_lock_block(struct iso15693_3_listener *l, const uint8_t *a, size_t n, uint8_t flags)
{
	int ret = ISO15693_3_ERR_FORMAT;

	ARG_UNUSED(flags);
	if (n == 1U) {
		ret = ISO15693_3_ERR_BLOCK_NA;
		if (a[0] < l->card->blocks_read) {
			if (is_locked(l, a[0])) {
				ret = ISO15693_3_ERR_ALREADY_LOCKED;
			} else if (write_gated(l, a[0])) {
				ret = ISO15693_3_ERR_UNKNOWN;
			} else {
				l->card->security[a[0]] |= SECURITY_LOCKED;
				l->dirty = true;
				ret = 0;
			}
		}
	}
	return ret;
}

static int h_read_multi(struct iso15693_3_listener *l, const uint8_t *a, size_t n, uint8_t flags)
{
	const bool sec = ((flags & ISO15693_3_FLAG_OPTION) != 0U);
	size_t nb;
	int ret = ISO15693_3_ERR_FORMAT;

	if (n != 2U) {
		return ret;
	}
	nb = (size_t)a[1] + 1U;
	if (((size_t)a[0] + nb) > l->card->blocks_read) {
		return ISO15693_3_ERR_BLOCK_NA;
	}
	if ((nb * ((size_t)l->card->block_size + (sec ? 1U : 0U))) > ISO15693_3_READ_CHUNK_MAX) {
		return IGNORE;
	}
	for (size_t i = 0U; i < nb; i++) {
		if (gated(l, (uint16_t)(a[0] + i), false)) {
			return ISO15693_3_ERR_UNKNOWN;
		}
	}
	ret = 0;
	for (size_t i = 0U; (ret == 0) && (i < nb); i++) {
		const uint16_t b = (uint16_t)(a[0] + i);

		if (sec) {
			ret = put(l, &l->card->security[b], 1U);
		}
		if (ret == 0) {
			ret = put(l, block_at(l, b), l->card->block_size);
		}
	}
	return ret;
}

static int h_write_multi(struct iso15693_3_listener *l, const uint8_t *a, size_t n,
			 uint8_t flags)
{
	const size_t bs = l->card->block_size;
	size_t nb;

	ARG_UNUSED(flags);
	if (n < 3U) {
		return ISO15693_3_ERR_FORMAT;
	}
	nb = (size_t)a[1] + 1U;
	if ((n - 2U) != (nb * bs)) {
		return ISO15693_3_ERR_FORMAT;
	}
	if (((size_t)a[0] + nb) > l->card->blocks_read) {
		return ISO15693_3_ERR_BLOCK_NA;
	}
	for (size_t i = 0U; i < nb; i++) {
		if (is_locked(l, (uint16_t)(a[0] + i))) {
			return ISO15693_3_ERR_LOCKED;
		}
		if (write_gated(l, (uint16_t)(a[0] + i))) {
			return ISO15693_3_ERR_UNKNOWN;
		}
	}
	for (size_t i = 0U; i < nb; i++) {
		(void)memcpy(block_at(l, (uint16_t)(a[0] + i)), &a[2U + (i * bs)], bs);
	}
	l->dirty = true;
	return 0;
}

static int h_get_system_info(struct iso15693_3_listener *l, const uint8_t *a, size_t n,
			     uint8_t flags)
{
	const struct iso15693_3_data *c = l->card;
	uint8_t info = 0U;
	int ret;

	ARG_UNUSED(a);
	ARG_UNUSED(n);
	ARG_UNUSED(flags);
	info |= c->has_dsfid ? ISO15693_3_SYSINFO_DSFID : 0U;
	info |= c->has_afi ? ISO15693_3_SYSINFO_AFI : 0U;
	info |= (c->block_count != 0U) ? ISO15693_3_SYSINFO_MEMORY : 0U;
	info |= c->has_ic_ref ? ISO15693_3_SYSINFO_IC_REF : 0U;
	ret = put(l, &info, 1U);
	if (ret == 0) {
		ret = put_uid(l);
	}
	if ((ret == 0) && c->has_dsfid) {
		ret = put(l, &c->dsfid, 1U);
	}
	if ((ret == 0) && c->has_afi) {
		ret = put(l, &c->afi, 1U);
	}
	if ((ret == 0) && (c->block_count != 0U)) {
		const uint8_t mem[2] = {(uint8_t)(c->block_count - 1U),
					(uint8_t)(c->block_size - 1U)};

		ret = put(l, mem, sizeof(mem));
	}
	if ((ret == 0) && c->has_ic_ref) {
		ret = put(l, &c->ic_ref, 1U);
	}
	return ret;
}

static int h_get_security(struct iso15693_3_listener *l, const uint8_t *a, size_t n,
			  uint8_t flags)
{
	size_t nb;

	ARG_UNUSED(flags);
	if (n != 2U) {
		return ISO15693_3_ERR_FORMAT;
	}
	nb = (size_t)a[1] + 1U;
	if (((size_t)a[0] + nb) > l->card->blocks_read) {
		return ISO15693_3_ERR_BLOCK_NA;
	}
	return put(l, &l->card->security[a[0]], nb);
}

/* WRITE/LOCK of AFI or DSFID. */
static int h_afi_dsfid(struct iso15693_3_listener *l, uint8_t cmd, const uint8_t *a, size_t n)
{
	struct iso15693_3_data *c = l->card;
	const bool is_afi = (cmd == ISO15693_3_CMD_WRITE_AFI) || (cmd == ISO15693_3_CMD_LOCK_AFI);
	const bool lock = (cmd == ISO15693_3_CMD_LOCK_AFI) || (cmd == ISO15693_3_CMD_LOCK_DSFID);
	bool *locked = is_afi ? &c->lock_afi : &c->lock_dsfid;
	const bool has = is_afi ? c->has_afi : c->has_dsfid;
	int ret = ISO15693_3_ERR_NOT_SUPPORTED;

	if (has) {
		ret = ISO15693_3_ERR_FORMAT;
		if (n == (lock ? 0U : 1U)) {
			if (lock) {
				ret = *locked ? (int)ISO15693_3_ERR_ALREADY_LOCKED : 0;
				*locked = true;
			} else if (*locked) {
				ret = ISO15693_3_ERR_LOCKED;
			} else {
				*(is_afi ? &c->afi : &c->dsfid) = a[0];
				ret = 0;
			}
			l->dirty = l->dirty || (ret == 0);
		}
	}
	return ret;
}

static int h_state(struct iso15693_3_listener *l, uint8_t cmd, bool addressed)
{
	int ret = IGNORE;

	if (cmd == ISO15693_3_CMD_STAY_QUIET) {
		if (addressed) {
			l->state = ISO15693_3_LISTENER_QUIET;
		}
	} else if (cmd == ISO15693_3_CMD_SELECT) {
		if (addressed) {
			l->state = ISO15693_3_LISTENER_SELECTED;
			ret = 0;
		}
	} else {
		l->state = ISO15693_3_LISTENER_READY; /* RESET TO READY */
		ret = 0;
	}
	return ret;
}

static int run_command(struct iso15693_3_listener *l, uint8_t flags, uint8_t cmd,
		       const uint8_t *a, size_t n, bool addressed)
{
	int ret;

	switch (cmd) {
	case ISO15693_3_CMD_STAY_QUIET:
	case ISO15693_3_CMD_SELECT:
	case ISO15693_3_CMD_RESET_TO_READY:
		ret = h_state(l, cmd, addressed);
		break;
	case ISO15693_3_CMD_READ_BLOCK:
		ret = h_read_block(l, a, n, flags);
		break;
	case ISO15693_3_CMD_WRITE_BLOCK:
		ret = h_write_block(l, a, n, flags);
		break;
	case ISO15693_3_CMD_LOCK_BLOCK:
		ret = h_lock_block(l, a, n, flags);
		break;
	case ISO15693_3_CMD_READ_MULTI:
		ret = h_read_multi(l, a, n, flags);
		break;
	case ISO15693_3_CMD_WRITE_MULTI:
		ret = h_write_multi(l, a, n, flags);
		break;
	case ISO15693_3_CMD_WRITE_AFI:
	case ISO15693_3_CMD_LOCK_AFI:
	case ISO15693_3_CMD_WRITE_DSFID:
	case ISO15693_3_CMD_LOCK_DSFID:
		ret = h_afi_dsfid(l, cmd, a, n);
		break;
	case ISO15693_3_CMD_GET_SYSTEM_INFO:
		ret = h_get_system_info(l, a, n, flags);
		break;
	case ISO15693_3_CMD_GET_BLOCKS_SECURITY:
		ret = h_get_security(l, a, n, flags);
		break;
	default:
		ret = ISO15693_3_ERR_NOT_SUPPORTED;
		break;
	}
	return ret;
}

/* Does a non-inventory request reach this card in its state? */
static bool state_accepts(const struct iso15693_3_listener *l, uint8_t flags)
{
	const bool sel = ((flags & ISO15693_3_FLAG_SELECT) != 0U);
	const bool addr = ((flags & ISO15693_3_FLAG_ADDRESS) != 0U);
	bool ok = !(sel && addr); /* a request is addressed or selected, not both */

	if (l->state == ISO15693_3_LISTENER_QUIET) {
		ok = ok && addr;
	} else if (l->state == ISO15693_3_LISTENER_READY) {
		ok = ok && !sel;
	} else {
		/* selected: everything */
	}
	return ok;
}

/* Answer or drop one request in l->rx (flags, cmd, ...), CRC already removed. */
static int dispatch(struct iso15693_3_listener *l)
{
	const uint8_t *d = mimc_buf_cdata(&l->rx);
	const size_t len = mimc_buf_size_bytes(&l->rx);
	const uint8_t flags = d[0];
	const uint8_t cmd = d[1];
	const bool inventory = ((flags & ISO15693_3_FLAG_INVENTORY) != 0U);
	const bool custom = (cmd >= ISO15693_3_CMD_CUSTOM_START);
	const bool addressed = !inventory && ((flags & ISO15693_3_FLAG_ADDRESS) != 0U);
	size_t off = 2U;
	int ret;

	bool ignored;

	if (inventory) {
		ignored = (l->state == ISO15693_3_LISTENER_QUIET);
	} else {
		ignored = !state_accepts(l, flags);
	}
	if (ignored) {
		return 0;
	}
	if (l->privacy && !custom) {
		return 0;
	}
	if (custom) {
		if ((len < 3U) || (d[2] != l->card->uid[MFG_BYTE_INDEX])) {
			return 0;
		}
		off = 3U;
	}
	if (addressed) {
		if (len < (off + ISO15693_3_UID_LEN)) {
			return 0;
		}
		if (!uid_matches(l->card, &d[off])) {
			if ((cmd == ISO15693_3_CMD_SELECT) &&
			    (l->state == ISO15693_3_LISTENER_SELECTED)) {
				l->state = ISO15693_3_LISTENER_READY; /* another card was selected */
			}
			return 0;
		}
		off += ISO15693_3_UID_LEN;
	}
	if (custom) {
		return 1;
	}
	mimc_buf_reset(&l->tx);
	(void)mimc_buf_append_byte(&l->tx, 0U); /* response flags */
	if (inventory) {
		ret = (cmd == ISO15693_3_CMD_INVENTORY) ? h_inventory(l, &d[off], len - off, flags)
							 : IGNORE;
	} else {
		ret = (cmd == ISO15693_3_CMD_INVENTORY)
			      ? IGNORE
			      : run_command(l, flags, cmd, &d[off], len - off, addressed);
	}
	if (ret == IGNORE) {
		return 0;
	}
	if (ret != 0) {
		(void)iso15693_3_listener_send_error(l, (uint8_t)ret);
	} else {
		(void)iso15693_3_listener_send(l, &l->tx);
	}
	return 0;
}

/* ---- public ---- */

static void bind(struct iso15693_3_listener *l)
{
	l->tx.data = l->tx_data;
	l->tx.parity = l->tx_parity;
	l->tx.capacity = (uint16_t)sizeof(l->tx_data);
	l->rx.data = l->rx_data;
	l->rx.parity = l->rx_parity;
	l->rx.capacity = (uint16_t)sizeof(l->rx_data);
}

int iso15693_3_listener_begin(struct iso15693_3_listener *l, struct iso15693_3_data *card,
			      uint8_t level, struct mimc_emul_params *params_out)
{
	__ASSERT_NO_MSG((l != NULL) && (card != NULL) && (params_out != NULL));

	if ((level != MIMC_LEVEL_RAW) ||
	    ((card->block_count != 0U) && (card->block_size == 0U)) ||
	    (card->block_size > ISO15693_3_BLOCK_SIZE_MAX) || (card->block_count > 256U) ||
	    (card->blocks_read > card->block_count) ||
	    (card->blocks_read > (uint16_t)CONFIG_MIMC_ISO15693_3_MAX_BLOCKS) ||
	    (((size_t)card->blocks_read * card->block_size) > sizeof(card->data))) {
		return -EINVAL;
	}
	(void)memset(l, 0, sizeof(*l));
	bind(l);
	l->card = card;
	l->state = ISO15693_3_LISTENER_READY;
	(void)memset(params_out, 0, sizeof(*params_out));
	params_out->tech = MIMC_TECH_V;
	params_out->uid_len = 0U;
	params_out->level = MIMC_LEVEL_RAW;
	return 0;
}

int iso15693_3_listener_rx(struct iso15693_3_listener *l, const struct mimc_emul_event *ev,
			   const struct mimc_buf **req, enum mimc_step *cmd)
{
	int ret = 0;

	if ((l == NULL) || (ev == NULL) || (req == NULL) || (cmd == NULL)) {
		return -EINVAL;
	}
	*req = NULL;
	*cmd = MIMC_STEP_CONTINUE;
	bind(l);
	switch (ev->type) {
	case MIMC_EMUL_EV_FIELD_ON:
	case MIMC_EMUL_EV_FIELD_OFF:
	case MIMC_EMUL_EV_ACTIVATED:
		l->state = ISO15693_3_LISTENER_READY; /* a field cycle drops quiet/selected */
		break;
	case MIMC_EMUL_EV_ABORTED:
		break;
	case MIMC_EMUL_EV_RX:
		if (ev->rx == NULL) {
			ret = -EINVAL;
		} else {
			/* MISRA 13.5: each step has a side effect, so one at a time */
			bool ok = ((mimc_buf_size_bits(ev->rx) % 8U) == 0U) &&
				  (mimc_buf_size_bytes(ev->rx) >= (2U + MIMC_CRC_B_SIZE));

			if (ok) {
				ok = mimc_crc_b_check(ev->rx);
			}
			if (ok) {
				ok = (mimc_buf_copy(&l->rx, ev->rx) == 0);
			}
			if (ok) {
				ok = (mimc_crc_b_trim(&l->rx) == 0);
			}
			if (ok) {
				ret = dispatch(l);
				if (ret == 1) {
					*req = &l->rx;
				}
			} /* else: bad CRC, too short or too long: dropped */
		}
		break;
	default:
		ret = -EINVAL;
		break;
	}
	return ret;
}

int iso15693_3_listener_send(struct iso15693_3_listener *l, struct mimc_buf *rsp)
{
	int ret;

	__ASSERT_NO_MSG((l != NULL) && (rsp != NULL));
	ret = mimc_crc_b_append(rsp);
	if ((ret == 0) && (l->capture != NULL)) {
		ret = mimc_buf_copy(l->capture, rsp); /* -EMSGSIZE: no room for the reply */
	} else if (ret == 0) {
		ret = mimc_emul_send(rsp);
	} else {
		/* no room for the CRC_B */
	}
	return ret;
}

int iso15693_3_listener_send_error(struct iso15693_3_listener *l, uint8_t code)
{
	const uint8_t b[2] = {ISO15693_3_RESP_FLAG_ERROR, code};
	int ret;

	__ASSERT_NO_MSG(l != NULL);
	bind(l);
	ret = mimc_buf_set(&l->tx, b, sizeof(b));
	return (ret == 0) ? iso15693_3_listener_send(l, &l->tx) : ret;
}

int iso15693_3_listener_req_params(const struct mimc_buf *req, const uint8_t **params, size_t *n)
{
	const uint8_t *d;
	size_t len;
	size_t off = 3U;

	__ASSERT_NO_MSG((req != NULL) && (params != NULL) && (n != NULL));
	len = mimc_buf_size_bytes(req);
	if (len < off) {
		return -EINVAL;
	}
	d = mimc_buf_cdata(req);
	if (d[1] < ISO15693_3_CMD_CUSTOM_START) {
		return -EINVAL;
	}
	if ((d[0] & ISO15693_3_FLAG_ADDRESS) != 0U) {
		off += ISO15693_3_UID_LEN;
	}
	if (len < off) {
		return -EINVAL;
	}
	*params = &d[off];
	*n = len - off;
	return 0;
}

/* The listen hooks L3 reads through protocols/mimc_protocol_listen.h. */
static int iso15693_3_listen_begin(void *ctx, struct mimc_card *dev, uint8_t level,
				   struct mimc_emul_params *params)
{
	return iso15693_3_listener_begin(ctx, &dev->data.iso15693_3, level, params);
}

/* Plain 15693: the parent answers every standard command from the model; a custom
 * command (the manufacturer code is a child's) is "not supported".
 */
static enum mimc_step iso15693_3_listen_step(void *ctx, const struct mimc_emul_event *ev)
{
	const struct mimc_buf *req = NULL;
	enum mimc_step cmd = MIMC_STEP_RESET;
	const int r = iso15693_3_listener_rx(ctx, ev, &req, &cmd);

	if (r == 1) {
		cmd = (iso15693_3_listener_send_error(ctx, ISO15693_3_ERR_NOT_SUPPORTED) == 0) ?
			      MIMC_STEP_CONTINUE :
			      MIMC_STEP_RESET;
	} else if (r < 0) {
		cmd = MIMC_STEP_RESET;
	} else {
		/* handled: cmd is set */
	}
	return cmd;
}

static bool iso15693_3_listen_dirty(const void *ctx)
{
	const struct iso15693_3_listener *l = ctx;

	return l->dirty;
}

const struct mimc_protocol_listen_ops iso15693_3_listen_ops = {
	.begin = iso15693_3_listen_begin,
	.step = iso15693_3_listen_step,
	.dirty = iso15693_3_listen_dirty,
};
