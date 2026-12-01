/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* ISO/IEC 15693-3 card model and frame helpers, re-derived from the standard
 * (Flipper iso15693_3.c is the behaviour reference for the model fields). */

#include <errno.h>
#include <string.h>

#include <zephyr/sys/__assert.h>
#include <zephyr/sys/util.h>

#include <mimc/protocols/iso15693_3.h>

#include "util/mimc_crc.h"
#include "protocols/mimc_protocols.h"
#include "protocols/mimc_protocols_test_support.h"

BUILD_ASSERT(CONFIG_MIMC_ISO15693_3_MAX_BLOCKS <= 256, "block index is one byte");

void iso15693_3_reset(struct iso15693_3_data *d)
{
	__ASSERT_NO_MSG(d != NULL);
	(void)memset(d, 0, sizeof(*d));
}

#if defined(CONFIG_MIMC_PROTOCOLS_TEST_SUPPORT)
void iso15693_3_copy(struct iso15693_3_data *dst, const struct iso15693_3_data *src)
{
	__ASSERT_NO_MSG((dst != NULL) && (src != NULL));
	(void)memcpy(dst, src, sizeof(*dst));
}
#endif

bool iso15693_3_is_equal(const struct iso15693_3_data *a, const struct iso15693_3_data *b)
{
	bool eq;

	__ASSERT_NO_MSG((a != NULL) && (b != NULL));

	eq = (memcmp(a->uid, b->uid, sizeof(a->uid)) == 0) && (a->dsfid == b->dsfid) &&
	     (a->afi == b->afi) && (a->ic_ref == b->ic_ref) && (a->has_dsfid == b->has_dsfid) &&
	     (a->has_afi == b->has_afi) && (a->has_ic_ref == b->has_ic_ref) &&
	     (a->lock_dsfid == b->lock_dsfid) && (a->lock_afi == b->lock_afi) &&
	     (a->block_count == b->block_count) && (a->block_size == b->block_size) &&
	     (a->blocks_read == b->blocks_read);
	if (eq) {
		const size_t nb = MIN((size_t)a->blocks_read,
				      (size_t)CONFIG_MIMC_ISO15693_3_MAX_BLOCKS);
		const size_t nd = MIN(nb * (size_t)a->block_size, sizeof(a->data));

		eq = (memcmp(a->data, b->data, nd) == 0) &&
		     (memcmp(a->security, b->security, nb) == 0);
	}
	return eq;
}

/* The request, with its CRC16. ISO15693_3_REQ_MAX counts the CRC16 the frame carries on the
 * air. */
int iso15693_3_req_build(struct mimc_buf *tx, uint8_t flags, uint8_t cmd, const uint8_t *uid,
			 const uint8_t *params, size_t n)
{
	const bool custom = (cmd >= ISO15693_3_CMD_CUSTOM_START);
	const size_t uid_bytes = (uid != NULL) ? (size_t)ISO15693_3_UID_LEN : 0U;
	const size_t total = (size_t)2U + uid_bytes + n + (size_t)MIMC_CRC_B_SIZE;
	size_t first = 0U;
	int ret;

	__ASSERT_NO_MSG(tx != NULL);

	if (total > ISO15693_3_REQ_MAX) {
		return -EMSGSIZE;
	}
	if ((custom && ((params == NULL) || (n == 0U))) || ((params == NULL) && (n != 0U))) {
		return -EINVAL;
	}
	mimc_buf_reset(tx);
	ret = mimc_buf_append_byte(tx, flags);
	if (ret == 0) {
		ret = mimc_buf_append_byte(tx, cmd);
	}
	if ((ret == 0) && custom) {
		ret = mimc_buf_append_byte(tx, params[0]);
		first = 1U;
	}
	for (size_t i = 0U; (ret == 0) && (uid != NULL) && (i < ISO15693_3_UID_LEN); i++) {
		ret = mimc_buf_append_byte(tx, uid[ISO15693_3_UID_LEN - 1U - i]);
	}
	if ((ret == 0) && (n > first)) {
		ret = mimc_buf_append(tx, &params[first], n - first);
	}
	if (ret == 0) {
		ret = mimc_crc_b_append(tx);
	}
	return ret;
}

/* The response, CRC16 included. */
int iso15693_3_rsp_parse(const struct mimc_buf *rx, uint8_t *err, const uint8_t **payload,
			 size_t *n)
{
	const size_t crc_len = MIMC_CRC_B_SIZE;
	const uint8_t *d;
	size_t len;

	__ASSERT_NO_MSG((rx != NULL) && (err != NULL) && (payload != NULL) && (n != NULL));

	len = mimc_buf_size_bytes(rx);
	if (((mimc_buf_size_bits(rx) % 8U) != 0U) || (len < (1U + crc_len))) {
		return -EBADMSG;
	}
	if (!mimc_crc_b_check(rx)) {
		return -EIO;
	}
	d = mimc_buf_cdata(rx);
	len -= crc_len;
	*err = 0U;
	*payload = NULL;
	*n = 0U;
	if ((d[0] & ISO15693_3_RESP_FLAG_ERROR) != 0U) {
		*err = (len >= 2U) ? d[1] : (uint8_t)ISO15693_3_ERR_UNKNOWN;
		if (*err == 0U) {
			*err = (uint8_t)ISO15693_3_ERR_UNKNOWN;
		}
	} else {
		*payload = &d[1];
		*n = len - 1U;
	}
	return 0;
}

/* The protocol-table entry (protocols/mimc_protocols.h). */
static const uint8_t *iso15693_3_uid(const union mimc_protocol_data *d, size_t *len)
{
	*len = ISO15693_3_UID_LEN;
	return d->iso15693_3.uid;
}

static bool iso15693_3_equal(const union mimc_protocol_data *a, const union mimc_protocol_data *b)
{
	return iso15693_3_is_equal(&a->iso15693_3, &b->iso15693_3);
}

static void iso15693_3_entry_reset(union mimc_protocol_data *d)
{
	iso15693_3_reset(&d->iso15693_3);
}

const struct mimc_protocol_entry iso15693_3_entry = {
	.id = MIMC_PROTOCOL_ISO15693_3,
	.uid = iso15693_3_uid,
	.is_equal = iso15693_3_equal,
	.reset = iso15693_3_entry_reset,
};
