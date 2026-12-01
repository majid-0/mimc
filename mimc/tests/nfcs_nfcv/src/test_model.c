/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#include <errno.h>
#include <string.h>

#include <zephyr/ztest.h>

#include <mimc/protocols/iso15693_3.h>

#include "util/mimc_buf.h"
#include "util/mimc_crc.h"
#include "protocols/mimc_protocols_test_support.h"

MIMC_BUF_DEFINE(mtx, 255);
MIMC_BUF_DEFINE(mrx, 64);
static struct iso15693_3_data ma, mb;

static const uint8_t uid[8] = {0xE0, 0x04, 0x01, 0x08, 0x49, 0xD0, 0xDC, 0x81};

ZTEST_SUITE(iso15693_3_model, NULL, NULL, NULL, NULL, NULL);

ZTEST(iso15693_3_model, test_reset_copy_equal)
{
	static const uint8_t zero[sizeof(ma)];

	memset(&ma, 0xA5, sizeof(ma));
	iso15693_3_reset(&ma);
	zassert_mem_equal(&ma, zero, sizeof(ma));
	ma.block_count = 4U;
	ma.block_size = 4U;
	ma.blocks_read = 4U;
	ma.data[3] = 9U;
	ma.security[2] = 1U;
	iso15693_3_copy(&mb, &ma);
	zassert_true(iso15693_3_is_equal(&ma, &mb));
	mb.security[2] = 0U;
	zassert_false(iso15693_3_is_equal(&ma, &mb));
}

ZTEST(iso15693_3_model, test_is_equal_ignores_blocks_past_blocks_read)
{
	iso15693_3_reset(&ma);
	ma.block_count = 8U;
	ma.block_size = 4U;
	ma.blocks_read = 2U;
	iso15693_3_copy(&mb, &ma);
	mb.data[8] = 0x55U; /* block 2: not read */
	mb.security[2] = 1U;
	zassert_true(iso15693_3_is_equal(&ma, &mb));
	mb.data[7] = 0x55U; /* block 1: read */
	zassert_false(iso15693_3_is_equal(&ma, &mb));
	iso15693_3_copy(&mb, &ma);
	mb.blocks_read = 3U;
	zassert_false(iso15693_3_is_equal(&ma, &mb));
}

/* The C32 INVENTORY frame: 26 01 00 + CRC16, LSB first; the
 * CRC was computed independently (CRC-16/X-25, python). */
ZTEST(iso15693_3_model, test_inventory_kat)
{
	static const uint8_t mask_len = 0U;
	static const uint8_t want[5] = {0x26, 0x01, 0x00, 0xF6, 0x0A};

	zassert_ok(iso15693_3_req_build(&mtx, ISO15693_3_FLAGS_INVENTORY,
					ISO15693_3_CMD_INVENTORY, NULL, &mask_len, 1U));
	zassert_equal(mimc_buf_size_bytes(&mtx), sizeof(want));
	zassert_mem_equal(mimc_buf_cdata(&mtx), want, sizeof(want));
}

/* Addressed READ MULTIPLE BLOCKS: the UID goes LSB first (reversed model order). */
ZTEST(iso15693_3_model, test_addressed_read_multiple_kat)
{
	static const uint8_t params[2] = {0x00, 0x1F};
	static const uint8_t want[14] = {0x22, 0x23, 0x81, 0xDC, 0xD0, 0x49, 0x08,
					 0x01, 0x04, 0xE0, 0x00, 0x1F, 0x41, 0x8C};

	zassert_ok(iso15693_3_req_build(&mtx, ISO15693_3_FLAGS_ADDRESSED,
					ISO15693_3_CMD_READ_MULTI, uid, params, 2U));
	zassert_equal(mimc_buf_size_bytes(&mtx), sizeof(want));
	zassert_mem_equal(mimc_buf_cdata(&mtx), want, sizeof(want));
}

/* A custom command: params[0] (the manufacturer) goes before the UID. */
ZTEST(iso15693_3_model, test_custom_request_manufacturer_before_uid)
{
	static const uint8_t params[2] = {0x04, 0x77};

	zassert_ok(iso15693_3_req_build(&mtx, ISO15693_3_FLAGS_ADDRESSED, 0xAB, uid, params, 2U));
	zassert_equal(mimc_buf_size_bytes(&mtx), 2U + 1U + 8U + 1U + 2U);
	zassert_equal(mimc_buf_cdata(&mtx)[2], 0x04);
	zassert_equal(mimc_buf_cdata(&mtx)[3], 0x81);
	zassert_equal(mimc_buf_cdata(&mtx)[11], 0x77);
	zassert_equal(iso15693_3_req_build(&mtx, ISO15693_3_FLAGS_ADDRESSED, 0xAB, uid, NULL, 0U),
		      -EINVAL);
}

/* no request over 127 decoded bytes, CRC included. */
ZTEST(iso15693_3_model, test_req_build_bound_127)
{
	static const uint8_t big[130];

	zassert_ok(iso15693_3_req_build(&mtx, 0x02, 0x20, NULL, big, 123U)); /* 2 + 123 + 2 = 127 */
	zassert_equal(mimc_buf_size_bytes(&mtx), 127U);
	zassert_equal(iso15693_3_req_build(&mtx, 0x02, 0x20, NULL, big, 124U), -EMSGSIZE);
	zassert_ok(iso15693_3_req_build(&mtx, 0x22, 0x20, uid, big, 115U)); /* 2 + 8 + 115 + 2 */
	zassert_equal(iso15693_3_req_build(&mtx, 0x22, 0x20, uid, big, 116U), -EMSGSIZE);
	zassert_equal(iso15693_3_req_build(&mtx, 0x22, 0x20, uid, big, 126U), -EMSGSIZE);
}

ZTEST(iso15693_3_model, test_rsp_parse)
{
	static const uint8_t ok[] = {0x00, 0xAA, 0xBB};
	static const uint8_t er[] = {0x01, 0x10};
	const uint8_t *pl = NULL;
	size_t n = 99U;
	uint8_t err = 7U;

	zassert_ok(mimc_buf_set(&mrx, ok, sizeof(ok)));
	zassert_ok(mimc_crc_b_append(&mrx));
	zassert_ok(iso15693_3_rsp_parse(&mrx, &err, &pl, &n));
	zassert_equal(err, 0U);
	zassert_equal(n, 2U);
	zassert_equal(pl[1], 0xBB);

	zassert_ok(mimc_buf_set(&mrx, er, sizeof(er)));
	zassert_ok(mimc_crc_b_append(&mrx));
	zassert_ok(iso15693_3_rsp_parse(&mrx, &err, &pl, &n));
	zassert_equal(err, 0x10U);
	zassert_is_null(pl);

	mimc_buf_data(&mrx)[1] ^= 1U; /* bad CRC */
	zassert_equal(iso15693_3_rsp_parse(&mrx, &err, &pl, &n), -EIO);

	zassert_ok(mimc_buf_set(&mrx, ok, 2U)); /* flags + 1: shorter than flags + CRC? 2 bytes */
	zassert_equal(iso15693_3_rsp_parse(&mrx, &err, &pl, &n), -EBADMSG);
	zassert_ok(mimc_buf_set(&mrx, ok, 1U));
	zassert_ok(mimc_crc_b_append(&mrx)); /* flags 00 only: a well-formed empty payload */
	zassert_ok(iso15693_3_rsp_parse(&mrx, &err, &pl, &n));
	zassert_equal(n, 0U);
}

#include "protocols/iso15693_3/iso15693_3_listener.h"

/* The union rule (Global Constraints): the model must not outgrow 1104 B. */
ZTEST(iso15693_3_model, test_context_sizes)
{
	TC_PRINT("sizeof data %u listener %u\n", (unsigned int)sizeof(struct iso15693_3_data),
		 (unsigned int)sizeof(struct iso15693_3_listener));
	zassert_true(sizeof(struct iso15693_3_data) <= 1104U, "model over the union size");
}
