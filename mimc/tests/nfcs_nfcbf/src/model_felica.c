/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* Tier 1: the FeliCa model, the frame rules and the MRT formula. */

#include <errno.h>
#include <string.h>

#include <zephyr/ztest.h>

#include <mimc/protocols/felica.h>

#include "protocols/felica/felica_frame.h"
#include "protocols/felica/felica_listener.h"
#include "util/mimc_crc.h"

#define UNION_BOUND 1104U /* sizeof(struct mf_ultralight_data) at defaults */

/* JIS X 6319-4 / LEN = bytes - 2 (LEN counts itself and the payload,
 * not the CRC_F), for every command, and a frame past 255 is refused. */
ZTEST(felica_model, test_frame_len_rule)
{
	static const uint8_t cmds[] = {FELICA_CMD_POLL,         FELICA_CMD_REQUEST_SERVICE,
				       FELICA_CMD_REQUEST_RESP, FELICA_CMD_READ,
				       FELICA_CMD_WRITE,        FELICA_CMD_SEARCH_SERVICE,
				       FELICA_CMD_REQUEST_SYSTEM};
	static const uint8_t idm[FELICA_IDM_LEN] = {1, 2, 3, 4, 5, 6, 7, 8};
	static uint8_t params[300];
	static uint8_t txd[300];
	static uint8_t txp[38];
	struct mimc_buf tx = {.data = txd, .parity = txp, .capacity = sizeof(txd), .size_bits = 0U};

	for (size_t i = 0U; i < ARRAY_SIZE(cmds); i++) {
		for (size_t n = 0U; n < 6U; n++) {
			for (int with_idm = 0; with_idm < 2; with_idm++) {
				const uint8_t *id = (with_idm != 0) ? idm : NULL;
				size_t bytes;

				zassert_ok(felica_frame_build(&tx, cmds[i], id, params, n));
				bytes = mimc_buf_size_bytes(&tx);
				zassert_equal(txd[0], bytes - 2U, "LEN of %02x n %zu", cmds[i], n);
				zassert_equal(txd[1], cmds[i]);
				zassert_equal(bytes, 2U + (with_idm != 0 ? 8U : 0U) + n + 2U);
				zassert_true(mimc_crc_f_check(&tx), "CRC_F");
			}
		}
	}
	/* LEN 255 is the largest frame (257 bytes on air); LEN 256 is refused. */
	zassert_ok(felica_frame_build(&tx, FELICA_CMD_READ, idm, params, 255U - 10U));
	zassert_equal(txd[0], 255U);
	zassert_equal(felica_frame_build(&tx, FELICA_CMD_READ, idm, params, 256U - 10U), -EMSGSIZE);
	zassert_equal(felica_frame_build(&tx, FELICA_CMD_READ, NULL, params, 255U), -EMSGSIZE);
}

ZTEST(felica_model, test_frame_parse_rejects_bad_frames)
{
	static const uint8_t idm[FELICA_IDM_LEN] = {1, 2, 3, 4, 5, 6, 7, 8};
	uint8_t txd[32];
	uint8_t txp[4];
	struct mimc_buf tx = {.data = txd, .parity = txp, .capacity = sizeof(txd), .size_bits = 0U};
	const uint8_t *pl = NULL;
	size_t n = 0U;
	uint8_t code = 0U;

	zassert_ok(felica_frame_build(&tx, 0x07U, idm, (const uint8_t *)"\x00\x00", 2U));
	zassert_ok(felica_frame_parse(&tx, &code, &pl, &n));
	zassert_equal(code, 0x07U);
	zassert_equal(n, 10U);
	/* a flipped payload bit: CRC_F */
	txd[5] ^= 0x01U;
	zassert_equal(felica_frame_parse(&tx, &code, &pl, &n), -EIO);
	txd[5] ^= 0x01U;
	/* a wrong LEN with a valid CRC_F */
	txd[0]++;
	zassert_ok(mimc_buf_set_size_bits(&tx, (uint16_t)((mimc_buf_size_bytes(&tx) - 2U) * 8U)));
	zassert_ok(mimc_crc_f_append(&tx));
	zassert_equal(felica_frame_parse(&tx, &code, &pl, &n), -EIO);
	/* too short and not whole bytes */
	zassert_ok(mimc_buf_set_size_bits(&tx, 3U * 8U));
	zassert_equal(felica_frame_parse(&tx, &code, &pl, &n), -EIO);
	zassert_ok(mimc_buf_set_size_bits(&tx, (6U * 8U) + 3U));
	zassert_equal(felica_frame_parse(&tx, &code, &pl, &n), -EIO);
}

/* T = 302.08 us * ((B + 1) + n (A + 1)) * 4^E, rounded up. */
ZTEST(felica_model, test_mrt_formula_kat)
{
	zassert_equal(felica_mrt_us(0x48U, 1U), 3625U);
	zassert_equal(felica_mrt_us(0x00U, 1U), 605U);
	/* A 1, B 0, E 0, n 1: 3 units */
	zassert_equal(felica_mrt_us(0x01U, 1U), 907U);
	/* n scales the A term: B 0, A 0, n 4: 5 units */
	zassert_equal(felica_mrt_us(0x00U, 4U), 1511U);
	/* E 3: x64 */
	zassert_equal(felica_mrt_us(0xC0U, 0U), 19334U);
	/* the floor the listener presents: 0x48 is above it, 0x00 is below */
	zassert_true(felica_mrt_us(0x48U, 1U) >= FELICA_LISTEN_MRT_MIN_US);
	zassert_true(felica_mrt_us(0x00U, 1U) < FELICA_LISTEN_MRT_MIN_US);
}

ZTEST(felica_model, test_ic_name_and_workflow)
{
	struct felica_data d;

	felica_reset(&d);
	zassert_equal(d.workflow, FELICA_WORKFLOW_UNKNOWN);
	d.pmm[1] = 0xF1U;
	zassert_str_equal(felica_ic_name(&d), "FeliCa Lite-S RC-S966");
	zassert_equal(felica_workflow_by_pmm(d.pmm), FELICA_WORKFLOW_LITE);
	d.pmm[1] = 0xF0U;
	zassert_equal(felica_workflow_by_pmm(d.pmm), FELICA_WORKFLOW_LITE);
	d.pmm[1] = 0x01U;
	zassert_str_equal(felica_ic_name(&d), "FeliCa Standard RC-S915");
	zassert_equal(felica_workflow_by_pmm(d.pmm), FELICA_WORKFLOW_STANDARD);
	d.pmm[1] = 0xA2U;
	zassert_equal(felica_workflow_by_pmm(d.pmm), FELICA_WORKFLOW_STANDARD);
	d.pmm[1] = 0xE1U;
	zassert_equal(felica_workflow_by_pmm(d.pmm), FELICA_WORKFLOW_UNKNOWN);
	d.pmm[1] = 0x77U;
	zassert_str_equal(felica_ic_name(&d), "Unknown IC");
}

ZTEST(felica_model, test_lite_block_numbers)
{
	zassert_equal(felica_lite_index(0x00U), 0);
	zassert_equal(felica_lite_index(0x0EU), 14);
	zassert_equal(felica_lite_index(0x0FU), -1);
	zassert_equal(felica_lite_index(0x80U), 15);
	zassert_equal(felica_lite_index(0x88U), 23);
	zassert_equal(felica_lite_index(0x90U), 24);
	zassert_equal(felica_lite_index(0x92U), 26);
	zassert_equal(felica_lite_index(0xA0U), 27);
	zassert_equal(felica_lite_index(0xA1U), -1);
	for (uint8_t i = 0U; i < FELICA_LITE_BLOCKS; i++) {
		zassert_equal(felica_lite_index(felica_lite_number(i)), (int)i);
	}
	zassert_equal(felica_lite_number(FELICA_LITE_BLOCKS), 0xFFU);
}

ZTEST(felica_model, test_is_equal_ignores_truncated_and_scratch)
{
	static struct felica_data a;
	static struct felica_data b;

	felica_reset(&a);
	felica_reset(&b);
	a.idm[0] = 1U;
	b.idm[0] = 1U;
	zassert_true(felica_is_equal(&a, &b));
	a.truncated = 3U;
	zassert_true(felica_is_equal(&a, &b), "truncated is bookkeeping");
	a.workflow = FELICA_WORKFLOW_LITE;
	a.blocks_total = 2U;
	b.workflow = FELICA_WORKFLOW_LITE;
	b.blocks_total = 2U;
	b.lite[5].data[0] = 9U; /* past blocks_total: scratch */
	zassert_true(felica_is_equal(&a, &b));
	b.lite[1].data[3] = 9U;
	zassert_false(felica_is_equal(&a, &b));
	a = b;
	zassert_true(felica_is_equal(&a, &b));
	a.pmm[4] ^= 1U;
	zassert_false(felica_is_equal(&a, &b));
}

/* The model at defaults stays inside the union bound (DEFAULTS.md). */
ZTEST(felica_model, test_model_size_at_defaults)
{
	TC_PRINT("sizeof(struct felica_data) = %zu B\n", sizeof(struct felica_data));
	TC_PRINT("sizeof(struct felica_system) = %zu B\n", sizeof(struct felica_system));
	TC_PRINT("sizeof(struct felica_listener) = %zu B\n", sizeof(struct felica_listener));
#if (CONFIG_MIMC_FELICA_MAX_BLOCKS == 28) && (CONFIG_MIMC_FELICA_MAX_SYSTEMS == 2) &&         \
	(CONFIG_MIMC_FELICA_MAX_AREAS == 4) && (CONFIG_MIMC_FELICA_MAX_SERVICES == 8) &&       \
	(CONFIG_MIMC_FELICA_MAX_PUBLIC_BLOCKS == 16)
	zassert_true(sizeof(struct felica_data) <= UNION_BOUND, "%zu B", sizeof(struct felica_data));
#endif
}

ZTEST_SUITE(felica_model, NULL, NULL, NULL, NULL, NULL);
