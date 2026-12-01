/*
 * Derived from Flipper Zero firmware (GPL-3.0-only; its file has no copyright line):
 * lib/nfc/protocols/felica/felica.c
 * and from Proxmark3 (GPL-3.0-or-later; no copyright line):
 * client/resources/felica/ic_code_list.json
 * Modified by Majid Ahmed, 2026: rewritten for Zephyr and MIMC; the upstream table is kept.
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-only
 */

/* FeliCa card model. Behavioural reference: Flipper
 * lib/nfc/protocols/felica/felica.c (workflow rule, IC table, is_equal).
 * Differences: the model is a caller-owned struct sized by Kconfig (no heap,
 * no simple_array); is_equal ignores the reader's ceiling counter. */

#include <string.h>

#include <zephyr/sys/__assert.h>
#include <zephyr/sys/util.h>

#include <mimc/protocols/felica.h>
#include "protocols/mimc_protocols.h"

BUILD_ASSERT(CONFIG_MIMC_FELICA_MAX_BLOCKS <= 255, "blocks_total is one byte");

#define MRT_UNIT_CENTI_US 30208U /* 302.08 us in hundredths of a microsecond */
#define IC_FELICA_LITE    0xF0U
#define IC_FELICA_LITE_S  0xF1U
#define IC_FELICA_LINK_LS 0xF2U
#define IC_STANDARD_MAX   0x48U
#define IC_STANDARD_A2    0xA2U

/* Block numbers of the Lite dump, in array order. */
#define LITE_REG_FIRST   0x00U
#define LITE_REG_LAST    0x0EU
#define LITE_SYS_FIRST   0x80U
#define LITE_SYS_LAST    0x88U
#define LITE_CNT_FIRST   0x90U
#define LITE_CNT_LAST    0x92U
#define LITE_CRC_CHECK   0xA0U
#define LITE_REG_COUNT   15U
#define LITE_SYS_COUNT   9U
#define LITE_CNT_COUNT   3U
#define LITE_CRC_INDEX   27U

void felica_reset(struct felica_data *d)
{
	__ASSERT_NO_MSG(d != NULL);
	(void)memset(d, 0, sizeof(*d));
	d->workflow = FELICA_WORKFLOW_UNKNOWN;
}

bool felica_is_equal(const struct felica_data *a, const struct felica_data *b)
{
	bool eq;

	__ASSERT_NO_MSG((a != NULL) && (b != NULL));

	eq = (memcmp(a->idm, b->idm, sizeof(a->idm)) == 0) &&
	     (memcmp(a->pmm, b->pmm, sizeof(a->pmm)) == 0) && (a->workflow == b->workflow) &&
	     (a->blocks_total == b->blocks_total) && (a->blocks_read == b->blocks_read) &&
	     (a->system_count == b->system_count) && (a->public_count == b->public_count);

	/* Compare the used part only: bytes past it are scratch. */
	for (size_t i = 0U; eq && (i < (size_t)a->blocks_total) &&
			    (i < (size_t)CONFIG_MIMC_FELICA_MAX_BLOCKS);
	     i++) {
		eq = (a->lite[i].sf1 == b->lite[i].sf1) && (a->lite[i].sf2 == b->lite[i].sf2) &&
		     (memcmp(a->lite[i].data, b->lite[i].data, FELICA_BLOCK_LEN) == 0);
	}
	for (size_t i = 0U; eq && (i < (size_t)a->system_count) &&
			    (i < (size_t)CONFIG_MIMC_FELICA_MAX_SYSTEMS);
	     i++) {
		const struct felica_system *x = &a->system[i];
		const struct felica_system *y = &b->system[i];

		eq = (x->code == y->code) && (x->key_version == y->key_version) &&
		     (x->area_count == y->area_count) && (x->service_count == y->service_count) &&
		     (x->public_count == y->public_count);
		for (size_t j = 0U; eq && (j < (size_t)x->area_count) &&
				    (j < (size_t)CONFIG_MIMC_FELICA_MAX_AREAS);
		     j++) {
			eq = (x->area[j].code == y->area[j].code) && (x->area[j].end == y->area[j].end) &&
			     (x->area[j].first == y->area[j].first) &&
			     (x->area[j].last == y->area[j].last) &&
			     (x->area[j].key_version == y->area[j].key_version);
		}
		for (size_t j = 0U; eq && (j < (size_t)x->service_count) &&
				    (j < (size_t)CONFIG_MIMC_FELICA_MAX_SERVICES);
		     j++) {
			eq = (x->service[j].code == y->service[j].code) &&
			     (x->service[j].attr == y->service[j].attr) &&
			     (x->service[j].key_version == y->service[j].key_version);
		}
	}
	for (size_t i = 0U; eq && (i < (size_t)a->public_count) &&
			    (i < (size_t)CONFIG_MIMC_FELICA_MAX_PUBLIC_BLOCKS);
	     i++) {
		eq = (a->pub[i].service_code == b->pub[i].service_code) &&
		     (a->pub[i].index == b->pub[i].index) &&
		     (a->pub[i].block.sf1 == b->pub[i].block.sf1) &&
		     (a->pub[i].block.sf2 == b->pub[i].block.sf2) &&
		     (memcmp(a->pub[i].block.data, b->pub[i].block.data, FELICA_BLOCK_LEN) == 0);
	}
	return eq;
}

uint8_t felica_workflow_by_pmm(const uint8_t pmm[FELICA_PMM_LEN])
{
	const uint8_t ic = pmm[1];
	uint8_t wf = FELICA_WORKFLOW_UNKNOWN;

	if ((ic <= IC_STANDARD_MAX) || (ic == IC_STANDARD_A2)) {
		wf = FELICA_WORKFLOW_STANDARD;
	} else if ((ic == IC_FELICA_LITE) || (ic == IC_FELICA_LITE_S) ||
		   (ic == IC_FELICA_LINK_LS)) {
		wf = FELICA_WORKFLOW_LITE;
	} else {
		/* Plug, Link, unknown: not read */
	}
	return wf;
}

const char *felica_ic_name(const struct felica_data *d)
{
	/* Proxmark3 / Flipper felica_get_ic_name (newlines of the display
	 * text replaced by blanks, as the ".nfc" file writes them). */
	struct ic_name {
		uint8_t ic;
		const char *name;
	};
	static const struct ic_name table[] = {
		{0x00U, "FeliCa Standard RC-S830"},
		{0x01U, "FeliCa Standard RC-S915"},
		{0x02U, "FeliCa Standard RC-S919"},
		{0x06U, "FeliCa Mobile IC, Chip V1.0"},
		{0x07U, "FeliCa Mobile IC, Chip V1.0"},
		{0x08U, "FeliCa Standard RC-S952"},
		{0x09U, "FeliCa Standard RC-S953"},
		{0x0BU, "FeliCa Standard RC-S9X4, Japan Transit IC"},
		{0x0CU, "FeliCa Standard RC-S954"},
		{0x0DU, "FeliCa Standard RC-S960"},
		{0x10U, "FeliCa Mobile IC, Chip V2.0"},
		{0x11U, "FeliCa Mobile IC, Chip V2.0"},
		{0x12U, "FeliCa Mobile IC, Chip V2.0"},
		{0x13U, "FeliCa Mobile IC, Chip V2.0"},
		{0x14U, "FeliCa Mobile IC, Chip V3.0"},
		{0x15U, "FeliCa Mobile IC, Chip V3.0"},
		{0x16U, "FeliCa Mobile IC, Japan Transit IC"},
		{0x17U, "FeliCa Mobile IC, Chip V4.0"},
		{0x18U, "FeliCa Mobile IC, Chip V4.1"},
		{0x19U, "FeliCa Mobile IC, Chip V4.1"},
		{0x1AU, "FeliCa Mobile IC, Chip V4.1"},
		{0x1BU, "FeliCa Mobile IC, Chip V4.1"},
		{0x1CU, "FeliCa Mobile IC, Chip V4.1"},
		{0x1DU, "FeliCa Mobile IC, Chip V4.1"},
		{0x1EU, "FeliCa Mobile IC, Chip V4.1"},
		{0x1FU, "FeliCa Mobile IC, Chip V4.1"},
		{0x20U, "FeliCa Standard RC-S962"},
		{0x31U, "FeliCa Standard RC-S104, Japan Transit IC"},
		{0x32U, "FeliCa Standard RC-SA00/1"},
		{0x33U, "FeliCa Standard RC-SA00/2"},
		{0x34U, "FeliCa Standard RC-SA01/1"},
		{0x35U, "FeliCa Standard RC-SA01/2"},
		{0x36U, "FeliCa Standard RC-SA04/1, Japan Transit IC"},
		{0x3EU, "FeliCa Standard RC-SA08/1"},
		{0x43U, "FeliCa Standard RC-SA24/1"},
		{0x44U, "FeliCa Standard RC-SA20/1"},
		{0x45U, "FeliCa Standard RC-SA20/2"},
		{0x46U, "FeliCa Standard RC-SA21/2"},
		{0x47U, "FeliCa Standard RC-SA24/1x1"},
		{0x48U, "FeliCa Standard RC-SA21/2x1"},
		{0xA2U, "FeliCa Standard RC-SA14"},
		{0xE0U, "FeliCa Plug RC-S926, NFC Dynamic Tag"},
		{0xE1U, "FeliCa Link RC-S967, Plug Mode"},
		{0xF0U, "FeliCa Lite RC-S965"},
		{0xF1U, "FeliCa Lite-S RC-S966"},
		{0xF2U, "FeliCa Link RC-S967, Lite-S Mode or Lite-S HT Mode"},
	};
	const char *name = "Unknown IC";

	__ASSERT_NO_MSG(d != NULL);

	if ((d->pmm[1] == 0xFFU) && (d->pmm[0] == 0xFFU)) {
		name = "FeliCa Link RC-S967, NFC-DEP Mode";
	} else {
		for (size_t i = 0U; i < ARRAY_SIZE(table); i++) {
			if (table[i].ic == d->pmm[1]) {
				name = table[i].name;
				break;
			}
		}
	}
	return name;
}

uint32_t felica_mrt_us(uint8_t mrt_byte, uint8_t n)
{
	const uint32_t a = (uint32_t)mrt_byte & 0x07U;
	const uint32_t b = ((uint32_t)mrt_byte >> 3) & 0x07U;
	const uint32_t e = ((uint32_t)mrt_byte >> 6) & 0x03U;
	const uint32_t units = ((b + 1U) + ((uint32_t)n * (a + 1U))) << (2U * e);

	/* units <= (8 + 255 * 8) << 6 fits 32 bits after * 30208 (< 2^32 / 100 * ...):
	 * 2048 * 64 = 131072; * 30208 = 3.96e9 < 2^32. Use 64-bit to be safe. */
	const uint64_t centi = (uint64_t)units * (uint64_t)MRT_UNIT_CENTI_US;

	return (uint32_t)((centi + 99U) / 100U);
}

int felica_lite_index(uint8_t num)
{
	int idx = -1;

	if (num <= LITE_REG_LAST) {
		idx = num;
	} else if ((num >= LITE_SYS_FIRST) && (num <= LITE_SYS_LAST)) {
		idx = ((int)num - (int)LITE_SYS_FIRST) + (int)LITE_REG_COUNT;
	} else if ((num >= LITE_CNT_FIRST) && (num <= LITE_CNT_LAST)) {
		idx = ((int)num - (int)LITE_CNT_FIRST) + ((int)LITE_REG_COUNT + (int)LITE_SYS_COUNT);
	} else if (num == LITE_CRC_CHECK) {
		idx = (int)LITE_CRC_INDEX;
	} else {
		/* not a Lite block */
	}
	return idx;
}

uint8_t felica_lite_number(uint8_t idx)
{
	uint8_t num = 0xFFU;

	if (idx < LITE_REG_COUNT) {
		num = (uint8_t)(LITE_REG_FIRST + idx);
	} else if (idx < (LITE_REG_COUNT + LITE_SYS_COUNT)) {
		num = (uint8_t)(LITE_SYS_FIRST + (idx - LITE_REG_COUNT));
	} else if (idx < (LITE_REG_COUNT + LITE_SYS_COUNT + LITE_CNT_COUNT)) {
		num = (uint8_t)(LITE_CNT_FIRST + (idx - LITE_REG_COUNT - LITE_SYS_COUNT));
	} else if (idx == (LITE_REG_COUNT + LITE_SYS_COUNT + LITE_CNT_COUNT)) {
		num = LITE_CRC_CHECK;
	} else {
		/* out of range */
	}
	return num;
}

/* The protocol-table entry (protocols/mimc_protocols.h). */
static const uint8_t *felica_uid(const union mimc_protocol_data *d, size_t *len)
{
	*len = FELICA_IDM_LEN;
	return d->felica.idm;
}

static bool felica_equal(const union mimc_protocol_data *a, const union mimc_protocol_data *b)
{
	return felica_is_equal(&a->felica, &b->felica);
}

static void felica_entry_reset(union mimc_protocol_data *d)
{
	felica_reset(&d->felica);
}

const struct mimc_protocol_entry felica_entry = {
	.id = MIMC_PROTOCOL_FELICA,
	.uid = felica_uid,
	.is_equal = felica_equal,
	.reset = felica_entry_reset,
};
