/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* The model's store paths against hostile card data: the GPO store, the record store, the
 * fail-closed walker, and a deterministic fuzz of all of them and of the file
 * loader. The model sits between guard canaries; CONFIG_STACK_CANARIES catches a write past a
 * stack buffer inside the store.
 */

#include <errno.h>
#include <string.h>

#include <zephyr/ztest.h>

#include <mimc/protocols/emv.h>

#include "emv_text.h"
#include "isodep_fixtures.h"
#include "protocols/emv/emv_priv.h"

#define CANARY_WORDS 16U
#define CANARY 0xC0DEFEEDU

static struct {
	uint32_t pre[CANARY_WORDS];
	struct emv_data d;
	uint32_t post[CANARY_WORDS];
} g;

static void guard_reset(void)
{
	for (uint32_t i = 0U; i < CANARY_WORDS; i++) {
		g.pre[i] = CANARY;
		g.post[i] = CANARY;
	}
	emv_reset(&g.d);
}

static void guard_check(uint32_t round)
{
	for (uint32_t i = 0U; i < CANARY_WORDS; i++) {
		zassert_equal(g.pre[i], CANARY, "round %u: write before the model", round);
		zassert_equal(g.post[i], CANARY, "round %u: write past the model", round);
	}
}

/* The model's own invariants after any store. */
static void model_check(uint32_t round)
{
	const struct emv_data *d = &g.d;

	zassert_true(d->gpo_rsp_len <= EMV_GPO_MAX, "round %u", round);
	zassert_true((d->afl_len <= EMV_AFL_MAX) && ((d->afl_len % 4U) == 0U), "round %u", round);
	zassert_true(d->pan_len <= EMV_PAN_MAX, "round %u", round);
	zassert_true(d->track2_len <= EMV_TRACK2_MAX, "round %u", round);
	zassert_true(memchr(d->name, '\0', sizeof(d->name)) != NULL, "round %u", round);
	zassert_true(d->record_count <= CONFIG_MIMC_EMV_MAX_RECORDS, "round %u", round);
	zassert_false(emv_tlv_has_cryptogram(d->gpo_rsp, d->gpo_rsp_len), "round %u", round);
	for (uint8_t i = 0U; i < d->record_count; i++) {
		zassert_true(d->record[i].len <= CONFIG_MIMC_EMV_RECORD_MAX, "round %u", round);
		zassert_false(emv_tlv_has_cryptogram(d->record[i].data, d->record[i].len),
			      "round %u", round);
	}
	zassert_false(emv_tlv_has_cryptogram(d->ppse_fci, d->ppse_len), "round %u", round);
	zassert_false(emv_tlv_has_cryptogram(d->app_fci, d->app_fci_len), "round %u", round);
}

/* The GPO of the review (F1), 191 B: 77 81 BC { 82 02 .., 94 04 .., (the review wrote B9)
 * 5F30 34 <52 B>, 5F31 78 <120 B> }. */
static size_t gpo_190(uint8_t *b)
{
	size_t i = 0U;

	b[i++] = 0x77;
	b[i++] = 0x81;
	b[i++] = 0xBC;
	b[i++] = 0x82;
	b[i++] = 0x02;
	b[i++] = 0x19;
	b[i++] = 0x80;
	b[i++] = 0x94;
	b[i++] = 0x04;
	b[i++] = 0x08;
	b[i++] = 0x01;
	b[i++] = 0x01;
	b[i++] = 0x00;
	b[i++] = 0x5F;
	b[i++] = 0x30;
	b[i++] = 0x34;
	(void)memset(&b[i], 0xAB, 0x34);
	i += 0x34;
	b[i++] = 0x5F;
	b[i++] = 0x31;
	b[i++] = 0x78;
	(void)memset(&b[i], 0xCD, 0x78);
	i += 0x78;
	return i;
}

/* F1. Fails if a format-2 response whose kept children pass EMV_GPO_MAX
 * writes past the store's buffer (stack canary, model canaries) or is not
 * stored as format 1, 80 06 AIP AFL. */
ZTEST(emv_store, test_gpo_store_190b_falls_back_to_format1)
{
	static uint8_t rsp[200];
	static const uint8_t want[] = {0x80, 0x06, 0x19, 0x80, 0x08, 0x01, 0x01, 0x00};
	const size_t n = gpo_190(rsp);

	zassert_equal(n, 191U);
	guard_reset();
	zassert_ok(emv_gpo_store(&g.d, rsp, n));
	guard_check(0U);
	zassert_equal(g.d.gpo_rsp_len, sizeof(want));
	zassert_mem_equal(g.d.gpo_rsp, want, sizeof(want));
	zassert_mem_equal(g.d.aip, &want[2], 2U);
	zassert_equal(g.d.afl_len, 4U);
}

/* F2. Fails if a cryptogram tag nested in a constructed child of 77 is
 * stored (the response must fall back to format 1). */
ZTEST(emv_store, test_gpo_store_inner_cryptogram_stores_format1)
{
	static const uint8_t rsp[] = {0x77, 0x17, 0x82, 0x02, 0x19, 0x80, 0x94, 0x04, 0x08,
				      0x01, 0x01, 0x00, 0xE1, 0x0B, 0x9F, 0x26, 0x08, 0x11,
				      0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88};
	static const uint8_t want[] = {0x80, 0x06, 0x19, 0x80, 0x08, 0x01, 0x01, 0x00};

	guard_reset();
	zassert_ok(emv_gpo_store(&g.d, rsp, sizeof(rsp)));
	zassert_mem_equal(g.d.gpo_rsp, want, sizeof(want));
	zassert_equal(g.d.gpo_rsp_len, sizeof(want));
}

/* F5. Fails if FF padding inside 77 (accepted by the finder) makes the
 * store refuse the response, or the padding is kept. */
ZTEST(emv_store, test_gpo_store_skips_ff_padding)
{
	static const uint8_t rsp[] = {0x77, 0x0C, 0x82, 0x02, 0x19, 0x80, 0xFF, 0x94,
				      0x04, 0x08, 0x01, 0x01, 0x00, 0xFF};
	static const uint8_t want[] = {0x77, 0x0A, 0x82, 0x02, 0x19, 0x80,
				       0x94, 0x04, 0x08, 0x01, 0x01, 0x00};

	guard_reset();
	zassert_ok(emv_gpo_store(&g.d, rsp, sizeof(rsp)));
	zassert_equal(g.d.gpo_rsp_len, sizeof(want));
	zassert_mem_equal(g.d.gpo_rsp, want, sizeof(want));
}

/* F7. Fails if a format-1 response with more AFL than the model keeps is
 * stored verbatim (the replayed AFL would name records never read) instead
 * of rebuilt from AIP and the first EMV_AFL_MAX bytes. */
ZTEST(emv_store, test_gpo_store_fmt1_long_afl_rebuilt)
{
	static uint8_t rsp[2U + 2U + 20U];
	static uint8_t want[2U + 2U + EMV_AFL_MAX];

	rsp[0] = 0x80;
	rsp[1] = 22U;
	rsp[2] = 0x19;
	rsp[3] = 0x80;
	for (uint32_t i = 0U; i < 5U; i++) {
		rsp[4U + (4U * i)] = (uint8_t)((i + 1U) << 3);
		rsp[5U + (4U * i)] = 0x01;
		rsp[6U + (4U * i)] = 0x01;
		rsp[7U + (4U * i)] = 0x00;
	}
	(void)memcpy(want, rsp, sizeof(want));
	want[1] = 2U + EMV_AFL_MAX;
	guard_reset();
	zassert_ok(emv_gpo_store(&g.d, rsp, sizeof(rsp)));
	zassert_equal(g.d.gpo_rsp_len, sizeof(want));
	zassert_mem_equal(g.d.gpo_rsp, want, sizeof(want));
	zassert_equal(g.d.afl_len, EMV_AFL_MAX);
}

/* F2. Fails if the walker misses a cryptogram tag at depth 0, 1 or 3, flags
 * a clean buffer, or treats malformed input as clean (fail closed). */
ZTEST(emv_store, test_has_cryptogram_any_depth_fail_closed)
{
	static const uint8_t top[] = {0x9F, 0x36, 0x02, 0x00, 0x01};
	static const uint8_t d1[] = {0x70, 0x07, 0x5A, 0x01, 0x11, 0x9F, 0x27, 0x01, 0x80};
	static const uint8_t d3[] = {0x6F, 0x0B, 0xA5, 0x09, 0xBF, 0x0C, 0x06,
				     0x61, 0x04, 0x9F, 0x10, 0x01, 0x00};
	static const uint8_t sig[] = {0x70, 0x04, 0x9F, 0x4B, 0x01, 0xAA};
	static const uint8_t clean[] = {0x70, 0x05, 0x5A, 0x03, 0x12, 0x34, 0x56, 0x00, 0xFF};
	static const uint8_t bad[] = {0x70, 0x05, 0x5A, 0x08, 0x12};
	/* 9F 26 bytes inside a primitive value are data, not a tag */
	static const uint8_t in_value[] = {0x5A, 0x03, 0x9F, 0x26, 0x01};

	zassert_true(emv_tlv_has_cryptogram(top, sizeof(top)));
	zassert_true(emv_tlv_has_cryptogram(d1, sizeof(d1)));
	zassert_true(emv_tlv_has_cryptogram(d3, sizeof(d3)));
	zassert_true(emv_tlv_has_cryptogram(sig, sizeof(sig)));
	zassert_false(emv_tlv_has_cryptogram(clean, sizeof(clean)));
	zassert_true(emv_tlv_has_cryptogram(bad, sizeof(bad)), "malformed is not clean");
	zassert_false(emv_tlv_has_cryptogram(in_value, sizeof(in_value)));
	zassert_false(emv_tlv_has_cryptogram(top, 0U));
}

/* Re-review N4. Fails if nesting deeper than EMV_TLV_DEPTH_MAX (a clean 5A
 * under 9 constructed levels) is not reported as holding a cryptogram (fail
 * closed: the walk cannot see inside), or 8 levels of the same is flagged. */
ZTEST(emv_store, test_has_cryptogram_too_deep_fails_closed)
{
	static uint8_t b[2U * (EMV_TLV_DEPTH_MAX + 1U) + 3U];

	for (uint32_t depth = EMV_TLV_DEPTH_MAX; depth <= (EMV_TLV_DEPTH_MAX + 1U); depth++) {
		size_t n = 0U;

		for (uint32_t i = 0U; i < depth; i++) {
			b[n++] = 0xE1;
			b[n++] = (uint8_t)((2U * (depth - 1U - i)) + 3U);
		}
		b[n++] = 0x5A;
		b[n++] = 0x01;
		b[n++] = 0x42;
		zassert_equal(emv_tlv_has_cryptogram(b, n), depth > EMV_TLV_DEPTH_MAX, "depth %u",
			      depth);
	}
}

/* F2. Fails if the record store keeps a record holding 9F4B (or a malformed
 * one), or does not refuse past the ceilings. */
ZTEST(emv_store, test_record_store_rejects)
{
	static const uint8_t ok[] = {0x70, 0x03, 0x5A, 0x01, 0x42};
	static const uint8_t sig[] = {0x70, 0x04, 0x9F, 0x4B, 0x01, 0xAA};
	static uint8_t big[CONFIG_MIMC_EMV_RECORD_MAX + 1U];

	guard_reset();
	zassert_equal(emv_record_store(&g.d, 1U, 1U, sig, sizeof(sig)), -EBADMSG);
	zassert_equal(g.d.record_count, 0U);
	zassert_equal(emv_record_store(&g.d, 1U, 1U, big, sizeof(big)), -EMSGSIZE);
	for (uint32_t i = 0U; i < CONFIG_MIMC_EMV_MAX_RECORDS; i++) {
		zassert_ok(emv_record_store(&g.d, 1U, (uint8_t)(i + 1U), ok, sizeof(ok)));
	}
	zassert_equal(emv_record_store(&g.d, 1U, 99U, ok, sizeof(ok)), -ENOSPC);
	zassert_equal(g.d.record_count, CONFIG_MIMC_EMV_MAX_RECORDS);
	zassert_equal(g.d.pan_len, 1U);
	guard_check(0U);
}

/* ---- deterministic fuzz ---- */

static uint32_t seed;

static uint32_t rnd(void)
{
	seed = (seed * 1103515245U) + 12345U;
	return seed >> 8;
}

/* A TLV-shaped buffer: a template (77, 80, 70, 6F or random) holding random
 * children, some constructed, some cryptogram tags, lengths sometimes lying. */
static size_t tlv_shaped(uint8_t *b, size_t cap)
{
	static const uint8_t heads[] = {0x77, 0x80, 0x70, 0x6F, 0xE1, 0x00};
	static const uint16_t tags[] = {0x82U,   0x94U,   0x57U,   0x5AU,   0x5F20U, 0x9F26U,
					0x9F4BU, 0x9F10U, 0x9F36U, 0x9F27U, 0xE1U,   0xA5U};
	size_t n = 3U;
	const uint32_t children = rnd() % 8U;

	b[0] = heads[rnd() % ARRAY_SIZE(heads)];
	for (uint32_t c = 0U; (c < children) && ((n + 4U) < cap); c++) {
		const uint16_t t = tags[rnd() % ARRAY_SIZE(tags)];
		size_t len = rnd() % 130U;

		if (t > 0xFFU) {
			b[n++] = (uint8_t)(t >> 8);
		}
		b[n++] = (uint8_t)t;
		len = MIN(len, cap - n - 1U);
		b[n++] = (uint8_t)((rnd() % 16U == 0U) ? (len + (rnd() % 8U)) : len);
		for (size_t i = 0U; i < len; i++) {
			b[n++] = (uint8_t)rnd();
		}
	}
	if ((n - 3U) > 0x7FU) {
		b[1] = 0x81;
		b[2] = (uint8_t)(n - 3U);
	} else {
		b[1] = (uint8_t)(n - 3U);
		b[2] = 0x00; /* padding byte inside: shifts the template, often malformed */
	}
	if ((rnd() % 4U) == 0U) {
		b[rnd() % n] = (uint8_t)rnd(); /* one mutation */
	}
	return n;
}

/* Fails if, over 3000 rounds of TLV-shaped and raw pseudo-random input, the
 * GPO store, the record store or the view writes outside the model (canaries,
 * stack canary) or leaves it inconsistent (lengths, a cryptogram tag). */
ZTEST(emv_store, test_fuzz_stores_stay_in_bounds)
{
	static uint8_t b[CONFIG_MIMC_ISO14443_4A_APDU_MAX];

	seed = 0x5EEDU;
	for (uint32_t round = 0U; round < 3000U; round++) {
		size_t n;

		if ((round % 3U) == 0U) {
			n = (rnd() % sizeof(b)) + 1U;
			for (size_t i = 0U; i < n; i++) {
				b[i] = (uint8_t)rnd();
			}
		} else {
			n = tlv_shaped(b, sizeof(b));
		}
		if ((round % 50U) == 0U) {
			guard_reset();
		}
		(void)emv_gpo_store(&g.d, b, n);
		(void)emv_record_store(&g.d, (uint8_t)(1U + (rnd() % 30U)), 1U, b, n);
		emv_view_update(&g.d, b, n);
		guard_check(round);
		model_check(round);
	}
}

/* Fails if 1500 mutated copies of Emv_visa.nfc (a byte changed, a line
 * duplicated or cut) make the loader write outside the model, or accept a
 * model that breaks its invariants. */
ZTEST(emv_store, test_fuzz_file_load_stays_in_bounds)
{
	static char text[1024];
	const struct isodep_fixture *fx = isodep_fixture_get("emv_visa");
	uint32_t accepted = 0U;

	zassert_not_null(fx);
	zassert_true(fx->len < sizeof(text));
	seed = 0xF11EU;
	for (uint32_t round = 0U; round < 1500U; round++) {
		size_t len = fx->len;

		(void)memcpy(text, fx->text, len);
		for (uint32_t m = 0U; (len > 0U) && (m < (1U + (rnd() % 3U))); m++) {
			const size_t at = rnd() % len;
			const uint32_t kind = rnd() % 4U;

			if (kind == 0U) {
				text[at] = "0123456789ABCDEF :\n7"[rnd() % 20U];
			} else if (kind == 1U) {
				len = at; /* cut */
			} else if (kind == 2U) {
				text[at] = (char)(0x20U + (rnd() % 0x5FU));
			} else {
				text[at] = '9'; /* lengths and tags drift */
			}
		}
		guard_reset();
		if (emv_test_load(text, len, &g.d) == 0) {
			accepted++;
		}
		guard_check(round);
		model_check(round);
	}
	TC_PRINT("%u of 1500 mutated files loaded\n", accepted);
}

ZTEST_SUITE(emv_store, NULL, NULL, NULL, NULL, NULL);
