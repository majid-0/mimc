/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* The ".nfc" file hooks of the protocol table (protocols/mimc_protocols.h):
 * every fixture of every protocol is loaded and saved again, and the saved
 * text (its non-comment lines) is the text the per-protocol switches of
 * mimc_device_text.c wrote before the table existed. The expected length and
 * FNV-1a digest of each text were recorded by running this test on that code.
 * The "#" lines are left out: the types comment depends on the build.
 */

#include <errno.h>
#include <string.h>

#include <zephyr/sys/util.h>
#include <zephyr/ztest.h>

#include <mimc/mimc_device.h>

#include "protocols/mimc_protocols.h"

#include "isodep_fixtures.h"
#include "proto_fixtures.h"
#include "text.h"
#if defined(CONFIG_MIMC_MF_ULTRALIGHT)
#include "fixtures.h"
#endif

/* Parts of this many bytes after a long line's first part. */
#define PART_CHUNK 61U

enum src {
	SRC_INLINE,
	SRC_ISODEP,
	SRC_PROTO,
	SRC_UL,
};

struct rt_case {
	enum src src;
	const char *fixture; /* for SRC_UL: the index in fixtures[] as a decimal digit string */
	uint8_t protocol;
	uint32_t len;  /* non-comment bytes of the saved text */
	uint32_t hash; /* FNV-1a 32 over them */
};

/* A minimal valid 3A file (Version 4). */
static const char t3a[] = "Filetype: Flipper NFC device\n"
			  "Version: 4\n"
			  "Device type: ISO14443-3A\n"
			  "UID: 04 11 22 33\n"
			  "ATQA: 00 44\n"
			  "SAK: 08\n";

static const struct rt_case cases[] = {
	{SRC_INLINE, "3a", MIMC_PROTOCOL_ISO14443_3A, 102U, 0xfb92421cU},
#if defined(CONFIG_MIMC_MF_ULTRALIGHT)
	{SRC_UL, "Ntag215", MIMC_PROTOCOL_MF_ULTRALIGHT, 3323U, 0x30833360U},
	{SRC_UL, "Ultralight_C", MIMC_PROTOCOL_MF_ULTRALIGHT, 1471U, 0xec539b6bU},
	{SRC_UL, "MfUltralight_AES", MIMC_PROTOCOL_MF_ULTRALIGHT, 1725U, 0x4b01edccU},
#endif
	{SRC_ISODEP, "iso4a_sample", MIMC_PROTOCOL_ISO14443_4A, 160U, 0xf904d734U},
	{SRC_ISODEP, "iso4a_legacy", MIMC_PROTOCOL_ISO14443_4A, 160U, 0xf904d734U},
	{SRC_ISODEP, "type4_uri", MIMC_PROTOCOL_TYPE4, 225U, 0xfb711350U},
	{SRC_ISODEP, "type4_empty", MIMC_PROTOCOL_TYPE4, 165U, 0xdfdb153bU},
	{SRC_ISODEP, "desfire_ev1", MIMC_PROTOCOL_MF_DESFIRE, 1072U, 0x40c4eefaU},
	{SRC_ISODEP, "desfire_legacy", MIMC_PROTOCOL_MF_DESFIRE, 1072U, 0x40c4eefaU},
	{SRC_ISODEP, "desfire_2app", MIMC_PROTOCOL_MF_DESFIRE, 2548U, 0x677f8a51U},
	{SRC_ISODEP, "emv_visa", MIMC_PROTOCOL_EMV, 578U, 0x089fbd48U},
	{SRC_ISODEP, "aliro_sample", MIMC_PROTOCOL_ALIRO, 1588U, 0x67fb839dU},
	{SRC_PROTO, "mfc_1k_4b", MIMC_PROTOCOL_MF_CLASSIC, 3854U, 0xec7beeefU},
	{SRC_PROTO, "mfc_1k_7b", MIMC_PROTOCOL_MF_CLASSIC, 3863U, 0x15a20271U},
	{SRC_PROTO, "mfc_mini_4b", MIMC_PROTOCOL_MF_CLASSIC, 1304U, 0xe7918f70U},
	{SRC_PROTO, "mfc_1k_partial", MIMC_PROTOCOL_MF_CLASSIC, 3854U, 0x7599cc08U},
	{SRC_PROTO, "b3_sample", MIMC_PROTOCOL_ISO14443_3B, 136U, 0x59784ecfU},
	{SRC_PROTO, "b3_nodep", MIMC_PROTOCOL_ISO14443_3B, 136U, 0x59d5ed81U},
	{SRC_PROTO, "b4_sample", MIMC_PROTOCOL_ISO14443_4B, 136U, 0xeb1b359cU},
	{SRC_PROTO, "felica_lite", MIMC_PROTOCOL_FELICA, 2045U, 0xfcff3d7fU},
	{SRC_PROTO, "felica_standard", MIMC_PROTOCOL_FELICA, 916U, 0x4082fa18U},
	{SRC_PROTO, "felica_v1", MIMC_PROTOCOL_FELICA, 2045U, 0xfcff3d7fU},
	{SRC_PROTO, "v_sample", MIMC_PROTOCOL_ISO15693_3, 1422U, 0x411ff5a8U},
	{SRC_PROTO, "v_64x8", MIMC_PROTOCOL_ISO15693_3, 1952U, 0x326aae91U},
	{SRC_PROTO, "slix_protected", MIMC_PROTOCOL_SLIX, 1784U, 0x89a894deU},
	{SRC_PROTO, "slix2_privacy", MIMC_PROTOCOL_SLIX, 1783U, 0x8aed1a3eU},
	{SRC_PROTO, "slix_cap_default", MIMC_PROTOCOL_SLIX, 1784U, 0x61ba8654U},
};

static struct mimc_card dev_a;
#define t1 text_buf_a /* shared (text.h) */

/* Length and FNV-1a of every line of @p t that does not start with '#'. */
static void digest(const struct text_buf *t, uint32_t *len, uint32_t *hash)
{
	size_t i = 0U;

	*len = 0U;
	*hash = 2166136261U;
	while (i < t->len) {
		size_t end = i;
		const bool comment = (t->buf[i] == '#');

		while ((end < t->len) && (t->buf[end] != '\n')) {
			end++;
		}
		if (end < t->len) {
			end++; /* the line ending */
		}
		for (size_t k = i; (!comment) && (k < end); k++) {
			*hash = (*hash ^ (uint8_t)t->buf[k]) * 16777619U;
			(*len)++;
		}
		i = end;
	}
}

static bool find_text(const struct rt_case *c, const char **text, size_t *len)
{
	bool found = false;

	switch (c->src) {
	case SRC_INLINE:
		*text = t3a;
		*len = sizeof(t3a) - 1U;
		found = true;
		break;
	case SRC_ISODEP: {
		const struct isodep_fixture *f = isodep_fixture_get(c->fixture);

		if (f != NULL) {
			*text = f->text;
			*len = f->len;
			found = true;
		}
		break;
	}
	case SRC_PROTO: {
		const struct proto_fixture *f = proto_fixture_get(c->fixture);

		if (f != NULL) {
			*text = f->text;
			*len = f->len;
			found = true;
		}
		break;
	}
#if defined(CONFIG_MIMC_MF_ULTRALIGHT)
	case SRC_UL:
		for (int i = 0; i < (int)FX_COUNT; i++) {
			if (strcmp(fixtures[i].name, c->fixture) == 0) {
				*text = fixtures[i].text;
				*len = fixtures[i].len;
				found = true;
			}
		}
		break;
#endif
	default:
		break;
	}
	return found;
}

/* Fails if loading a fixture of any protocol and saving it again gives other
 * text than the base build: a key lost, added or reordered by a file hook (a
 * wrong adapter in a protocol's file hooks, the legacy names, the Version key
 * of MIFARE Plus, the FeliCa directory-tree lines).
 */
ZTEST(device_file_protocol_table, test_round_trip_every_fixture_protocol)
{
	int bad = 0;

	for (size_t i = 0U; i < ARRAY_SIZE(cases); i++) {
		const struct rt_case *c = &cases[i];
		const char *text = NULL;
		size_t tlen = 0U;
		uint32_t line = 0U;
		uint32_t len;
		uint32_t hash;

		zassert_true(find_text(c, &text, &tlen), "fixture %s not embedded", c->fixture);
		zassert_ok(text_parse_parts(&dev_a, text, tlen, PART_CHUNK, &line), "%s at line %u",
			   c->fixture, line);
		zassert_equal(mimc_card_protocol(&dev_a), c->protocol, "%s", c->fixture);
		zassert_ok(text_save(&dev_a, &t1), "%s save", c->fixture);
		digest(&t1, &len, &hash);
		TC_PRINT("RT %s %u 0x%08x\n", c->fixture, (unsigned int)len, (unsigned int)hash);
		if ((len != c->len) || (hash != c->hash)) {
			bad++;
		}
	}
	zassert_equal(bad, 0, "%d fixtures saved other text than the base", bad);
}

/* Fails if a built protocol has no file hooks, a hook is missing, or a protocol
 * that is not built has hooks: the only legacy-fallback protocol is Ultralight,
 * the only Version-key protocol MIFARE Plus, the only skip-line protocol FeliCa
 * (the options of the old per-protocol switches).
 */
ZTEST(device_file_protocol_table, test_file_ops_of_every_built_protocol)
{
	for (uint8_t p = 0U; p < MIMC_PROTOCOL_COUNT; p++) {
		const struct mimc_protocol_file_ops *ops = mimc_protocol_file_ops_of(p);

		if (mimc_protocol_entry(p) == NULL) {
			zassert_is_null(ops, "protocol %u is not built", (unsigned int)p);
			continue;
		}
		zassert_not_null(ops, "protocol %u", (unsigned int)p);
		zassert_not_null(ops->load_line);
		zassert_not_null(ops->load_hex_begin);
		zassert_not_null(ops->load_hex_end);
		zassert_not_null(ops->load_check);
		zassert_not_null(ops->save);
		zassert_equal(ops->legacy_fallback, (p == MIMC_PROTOCOL_MF_ULTRALIGHT),
			      "protocol %u", (unsigned int)p);
		zassert_equal(ops->own_version_key, (p == MIMC_PROTOCOL_MF_PLUS), "protocol %u",
			      (unsigned int)p);
		zassert_equal(ops->skip_line != NULL, (p == MIMC_PROTOCOL_FELICA), "protocol %u",
			      (unsigned int)p);
	}
	zassert_is_null(mimc_protocol_file_ops_of(MIMC_PROTOCOL_INVALID));
	zassert_is_null(mimc_protocol_file_ops_of(MIMC_PROTOCOL_COUNT));
}

ZTEST_SUITE(device_file_protocol_table, NULL, NULL, NULL, NULL, NULL);
