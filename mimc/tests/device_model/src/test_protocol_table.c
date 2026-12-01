/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* The protocol entries of the protocol table (protocols/mimc_protocols.h): one
 * entry per built protocol, with the UID and equality of the card model.
 * The expected values are the ones the per-protocol switches of mimc_device.c
 * returned before the table existed.
 */

#include <string.h>

#include <zephyr/ztest.h>

#include <mimc/mimc_device.h>

#include "protocols/mimc_protocols.h"

/* One row per protocol id: the name and parent the protocol table gave it. */
struct want_entry {
	const char *name;
	uint8_t parent;
};

static const struct want_entry want[MIMC_PROTOCOL_COUNT] = {
	[MIMC_PROTOCOL_ISO14443_3A] = {"ISO14443-3A", MIMC_PROTOCOL_INVALID},
	[MIMC_PROTOCOL_MF_ULTRALIGHT] = {"NTAG/Ultralight", MIMC_PROTOCOL_ISO14443_3A},
	[MIMC_PROTOCOL_ISO14443_4A] = {"ISO14443-4A", MIMC_PROTOCOL_ISO14443_3A},
	[MIMC_PROTOCOL_TYPE4] = {"Type 4 Tag", MIMC_PROTOCOL_ISO14443_4A},
	[MIMC_PROTOCOL_MF_DESFIRE] = {"Mifare DESFire", MIMC_PROTOCOL_ISO14443_4A},
	[MIMC_PROTOCOL_EMV] = {"EMV", MIMC_PROTOCOL_ISO14443_4A},
	[MIMC_PROTOCOL_ALIRO] = {"Aliro", MIMC_PROTOCOL_ISO14443_4A},
	[MIMC_PROTOCOL_MF_CLASSIC] = {"Mifare Classic", MIMC_PROTOCOL_ISO14443_3A},
	[MIMC_PROTOCOL_ISO14443_3B] = {"ISO14443-3B", MIMC_PROTOCOL_INVALID},
	[MIMC_PROTOCOL_ISO14443_4B] = {"ISO14443-4B", MIMC_PROTOCOL_ISO14443_3B},
	[MIMC_PROTOCOL_FELICA] = {"FeliCa", MIMC_PROTOCOL_INVALID},
	[MIMC_PROTOCOL_ISO15693_3] = {"ISO15693-3", MIMC_PROTOCOL_INVALID},
	[MIMC_PROTOCOL_SLIX] = {"SLIX", MIMC_PROTOCOL_ISO15693_3},
	[MIMC_PROTOCOL_MF_PLUS] = {"Mifare Plus", MIMC_PROTOCOL_ISO14443_4A},
	[MIMC_PROTOCOL_NTAG424] = {"NTAG 424 DNA", MIMC_PROTOCOL_ISO14443_4A},
};

/* The Kconfig of each protocol id, as a switch over the ids reads it. */
static bool is_built(uint8_t p)
{
	bool on = false;

	switch (p) {
	case MIMC_PROTOCOL_ISO14443_3A:
		on = IS_ENABLED(CONFIG_MIMC_ISO14443_3A);
		break;
	case MIMC_PROTOCOL_MF_ULTRALIGHT:
		on = IS_ENABLED(CONFIG_MIMC_MF_ULTRALIGHT);
		break;
	case MIMC_PROTOCOL_ISO14443_4A:
		on = IS_ENABLED(CONFIG_MIMC_ISO14443_4A);
		break;
	case MIMC_PROTOCOL_TYPE4:
		on = IS_ENABLED(CONFIG_MIMC_TYPE4);
		break;
	case MIMC_PROTOCOL_MF_DESFIRE:
		on = IS_ENABLED(CONFIG_MIMC_MF_DESFIRE);
		break;
	case MIMC_PROTOCOL_EMV:
		on = IS_ENABLED(CONFIG_MIMC_EMV);
		break;
	case MIMC_PROTOCOL_ALIRO:
		on = IS_ENABLED(CONFIG_MIMC_ALIRO);
		break;
	case MIMC_PROTOCOL_MF_CLASSIC:
		on = IS_ENABLED(CONFIG_MIMC_MF_CLASSIC);
		break;
	case MIMC_PROTOCOL_ISO14443_3B:
		on = IS_ENABLED(CONFIG_MIMC_ISO14443_3B);
		break;
	case MIMC_PROTOCOL_ISO14443_4B:
		on = IS_ENABLED(CONFIG_MIMC_ISO14443_4B);
		break;
	case MIMC_PROTOCOL_FELICA:
		on = IS_ENABLED(CONFIG_MIMC_FELICA);
		break;
	case MIMC_PROTOCOL_ISO15693_3:
		on = IS_ENABLED(CONFIG_MIMC_ISO15693_3);
		break;
	case MIMC_PROTOCOL_SLIX:
		on = IS_ENABLED(CONFIG_MIMC_SLIX);
		break;
	case MIMC_PROTOCOL_MF_PLUS:
		on = IS_ENABLED(CONFIG_MIMC_MF_PLUS);
		break;
	case MIMC_PROTOCOL_NTAG424:
		on = IS_ENABLED(CONFIG_MIMC_NTAG424);
		break;
	default:
		break;
	}
	return on;
}

/* Fails if a built protocol has no entry, an entry has the wrong id, its
 * name or parent (the info row) changed, or a protocol that is not built
 * has an entry.
 */
ZTEST(protocol_entry, test_every_built_protocol_has_an_entry)
{
	for (uint8_t p = 0U; p < MIMC_PROTOCOL_COUNT; p++) {
		const struct mimc_protocol_entry *e = mimc_protocol_entry(p);

		if (!is_built(p)) {
			zassert_is_null(e, "protocol %u is not built", (unsigned int)p);
			continue;
		}
		zassert_not_null(e, "protocol %u", (unsigned int)p);
		zassert_equal(e->id, p);
		zassert_not_null(e->uid);
		zassert_not_null(e->is_equal);
		zassert_str_equal(mimc_protocol_info(p)->name, want[p].name);
		zassert_equal(mimc_protocol_info(p)->parent, want[p].parent);
	}
	zassert_is_null(mimc_protocol_entry(MIMC_PROTOCOL_INVALID));
	zassert_is_null(mimc_protocol_entry(MIMC_PROTOCOL_COUNT));
	zassert_is_null(mimc_protocol_entry(UINT8_MAX));
}

/* The 3A part of @p c for a protocol that keeps its UID there (NULL for the
 * others), as a switch over the ids chooses it.
 */
static struct iso14443_3a_data *base3a(struct mimc_card *c, uint8_t p)
{
	struct iso14443_3a_data *base = NULL;

	switch (p) {
	case MIMC_PROTOCOL_ISO14443_3A:
		base = &c->data.iso14443_3a;
		break;
#if defined(CONFIG_MIMC_MF_ULTRALIGHT)
	case MIMC_PROTOCOL_MF_ULTRALIGHT:
		base = &c->data.mf_ultralight.iso14443_3a;
		break;
#endif
#if defined(CONFIG_MIMC_ISO14443_4A)
	case MIMC_PROTOCOL_ISO14443_4A:
		base = &c->data.iso14443_4a.iso14443_3a;
		break;
#endif
#if defined(CONFIG_MIMC_TYPE4)
	case MIMC_PROTOCOL_TYPE4:
		base = &c->data.type4.iso14443_4a.iso14443_3a;
		break;
#endif
#if defined(CONFIG_MIMC_MF_DESFIRE)
	case MIMC_PROTOCOL_MF_DESFIRE:
		base = &c->data.mf_desfire.iso14443_4a.iso14443_3a;
		break;
#endif
#if defined(CONFIG_MIMC_EMV)
	case MIMC_PROTOCOL_EMV:
		base = &c->data.emv.iso14443_4a.iso14443_3a;
		break;
#endif
#if defined(CONFIG_MIMC_ALIRO)
	case MIMC_PROTOCOL_ALIRO:
		base = &c->data.aliro.iso14443_4a.iso14443_3a;
		break;
#endif
#if defined(CONFIG_MIMC_MF_CLASSIC)
	case MIMC_PROTOCOL_MF_CLASSIC:
		base = &c->data.mf_classic.iso14443_3a;
		break;
#endif
#if defined(CONFIG_MIMC_MF_PLUS)
	case MIMC_PROTOCOL_MF_PLUS:
		base = &c->data.mf_plus.iso14443_4a.iso14443_3a;
		break;
#endif
#if defined(CONFIG_MIMC_NTAG424)
	case MIMC_PROTOCOL_NTAG424:
		base = &c->data.ntag424.iso14443_4a.iso14443_3a;
		break;
#endif
	default:
		break;
	}
	return base;
}

/* The UID location of protocol @p p in @p c and its length, as a switch over the ids chooses
 * them (the reference of the table's adapters).
 */
static const uint8_t *old_uid_of(struct mimc_card *c, uint8_t p, size_t *len)
{
	const uint8_t *uid = NULL;
	const struct iso14443_3a_data *base = base3a(c, p);

	*len = 0U;
	if (base != NULL) {
		uid = base->uid;
		*len = base->uid_len;
	} else {
		switch (p) {
#if defined(CONFIG_MIMC_ISO14443_3B)
		case MIMC_PROTOCOL_ISO14443_3B:
			uid = c->data.iso14443_3b.pupi;
			*len = ISO14443_3B_PUPI_LEN;
			break;
#endif
#if defined(CONFIG_MIMC_ISO14443_4B)
		case MIMC_PROTOCOL_ISO14443_4B:
			uid = c->data.iso14443_4b.iso14443_3b.pupi;
			*len = ISO14443_3B_PUPI_LEN;
			break;
#endif
#if defined(CONFIG_MIMC_FELICA)
		case MIMC_PROTOCOL_FELICA:
			uid = c->data.felica.idm;
			*len = FELICA_IDM_LEN;
			break;
#endif
#if defined(CONFIG_MIMC_ISO15693_3)
		case MIMC_PROTOCOL_ISO15693_3:
			uid = c->data.iso15693_3.uid;
			*len = ISO15693_3_UID_LEN;
			break;
#endif
#if defined(CONFIG_MIMC_SLIX)
		case MIMC_PROTOCOL_SLIX:
			uid = c->data.slix.iso15693_3.uid;
			*len = ISO15693_3_UID_LEN;
			break;
#endif
		default:
			break;
		}
	}
	return uid;
}

/* Fails if mimc_card_uid() returns another pointer or length than the reference
 * switch for any built protocol: an adapter that names the wrong nested
 * model.  The union is filled with a byte that differs per protocol, so a
 * wrong member shows in the length, and the pointers differ per member.
 */
ZTEST(protocol_entry, test_uid_matches_old_uid_of)
{
	static struct mimc_card c;
	size_t len = 99U;

	for (uint8_t p = 0U; p < MIMC_PROTOCOL_COUNT; p++) {
		size_t want_len = 0U;
		size_t got_len = 99U;
		const uint8_t *want_uid;
		const uint8_t *got_uid;

		if (!is_built(p)) {
			continue;
		}
		mimc_card_reset(&c);
		c.protocol = p;
		(void)memset(&c.data, (int)(0x10U + p), sizeof(c.data));
		want_uid = old_uid_of(&c, p, &want_len);
		zassert_not_null(want_uid, "protocol %u", (unsigned int)p);
		got_uid = mimc_card_uid(&c, &got_len);
		zassert_equal_ptr(got_uid, want_uid, "protocol %u", (unsigned int)p);
		zassert_equal(got_len, want_len, "protocol %u", (unsigned int)p);
	}
	mimc_card_reset(&c);
	zassert_is_null(mimc_card_uid(&c, &len));
	zassert_equal(len, 0U);
	c.protocol = MIMC_PROTOCOL_COUNT;
	zassert_is_null(mimc_card_uid(&c, &len));
	zassert_equal(len, 0U);
}

/* Fails if mimc_card_is_equal() answers differently from a switch over the ids for a
 * built protocol: two reset cards of the protocol are equal, and a card whose
 * UID differs in one byte is not (the UID is part of every model's equality).
 */
ZTEST(protocol_entry, test_is_equal_dispatches_per_protocol)
{
	static struct mimc_card a;
	static struct mimc_card b;

	for (uint8_t p = 0U; p < MIMC_PROTOCOL_COUNT; p++) {
		struct iso14443_3a_data *ba;
		size_t len = 0U;
		uint8_t *uid;

		if (!is_built(p)) {
			continue;
		}
		mimc_card_reset(&a);
		mimc_card_reset(&b);
		a.protocol = p;
		b.protocol = p;
		ba = base3a(&b, p);
		if (ba != NULL) {
			ba->uid_len = 4U;
			base3a(&a, p)->uid_len = 4U;
		}
		zassert_true(mimc_card_is_equal(&a, &b), "protocol %u", (unsigned int)p);
		uid = (uint8_t *)(uintptr_t)old_uid_of(&b, p, &len);
		zassert_not_null(uid);
		uid[0] = 0x5AU;
		zassert_false(mimc_card_is_equal(&a, &b), "protocol %u", (unsigned int)p);
	}
	mimc_card_reset(&a);
	mimc_card_reset(&b);
	zassert_true(mimc_card_is_equal(&a, &b));
	a.protocol = MIMC_PROTOCOL_COUNT; /* no protocol of any build */
	b.protocol = MIMC_PROTOCOL_COUNT;
	zassert_false(mimc_card_is_equal(&a, &b));
}

ZTEST_SUITE(protocol_entry, NULL, NULL, NULL, NULL, NULL);
