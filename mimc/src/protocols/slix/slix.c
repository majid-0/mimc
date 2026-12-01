/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* NXP SLIX family model, from the SL2S2002 (SLIX/-S/-L) and SL2S2602
 * (SLIX2) datasheets; Flipper slix.c:409-430 is the behaviour reference for
 * the UID rule and slix.c:173-200 for the optional passwords. */

#include <string.h>

#include <zephyr/sys/__assert.h>
#include <zephyr/sys/util.h>

#include <mimc/protocols/slix.h>
#include "protocols/mimc_protocols.h"
#include "protocols/mimc_protocols_test_support.h"

#define UID_MFG_INDEX       1U /* E0 MM ... */
#define UID_TYPE_INDEX      2U
#define UID_INDICATOR_INDEX 3U
#define UID_INDICATOR_SHIFT 3U
#define UID_INDICATOR_MASK  0x03U

#define NXP_MFG_CODE 0x04U

/* UID byte 2 (the IC type) and the two indicator bits of byte 3. */
#define ICODE_SLIX_SLIX2 0x01U
#define ICODE_SLIX_S     0x02U
#define ICODE_SLIX_L     0x03U
#define INDICATOR_SLIX   0x02U
#define INDICATOR_SLIX2  0x01U

#define PWD_BIT(k) ((uint8_t)(1U << (unsigned int)(k)))

#define PWD_DEFAULT_FILL 0x0FU

enum slix_type slix_type_of(const uint8_t uid[ISO15693_3_UID_LEN])
{
	enum slix_type t = SLIX_TYPE_UNKNOWN;

	__ASSERT_NO_MSG(uid != NULL);

	if (uid[UID_MFG_INDEX] == NXP_MFG_CODE) {
		const uint8_t indicator =
			(uint8_t)((uid[UID_INDICATOR_INDEX] >> UID_INDICATOR_SHIFT) &
				  UID_INDICATOR_MASK);

		if (uid[UID_TYPE_INDEX] == ICODE_SLIX_SLIX2) {
			if (indicator == INDICATOR_SLIX) {
				t = SLIX_TYPE_SLIX;
			} else if (indicator == INDICATOR_SLIX2) {
				t = SLIX_TYPE_SLIX2;
			} else {
				/* not a SLIX or SLIX2 indicator */
			}
		} else if (uid[UID_TYPE_INDEX] == ICODE_SLIX_S) {
			t = SLIX_TYPE_SLIX_S;
		} else if (uid[UID_TYPE_INDEX] == ICODE_SLIX_L) {
			t = SLIX_TYPE_SLIX_L;
		} else {
			/* another IC type */
		}
	}
	return t;
}

const char *slix_type_name(enum slix_type t)
{
	static const char *const type_names[SLIX_TYPE_UNKNOWN] = {
		[SLIX_TYPE_SLIX] = "SLIX",
		[SLIX_TYPE_SLIX_S] = "SLIX-S",
		[SLIX_TYPE_SLIX_L] = "SLIX-L",
		[SLIX_TYPE_SLIX2] = "SLIX2",
	};

	return (t < SLIX_TYPE_UNKNOWN) ? type_names[t] : NULL;
}

enum slix_type slix_data_type(const struct slix_data *d)
{
	__ASSERT_NO_MSG(d != NULL);
	return slix_type_of(d->iso15693_3.uid);
}

bool slix_type_has_password(enum slix_type t, enum slix_password k)
{
	/* Password kinds each type has. */
	static const uint8_t type_passwords[SLIX_TYPE_UNKNOWN] = {
		[SLIX_TYPE_SLIX] = PWD_BIT(SLIX_PWD_EAS),
		[SLIX_TYPE_SLIX_S] = PWD_BIT(SLIX_PWD_READ) | PWD_BIT(SLIX_PWD_WRITE) |
				     PWD_BIT(SLIX_PWD_PRIVACY) | PWD_BIT(SLIX_PWD_DESTROY) |
				     PWD_BIT(SLIX_PWD_EAS),
		[SLIX_TYPE_SLIX_L] = PWD_BIT(SLIX_PWD_PRIVACY) | PWD_BIT(SLIX_PWD_DESTROY) |
				     PWD_BIT(SLIX_PWD_EAS),
		[SLIX_TYPE_SLIX2] = PWD_BIT(SLIX_PWD_READ) | PWD_BIT(SLIX_PWD_WRITE) |
				    PWD_BIT(SLIX_PWD_PRIVACY) | PWD_BIT(SLIX_PWD_DESTROY) |
				    PWD_BIT(SLIX_PWD_EAS),
	};

	return (t < SLIX_TYPE_UNKNOWN) && (k < SLIX_PWD_COUNT) &&
	       ((type_passwords[t] & PWD_BIT(k)) != 0U);
}

bool slix_type_has_signature(enum slix_type t)
{
	return (t == SLIX_TYPE_SLIX2) || (t == SLIX_TYPE_SLIX_S);
}

void slix_reset(struct slix_data *d)
{
	__ASSERT_NO_MSG(d != NULL);

	(void)memset(d, 0, sizeof(*d));
	d->capabilities = SLIX_CAP_DEFAULT;
	(void)memset(d->password[SLIX_PWD_PRIVACY], PWD_DEFAULT_FILL, SLIX_PASSWORD_LEN);
	(void)memset(d->password[SLIX_PWD_DESTROY], PWD_DEFAULT_FILL, SLIX_PASSWORD_LEN);
}

#if defined(CONFIG_MIMC_PROTOCOLS_TEST_SUPPORT)
void slix_copy(struct slix_data *dst, const struct slix_data *src)
{
	__ASSERT_NO_MSG((dst != NULL) && (src != NULL));
	(void)memcpy(dst, src, sizeof(*dst));
}
#endif

bool slix_is_equal(const struct slix_data *a, const struct slix_data *b)
{
	__ASSERT_NO_MSG((a != NULL) && (b != NULL));

	return iso15693_3_is_equal(&a->iso15693_3, &b->iso15693_3) &&
	       (a->capabilities == b->capabilities) &&
	       (memcmp(a->password, b->password, sizeof(a->password)) == 0) &&
	       (a->password_set == b->password_set) &&
	       (memcmp(a->signature, b->signature, sizeof(a->signature)) == 0) &&
	       (a->has_signature == b->has_signature) && (a->privacy == b->privacy) &&
	       (a->protection_pointer == b->protection_pointer) &&
	       (a->protection_condition == b->protection_condition) &&
	       (a->lock_eas == b->lock_eas) && (a->lock_ppl == b->lock_ppl);
}

/* The protocol-table entry (protocols/mimc_protocols.h). */
static const uint8_t *slix_uid(const union mimc_protocol_data *d, size_t *len)
{
	*len = ISO15693_3_UID_LEN;
	return d->slix.iso15693_3.uid;
}

static bool slix_equal(const union mimc_protocol_data *a, const union mimc_protocol_data *b)
{
	return slix_is_equal(&a->slix, &b->slix);
}

static void slix_entry_reset(union mimc_protocol_data *d)
{
	slix_reset(&d->slix);
}

const struct mimc_protocol_entry slix_entry = {
	.id = MIMC_PROTOCOL_SLIX,
	.uid = slix_uid,
	.is_equal = slix_equal,
	.reset = slix_entry_reset,
};
