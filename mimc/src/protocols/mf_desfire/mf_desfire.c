/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* DESFire card model. Behavioural reference: Flipper lib/nfc/protocols/
 * mf_desfire/mf_desfire.c (reset, is_equal, get_type_from_version) and
 * the Flipper Zero DESFire poller internals, lines 424-470 (free read). Differences:
 * fixed arrays (no SimpleArray, no heap); is_equal compares fields one by one (no memcmp over
 * padding) and only the first data_len bytes of a file; the counters
 * files_skipped / apps_total are not card data. */

#include <string.h>

#include <zephyr/sys/__assert.h>

#include <mimc/protocols/mf_desfire.h>
#include "protocols/mimc_protocols.h"

#define NIBBLE_FREE  0x0EU
#define NIBBLE_MASK  0x0FU
#define SHIFT_READ   12U
#define SHIFT_RW     4U

#define HW_MAJOR_EV1      0x01U
#define HW_MAJOR_EV2      0x12U
#define HW_MAJOR_EV2_XL   0x22U
#define HW_MAJOR_EV3      0x33U
#define HW_MAJOR_MF3ICD40 0x00U
#define HW_MAJOR_DUOX     0xA0U
#define HW_MINOR_MF3ICD40 0x02U
#define HW_STORE_MF3ICD40 0x18U

void mf_desfire_reset(struct mf_desfire_data *d)
{
	__ASSERT_NO_MSG(d != NULL);

	(void)memset(d, 0, sizeof(*d));
}

static bool ks_equal(const struct mf_desfire_key_settings *a,
		     const struct mf_desfire_key_settings *b)
{
	return (a->key_changeable == b->key_changeable) &&
	       (a->free_directory_list == b->free_directory_list) &&
	       (a->free_create_delete == b->free_create_delete) &&
	       (a->config_changeable == b->config_changeable) &&
	       (a->change_key_id == b->change_key_id) && (a->max_keys == b->max_keys) &&
	       (a->flags == b->flags);
}

static bool file_equal(const struct mf_desfire_file *a, const struct mf_desfire_file *b)
{
	bool eq = (a->id == b->id) && (a->type == b->type) && (a->comm == b->comm) &&
		  (a->access_rights_len == b->access_rights_len) &&
		  (a->access_rights_len <= MF_DESFIRE_ACCESS_RIGHTS_MAX) && (a->size == b->size) &&
		  (a->lo_limit == b->lo_limit) && (a->hi_limit == b->hi_limit) &&
		  (a->limited_credit == b->limited_credit) &&
		  (a->limited_credit_enabled == b->limited_credit_enabled) &&
		  (a->rec_size == b->rec_size) && (a->rec_max == b->rec_max) &&
		  (a->rec_cur == b->rec_cur) && (a->tmac_key_option == b->tmac_key_option) &&
		  (a->tmac_key_version == b->tmac_key_version) &&
		  (a->tmac_counter_limit == b->tmac_counter_limit) &&
		  (a->data_len == b->data_len) &&
		  (a->data_len <= (uint16_t)CONFIG_MIMC_MF_DESFIRE_FILE_MAX);

	for (uint8_t i = 0U; eq && (i < a->access_rights_len); i++) {
		eq = (a->access_rights[i] == b->access_rights[i]);
	}
	return eq && (memcmp(a->data, b->data, a->data_len) == 0);
}

static bool app_equal(const struct mf_desfire_app *a, const struct mf_desfire_app *b)
{
	bool eq = (memcmp(a->id, b->id, MF_DESFIRE_APP_ID_SIZE) == 0) && ks_equal(&a->ks, &b->ks) &&
		  (memcmp(a->key_versions, b->key_versions, MF_DESFIRE_MAX_KEYS) == 0) &&
		  (a->file_count == b->file_count) &&
		  (a->file_count <= (uint8_t)CONFIG_MIMC_MF_DESFIRE_MAX_FILES);

	for (uint8_t i = 0U; eq && (i < a->file_count); i++) {
		eq = file_equal(&a->file[i], &b->file[i]);
	}
	return eq;
}

bool mf_desfire_is_equal(const struct mf_desfire_data *a, const struct mf_desfire_data *b)
{
	bool eq;

	__ASSERT_NO_MSG((a != NULL) && (b != NULL));

	eq = iso14443_4a_is_equal(&a->iso14443_4a, &b->iso14443_4a) &&
	     (memcmp(a->version, b->version, MF_DESFIRE_VERSION_SIZE) == 0) &&
	     (a->has_free_memory == b->has_free_memory) && (a->free_memory == b->free_memory) &&
	     ks_equal(&a->master, &b->master) &&
	     (memcmp(a->master_key_versions, b->master_key_versions, MF_DESFIRE_MAX_KEYS) == 0) &&
	     (a->app_count == b->app_count) &&
	     (a->app_count <= (uint8_t)CONFIG_MIMC_MF_DESFIRE_MAX_APPS);
	for (uint8_t i = 0U; eq && (i < a->app_count); i++) {
		eq = (memcmp(a->app_ids[i], b->app_ids[i], MF_DESFIRE_APP_ID_SIZE) == 0) &&
		     app_equal(&a->app[i], &b->app[i]);
	}
	return eq;
}

bool mf_desfire_file_free_read(uint16_t access_rights)
{
	const uint16_t rd = (uint16_t)((uint16_t)(access_rights >> SHIFT_READ) & NIBBLE_MASK);
	const uint16_t rw = (uint16_t)((uint16_t)(access_rights >> SHIFT_RW) & NIBBLE_MASK);

	/* NXP R|W|RW|CAR (bits 15..12, 11..8, 7..4, 3..0), Flipper
	 * the Flipper Zero DESFire poller internals, lines 545-548; W and CAR say nothing about reading */
	return (rd == NIBBLE_FREE) || (rw == NIBBLE_FREE);
}

const char *mf_desfire_type_name(const struct mf_desfire_data *d)
{
	const char *name;

	__ASSERT_NO_MSG(d != NULL);

	switch (d->version[3]) {
	case HW_MAJOR_EV1:
		name = "DESFire EV1";
		break;
	case HW_MAJOR_EV2:
		name = "DESFire EV2";
		break;
	case HW_MAJOR_EV2_XL:
		name = "DESFire EV2 XL";
		break;
	case HW_MAJOR_EV3:
		name = "DESFire EV3";
		break;
	case HW_MAJOR_DUOX:
		/* The product type separates DUOX (01) from NTAG X DNA (04);
		 * both share the A0 major. */
		name = (d->version[1] == 0x01U) ? "MIFARE DUOX" : "DESFire (unknown)";
		break;
	default:
		name = ((d->version[3] == HW_MAJOR_MF3ICD40) && (d->version[4] == HW_MINOR_MF3ICD40) &&
			(d->version[5] == HW_STORE_MF3ICD40))
			       ? "DESFire (MF3ICD40)"
			       : "DESFire (unknown)";
		break;
	}
	return name;
}

/* The protocol-table entry (protocols/mimc_protocols.h). */
static const uint8_t *mf_desfire_uid(const union mimc_protocol_data *d, size_t *len)
{
	const struct iso14443_3a_data *base = &d->mf_desfire.iso14443_4a.iso14443_3a;

	*len = base->uid_len;
	return base->uid;
}

static bool mf_desfire_equal(const union mimc_protocol_data *a, const union mimc_protocol_data *b)
{
	return mf_desfire_is_equal(&a->mf_desfire, &b->mf_desfire);
}

static void mf_desfire_entry_reset(union mimc_protocol_data *d)
{
	mf_desfire_reset(&d->mf_desfire);
}

const struct mimc_protocol_entry mf_desfire_entry = {
	.id = MIMC_PROTOCOL_MF_DESFIRE,
	.uid = mf_desfire_uid,
	.is_equal = mf_desfire_equal,
	.reset = mf_desfire_entry_reset,
};
