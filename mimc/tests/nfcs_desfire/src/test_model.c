/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* DESFire model: free-read rule, type names, is_equal, the size bound. */

#include <string.h>

#include <zephyr/ztest.h>

#include <mimc/protocols/mf_desfire.h>

#include "protocols/mf_desfire/mf_desfire_listener.h"

/* at the defaults the DESFire model fits the union bound (the
 * Ultralight model, 1104 B), so no qemu image grows. */
#if (CONFIG_MIMC_MF_DESFIRE_MAX_APPS == 2) && (CONFIG_MIMC_MF_DESFIRE_MAX_FILES == 2) &&     \
	(CONFIG_MIMC_MF_DESFIRE_FILE_MAX == 128)
/* 1104 B: sizeof(struct mf_ultralight_data) on qemu_cortex_m3. */
BUILD_ASSERT(sizeof(struct mf_desfire_data) <= 1104U,
	     "DESFire model over the union bound at the defaults (P4-6)");
#endif

/* Fails if a read or read/write nibble of 0xE is not free, or if a set whose
 * only E is the write or change-access-rights nibble is free (NXP R|W|RW|CAR,
 * as amended).
 */
ZTEST(nfcs_desfire_model, test_file_free_read)
{
	zassert_true(mf_desfire_file_free_read(0xE000U));  /* read: free (Flipper :545-548) */
	zassert_true(mf_desfire_file_free_read(0x00E0U));  /* read/write: free */
	zassert_true(mf_desfire_file_free_read(0xEEEEU));  /* "EE EE": all free */
	/* The low nibble is change-access-rights, W is write */
	zassert_false(mf_desfire_file_free_read(0x0E0EU)); /* W and CAR free: read needs key 0 */
	zassert_false(mf_desfire_file_free_read(0x000EU)); /* CAR only */
	zassert_false(mf_desfire_file_free_read(0x0E00U)); /* W only */
	zassert_false(mf_desfire_file_free_read(0x0000U));
	zassert_false(mf_desfire_file_free_read(0x1F11U));
	zassert_false(mf_desfire_file_free_read(0xF00FU)); /* F = never */
}

/* Fails if the type name does not follow hw major (version[3]): 01 EV1, 12 EV2,
 * 22 EV2 XL, 33 EV3, A0 DUOX (product type version[1] 01), 00 02 18 MF3ICD40. */
ZTEST(nfcs_desfire_model, test_type_name)
{
	static struct mf_desfire_data d;

	mf_desfire_reset(&d);
	d.version[3] = 0x01U;
	zassert_str_equal(mf_desfire_type_name(&d), "DESFire EV1");
	d.version[3] = 0x12U;
	zassert_str_equal(mf_desfire_type_name(&d), "DESFire EV2");
	d.version[3] = 0x22U;
	zassert_str_equal(mf_desfire_type_name(&d), "DESFire EV2 XL");
	d.version[3] = 0x33U;
	zassert_str_equal(mf_desfire_type_name(&d), "DESFire EV3");
	d.version[3] = 0xA0U;
	d.version[1] = 0x01U; /* product type DESFire */
	d.version[5] = 0x18U; /* storage is not the discriminator */
	zassert_str_equal(mf_desfire_type_name(&d), "MIFARE DUOX");
	d.version[1] = 0x04U; /* NTAG X DNA shares the A0 major */
	d.version[5] = 0x01U;
	zassert_str_equal(mf_desfire_type_name(&d), "DESFire (unknown)");
	d.version[1] = 0x01U;
	d.version[3] = 0x00U;
	d.version[4] = 0x02U;
	d.version[5] = 0x18U;
	zassert_str_equal(mf_desfire_type_name(&d), "DESFire (MF3ICD40)");
	d.version[3] = 0x77U;
	zassert_str_equal(mf_desfire_type_name(&d), "DESFire (unknown)");
}

/* The EV1 codec accepts exactly its two key types and lengths: an AES row is
 * never used as an EV1 key, and a mismatched length is refused. */
ZTEST(nfcs_desfire_model, test_ev1_key_types)
{
	struct mimc_desfire_key k = {.type = MIMC_DESFIRE_KEY_TYPE_AES, .len = 16U};

	zassert_false(mf_desfire_ev1_key_ok(&k));
	k.type = MIMC_DESFIRE_KEY_TYPE_2K3DES;
	zassert_true(mf_desfire_ev1_key_ok(&k));
	zassert_equal(mf_desfire_ev1_auth_cmd(k.type), 0x0AU);
	zassert_equal(mf_desfire_ev1_rnd_len(k.type), 8U);
	k.type = MIMC_DESFIRE_KEY_TYPE_3K3DES;
	k.len = 24U;
	zassert_true(mf_desfire_ev1_key_ok(&k));
	zassert_equal(mf_desfire_ev1_auth_cmd(k.type), 0x1AU);
	zassert_equal(mf_desfire_ev1_rnd_len(k.type), 16U);
	k.len = 16U;
	zassert_false(mf_desfire_ev1_key_ok(&k));
}

/* Fails if is_equal ignores a file byte or a key setting, or if it compares
 * files_skipped / apps_total (counters, not card data). */
ZTEST(nfcs_desfire_model, test_is_equal)
{
	static struct mf_desfire_data a;
	static struct mf_desfire_data b;

	mf_desfire_reset(&a);
	a.app_count = 1U;
	a.app[0].file_count = 1U;
	a.app[0].file[0].data_len = 3U;
	a.app[0].file[0].data[2] = 0x55U;
	b = a;
	zassert_true(mf_desfire_is_equal(&a, &b));
	b.files_skipped = 3U;
	b.apps_total = 9U;
	zassert_true(mf_desfire_is_equal(&a, &b));
	b.app[0].file[0].data[2] = 0x56U;
	zassert_false(mf_desfire_is_equal(&a, &b));
	b = a;
	b.master.free_directory_list = true;
	zassert_false(mf_desfire_is_equal(&a, &b));
	b = a;
	b.app[0].file[0].data[5] = 0x01U; /* past data_len: not card data */
	zassert_true(mf_desfire_is_equal(&a, &b));
}

/* Reports the context sizes DEFAULTS.md lists; fails if the model is over
 * the union bound at the defaults (also build-asserted above). */
ZTEST(nfcs_desfire_model, test_sizes)
{
	TC_PRINT("sizes: data %u app %u file %u listener %u\n",
		 (unsigned int)sizeof(struct mf_desfire_data),
		 (unsigned int)sizeof(struct mf_desfire_app),
		 (unsigned int)sizeof(struct mf_desfire_file),
		 (unsigned int)sizeof(struct mf_desfire_listener));
	if (CONFIG_MIMC_MF_DESFIRE_FILE_MAX == 128) {
		zassert_true(sizeof(struct mf_desfire_data) <= 1104U);
	}
}

ZTEST_SUITE(nfcs_desfire_model, NULL, NULL, NULL, NULL, NULL);
