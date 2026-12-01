/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* The cases of the device model that need no radio: the lookup of the writable protocols, the
 * credential checks and the copy and wipe of the credentials a session holds, and the sizes of
 * the models and listener contexts that l3/DEFAULTS.md records.
 */

#include <errno.h>
#include <string.h>

#include <zephyr/ztest.h>

#include <mimc/mimc_auth.h>
#include <mimc/mimc_protocol.h>
#include <mimc/mimc_radio.h>
#if defined(CONFIG_MIMC_MF_CLASSIC)
#include <mimc/protocols/mf_classic.h>
#endif

#include "protocols/mimc_protocol_creds.h"
#include "protocols/mimc_protocols.h"
#if defined(CONFIG_MIMC_ISO14443_3B)
#include "protocols/iso14443_3b/iso14443_3b_listener.h"
#endif
#if defined(CONFIG_MIMC_ISO14443_4B)
#include "protocols/iso14443_4b/iso14443_4b_listener.h"
#endif
#if defined(CONFIG_MIMC_FELICA)
#include "protocols/felica/felica_listener.h"
#endif
#if defined(CONFIG_MIMC_ISO15693_3)
#include "protocols/iso15693_3/iso15693_3_listener.h"
#endif
#if defined(CONFIG_MIMC_SLIX)
#include "protocols/slix/slix_listener.h"
#endif

ZTEST_SUITE(device_model_rows, NULL, NULL, NULL, NULL, NULL);

/* Fails unless Ultralight, Type 4, MIFARE Classic and DESFire are writable (when built) and every
 * other protocol, or an id outside the table, is not.
 */
ZTEST(device_model_rows, test_protocol_writable_ul_t4_classic_desfire_true)
{
	for (uint8_t p = 0U; p < MIMC_PROTOCOL_COUNT; p++) {
		const bool want =
			(IS_ENABLED(CONFIG_MIMC_MF_ULTRALIGHT) &&
			 (p == MIMC_PROTOCOL_MF_ULTRALIGHT)) ||
			(IS_ENABLED(CONFIG_MIMC_TYPE4) && (p == MIMC_PROTOCOL_TYPE4)) ||
			(IS_ENABLED(CONFIG_MIMC_MF_CLASSIC) && (p == MIMC_PROTOCOL_MF_CLASSIC)) ||
			(IS_ENABLED(CONFIG_MIMC_MF_DESFIRE) && (p == MIMC_PROTOCOL_MF_DESFIRE));

		zassert_equal(mimc_protocol_writable(p), want, "protocol %u", p);
	}
	zassert_false(mimc_protocol_writable(MIMC_PROTOCOL_COUNT));
	zassert_false(mimc_protocol_writable(MIMC_PROTOCOL_INVALID));
}

/* Fails if a start accepts more Plus keys than a session can copy (nothing must start), or a
 * count with a NULL array (mimc_l3_auth_check() is this check).
 */
ZTEST(device_model_rows, test_auth_check_mfp_limit)
{
#if defined(CONFIG_MIMC_MF_PLUS)
	static struct mimc_mfp_key keys[CONFIG_MIMC_MF_PLUS_KEYS_MAX + 1];
	struct mimc_auth auth = {.mfp_keys = keys,
				 .mfp_key_count = CONFIG_MIMC_MF_PLUS_KEYS_MAX + 1};

	zassert_equal(mimc_protocol_creds_check(&auth), -E2BIG);
	auth.mfp_key_count = 1U;
	auth.mfp_keys = NULL;
	zassert_equal(mimc_protocol_creds_check(&auth), -EINVAL);
	auth.mfp_key_count = 0U;
	zassert_ok(mimc_protocol_creds_check(&auth));
	auth.mfp_keys = keys;
	auth.mfp_key_count = 1U;
	zassert_ok(mimc_protocol_creds_check(&auth));
	auth.mfp_keys = NULL;
	auth.mfp_key_count = 0U;
	zassert_ok(mimc_protocol_creds_check(NULL));
#else
	ztest_test_skip();
#endif
}

/* Fails if a session's copy does not take both new credential kinds (the Plus keys and the
 * Ultralight AES key), or leaves either in RAM after the wipe.
 */
ZTEST(device_model_rows, test_creds_copy_and_wipe_mfp_ul_aes)
{
#if defined(CONFIG_MIMC_MF_PLUS)
	static struct mimc_mfp_key mfp = {.block = 0x4000U};
	static const uint8_t ul_aes[16] = {1U, 2U, 3U, 4U, 5U, 6U, 7U, 8U,
					   9U, 10U, 11U, 12U, 13U, 14U, 15U, 16U};
	static struct mimc_l3_poll_creds c;
	const struct mimc_auth auth = {
		.mfp_keys = &mfp,
		.mfp_key_count = 1U,
		.ul_aes_key = ul_aes,
	};

	(void)memset(&mfp.key, 0x5A, sizeof(mfp.key));
	mimc_protocol_creds_copy(&c, &auth);
	zassert_false(mimc_protocol_creds_zero(&c), "the keys were not copied");
	mimc_protocol_creds_wipe(&c);
	zassert_true(mimc_protocol_creds_zero(&c), "keys left after the wipe");
#else
	ztest_test_skip();
#endif
}

/* Prints the sizes of the listener contexts and models that l3/DEFAULTS.md records. */
ZTEST(device_model_rows, test_context_sizes_for_defaults_md)
{
#if defined(CONFIG_MIMC_MF_CLASSIC)
	TC_PRINT("classic: model %u\n", (unsigned int)sizeof(struct mf_classic_data));
#endif
#if defined(CONFIG_MIMC_ISO14443_3B)
	TC_PRINT("3b: listener %u model %u\n", (unsigned int)sizeof(struct iso14443_3b_listener),
		 (unsigned int)sizeof(struct iso14443_3b_data));
#endif
#if defined(CONFIG_MIMC_ISO14443_4B)
	TC_PRINT("4b: listener %u model %u\n", (unsigned int)sizeof(struct iso14443_4b_listener),
		 (unsigned int)sizeof(struct iso14443_4b_data));
#endif
#if defined(CONFIG_MIMC_FELICA)
	TC_PRINT("felica: listener %u model %u\n", (unsigned int)sizeof(struct felica_listener),
		 (unsigned int)sizeof(struct felica_data));
#endif
#if defined(CONFIG_MIMC_ISO15693_3)
	TC_PRINT("15693: listener %u model %u\n", (unsigned int)sizeof(struct iso15693_3_listener),
		 (unsigned int)sizeof(struct iso15693_3_data));
#endif
#if defined(CONFIG_MIMC_SLIX)
	TC_PRINT("slix: listener %u model %u\n", (unsigned int)sizeof(struct slix_listener),
		 (unsigned int)sizeof(struct slix_data));
#endif
	TC_PRINT("union mimc_protocol_data: %u\n", (unsigned int)sizeof(union mimc_protocol_data));
	zassert_true(sizeof(union mimc_protocol_data) > 0U);
}
