/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* L3's build checks. The role claims are in mimc_l3_claim.c, the sessions in mimc_nfcs.c and
 * mimc_nfcs_listen.c.
 */

#include <zephyr/kernel.h>
#include <zephyr/sys/__assert.h>

/* Classic's listener (tag nonce) and SLIX's (GET RANDOM NUMBER) draw from
 * sys_rand32_get(). A product image must have a real entropy driver
 * (CONFIG_ENTROPY_HAS_DRIVER; without one Zephyr falls back to a
 * non-cryptographic generator) and not the test generator, which is a fixed
 * sequence. The exemption is test images (ZTEST). The DK images set
 * CONFIG_ENTROPY_GENERATOR.
 */
#if defined(CONFIG_MIMC_MF_CLASSIC) || defined(CONFIG_MIMC_SLIX)
BUILD_ASSERT(IS_ENABLED(CONFIG_ZTEST) || (!IS_ENABLED(CONFIG_TEST_RANDOM_GENERATOR) &&
					  IS_ENABLED(CONFIG_ENTROPY_HAS_DRIVER)),
	     "Classic and SLIX nonces need a real entropy driver (CONFIG_ENTROPY_GENERATOR with "
	     "CONFIG_ENTROPY_HAS_DRIVER) outside tests, and not CONFIG_TEST_RANDOM_GENERATOR");
#endif
