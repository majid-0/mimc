/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* The credential block of a poll session: check, copy, wipe and test of the keys
 * of the protocols of this build (protocols/mimc_protocol_creds.h).
 */

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/sys/util.h>

#include "protocols/mimc_protocol_creds.h"
#include "util/mimc_buf.h"

int mimc_protocol_creds_check(const struct mimc_auth *auth)
{
	int ret = 0;

	if ((auth != NULL) && (auth->classic_key_count > 0U)) {
		if (auth->classic_keys == NULL) {
			ret = -EINVAL;
		} else if ((size_t)auth->classic_key_count > MIMC_L3_AUTH_CLASSIC_MAX) {
			/* Without the Classic reader the keys are ignored, never refused. */
			ret = IS_ENABLED(CONFIG_MIMC_MF_CLASSIC) ? -E2BIG : 0;
		} else {
			/* within the limit */
		}
	}
	if ((ret == 0) && (auth != NULL) && (auth->desfire_key_count > 0U)) {
		if (auth->desfire_keys == NULL) {
			ret = -EINVAL;
		} else if ((size_t)auth->desfire_key_count > MIMC_L3_AUTH_DESFIRE_MAX) {
			ret = IS_ENABLED(CONFIG_MIMC_MF_DESFIRE) ? -E2BIG : 0;
		} else {
			/* within the limit */
		}
	}
	if ((ret == 0) && (auth != NULL) && (auth->mfp_key_count > 0U)) {
		if (auth->mfp_keys == NULL) {
			ret = -EINVAL;
		} else if ((size_t)auth->mfp_key_count > MIMC_L3_AUTH_MFP_MAX) {
			ret = IS_ENABLED(CONFIG_MIMC_MF_PLUS) ? -E2BIG : 0;
		} else {
			/* within the limit */
		}
	}
	return ret;
}

void mimc_protocol_creds_wipe(struct mimc_l3_poll_creds *c)
{
	mimc_wipe(c->pwd, sizeof(c->pwd));
	mimc_wipe(c->key, sizeof(c->key));
	mimc_wipe(c->ul_aes, sizeof(c->ul_aes));
	c->have_pwd = false;
	c->have_key = false;
	c->have_ul_aes = false;
#if defined(CONFIG_MIMC_MF_CLASSIC)
	mimc_wipe(c->classic, sizeof(c->classic));
	c->classic_n = 0U;
#endif
#if defined(CONFIG_MIMC_MF_DESFIRE)
	mimc_wipe(c->desfire, sizeof(c->desfire));
	c->desfire_n = 0U;
#endif
#if defined(CONFIG_MIMC_MF_PLUS)
	mimc_wipe(c->mfp, sizeof(c->mfp));
	c->mfp_n = 0U;
#endif
}

void mimc_protocol_creds_copy(struct mimc_l3_poll_creds *c, const struct mimc_auth *auth)
{
	mimc_protocol_creds_wipe(c);
	c->have_pwd = (auth != NULL) && (auth->ul_pwd != NULL);
	c->have_key = (auth != NULL) && (auth->ulc_key != NULL);
	c->have_ul_aes = (auth != NULL) && (auth->ul_aes_key != NULL);
#if defined(CONFIG_MIMC_MF_CLASSIC)
	if ((auth != NULL) && (auth->classic_keys != NULL) && (auth->classic_key_count > 0U)) {
		/* mimc_protocol_creds_check has checked count <= MIMC_L3_AUTH_CLASSIC_MAX */
		(void)memcpy(c->classic, auth->classic_keys,
			     (size_t)auth->classic_key_count * MIMC_L3_AUTH_CLASSIC_KEY_SIZE);
		c->classic_n = auth->classic_key_count;
	}
#endif
#if defined(CONFIG_MIMC_MF_DESFIRE)
	if ((auth != NULL) && (auth->desfire_keys != NULL) && (auth->desfire_key_count > 0U)) {
		/* mimc_protocol_creds_check has checked count <= MIMC_L3_AUTH_DESFIRE_MAX */
		(void)memcpy(c->desfire, auth->desfire_keys,
			     (size_t)auth->desfire_key_count * sizeof(c->desfire[0]));
		c->desfire_n = auth->desfire_key_count;
	}
#endif
#if defined(CONFIG_MIMC_MF_PLUS)
	if ((auth != NULL) && (auth->mfp_keys != NULL) && (auth->mfp_key_count > 0U)) {
		/* mimc_protocol_creds_check has checked count <= MIMC_L3_AUTH_MFP_MAX */
		(void)memcpy(c->mfp, auth->mfp_keys,
			     (size_t)auth->mfp_key_count * sizeof(c->mfp[0]));
		c->mfp_n = auth->mfp_key_count;
	}
#endif
	if (c->have_pwd) {
		(void)memcpy(c->pwd, auth->ul_pwd, sizeof(c->pwd));
	}
	if (c->have_key) {
		(void)memcpy(c->key, auth->ulc_key, sizeof(c->key));
	}
	if (c->have_ul_aes) {
		(void)memcpy(c->ul_aes, auth->ul_aes_key, sizeof(c->ul_aes));
	}
}

/* True if the @p n bytes at @p p are all zero. */
static bool all_zero(const void *p, size_t n)
{
	const uint8_t *b = p;
	bool zero = true;

	for (size_t i = 0U; i < n; i++) {
		zero = zero && (b[i] == 0U);
	}
	return zero;
}

bool mimc_protocol_creds_zero(const struct mimc_l3_poll_creds *c)
{
	bool zero = all_zero(c->pwd, sizeof(c->pwd)) && all_zero(c->key, sizeof(c->key)) &&
		    all_zero(c->ul_aes, sizeof(c->ul_aes));

#if defined(CONFIG_MIMC_MF_CLASSIC)
	zero = zero && all_zero(c->classic, sizeof(c->classic));
#endif
#if defined(CONFIG_MIMC_MF_DESFIRE)
	zero = zero && all_zero(c->desfire, sizeof(c->desfire));
#endif
#if defined(CONFIG_MIMC_MF_PLUS)
	zero = zero && all_zero(c->mfp, sizeof(c->mfp));
#endif
	return zero;
}

const struct mimc_desfire_key *mimc_protocol_creds_desfire(const struct mimc_l3_poll_creds *c,
							 size_t *n)
{
	const struct mimc_desfire_key *rows = NULL;

	*n = 0U;
#if defined(CONFIG_MIMC_MF_DESFIRE)
	*n = c->desfire_n;
	rows = c->desfire;
#else
	ARG_UNUSED(c);
#endif
	return rows;
}
