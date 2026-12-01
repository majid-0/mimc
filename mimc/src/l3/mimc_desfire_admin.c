/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* L3 DESFire management: the public functions of <mimc/mimc_desfire_admin.h>. One poll-role
 * claim and one session on a zephyr-nfc-stack radio (l3/mimc_nfcs.c). A typed confirmation is
 * checked here and again in the protocol pre-flight; the session sends one destructive command
 * and reports what the card acknowledged. The new key is copied into the session and wiped when
 * the session ends or the stop joins. A build without CONFIG_MIMC_NFCS has no radio to run on:
 * -ENODEV.
 */

#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/device.h>
#include <zephyr/sys/util.h>

#include <mimc/mimc_desfire_admin.h>
#include <mimc/mimc_protocol.h>

#include "l3/mimc_l3_poll_ctx.h"
#if defined(CONFIG_MIMC_NFCS)
#include "l3/mimc_nfcs.h"
#include "protocols/mimc_protocol_nfcs.h"
#endif

/* The confirmation names the request: its operation, a UID of a DESFire length, and the target
 * the operation acts on (the application, the file of DELETE_FILE, the key of CHANGE_KEY).
 */
static bool confirm_ok(const struct mimc_desfire_admin_confirm *c,
		       const struct mimc_desfire_admin_request *r)
{
	bool ok = (c != NULL) && c->accepted && (c->op == r->op) &&
		  ((c->uid_len == 4U) || (c->uid_len == 7U) || (c->uid_len == 10U));

	if (ok && (r->op != (uint8_t)MIMC_DESFIRE_ADMIN_OP_FORMAT)) {
		ok = (memcmp(c->aid, r->aid, sizeof(c->aid)) == 0);
	}
	if (ok && (r->op == (uint8_t)MIMC_DESFIRE_ADMIN_OP_DELETE_FILE)) {
		ok = (c->file_id == r->file_id);
	}
	if (ok && (r->op == (uint8_t)MIMC_DESFIRE_ADMIN_OP_CHANGE_KEY)) {
		ok = (c->key_no == r->key_no);
	}
	return ok;
}

int mimc_desfire_admin_check(const struct mf_desfire_data *src, const struct mimc_auth *auth,
			    const struct mimc_desfire_admin_request *req,
			    const struct mimc_desfire_admin_confirm *confirm)
{
	int ret;

	if ((src == NULL) || (req == NULL)) {
		return -EINVAL;
	}
	if (!confirm_ok(confirm, req)) {
		return -EPERM;
	}
	ret = mimc_l3_auth_check(auth);
	if (ret != 0) {
		return ret;
	}
#if defined(CONFIG_MIMC_NFCS)
	return mimc_nfcs_desfire_admin_check(src, req, confirm->uid, confirm->uid_len, auth);
#else
	return -ENOTSUP; /* no radio of this build runs an administration */
#endif
}

int mimc_desfire_admin_start(const struct device *radio, const struct mf_desfire_data *src,
			    const struct mimc_auth *auth,
			    const struct mimc_desfire_admin_request *req,
			    const struct mimc_desfire_admin_confirm *confirm, uint32_t max_resets,
			    mimc_desfire_admin_cb cb, void *ctx)
{
	int ret;

	if ((radio == NULL) || (src == NULL) || (req == NULL) || (cb == NULL)) {
		return -EINVAL;
	}
	if (!confirm_ok(confirm, req)) {
		return -EPERM;
	}
	ret = mimc_l3_auth_check(auth);
	if (ret != 0) {
		return ret;
	}
#if defined(CONFIG_MIMC_NFCS)
	return mimc_nfcs_desfire_admin_start(radio, src, auth, req, confirm, max_resets, cb, ctx);
#else
	ARG_UNUSED(max_resets);
	ARG_UNUSED(ctx);
	return -ENODEV;
#endif
}

int mimc_desfire_admin_stop(const struct device *radio)
{
#if defined(CONFIG_MIMC_NFCS)
	return mimc_nfcs_desfire_admin_stop(radio);
#else
	ARG_UNUSED(radio);
	return 0; /* nothing runs: no session can have been started */
#endif
}
