/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* NXP SLIX on a zephyr-nfc-stack NFC-V target (slix_nfcs.h). After the
 * ISO15693-3 steps: GET NXP SYSTEM INFORMATION (02 AB 04 UID, SLIX2) and READ SIGNATURE
 * (02 BD 04 UID, SLIX2 and SLIX-S), from the SL2S2602 datasheet. No password path.
 */

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <mimc/protocols/iso15693_3.h>
#include <mimc/protocols/slix.h>

#include "protocols/iso15693_3/iso15693_3_nfcs.h"
#include "protocols/mimc_nfcs_io.h"
#include "protocols/slix/slix_nfcs.h"

/* Reply of GET NXP SYSTEM INFORMATION after the flags byte: protection pointer,
 * protection condition, lock bits, four feature-flag bytes.
 */
#define NXP_SYSINFO_LEN 7U
#define NXP_LOCK_AFI    0x01U
#define NXP_LOCK_EAS    0x02U
#define NXP_LOCK_DSFID  0x04U
#define NXP_LOCK_PPL    0x08U

static void store_sysinfo(struct slix_data *d, const uint8_t *info)
{
	const uint8_t lock = info[2];

	d->protection_pointer = info[0];
	d->protection_condition = info[1];
	d->iso15693_3.lock_afi = ((lock & NXP_LOCK_AFI) != 0U);
	d->iso15693_3.lock_dsfid = ((lock & NXP_LOCK_DSFID) != 0U);
	d->lock_eas = ((lock & NXP_LOCK_EAS) != 0U);
	d->lock_ppl = ((lock & NXP_LOCK_PPL) != 0U);
}

/* One NXP command: its answer's data into @p rsp, @p n bytes. 0 with @p n 0 when the card
 * refused, stayed silent or answered wrongly (the commands are optional); an error that ends
 * the session as it is.
 */
static int nxp_command(const struct mimc_nfcs_io *io, const struct slix_data *d, uint8_t cmd,
		       uint8_t *rsp, size_t cap, size_t *n)
{
	uint8_t err = 0U;
	int ret = iso15693_3_nfcs_request(io, &d->iso15693_3, cmd, ISO15693_3_MFG_NXP, NULL, 0U,
					  rsp, cap, n, &err);

	if (mimc_nfcs_ends(ret)) {
		return ret;
	}
	if ((ret != 0) || (err != 0U)) {
		*n = 0U;
	}
	return 0;
}

/* The listener's own condition for beginning in privacy mode (slix_listener.c, apply_gates()):
 * the flag, and a type that has the privacy password.
 */
bool slix_nfcs_listen_refused(const struct slix_data *d)
{
	bool refused = d->privacy;

	if (refused) {
		refused = slix_type_has_password(slix_data_type(d), SLIX_PWD_PRIVACY);
	}
	return refused;
}

int slix_nfcs_read(const struct mimc_nfcs_io *io, struct slix_data *d)
{
	uint8_t rsp[SLIX_SIGNATURE_LEN + 1U];
	uint8_t uid[ISO15693_3_UID_LEN];
	enum slix_type type;
	size_t n = 0U;
	int ret;

	(void)memcpy(uid, d->iso15693_3.uid, sizeof(uid));
	type = slix_type_of(uid);
	if (type == SLIX_TYPE_UNKNOWN) {
		return -ENODEV; /* decided by the UID, nothing is sent */
	}
	slix_reset(d);
	(void)memcpy(d->iso15693_3.uid, uid, sizeof(uid));
	ret = iso15693_3_nfcs_read(io, &d->iso15693_3);
	if ((ret == 0) && (type == SLIX_TYPE_SLIX2)) {
		ret = nxp_command(io, d, SLIX_CMD_GET_NXP_SYSTEM_INFO, rsp, sizeof(rsp), &n);
		if ((ret == 0) && (n == NXP_SYSINFO_LEN)) {
			store_sysinfo(d, rsp);
		}
	}
	if (ret == 0) {
		if (slix_type_has_signature(type)) {
			ret = nxp_command(io, d, SLIX_CMD_READ_SIGNATURE, rsp, sizeof(rsp), &n);
			if ((ret == 0) && (n == SLIX_SIGNATURE_LEN)) {
				(void)memcpy(d->signature, rsp, SLIX_SIGNATURE_LEN);
				d->has_signature = true;
			}
		}
	}
	return ret;
}
