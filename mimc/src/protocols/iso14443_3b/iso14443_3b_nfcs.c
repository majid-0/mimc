/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* ISO/IEC 14443-3 type B on a zephyr-nfc-stack NFC-B target (iso14443_3b_nfcs.h). The model
 * (strict load: PUPI, application data and protocol info all there) is taken from the stack's
 * SENSB_RES.
 */

#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <nfc_stack/stack.h>
#include <nfc_stack/types.h>

#include <mimc/protocols/iso14443_3b.h>

#include "protocols/iso14443_3b/iso14443_3b_nfcs.h"

/* PUPI, application data, protocol info; the stack adds the extended byte when there is one. */
#define SENSB_RES_MIN (ISO14443_3B_PUPI_LEN + ISO14443_3B_APP_DATA_LEN + ISO14443_3B_PROTO_INFO_LEN)
#define SENSB_RES_MAX (SENSB_RES_MIN + 1U)

int iso14443_3b_nfcs_model(const struct nfcs_nfcb_params *p, struct iso14443_3b_data *d)
{
	iso14443_3b_reset(d);
	if (p == NULL) {
		return -ENODEV;
	}
	if ((p->sensb_res_len < SENSB_RES_MIN) || (p->sensb_res_len > SENSB_RES_MAX)) {
		return -EBADMSG;
	}
	(void)memcpy(d->pupi, p->sensb_res, ISO14443_3B_PUPI_LEN);
	(void)memcpy(d->app_data, &p->sensb_res[ISO14443_3B_PUPI_LEN], ISO14443_3B_APP_DATA_LEN);
	(void)memcpy(d->proto_info,
		     &p->sensb_res[ISO14443_3B_PUPI_LEN + ISO14443_3B_APP_DATA_LEN],
		     ISO14443_3B_PROTO_INFO_LEN);
	return 0;
}

int iso14443_3b_nfcs_read(const struct nfcs_target *target, struct iso14443_3b_data *d)
{
	const struct nfcs_nfcb_params *p =
		(target->tech == NFCS_TECH_B) ? nfcs_target_nfcb(target) : NULL;

	return iso14443_3b_nfcs_model(p, d);
}
