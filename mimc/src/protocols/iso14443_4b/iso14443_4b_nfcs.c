/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* ISO/IEC 14443-4 type B on a zephyr-nfc-stack ISO-DEP target (iso14443_4b_nfcs.h). ATTRIB
 * with the frame size, the block protocol, S(WTX), R(NAK) recovery and S(DESELECT) are the
 * stack's; this file keeps the card model and the one APDU.
 */

#include <errno.h>
#include <stddef.h>
#include <stdint.h>

#include <zephyr/kernel.h>

#include <nfc_stack/stack.h>
#include <nfc_stack/types.h>
#include <nfc_stack/xfer.h>

#include <mimc/protocols/iso14443_3b.h>
#include <mimc/protocols/iso14443_4b.h>

#include "protocols/iso14443_3b/iso14443_3b_nfcs.h"
#include "protocols/iso14443_4b/iso14443_4b_nfcs.h"
#include "protocols/mimc_nfcs_io.h"

#define CID_MASK 0x0FU /* ATTRIB Response, first byte: MBLI (high nibble), CID (low) */

int iso14443_4b_nfcs_model(const struct nfcs_nfcb_params *p, struct iso14443_4b_data *d)
{
	int ret;

	iso14443_4b_reset(d);
	ret = iso14443_3b_nfcs_model(p, &d->iso14443_3b);
	if (ret == 0) {
		if (!iso14443_3b_supports_iso_dep(&d->iso14443_3b)) {
			ret = -ENODEV;
		}
	}
	if ((ret == 0) && (p->attrib_res_len > 0U) && ((p->attrib_res[0] & CID_MASK) != 0U)) {
		ret = -EBADMSG; /* CID 0 only: this module has no CID handling */
	}
	if (ret != 0) {
		iso14443_4b_reset(d);
	}
	return ret;
}

int iso14443_4b_nfcs_read(const struct nfcs_target *target, struct iso14443_4b_data *d)
{
	const struct nfcs_nfcb_params *p = NULL;

	if ((target->tech == NFCS_TECH_B) && (target->protocol == NFCS_PROTO_ISO_DEP)) {
		p = nfcs_target_nfcb(target);
	}
	return iso14443_4b_nfcs_model(p, d);
}

int iso14443_4b_nfcs_apdu(const struct mimc_nfcs_io *io, const uint8_t *capdu, size_t n,
			  uint8_t *rapdu, size_t cap, size_t *len)
{
	struct nfcs_xfer x = {
		.tx = capdu,
		.tx_len = n,
		.rx = rapdu,
		.rx_cap = cap,
		.timeout = K_MSEC(MIMC_NFCS_APDU_TIMEOUT_MS),
	};
	int ret;

	*len = 0U;
	if (n == 0U) {
		return -EINVAL;
	}
	if ((io->max_xfer != 0U) && (n > io->max_xfer)) {
		return -EMSGSIZE;
	}
	ret = io->xchg(io->ctx, &x);
	if ((ret == 0) && (x.rx_last_bits != 0U)) {
		ret = -EBADMSG;
	}
	if (ret == 0) {
		*len = x.rx_len;
	}
	return ret;
}
