/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* The listen hooks of the protocols of this build, by protocol id. A file of its own so
 * that the listener code of every protocol is linked only into an image that emulates; the
 * protocol entries do not reference it.
 */

#include <stdint.h>

#include "protocols/mimc_protocol_listen.h"

const struct mimc_protocol_listen_ops *mimc_protocol_listen_ops_of(uint8_t p)
{
	static const struct mimc_protocol_listen_ops *const listen_table[MIMC_PROTOCOL_COUNT] = {
		[MIMC_PROTOCOL_ISO14443_3A] = &iso14443_3a_listen_ops,
#if defined(CONFIG_MIMC_MF_ULTRALIGHT)
		[MIMC_PROTOCOL_MF_ULTRALIGHT] = &mf_ultralight_listen_ops,
#endif
#if defined(CONFIG_MIMC_ISO14443_4A)
		[MIMC_PROTOCOL_ISO14443_4A] = &iso14443_4a_listen_ops,
#endif
#if defined(CONFIG_MIMC_TYPE4)
		[MIMC_PROTOCOL_TYPE4] = &type4_listen_ops,
#endif
#if defined(CONFIG_MIMC_MF_DESFIRE)
		[MIMC_PROTOCOL_MF_DESFIRE] = &mf_desfire_listen_ops,
#endif
#if defined(CONFIG_MIMC_EMV)
		[MIMC_PROTOCOL_EMV] = &emv_listen_ops,
#endif
#if defined(CONFIG_MIMC_ALIRO)
		[MIMC_PROTOCOL_ALIRO] = &aliro_listen_ops,
#endif
#if defined(CONFIG_MIMC_MF_CLASSIC)
		[MIMC_PROTOCOL_MF_CLASSIC] = &mf_classic_listen_ops,
#endif
#if defined(CONFIG_MIMC_ISO14443_3B_EMULATION)
		[MIMC_PROTOCOL_ISO14443_3B] = &iso14443_3b_listen_ops,
#endif
#if defined(CONFIG_MIMC_ISO14443_4B)
		[MIMC_PROTOCOL_ISO14443_4B] = &iso14443_4b_listen_ops,
#endif
#if defined(CONFIG_MIMC_FELICA)
		[MIMC_PROTOCOL_FELICA] = &felica_listen_ops,
#endif
#if defined(CONFIG_MIMC_ISO15693_3_EMULATION)
		[MIMC_PROTOCOL_ISO15693_3] = &iso15693_3_listen_ops,
#endif
#if defined(CONFIG_MIMC_SLIX) && defined(CONFIG_MIMC_ISO15693_3_EMULATION)
		[MIMC_PROTOCOL_SLIX] = &slix_listen_ops,
#endif
#if defined(CONFIG_MIMC_MF_PLUS)
		[MIMC_PROTOCOL_MF_PLUS] = &mf_plus_listen_ops,
#endif
#if defined(CONFIG_MIMC_NTAG424)
		[MIMC_PROTOCOL_NTAG424] = &ntag424_listen_ops,
#endif
	};

	return (p < MIMC_PROTOCOL_COUNT) ? listen_table[p] : NULL;
}
