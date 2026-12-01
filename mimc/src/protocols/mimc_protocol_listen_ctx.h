/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/** @file mimc_protocol_listen_ctx.h
 *  The context of one listen session: a union of the listeners of the protocols this build
 *  has, one member each (a plain 4A or 4B card also holds the buffer of its status word).
 *  The one place besides the protocol directories that includes every listener header.
 *  Private to the protocol layer and L3 (the listener). See API.md.
 */

#ifndef PROTOCOLS_NFC_PROTOCOL_LISTEN_CTX_H_
#define PROTOCOLS_NFC_PROTOCOL_LISTEN_CTX_H_

#include "protocols/iso14443_3a/iso14443_3a_listener.h"
#if defined(CONFIG_MIMC_MF_ULTRALIGHT)
#include "protocols/mf_ultralight/mf_ultralight_listener.h"
#endif
#if defined(CONFIG_MIMC_ISO14443_4A)
#include "protocols/iso14443_4a/iso14443_4a_listener.h"
#endif
#if defined(CONFIG_MIMC_TYPE4)
#include "protocols/type4/type4_listener.h"
#endif
#if defined(CONFIG_MIMC_MF_DESFIRE)
#include "protocols/mf_desfire/mf_desfire_listener.h"
#endif
#if defined(CONFIG_MIMC_EMV)
#include "protocols/emv/emv_listener.h"
#endif
#if defined(CONFIG_MIMC_ALIRO)
#include "protocols/aliro/aliro_listener.h"
#endif
#if defined(CONFIG_MIMC_MF_CLASSIC)
#include "protocols/mf_classic/mf_classic_listener.h"
#endif
#if defined(CONFIG_MIMC_ISO14443_3B)
#include "protocols/iso14443_3b/iso14443_3b_listener.h"
#endif
#if defined(CONFIG_MIMC_ISO14443_4B)
#include "protocols/iso14443_4b/iso14443_4b_listener.h"
#endif
#if defined(CONFIG_MIMC_FELICA)
#include "protocols/felica/felica_listener.h"
#endif
#if defined(CONFIG_MIMC_ISO15693_3_EMULATION)
#include "protocols/iso15693_3/iso15693_3_listener.h"
#endif
#if defined(CONFIG_MIMC_SLIX) && defined(CONFIG_MIMC_ISO15693_3_EMULATION)
#include "protocols/slix/slix_listener.h"
#endif
#if defined(CONFIG_MIMC_MF_PLUS)
#include "protocols/mf_plus/mf_plus_listener.h"
#endif
#if defined(CONFIG_MIMC_NTAG424)
#include "protocols/ntag424/ntag424_listener.h"
#endif

/** One protocol context per session: each embeds its parent's listener
 *  (MISRA 19.2 advisory, see API.md). Only the member of the session's
 *  protocol is used; it is zeroed when the session begins.
 */
union mimc_l3_listen_ctx {
	struct iso14443_3a_listener iso;
#if defined(CONFIG_MIMC_MF_ULTRALIGHT)
	struct mf_ultralight_listener ul;
#endif
#if defined(CONFIG_MIMC_ISO14443_4A)
	struct iso14443_4a_plain_listener iso4;
#endif
#if defined(CONFIG_MIMC_TYPE4)
	struct type4_listener t4;
#endif
#if defined(CONFIG_MIMC_MF_DESFIRE)
	struct mf_desfire_listener df;
#endif
#if defined(CONFIG_MIMC_EMV)
	struct emv_listener emv;
#endif
#if defined(CONFIG_MIMC_ALIRO)
	struct aliro_listener aliro;
#endif
#if defined(CONFIG_MIMC_MF_CLASSIC)
	struct mf_classic_listener mfc;
#endif
#if defined(CONFIG_MIMC_ISO14443_3B)
	struct iso14443_3b_listener b3;
#endif
#if defined(CONFIG_MIMC_ISO14443_4B)
	struct iso14443_4b_plain_listener b4;
#endif
#if defined(CONFIG_MIMC_FELICA)
	struct felica_listener felica;
#endif
#if defined(CONFIG_MIMC_ISO15693_3_EMULATION)
	struct iso15693_3_listener v;
#endif
#if defined(CONFIG_MIMC_SLIX) && defined(CONFIG_MIMC_ISO15693_3_EMULATION)
	struct slix_listener slix;
#endif
#if defined(CONFIG_MIMC_MF_PLUS)
	struct mf_plus_listener mfp;
#endif
#if defined(CONFIG_MIMC_NTAG424)
	struct ntag424_listener n424;
#endif
};

#endif /* PROTOCOLS_NFC_PROTOCOL_LISTEN_CTX_H_ */
