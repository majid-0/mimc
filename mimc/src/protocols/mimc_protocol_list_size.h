/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/** @file mimc_protocol_list_size.h
 *  The size checks of the protocol models against the union
 *  mimc_protocol_data, one per protocol, kept with the list of the protocols
 *  (the per-protocol Kconfig symbols of the device model live in the list
 *  headers only). Included once, by mimc_device.c. Private to the protocol layer.
 */

#ifndef PROTOCOLS_NFC_PROTOCOL_LIST_SIZE_H_
#define PROTOCOLS_NFC_PROTOCOL_LIST_SIZE_H_

#include <zephyr/toolchain.h>

#include <mimc/mimc_device.h>

/* At the default Kconfig every ISO-DEP model fits in
 * the Ultralight one, so the union stays Ultralight-sized and no existing
 * image grows. A build that raises a protocol ceiling past it grows the union
 * (and every struct mimc_card) on purpose: the check is for the defaults.
 * The opt-in 2K model (492 pages) is larger than every other default member,
 * so the same checks prove it still sizes the union there.
 */
#if defined(CONFIG_MIMC_MF_ULTRALIGHT) &&                                              \
	((CONFIG_MIMC_MF_ULTRALIGHT_MAX_PAGES == 256) ||                              \
	 defined(CONFIG_MIMC_MF_ULTRALIGHT_I2C_2K))
#if defined(CONFIG_MIMC_TYPE4) && (CONFIG_MIMC_TYPE4_NDEF_MAX == 1024)
BUILD_ASSERT(sizeof(struct type4_data) <= sizeof(struct mf_ultralight_data),
	     "Type 4 model past the Ultralight union member at the defaults");
#endif
#if defined(CONFIG_MIMC_MF_DESFIRE) && (CONFIG_MIMC_MF_DESFIRE_MAX_APPS == 2) &&           \
	(CONFIG_MIMC_MF_DESFIRE_MAX_FILES == 2) && (CONFIG_MIMC_MF_DESFIRE_FILE_MAX == 128)
BUILD_ASSERT(sizeof(struct mf_desfire_data) <= sizeof(struct mf_ultralight_data),
	     "DESFire model past the Ultralight union member at the defaults");
#endif
#if defined(CONFIG_MIMC_EMV) && (CONFIG_MIMC_EMV_MAX_RECORDS == 4) &&                        \
	(CONFIG_MIMC_EMV_RECORD_MAX == 128)
BUILD_ASSERT(sizeof(struct emv_data) <= sizeof(struct mf_ultralight_data),
	     "EMV model past the Ultralight union member at the defaults");
#endif
#if defined(CONFIG_MIMC_ALIRO) && (CONFIG_MIMC_ALIRO_TRANSCRIPT_MAX == 512)
BUILD_ASSERT(sizeof(struct aliro_data) <= sizeof(struct mf_ultralight_data),
	     "Aliro model past the Ultralight union member at the defaults");
#endif
/* The other models fit the same member at their default sizes (Classic 64
 * blocks, FeliCa and 15693 defaults); a build that raises a ceiling grows the
 * union on purpose.
 */
#if defined(CONFIG_MIMC_MF_CLASSIC) && (CONFIG_MIMC_MF_CLASSIC_MAX_BLOCKS == 64)
BUILD_ASSERT(sizeof(struct mf_classic_data) <= sizeof(struct mf_ultralight_data),
	     "Classic model past the Ultralight union member at the defaults");
#endif
#if defined(CONFIG_MIMC_FELICA) && (CONFIG_MIMC_FELICA_MAX_BLOCKS == 28) &&                 \
	(CONFIG_MIMC_FELICA_MAX_SYSTEMS == 2) && (CONFIG_MIMC_FELICA_MAX_AREAS == 4) &&      \
	(CONFIG_MIMC_FELICA_MAX_SERVICES == 8) && (CONFIG_MIMC_FELICA_MAX_PUBLIC_BLOCKS == 16)
BUILD_ASSERT(sizeof(struct felica_data) <= sizeof(struct mf_ultralight_data),
	     "FeliCa model past the Ultralight union member at the defaults");
#endif
#if defined(CONFIG_MIMC_SLIX) && (CONFIG_MIMC_ISO15693_3_DATA_MAX == 512) &&               \
	(CONFIG_MIMC_ISO15693_3_MAX_BLOCKS == 128)
BUILD_ASSERT(sizeof(struct slix_data) <= sizeof(struct mf_ultralight_data),
	     "SLIX model past the Ultralight union member at the defaults");
#endif
#if defined(CONFIG_MIMC_MF_PLUS_EMULATION)
/* The emulation block store is the largest union member by design (4096 B of
 * blocks plus the model); the default build keeps the Ultralight member.
 */
BUILD_ASSERT(sizeof(struct mf_plus_data) >=
		     ((size_t)MF_PLUS_BLOCKS_4K * MF_PLUS_BLOCK_BYTES),
	     "the Plus emulation block store is missing its blocks");
BUILD_ASSERT(sizeof(union mimc_protocol_data) >= sizeof(struct mf_plus_data),
	     "Plus model past union mimc_protocol_data");
#else
#if defined(CONFIG_MIMC_MF_PLUS)
BUILD_ASSERT(sizeof(struct mf_plus_data) <= sizeof(struct mf_ultralight_data),
	     "Plus model past the Ultralight union member at the defaults");
#endif
#endif
#if defined(CONFIG_MIMC_NTAG424)
BUILD_ASSERT(sizeof(struct ntag424_data) <= sizeof(struct mf_ultralight_data),
	     "424 model past the Ultralight union member at the defaults");
#endif
#endif

#endif /* PROTOCOLS_NFC_PROTOCOL_LIST_SIZE_H_ */
