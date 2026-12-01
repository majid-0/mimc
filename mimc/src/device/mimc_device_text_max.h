/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/** @file mimc_device_text_max.h
 *  Private: an upper bound on the ".nfc" text mimc_card_serialize writes for
 *  any card of this build. It is the largest <P>_FILE_TEXT_MAX of the
 *  enabled protocols; mimc_device_file.c build-asserts the RAM storage slot
 *  against it (only under CONFIG_MIMC_STORAGE_RAM: the file system backend
 *  streams, and no buffer is sized by it). Thread: n/a (constants).
 */

#ifndef MIMC_DEVICE_NFC_DEVICE_TEXT_MAX_H_
#define MIMC_DEVICE_NFC_DEVICE_TEXT_MAX_H_

#include <stddef.h>

#include "protocols/mimc_protocol_list_file.h"

#ifdef __cplusplus
extern "C" {
#endif

#define MIMC_DEVICE_TEXT_MAX_BASE ((size_t)1024U)

/* The largest bound of the protocols of this build and the base: the size of a
 * union of char arrays (an integer constant; MISRA 19.2 advisory, never
 * defined as an object).
 */
#define MIMC_DEVICE_FILE_TEXT_MAX                                                                  \
	sizeof(union {                                                                             \
		char base[MIMC_DEVICE_TEXT_MAX_BASE];                                              \
		MIMC_PROTOCOL_TEXTS                                                                \
	})

#ifdef __cplusplus
}
#endif

#endif /* MIMC_DEVICE_NFC_DEVICE_TEXT_MAX_H_ */
