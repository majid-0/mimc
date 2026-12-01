/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* The ".nfc" file hooks of the protocols of this build, by protocol id. A file of
 * its own so that the file code of every protocol is linked only into an image that
 * asks for the hooks (device/mimc_device_text.c); the protocol entries do not reference it.
 */

#include <stdint.h>

#include "protocols/mimc_protocols.h"

const struct mimc_protocol_file_ops *mimc_protocol_file_ops_of(uint8_t p)
{
	static const struct mimc_protocol_file_ops *const file_table[MIMC_PROTOCOL_COUNT] = {
		MIMC_PROTOCOL_FILE_ROWS
	};

	return (p < MIMC_PROTOCOL_COUNT) ? file_table[p] : NULL;
}
