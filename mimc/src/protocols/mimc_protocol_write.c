/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* The protocols with a write mode in this build. */

#include <stdbool.h>
#include <stdint.h>

#include <zephyr/sys/util.h>

#include <mimc/mimc_protocol.h>

#include "protocols/mimc_protocol_write.h"

bool mimc_protocol_write_supported(uint8_t p)
{
	return (IS_ENABLED(CONFIG_MIMC_MF_ULTRALIGHT) && (p == MIMC_PROTOCOL_MF_ULTRALIGHT)) ||
	       (IS_ENABLED(CONFIG_MIMC_TYPE4) && (p == MIMC_PROTOCOL_TYPE4)) ||
	       (IS_ENABLED(CONFIG_MIMC_MF_CLASSIC) && (p == MIMC_PROTOCOL_MF_CLASSIC)) ||
	       (IS_ENABLED(CONFIG_MIMC_MF_DESFIRE) && (p == MIMC_PROTOCOL_MF_DESFIRE));
}
