/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* Public-header test: this TU includes nothing but <mimc/mimc_device.h>, so it
 * fails to compile if that header (or a header it pulls in) needs a private
 * mimc/src header, or is not self-contained. No libc or Zephyr include here on
 * purpose. */

#include <mimc/mimc_device.h>

size_t public_only_uid_len(void);
const char *public_only_name(void);

static struct mimc_card dev;

size_t public_only_uid_len(void)
{
	size_t len = 0U;

	mimc_card_reset(&dev);
	dev.protocol = MIMC_PROTOCOL_ISO14443_3A;
	dev.data.iso14443_3a.uid_len = 4U;
	dev.data.iso14443_3a.uid[0] = 0x01U;
	(void)mimc_card_uid(&dev, &len);
	return len;
}

const char *public_only_name(void)
{
	return mimc_protocol_name(mimc_card_protocol(&dev));
}
