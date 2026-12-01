/*
 * Derived from Flipper Zero firmware (GPL-3.0-only; its file has no copyright line):
 * lib/nfc/nfc_device.c
 * Modified by Majid Ahmed, 2026: ported to Zephyr and zephyr-nfc-stack.
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-only
 */

/* One card of any protocol. Port of Flipper lib/nfc/nfc_device.c (reset,
 * get_protocol, get_data, get_uid, is_equal) with the data in a union inside
 * the struct instead of on the heap (R2b §A.3): no alloc/free/copy/set_data;
 * a second card is a second struct and `*dst = *src`. The ISO-DEP family
 * reaches its 3A part through the 4A part.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/sys/__assert.h>

#include <mimc/mimc_device.h>
#include <mimc/mimc_protocol.h>

#include "protocols/mimc_protocol_list_size.h"
#include "protocols/mimc_protocols.h"

void mimc_card_reset(struct mimc_card *dev)
{
	__ASSERT_NO_MSG(dev != NULL);

	dev->protocol = MIMC_PROTOCOL_INVALID;
	dev->dirty = false;
	(void)memset(&dev->data, 0, sizeof(dev->data));
}

uint8_t mimc_card_protocol(const struct mimc_card *dev)
{
	__ASSERT_NO_MSG(dev != NULL);

	return dev->protocol;
}

const union mimc_protocol_data *mimc_card_data(const struct mimc_card *dev)
{
	__ASSERT_NO_MSG(dev != NULL);

	return &dev->data;
}

const uint8_t *mimc_card_uid(const struct mimc_card *dev, size_t *len)
{
	const struct mimc_protocol_entry *entry;
	const uint8_t *uid = NULL;

	__ASSERT_NO_MSG((dev != NULL) && (len != NULL));

	*len = 0U;
	entry = mimc_protocol_entry(dev->protocol);
	if (entry != NULL) {
		uid = entry->uid(&dev->data, len);
	}
	return uid;
}

bool mimc_card_is_equal(const struct mimc_card *a, const struct mimc_card *b)
{
	const struct mimc_protocol_entry *entry;
	bool eq;

	__ASSERT_NO_MSG((a != NULL) && (b != NULL));

	if (a->protocol != b->protocol) {
		eq = false;
	} else if (a->protocol == MIMC_PROTOCOL_INVALID) {
		eq = true; /* both empty */
	} else {
		entry = mimc_protocol_entry(a->protocol);
		if (entry != NULL) {
			eq = entry->is_equal(&a->data, &b->data);
		} else {
			eq = false; /* not a protocol of this build */
		}
	}
	return eq;
}
