/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * read_tag: read a tag with the app service and print its NDEF message.
 */

#include <errno.h>

#include <zephyr/device.h>
#include <zephyr/kernel.h>
#include <zephyr/sys/printk.h>

#include <mimc/mimc_radio.h>

#include "sample.h"

#define READ_TIMEOUT_S 10
#define OUT_CAP        512U

static char out[OUT_CAP];

int main(void)
{
	const struct device *radio = mimc_radio_get(0);

	if ((radio == NULL) || !device_is_ready(radio)) {
		printk("Radio not ready\n");
		return -1;
	}
	printk("Hold a tag to the reader\n");
	for (;;) {
		const int ret =
			sample_read_once(radio, K_SECONDS(READ_TIMEOUT_S), out, sizeof(out));

		printk("%s", out);
		if ((ret != 0) && (ret != -ETIMEDOUT) && (ret != -EBADMSG)) {
			printk("Read failed: %d\n", ret);
			k_sleep(K_SECONDS(1));
		}
	}
	return 0;
}
