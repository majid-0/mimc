/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* emulate_tag: the board's own NFCT emulates an NDEF URL tag; tap it with a phone. */

#include <errno.h>
#include <stdbool.h>

#include <zephyr/kernel.h>
#include <zephyr/sys/printk.h>

#include <mimc/mimc_radio.h>

#include "sample.h"

#define SAMPLE_URI "https://example.com"

int main(void)
{
	const struct device *radio = mimc_radio_get(0);
	bool reported = false;
	int ret;

	if (radio == NULL) {
		printk("No radio\n");
		return -ENODEV;
	}
	ret = sample_emulate_start(radio, SAMPLE_URI);
	if (ret != 0) {
		printk("Start failed: %d\n", ret);
		return ret;
	}
	printk("Emulating %s on %s\n", SAMPLE_URI, radio->name);

	while (true) {
		if (sample_emulate_was_read() && !reported) {
			printk("Read by a reader\n");
			reported = true;
		}
		k_sleep(K_MSEC(200));
	}
}
