/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* loyalty_card: stamp every tag that is held to the reader, once. */

#include <errno.h>

#include <zephyr/kernel.h>
#include <zephyr/sys/printk.h>

#include <mimc/mimc_radio.h>

#include "sample.h"

#define SAMPLE_REMOVE_T K_SECONDS(60)

int main(void)
{
	const struct device *radio = mimc_radio_get(0);
	char line[96];

	for (;;) {
		uint32_t count = 0U;
		const int rc = sample_stamp(radio, &count);

		sample_format_result(line, sizeof(line), count, rc);
		printk("%s\n", line);
		if (rc != -ETIMEDOUT) {
			/* One try per visit: wait until the tag is taken away. */
			(void)sample_wait_removed(radio, SAMPLE_REMOVE_T);
		}
	}
	return 0;
}
