/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* write_ndef: write a fixed URL once a tag is present. */

#include <zephyr/kernel.h>
#include <zephyr/sys/printk.h>

#include <mimc/mimc_radio.h>

#include "sample.h"

#define SAMPLE_URL     "https://example.com"
#define SAMPLE_TIMEOUT K_SECONDS(30)

int main(void)
{
	char line[96];
	const int rc = sample_write_ndef(mimc_radio_get(0), SAMPLE_KIND_URL, SAMPLE_URL,
					 SAMPLE_TIMEOUT);

	sample_format_result(line, sizeof(line), SAMPLE_URL, rc);
	printk("%s\n", line);
	return 0;
}
