/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* clone_replay: clone the card on the reader radio as "card1", replay it on
 * the card radio until the button (sw0) or 30 s, stop, then verify the card in
 * the field against "card1". The steps are in sample.c.
 *
 * Radios (devicetree aliases nfc-radioN): with nfc-radio2 (the three-radio
 * DK image) the reader is the PN7160 (radio 2) and the card the ST25R3916B
 * (radio 0); else the reader is radio 0 and the card radio 1; with one radio
 * the replay step is skipped.
 */

#include <stdbool.h>
#include <stdint.h>

#include <zephyr/devicetree.h>
#include <zephyr/drivers/gpio.h>
#include <zephyr/kernel.h>
#include <zephyr/sys/printk.h>

#include <mimc/mimc_radio.h>

#include "sample.h"

#define CARD_NAME     "card1"
#define CLONE_TIMEOUT K_SECONDS(30)
#define REPLAY_S      30U
#define POLL_MS       100U

#if DT_HAS_ALIAS(nfc_radio2)
#define READER_RADIO 2
#define CARD_RADIO   0
#else
#define READER_RADIO 0
#define CARD_RADIO   1
#endif

#if DT_NODE_HAS_STATUS(DT_ALIAS(sw0), okay)
static const struct gpio_dt_spec button = GPIO_DT_SPEC_GET(DT_ALIAS(sw0), gpios);

static bool button_ready(void)
{
	bool ready = gpio_is_ready_dt(&button);

	if (ready) {
		ready = gpio_pin_configure_dt(&button, GPIO_INPUT) == 0;
	}
	return ready;
}

static bool button_pressed(void)
{
	return gpio_pin_get_dt(&button) == 1;
}
#else
static bool button_ready(void)
{
	return false;
}

static bool button_pressed(void)
{
	return false;
}
#endif

/* Until the button is pressed or REPLAY_S seconds pass. */
static void wait_button_or_timeout(void)
{
	const bool use_button = button_ready();
	uint32_t waited_ms = 0U;
	bool pressed = false;

	printk("Hold a reader to the card radio; press the button to stop (%u s)\n", REPLAY_S);

	while ((!pressed) && (waited_ms < (REPLAY_S * 1000U))) {
		(void)k_msleep((int32_t)POLL_MS);
		waited_ms += POLL_MS;
		if (use_button) {
			pressed = button_pressed();
		}
	}
}

int main(void)
{
	const struct device *reader = mimc_radio_get(READER_RADIO);
	const struct device *card_radio = mimc_radio_get(CARD_RADIO);
	bool changed = false;
	bool equal = false;
	int ret;

	if (reader == NULL) {
		printk("No reader radio (nfc-radio%d)\n", READER_RADIO);
		return 0;
	}
	printk("Hold a card on the reader radio (30 s)\n");
	ret = sample_clone(reader, CARD_NAME, CLONE_TIMEOUT);
	if (ret != 0) {
		return 0;
	}
	ret = sample_replay(card_radio, CARD_NAME);
	if ((ret == 0) && (card_radio != NULL)) {
		wait_button_or_timeout();
		(void)sample_stop(card_radio, &changed);
	}
	printk("Verify: hold the card on the reader radio again\n");
	(void)sample_verify(reader, CARD_NAME, &equal);
	return 0;
}
