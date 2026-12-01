/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* clone_replay: clone, replay and verify with the app services
 * (<mimc/mimc_svc.h>). The services look up the saved keys themselves: this
 * file holds no key and prints only protocol names, the UID and the stage.
 */

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#include <zephyr/device.h>
#include <zephyr/kernel.h>
#include <zephyr/sys/printk.h>

#include <mimc/mimc_device.h>
#include <mimc/mimc_protocol.h>
#include <mimc/mimc_svc.h>
#include <mimc/mimc_types.h>

#include "sample.h"

/* "ISO14443-3A / NTAG/Ultralight" and the like. */
#define PROTOS_TEXT_SIZE 96U
/* Ten UID bytes as "XX " each. */
#define UID_TEXT_SIZE 32U

static struct mimc_card work_dev; /* the clone, and the read of a verify */
static struct mimc_card ref_dev;  /* the stored card a verify compares with */
static struct mimc_card emu_dev;  /* the card a replay serves, until stop */

static void append(char *out, size_t size, const char *text)
{
	size_t used = 0U;

	while ((used < size) && (out[used] != '\0')) {
		used++;
	}
	if (used < size) {
		(void)snprintf(&out[used], size - used, "%s", text);
	}
}

/* Tech A root-down ("ISO14443-3A / <protocol>"), the others comma-joined. */
static void protocols_text(const struct mimc_svc_card *card, char *out, size_t size)
{
	out[0] = '\0';
	if ((card->protocols[0] == MIMC_PROTOCOL_ISO14443_3A) ||
	    (card->protocols[0] == MIMC_PROTOCOL_MF_ULTRALIGHT)) {
		append(out, size, mimc_protocol_name(MIMC_PROTOCOL_ISO14443_3A));
		if (card->protocols[0] != MIMC_PROTOCOL_ISO14443_3A) {
			const char *name = mimc_protocol_name(card->protocols[0]);

			append(out, size, " / ");
			append(out, size, (name != NULL) ? name : "?");
		}
	} else {
		for (uint8_t i = 0U; (i < card->n) && (i < MIMC_PROTOCOL_COUNT); i++) {
			const char *name = mimc_protocol_name(card->protocols[i]);

			if (name != NULL) {
				if (out[0] != '\0') {
					append(out, size, ", ");
				}
				append(out, size, name);
			}
		}
	}
}

static void uid_text(const struct mimc_svc_card *card, char *out, size_t size)
{
	size_t n = card->uid_len;

	if (n > sizeof(card->uid)) {
		n = sizeof(card->uid);
	}
	out[0] = '\0';
	for (size_t i = 0U; i < n; i++) {
		char byte[4];

		(void)snprintf(byte, sizeof(byte), (i == 0U) ? "%02X" : " %02X",
			       (unsigned int)card->uid[i]);
		append(out, size, byte);
	}
}

/* What the tech calls its identifier: PUPI for B, IDm for F, UID for A and V. */
static const char *uid_label(enum mimc_tech tech)
{
	const char *label = "UID";

	if (tech == MIMC_TECH_B) {
		label = "PUPI";
	} else if (tech == MIMC_TECH_F) {
		label = "IDm";
	} else {
		/* A and V: UID */
	}
	return label;
}

/* The line of a failed clone or verify read, from the stage and the code. */
static void print_failure(int err, const struct mimc_svc_card *card)
{
	if (card->n == 0U) {
		if (err == -ETIMEDOUT) {
			printk("No tag\n");
		} else {
			printk("Scan failed: %d\n", err);
		}
	} else if (card->stage == (uint8_t)MIMC_SVC_STAGE_KEYS) {
		printk("Keys file error: %d\n", err);
	} else if (card->stage == (uint8_t)MIMC_SVC_STAGE_SAVE) {
		printk("Save failed: %d\n", err);
	} else {
		printk("Read failed: %d\n", err);
	}
}

int sample_clone(const struct device *reader, const char *name, k_timeout_t timeout)
{
	struct mimc_svc_card card = {0};
	const int ret = mimc_svc_clone(reader, &work_dev, name, timeout, &card);

	if (ret == 0) {
		char protos[PROTOS_TEXT_SIZE];
		char uid[UID_TEXT_SIZE];

		protocols_text(&card, protos, sizeof(protos));
		uid_text(&card, uid, sizeof(uid));
		printk("Cloned %s: %s %s %s\n", name, protos, uid_label(card.tech), uid);
	} else {
		print_failure(ret, &card);
	}
	return ret;
}

int sample_replay(const struct device *card_radio, const char *name)
{
	int ret = 0;

	if (card_radio == NULL) {
		printk("One radio: replay skipped\n");
	} else {
		ret = mimc_svc_replay_start(card_radio, &emu_dev, name);
		if (ret == 0) {
			printk("Replaying %s\n", name);
		} else {
			printk("Replay failed: %d\n", ret);
		}
	}
	return ret;
}

int sample_stop(const struct device *card_radio, bool *changed)
{
	bool dirty = false;
	int ret = 0;

	if (card_radio != NULL) {
		ret = mimc_svc_replay_stop(card_radio, &dirty);
		if (ret != 0) {
			printk("Save back failed: %d\n", ret);
		} else if (dirty) {
			printk("Changed by the reader: saved\n");
		} else {
			printk("Replay stopped\n");
		}
	}
	if (changed != NULL) {
		*changed = dirty;
	}
	return ret;
}

int sample_verify(const struct device *reader, const char *name, bool *equal)
{
	struct mimc_svc_card card = {0};
	bool eq = false;
	int ret = mimc_card_load(&ref_dev, name);

	if (ret != 0) {
		printk("Load failed: %d\n", ret);
	} else {
		ret = mimc_svc_verify(reader, &ref_dev, &work_dev, SAMPLE_READ_TIMEOUT, &card, &eq);
		if (ret == 0) {
			printk("%s\n", eq ? "Same card" : "Different card");
		} else {
			print_failure(ret, &card);
		}
	}
	if (equal != NULL) {
		*equal = eq;
	}
	return ret;
}
