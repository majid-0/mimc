/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* Replay: load a stored card and emulate it, then stop and save back what a reader changed
 * (the bodies of the shell's emulate and of the emulate part of stop), on the public
 * <mimc/...> headers only. ONE replay at a time: the L3 listen claim is one per role across all
 * radios, so the state is one slot and `stop` needs no device argument.
 */

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/device.h>
#include <zephyr/kernel.h>
#include <zephyr/sys/util.h>

#include <mimc/mimc_auth.h>
#include <mimc/mimc_device.h>
#include <mimc/mimc_keys.h>
#include <mimc/mimc_listener.h>
#include <mimc/mimc_svc.h>

#include "mimc_svc_test.h"

static K_MUTEX_DEFINE(replay_lock);

/* The one replay: where it runs, the device it serves and the stored name to save back to. */
static struct {
	bool active;
	const struct device *radio;
	struct mimc_card *dev;
	char name[(size_t)CONFIG_MIMC_STORAGE_NAME_MAX + 1U];
} replay;

#if defined(CONFIG_MIMC_MF_PLUS_EMULATION)
/* The saved MIFARE Plus keys of the card being replayed, under replay_lock: looked up, lent to the
 * start (which copies them) and wiped as soon as the start has returned, whatever it returned.
 * Only a Plus card is looked up; every other card is started with no lookup and no key file access.
 */
static struct mimc_mfp_key plus_rows[CONFIG_MIMC_MF_PLUS_KEYS_MAX];

/* Wipe the rows (a volatile store: the compiler may not drop it). */
static void plus_rows_wipe(void)
{
	volatile uint8_t *p = (volatile uint8_t *)plus_rows;

	for (size_t i = 0U; i < sizeof(plus_rows); i++) {
		p[i] = 0U;
	}
}

/* Start the Plus card @p dev with the keys saved for its UID. A lookup error is the answer, with no
 * session; no saved row is the start's -ENOTSUP.
 */
static int replay_listen_plus(const struct device *radio, struct mimc_card *dev)
{
	size_t uid_len = 0U;
	const uint8_t *uid = mimc_card_uid(dev, &uid_len);
	size_t n = 0U;
	int ret = mimc_keys_lookup_mfp(uid, uid_len, plus_rows, ARRAY_SIZE(plus_rows), &n);

	if (ret == 0) {
		const struct mimc_auth auth = {.mfp_keys = plus_rows, .mfp_key_count = (uint8_t)n};

		ret = mimc_listener_start_auth(radio, dev, &auth, NULL, NULL);
	}
	plus_rows_wipe(); /* the start copied what it needs */
	return ret;
}
#endif

/* Start the listener for the card @p dev. A refused start leaves dev loaded. */
static int replay_listen(const struct device *radio, struct mimc_card *dev)
{
#if defined(CONFIG_MIMC_MF_PLUS_EMULATION)
	if (mimc_card_protocol(dev) == MIMC_PROTOCOL_MF_PLUS) {
		return replay_listen_plus(radio, dev);
	}
#endif
	return mimc_listener_start(radio, dev, NULL, NULL);
}

/* Called with replay_lock held and no replay active. A listen role another listener holds is
 * refused before the load, so dev stays the caller's.
 */
static int replay_begin(const struct device *radio, struct mimc_card *dev, const char *name)
{
	int ret = mimc_listener_check();

	if (ret == 0) {
		ret = mimc_card_load(dev, name); /* on an error dev is reset */
	}

	if (ret == 0) {
		/* a refused listener leaves dev loaded: the app reads it for its message */
		ret = replay_listen(radio, dev);
	}
	if (ret == 0) {
		/* the name passed mimc_card_name_valid: it fits */
		(void)strncpy(replay.name, name, CONFIG_MIMC_STORAGE_NAME_MAX);
		replay.name[CONFIG_MIMC_STORAGE_NAME_MAX] = '\0';
		replay.radio = radio;
		replay.dev = dev;
		replay.active = true;
	}
	return ret;
}

int mimc_svc_replay_start(const struct device *radio, struct mimc_card *dev, const char *name)
{
	int ret = -EINVAL;
	const bool name_ok = mimc_card_name_valid(name); /* also false for NULL */

	if ((radio != NULL) && (dev != NULL) && name_ok) {
		ret = k_mutex_lock(&replay_lock, K_FOREVER);
		if (ret == 0) {
			if (replay.active) {
				ret = -EBUSY; /* dev untouched: it may be the live card */
			} else {
				ret = replay_begin(radio, dev, name);
			}
			(void)k_mutex_unlock(&replay_lock);
		}
	}
	return ret;
}

/* Called with replay_lock held and the replay active on the radio. */
static int replay_end(const struct device *radio, bool *changed)
{
	int ret = mimc_listener_stop(radio); /* sets dev->dirty when a reader changed the card */

	/* -EIO: the radio's stop failed a clean-up step, the listener is stopped all the same
	 * (mimc_listener_stop() on an nfc-stack radio): the replay ends and the card is saved;
	 * a failed save wins, else the caller gets the -EIO.
	 */
	if ((ret == 0) || (ret == -EIO)) {
		struct mimc_card *dev = replay.dev;
		const bool dirty = dev->dirty;

		replay.active = false;
		if (dirty) {
			const int saved = mimc_card_save(dev, replay.name);

			if (saved == 0) {
				dev->dirty = false;
			} else {
				ret = saved;
			}
		}
		if (changed != NULL) {
			*changed = dirty;
		}
	}
	return ret;
}

#if defined(CONFIG_ZTEST)
bool mimc_svc_test_replay_rows_zero(void)
{
	bool zero = true;

#if defined(CONFIG_MIMC_MF_PLUS_EMULATION)
	const uint8_t *b = (const uint8_t *)plus_rows;

	for (size_t i = 0U; i < sizeof(plus_rows); i++) {
		zero = zero && (b[i] == 0U);
	}
#endif
	return zero;
}
#endif

int mimc_svc_replay_stop(const struct device *radio, bool *changed)
{
	int ret = -EINVAL;

	if (changed != NULL) {
		*changed = false;
	}
	if (radio != NULL) {
		ret = k_mutex_lock(&replay_lock, K_FOREVER);
		if (ret == 0) {
			if (replay.active && (replay.radio == radio)) {
				ret = replay_end(radio, changed);
			}
			/* else 0: nothing replays here; a listener on this radio may be someone
			 * else's and is left alone
			 */
			(void)k_mutex_unlock(&replay_lock);
		}
	}
	return ret;
}
