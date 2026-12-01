/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* Radios from the devicetree aliases nfc-radio0..3, their
 * caps, the protocol support check against the protocol table, and which
 * protocols can be written.
 */

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <zephyr/device.h>
#include <zephyr/devicetree.h>
#include <zephyr/sys/util.h>

#include <mimc/mimc_protocol.h>
#include <mimc/mimc_radio.h>

#if defined(CONFIG_MIMC_NFCS)
#include "l3/mimc_run.h"
#include "protocols/mimc_protocol_nfcs.h"
#endif
#include "protocols/mimc_protocol_write.h"
#include "protocols/mimc_protocols.h"

/* The device of alias nfc-radio<n>, or NULL when the alias is absent. */
#define RADIO_OR_NULL(n)                                                                \
	COND_CODE_1(DT_NODE_EXISTS(DT_ALIAS(nfc_radio##n)),                             \
		    (DEVICE_DT_GET(DT_ALIAS(nfc_radio##n))), (NULL))

const struct device *mimc_radio_get(int index)
{
	/* Block scope: only this function reads the table (MISRA 8.9). */
	static const struct device *const radios[MIMC_RADIO_MAX] = {
		RADIO_OR_NULL(0),
		RADIO_OR_NULL(1),
		RADIO_OR_NULL(2),
		RADIO_OR_NULL(3),
	};

	return ((index >= 0) && (index < MIMC_RADIO_MAX)) ? radios[index] : NULL;
}

int mimc_radio_caps(const struct device *radio, struct mimc_radio_caps *out)
{
	int ret;

	if ((radio == NULL) || (out == NULL)) {
		ret = -EINVAL;
	} else if (!device_is_ready(radio)) {
		ret = -ENODEV;
#if defined(CONFIG_MIMC_NFCS)
	} else if (mimc_run_is_radio(radio)) {
		ret = mimc_run_caps(radio, out);
#endif
	} else {
		ret = -ENODEV; /* a radio the stack does not serve */
	}
	return ret;
}

#if defined(CONFIG_MIMC_NFCS)
/* A stack radio: the levels the protocol runs at (mimc_protocol_info()) against the levels its
 * capabilities state (mimc_radio_caps()), per technology: a poller that needs radio features at
 * RAW loses RAW without them, an APDU listener needs the ATS the radio presents, and a listener
 * needs the protocol's listen features and a UID of its own.
 */
static bool stack_caps_support(const struct mimc_radio_caps *caps,
			       const struct mimc_protocol_info *info, enum mimc_role role)
{
	const uint32_t need = (role == MIMC_ROLE_LISTEN) ?
		(info->listen_features | MIMC_RADIO_F_LISTEN_SET_UID) : 0U;
	bool ok = false;

	for (uint8_t t = 0U; (t < (uint8_t)MIMC_TECH_COUNT) && !ok; t++) {
		uint8_t common;

		if (role == MIMC_ROLE_LISTEN) {
			common = (uint8_t)(caps->listen[t] & info->listen_levels[t]);
			if ((caps->features & MIMC_RADIO_F_LISTEN_SET_ATS) == 0U) {
				common = (uint8_t)(common & (uint8_t)~MIMC_LEVEL_APDU);
			}
		} else {
			common = (uint8_t)(caps->poll[t] & info->poll_levels[t]);
			if ((caps->features & info->poll_raw_features) != info->poll_raw_features) {
				common = (uint8_t)(common & (uint8_t)~MIMC_LEVEL_RAW);
			}
		}
		ok = (common != 0U) && ((caps->features & need) == need);
	}
	return ok;
}

static bool stack_supported(const struct device *radio, uint8_t protocol, enum mimc_role role)
{
	const struct mimc_protocol_info *info = mimc_protocol_info(protocol);
	struct mimc_radio_caps caps = {0};
	bool ok = false;
	/* The caps are asked for only when the protocol is known (MISRA 13.5: no call in the right
	 * operand of &&). */
	const int caps_ret = (info != NULL) ? mimc_radio_caps(radio, &caps) : -EINVAL;

	if ((info != NULL) && (caps_ret == 0)) {
		ok = stack_caps_support(&caps, info, role);
		/* A controller (no rf.h handle) emulates only a card a profile of this build hosts
		 * (ce.h, "Controller"): the levels of a protocol alone say yes to MIFARE Plus, which
		 * has a profile only in a build with the emulation symbol (and then needs key rows,
		 * which mimc_listener_start_auth() lends). A 3B card shares NFC-B with the 4B card but
		 * runs at RAW, a level the controller does not state, so only the 4B card passes.
		 */
		if (ok && (role == MIMC_ROLE_LISTEN)) {
			if (mimc_run_rf(radio) == NULL) {
				ok = mimc_nfcs_listens(protocol);
			}
		}
	}
	return ok;
}
#endif /* CONFIG_MIMC_NFCS */

bool mimc_protocol_supported(const struct device *radio, uint8_t protocol, enum mimc_role role)
{
#if defined(CONFIG_MIMC_NFCS)
	bool ok = false;

	if (mimc_run_is_radio(radio)) {
		ok = stack_supported(radio, protocol, role);
	}
	return ok;
#else
	ARG_UNUSED(radio);
	ARG_UNUSED(protocol);
	ARG_UNUSED(role);
	return false; /* no radio of this build */
#endif
}

/* The protocols with a write mode are the ones the protocol layer says write in this build. */
bool mimc_protocol_writable(uint8_t protocol)
{
#if defined(CONFIG_MIMC_L3_WRITER)
	return mimc_protocol_write_supported(protocol);
#else
	ARG_UNUSED(protocol);
	return false;
#endif
}
