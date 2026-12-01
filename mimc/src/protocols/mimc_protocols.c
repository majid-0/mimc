/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* Protocol table. Names from Flipper (ISO14443_3A_PROTOCOL_NAME,
 * MF_ULTRALIGHT_PROTOCOL_NAME); parents as Flipper nfc_protocol.c
 * nfc_protocol_nodes[]. Levels: a 3A read runs at RAW (software
 * anticollision) or on a chip activation at FRAME/APDU; Ultralight needs
 * frames (RAW or FRAME), never APDU. Both listeners need hardware
 * anticollision (protocols/iso14443_3a/API.md). ISO-DEP family rows:
 * 4A is a child of 3A, its children (Type 4, DESFire, EMV, Aliro, and the
 * Plus and 424 slots) are children of 4A; all run at RAW, FRAME or APDU on
 * both sides, and an APDU
 * listener needs the radio to present the ATS (MIMC_RADIO_F_LISTEN_SET_ATS is
 * checked by L3 with the level: without it APDU leaves the listen mask,
 * stack_caps_support() in l3/mimc_radio.c). A row exists when its protocol's
 * Kconfig is on.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <zephyr/sys/util.h>

#include <mimc/mimc_protocol.h>
#include <mimc/mimc_types.h>

#include "protocols/mimc_protocols.h"

/* The ISO-DEP family runs at every level on both sides. */
#define ISODEP_LEVELS ((uint8_t)(MIMC_LEVEL_RAW | MIMC_LEVEL_FRAME | MIMC_LEVEL_APDU))
/* Tech B: RAW on a RAW radio, FRAME or APDU on a chip radio. */
#define B_POLL_LEVELS ISODEP_LEVELS

/* The entry table of this build, from the list: a protocol is built when it
 * has an entry. Block scope: only this file reads it (MISRA 8.9).
 */
const struct mimc_protocol_entry *mimc_protocol_entry(uint8_t p)
{
	static const struct mimc_protocol_entry *const entry_table[MIMC_PROTOCOL_COUNT] = {
		MIMC_PROTOCOL_ENTRY_ROWS
	};

	return (p < MIMC_PROTOCOL_COUNT) ? entry_table[p] : NULL;
}

static bool built(uint8_t p)
{
	return mimc_protocol_entry(p) != NULL;
}

/* B, F and V protocols run at RAW only
 * and need no listener feature: B and V frames reach the host, and FeliCa
 * handles SENSF itself without HW anticollision. built() is on for a protocol
 * with an entry; mimc_protocol_row() reads a row regardless.
 */
static const struct mimc_protocol_info *row_of(uint8_t p)
{
	/* Block scope: only this file reads the table (MISRA 8.9). */
	static const struct mimc_protocol_info protocol_table[MIMC_PROTOCOL_COUNT] = {
		[MIMC_PROTOCOL_ISO14443_3A] = {
			.name = MIMC_PROTOCOL_NAME_ISO14443_3A,
			.parent = MIMC_PROTOCOL_INVALID,
			.poll_levels = {
				[MIMC_TECH_A] = (uint8_t)(MIMC_LEVEL_RAW | MIMC_LEVEL_FRAME |
							 MIMC_LEVEL_APDU),
			},
			.listen_levels = {
				[MIMC_TECH_A] = (uint8_t)(MIMC_LEVEL_RAW | MIMC_LEVEL_FRAME),
			},
			.listen_features = MIMC_RADIO_F_LISTEN_HW_ANTICOLL,
		},
		[MIMC_PROTOCOL_MF_ULTRALIGHT] = {
			.name = MIMC_PROTOCOL_NAME_MF_ULTRALIGHT,
			.parent = MIMC_PROTOCOL_ISO14443_3A,
			.poll_levels = {
				[MIMC_TECH_A] = (uint8_t)(MIMC_LEVEL_RAW | MIMC_LEVEL_FRAME),
			},
			.listen_levels = {
				[MIMC_TECH_A] = (uint8_t)(MIMC_LEVEL_RAW | MIMC_LEVEL_FRAME),
			},
			.listen_features = MIMC_RADIO_F_LISTEN_HW_ANTICOLL,
		},
		[MIMC_PROTOCOL_ISO14443_4A] = {
			.name = MIMC_PROTOCOL_NAME_ISO14443_4A,
			.parent = MIMC_PROTOCOL_ISO14443_3A,
			.poll_levels = {
				[MIMC_TECH_A] = ISODEP_LEVELS,
			},
			.listen_levels = {
				[MIMC_TECH_A] = ISODEP_LEVELS,
			},
			.listen_features = MIMC_RADIO_F_LISTEN_HW_ANTICOLL,
		},
		[MIMC_PROTOCOL_TYPE4] = {
			.name = MIMC_PROTOCOL_NAME_TYPE4,
			.parent = MIMC_PROTOCOL_ISO14443_4A,
			.poll_levels = {
				[MIMC_TECH_A] = ISODEP_LEVELS,
			},
			.listen_levels = {
				[MIMC_TECH_A] = ISODEP_LEVELS,
			},
			.listen_features = MIMC_RADIO_F_LISTEN_HW_ANTICOLL,
		},
		[MIMC_PROTOCOL_MF_DESFIRE] = {
			.name = MIMC_PROTOCOL_NAME_MF_DESFIRE,
			.parent = MIMC_PROTOCOL_ISO14443_4A,
			.poll_levels = {
				[MIMC_TECH_A] = ISODEP_LEVELS,
			},
			.listen_levels = {
				[MIMC_TECH_A] = ISODEP_LEVELS,
			},
			.listen_features = MIMC_RADIO_F_LISTEN_HW_ANTICOLL,
		},
		[MIMC_PROTOCOL_EMV] = {
			.name = MIMC_PROTOCOL_NAME_EMV,
			.parent = MIMC_PROTOCOL_ISO14443_4A,
			.poll_levels = {
				[MIMC_TECH_A] = ISODEP_LEVELS,
			},
			.listen_levels = {
				[MIMC_TECH_A] = ISODEP_LEVELS,
			},
			.listen_features = MIMC_RADIO_F_LISTEN_HW_ANTICOLL,
		},
		[MIMC_PROTOCOL_ALIRO] = {
			.name = MIMC_PROTOCOL_NAME_ALIRO,
			.parent = MIMC_PROTOCOL_ISO14443_4A,
			.poll_levels = {
				[MIMC_TECH_A] = ISODEP_LEVELS,
			},
			.listen_levels = {
				[MIMC_TECH_A] = ISODEP_LEVELS,
			},
			.listen_features = MIMC_RADIO_F_LISTEN_HW_ANTICOLL,
		},
		[MIMC_PROTOCOL_MF_CLASSIC] = {
			.name = MIMC_PROTOCOL_NAME_MF_CLASSIC,
			.parent = MIMC_PROTOCOL_ISO14443_3A,
			.poll_levels = {
				[MIMC_TECH_A] = (uint8_t)(MIMC_LEVEL_RAW | MIMC_LEVEL_CLASSIC_CMD),
			},
			.listen_levels = {
				[MIMC_TECH_A] = MIMC_LEVEL_RAW,
			},
			.listen_features = MIMC_RADIO_F_LISTEN_HW_ANTICOLL |
					   MIMC_RADIO_F_LISTEN_SET_UID |
					   MIMC_RADIO_F_LISTEN_RAW_CUSTOM_PARITY,
			.poll_raw_features = MIMC_RADIO_F_RAW_CUSTOM_PARITY,
		},
		[MIMC_PROTOCOL_ISO14443_3B] = {
			.name = MIMC_PROTOCOL_NAME_ISO14443_3B,
			.parent = MIMC_PROTOCOL_INVALID,
			/* A chip radio activates B at FRAME, or APDU for ISO-DEP */
			.poll_levels = {[MIMC_TECH_B] = B_POLL_LEVELS},
			.listen_levels = {[MIMC_TECH_B] = MIMC_LEVEL_RAW},
			.listen_features = 0U,
		},
		[MIMC_PROTOCOL_ISO14443_4B] = {
			.name = MIMC_PROTOCOL_NAME_ISO14443_4B,
			.parent = MIMC_PROTOCOL_ISO14443_3B,
			.poll_levels = {[MIMC_TECH_B] = B_POLL_LEVELS},
			/* A chip that runs ISO-DEP presents the ATQB at APDU */
			.listen_levels = {[MIMC_TECH_B] =
						  (uint8_t)(MIMC_LEVEL_RAW | MIMC_LEVEL_APDU)},
			.listen_features = 0U,
		},
		[MIMC_PROTOCOL_FELICA] = {
			.name = MIMC_PROTOCOL_NAME_FELICA,
			.parent = MIMC_PROTOCOL_INVALID,
			/* A chip radio polls F at FRAME */
			.poll_levels = {[MIMC_TECH_F] =
						(uint8_t)(MIMC_LEVEL_RAW | MIMC_LEVEL_FRAME)},
			.listen_levels = {[MIMC_TECH_F] = MIMC_LEVEL_RAW},
			.listen_features = 0U,
		},
		[MIMC_PROTOCOL_ISO15693_3] = {
			.name = MIMC_PROTOCOL_NAME_ISO15693_3,
			.parent = MIMC_PROTOCOL_INVALID,
			.poll_levels = {[MIMC_TECH_V] = MIMC_LEVEL_RAW | MIMC_LEVEL_FRAME},
			.listen_levels = {[MIMC_TECH_V] = MIMC_LEVEL_RAW},
			.listen_features = 0U,
		},
		[MIMC_PROTOCOL_SLIX] = {
			.name = MIMC_PROTOCOL_NAME_SLIX,
			.parent = MIMC_PROTOCOL_ISO15693_3,
			.poll_levels = {[MIMC_TECH_V] = MIMC_LEVEL_RAW | MIMC_LEVEL_FRAME},
			.listen_levels = {[MIMC_TECH_V] = MIMC_LEVEL_RAW},
			.listen_features = 0U,
		},
		[MIMC_PROTOCOL_MF_PLUS] = {
			.name = MIMC_PROTOCOL_NAME_MF_PLUS,
			.parent = MIMC_PROTOCOL_ISO14443_4A,
			.poll_levels = {
				[MIMC_TECH_A] = ISODEP_LEVELS,
			},
			.listen_levels = {
				[MIMC_TECH_A] = ISODEP_LEVELS,
			},
			.listen_features = MIMC_RADIO_F_LISTEN_HW_ANTICOLL,
		},
		[MIMC_PROTOCOL_NTAG424] = {
			.name = MIMC_PROTOCOL_NAME_NTAG424,
			.parent = MIMC_PROTOCOL_ISO14443_4A,
			.poll_levels = {
				[MIMC_TECH_A] = ISODEP_LEVELS,
			},
			.listen_levels = {
				[MIMC_TECH_A] = ISODEP_LEVELS,
			},
			.listen_features = MIMC_RADIO_F_LISTEN_HW_ANTICOLL,
		},
	};

	return (p < MIMC_PROTOCOL_COUNT) ? &protocol_table[p] : NULL;
}

const struct mimc_protocol_info *mimc_protocol_row(uint8_t p)
{
	return row_of(p);
}

const struct mimc_protocol_info *mimc_protocol_info(uint8_t p)
{
	return built(p) ? row_of(p) : NULL;
}

const char *mimc_protocol_name(uint8_t p)
{
	const struct mimc_protocol_info *info = mimc_protocol_info(p);

	return (info != NULL) ? info->name : NULL;
}
