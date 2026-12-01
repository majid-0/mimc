/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* emulate_tag: a Type 4 Tag with one URI record, served on the listener API. */

#include <errno.h>
#include <string.h>

#include <zephyr/kernel.h>
#include <zephyr/sys/atomic.h>

#include <mimc/mimc_device.h>
#include <mimc/mimc_listener.h>
#include <mimc/mimc_ndef_build.h>

#include "sample.h"

/* Type 4 Tag identity: UID, ATQA, SAK 0x20 (ISO-DEP), ATS {TL, T0, TA1, TB1, TC1}. */
static const uint8_t k_uid[SAMPLE_UID_LEN] = {0x04U, 0xA1U, 0xB2U, 0xC3U, 0xD4U, 0xE5U, 0xF6U};
static const uint8_t k_atqa[2] = {0x44U, 0x00U}; /* on-air order: double-size UID */
static const uint8_t k_ats[5] = {0x05U, 0x77U, 0x80U, 0x70U, 0x02U};

/* TLV of a URI record: 03, the length (1 or 3 bytes), the record (5 bytes + URI), FE. */
#define TLV_CAP (SAMPLE_URI_MAX + 16U)

static struct mimc_card s_card;
static atomic_t s_read;
static bool s_started;

static enum mimc_step on_event(const struct mimc_listener_event *ev, void *ctx)
{
	ARG_UNUSED(ctx);

	if (ev->type == MIMC_LISTENER_EV_ACTIVATED) {
		(void)atomic_set(&s_read, 1);
	}
	return MIMC_STEP_CONTINUE;
}

static int build_card(const char *uri)
{
	uint8_t tlv[TLV_CAP];
	const uint8_t *msg = NULL;
	size_t tlv_n = 0U;
	size_t len = 0U;
	struct type4_data *t4 = &s_card.data.type4;
	int ret = mimc_ndef_build_uri(uri, tlv, sizeof(tlv), &tlv_n);

	if (ret == 0) {
		ret = mimc_ndef_tlv_message(tlv, tlv_n, &msg, &len);
	}
	if ((ret == 0) && (len > (size_t)CONFIG_MIMC_TYPE4_NDEF_MAX)) {
		ret = -EMSGSIZE;
	}
	if (ret == 0) {
		mimc_card_reset(&s_card);
		s_card.protocol = MIMC_PROTOCOL_TYPE4;
		(void)memcpy(t4->iso14443_4a.iso14443_3a.uid, k_uid, sizeof(k_uid));
		t4->iso14443_4a.iso14443_3a.uid_len = (uint8_t)sizeof(k_uid);
		(void)memcpy(t4->iso14443_4a.iso14443_3a.atqa, k_atqa, sizeof(k_atqa));
		t4->iso14443_4a.iso14443_3a.sak = ISO14443_4A_SAK_ISO_DEP;
		(void)memcpy(t4->iso14443_4a.ats, k_ats, sizeof(k_ats));
		t4->iso14443_4a.ats_len = (uint8_t)sizeof(k_ats);
		t4->t4t_version = TYPE4_VERSION_DEFAULT;
		t4->mle = TYPE4_MLE_DEFAULT;
		t4->mlc = TYPE4_MLC_DEFAULT;
		t4->ndef_file_id = TYPE4_NDEF_FILE_ID_DEFAULT;
		t4->ndef_max_len = TYPE4_NDEF_FILE_MAX;
		t4->read_lock = TYPE4_ACCESS_OPEN;
		t4->write_lock = TYPE4_ACCESS_NONE; /* a reader cannot change the URL */
		(void)memcpy(t4->ndef, msg, len);
		t4->ndef_len = (uint16_t)len;
		t4->ndef_read = (uint16_t)len;
	}
	return ret;
}

int sample_emulate_start(const struct device *radio, const char *uri)
{
	int ret = 0;

	if ((radio == NULL) || (uri == NULL) || (uri[0] == '\0')) {
		ret = -EINVAL;
	} else if (strlen(uri) > SAMPLE_URI_MAX) {
		ret = -EMSGSIZE;
	} else if (s_started) {
		ret = -EBUSY;
	} else {
		ret = build_card(uri);
	}
	if (ret == 0) {
		(void)atomic_set(&s_read, 0);
		ret = mimc_listener_start(radio, &s_card, on_event, NULL);
	}
	if (ret == 0) {
		s_started = true;
	}
	return ret;
}

bool sample_emulate_was_read(void)
{
	return atomic_get(&s_read) != 0;
}

int sample_emulate_stop(const struct device *radio, bool *was_read)
{
	int ret = 0;

	if (s_started) {
		ret = mimc_listener_stop(radio);
		s_started = false;
	}
	if (was_read != NULL) {
		*was_read = sample_emulate_was_read();
	}
	return ret;
}
