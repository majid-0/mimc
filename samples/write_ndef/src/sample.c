/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* write_ndef: build one NDEF record, write it to an NTAG, let the library read it back. */

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include <zephyr/kernel.h>

#include <mimc/mimc_device.h>
#include <mimc/mimc_ndef_build.h>
#include <mimc/mimc_protocol.h>
#include <mimc/mimc_svc.h>
#include <mimc/mimc_writer.h>
#include <mimc/protocols/mf_ultralight.h>

#include "sample.h"

/* The user area of the types the sample writes: pages 4..last (the writer's range). */
#define SAMPLE_FIRST_PAGE 4U

/* NTAG216 has user pages up to 225: the model must hold them (the default is 256). */
BUILD_ASSERT(CONFIG_MIMC_MF_ULTRALIGHT_MAX_PAGES >= 227,
	     "CONFIG_MIMC_MF_ULTRALIGHT_MAX_PAGES must cover NTAG216 (page 226)");

/* Field cycles without a tag the writer tolerates before it gives up. */
#define SAMPLE_MAX_RESETS 3U

struct write_wait {
	struct k_sem done;
	struct mimc_writer_event ev;
};

static struct mimc_card tag;   /* the tag as read, then as it is to be written */
static struct mimc_svc_card found;
static struct write_wait wait_ctx;
static uint8_t msg[SAMPLE_MSG_MAX];

static enum mimc_step writer_cb(const struct mimc_writer_event *ev, void *ctx)
{
	struct write_wait *w = ctx;

	w->ev = *ev;
	k_sem_give(&w->done);
	return MIMC_STEP_STOP;
}

/* The last user page of an NTAG the writer writes, or 0 for any other tag. */
static uint16_t last_user_page(const struct mimc_card *c)
{
	uint16_t last = 0U;

	if (c->protocol == MIMC_PROTOCOL_MF_ULTRALIGHT) {
		switch (c->data.mf_ultralight.type) {
		case MF_UL_TYPE_NTAG213:
			last = 39U;
			break;
		case MF_UL_TYPE_NTAG215:
			last = 129U;
			break;
		case MF_UL_TYPE_NTAG216:
			last = 225U;
			break;
		default:
			last = 0U;
			break;
		}
	}
	return last;
}

static int write_tag(const struct device *radio, k_timeout_t timeout)
{
	int rc = 0;
	int stop = 0;

	(void)k_sem_init(&wait_ctx.done, 0U, 1U);
	rc = mimc_writer_start(radio, &tag, NULL, 0U, SAMPLE_MAX_RESETS, writer_cb, &wait_ctx);
	if (rc != 0) {
		return rc;
	}
	rc = k_sem_take(&wait_ctx.done, timeout);
	stop = mimc_writer_stop(radio);
	if ((rc != 0) || (stop != 0)) {
		return -EIO;
	}
	if (wait_ctx.ev.type == MIMC_WRITER_EV_WRITE_SUCCESS) {
		return wait_ctx.ev.report.verified ? 0 : -EIO;
	}
	if (wait_ctx.ev.type == MIMC_WRITER_EV_WRITE_FAILED) {
		/* -ETIMEDOUT is reserved for "no tag": the tag left mid-write is an I/O error. */
		return (wait_ctx.ev.err == -ETIMEDOUT) ? -EIO : wait_ctx.ev.err;
	}
	return -EIO;
}

int sample_write_ndef(const struct device *radio, enum sample_kind kind, const char *text,
		      k_timeout_t timeout)
{
	size_t n = 0U;
	uint16_t last = 0U;
	int rc = 0;

	if ((radio == NULL) || (text == NULL)) {
		return -EINVAL;
	}

	/* Build first: a message that does not fit costs no radio time and writes nothing. */
	if (kind == SAMPLE_KIND_URL) {
		rc = mimc_ndef_build_uri(text, msg, sizeof(msg), &n);
	} else {
		rc = mimc_ndef_build_text(text, "en", msg, sizeof(msg), &n);
	}
	if (rc != 0) {
		return rc;
	}

	rc = mimc_svc_clone(radio, &tag, NULL, timeout, &found);
	if (rc != 0) {
		return rc;
	}
	last = last_user_page(&tag);
	/* The card's own size and the model array both bound the pages touched. */
	if ((last == 0U) || ((last + 1U) >= tag.data.mf_ultralight.pages_total) ||
	    ((last + 1U) >= CONFIG_MIMC_MF_ULTRALIGHT_MAX_PAGES)) {
		return -ENOTSUP;
	}
	if (n > ((size_t)(last - SAMPLE_FIRST_PAGE + 1U) * MF_UL_PAGE_SIZE)) {
		return -EMSGSIZE;
	}

	/* The whole user area: the message, then zeros (no stale bytes behind it). */
	for (uint16_t p = SAMPLE_FIRST_PAGE; p <= last; p++) {
		(void)memset(tag.data.mf_ultralight.page[p], 0, MF_UL_PAGE_SIZE);
	}
	for (size_t i = 0U; i < n; i++) {
		tag.data.mf_ultralight.page[SAMPLE_FIRST_PAGE + (i / MF_UL_PAGE_SIZE)]
					   [i % MF_UL_PAGE_SIZE] = msg[i];
	}

	return write_tag(radio, timeout);
}

static const char *errno_name(int err)
{
	const char *name = "ERROR";

	switch (-err) {
	case EACCES:
		name = "EACCES";
		break;
	case EROFS:
		name = "EROFS";
		break;
	case EFBIG:
		name = "EFBIG";
		break;
	case EMSGSIZE:
		name = "EMSGSIZE";
		break;
	case EIO:
		name = "EIO";
		break;
	case ENOTSUP:
		name = "ENOTSUP";
		break;
	case ENODEV:
		name = "ENODEV";
		break;
	case EBUSY:
		name = "EBUSY";
		break;
	case EINVAL:
		name = "EINVAL";
		break;
	case EPERM:
		name = "EPERM";
		break;
	case ENODATA:
		name = "ENODATA";
		break;
	default:
		break;
	}
	return name;
}

void sample_format_result(char *out, size_t cap, const char *text, int rc)
{
	int w = 0;

	if (rc == 0) {
		w = snprintf(out, cap, "Wrote %s", text);
	} else if (rc == -ETIMEDOUT) {
		w = snprintf(out, cap, "No tag");
	} else {
		w = snprintf(out, cap, "Write failed: %s", errno_name(rc));
	}
	(void)w;
}
