/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* The refusals of a write that need no card, on the emulated ST25R3916B as nfc-radio0 with no
 * card in its field: mimc_writer_start() refuses them (no event, the poll claim free, a good
 * start afterwards works) and mimc_writer_check() gives them with no radio (mimc_writer.h).
 * Ultralight, Type 4 and DESFire; Classic is in suite nfcs_classic.
 */

#include <errno.h>
#include <string.h>

#include <zephyr/device.h>
#include <zephyr/devicetree.h>
#include <zephyr/kernel.h>
#include <zephyr/sys/atomic.h>
#include <zephyr/ztest.h>

#include <mimc/mimc_auth.h>
#include <mimc/mimc_device.h>
#include <mimc/mimc_protocol.h>
#include <mimc/mimc_writer.h>
#include <mimc/protocols/mf_desfire.h>
#include <mimc/protocols/mf_ultralight.h>
#include <mimc/protocols/type4.h>

#include "l3/mimc_l3.h"
#include "protocols/mf_desfire/mf_desfire_cmd.h"

#define UL_PAGES 16U /* Ultralight: user pages 4 to 15 */

static const struct device *const radio = DEVICE_DT_GET(DT_ALIAS(nfc_radio0));

static struct mimc_card src;
static atomic_t events;

static enum mimc_step on_write(const struct mimc_writer_event *ev, void *ctx)
{
	ARG_UNUSED(ev);
	ARG_UNUSED(ctx);
	(void)atomic_inc(&events);
	return MIMC_STEP_STOP;
}

static void before(void *fixture)
{
	ARG_UNUSED(fixture);
	(void)atomic_set(&events, 0);
	mimc_card_reset(&src);
}

static void after(void *fixture)
{
	ARG_UNUSED(fixture);
	(void)mimc_writer_stop(radio);
}

/* A start refused here left the claim free, delivered no event, and a good start still works. */
static void expect_start_refused(int err)
{
	zassert_equal(mimc_writer_start(radio, &src, NULL, 0U, 1U, on_write, NULL), err);
	zassert_equal(mimc_l3_owner(MIMC_ROLE_POLL), MIMC_L3_OWNER_NONE, "the claim is held");
	zassert_equal(atomic_get(&events), 0, "an event came with the refusal");
}

static void expect_good_start_after(void)
{
	zassert_ok(mimc_writer_start(radio, &src, NULL, 0U, 1U, on_write, NULL));
	zassert_equal(mimc_l3_owner(MIMC_ROLE_POLL), MIMC_L3_OWNER_WRITER);
	zassert_ok(mimc_writer_stop(radio));
}

static void ul_file(uint8_t type, uint16_t pages_read)
{
	src.protocol = MIMC_PROTOCOL_MF_ULTRALIGHT;
	src.data.mf_ultralight.type = type;
	src.data.mf_ultralight.pages_read = pages_read;
}

/* Fails if mimc_writer_start() lets a file read only in part, or a type with no write range,
 * through to the first card (no -ENODATA, no -ENOTSUP before any scan).
 */
ZTEST(nfcs_write_refusals, test_ultralight_start_refusals)
{
	ul_file(MF_UL_TYPE_ORIGIN, UL_PAGES - 1U); /* page 15 missing */
	expect_start_refused(-ENODATA);
	ul_file(MF_UL_TYPE_ULC, UL_PAGES);
	expect_start_refused(-ENOTSUP);
	ul_file(MF_UL_TYPE_ORIGIN, UL_PAGES);
	expect_good_start_after();
}

/* Fails if mimc_writer_check() on a stack build asks the old poll context instead: it must give
 * the Ultralight refusals with no radio and keep -EINVAL and a held claim's -EBUSY.
 */
ZTEST(nfcs_write_refusals, test_ultralight_check_refusals)
{
	zassert_equal(mimc_writer_check(NULL), -EINVAL);
	ul_file(MF_UL_TYPE_ORIGIN, UL_PAGES);
	zassert_ok(mimc_writer_check(&src));
	ul_file(MF_UL_TYPE_ORIGIN, UL_PAGES - 1U);
	zassert_equal(mimc_writer_check(&src), -ENODATA);
	ul_file(MF_UL_TYPE_ULC, UL_PAGES);
	zassert_equal(mimc_writer_check(&src), -ENOTSUP);
	ul_file(MF_UL_TYPE_ORIGIN, UL_PAGES);
	zassert_ok(mimc_writer_start(radio, &src, NULL, 0U, 1U, on_write, NULL));
	zassert_equal(mimc_writer_check(&src), -EBUSY);
	zassert_ok(mimc_writer_stop(radio));
}

/* Fails if mimc_writer_start() lets a Type 4 file read only in part through to the first card. */
ZTEST(nfcs_write_refusals, test_type4_partial_file)
{
	src.protocol = MIMC_PROTOCOL_TYPE4;
	src.data.type4.ndef_len = 10U;
	src.data.type4.ndef_read = 9U;
	zassert_equal(mimc_writer_check(&src), -ENODATA);
	expect_start_refused(-ENODATA);
	src.data.type4.ndef_read = 10U;
	zassert_ok(mimc_writer_check(&src));
	expect_good_start_after();
}

static struct mf_desfire_file *df_file(uint8_t type, uint32_t size, uint16_t data_len, uint16_t ar)
{
	struct mf_desfire_data *d = &src.data.mf_desfire;
	struct mf_desfire_file *f = &d->app[0].file[0];

	src.protocol = MIMC_PROTOCOL_MF_DESFIRE;
	(void)memset(d, 0, sizeof(*d));
	d->app_count = 1U;
	d->apps_total = 1U; /* the card listed one application: a whole read */
	d->app[0].id[0] = 0x01U;
	d->app[0].file_count = 1U;
	f->type = type;
	f->size = size;
	f->data_len = data_len;
	f->access_rights[0] = ar;
	f->access_rights_len = 1U;
	return f;
}

/* Fails if mimc_writer_start() lets a DESFire source through to the first card that is not read
 * whole (-ENODATA), holds a backup file over one frame (-EFBIG), or has nothing to write
 * (-ENOTSUP); and if mimc_writer_check() gives them with no radio.
 */
ZTEST(nfcs_write_refusals, test_desfire_source_refusals)
{
	(void)df_file(MF_DESFIRE_FILE_STANDARD, 8U, 7U, 0x0EEEU);
	zassert_equal(mimc_writer_check(&src), -ENODATA);
	expect_start_refused(-ENODATA);
	(void)df_file(MF_DESFIRE_FILE_BACKUP, MF_DESFIRE_FRAME_DATA_MAX + 1U,
		      MF_DESFIRE_FRAME_DATA_MAX + 1U, 0x0EEEU);
	zassert_equal(mimc_writer_check(&src), -EFBIG);
	expect_start_refused(-EFBIG);
	(void)df_file(MF_DESFIRE_FILE_STANDARD, 0U, 0U, 0x0EEEU);
	zassert_equal(mimc_writer_check(&src), -ENOTSUP);
	expect_start_refused(-ENOTSUP);
	(void)df_file(MF_DESFIRE_FILE_STANDARD, 8U, 8U, 0x0EEEU);
	zassert_ok(mimc_writer_check(&src));
	expect_good_start_after();
}

/* Fails if mimc_writer_start() lets a DESFire file no saved key can write through to the first
 * card (-EACCES), or if mimc_writer_check(), which has no keys, refuses it.
 */
ZTEST(nfcs_write_refusals, test_desfire_no_saved_key)
{
	static const struct mimc_desfire_key row = {
		.aid = {0x01U, 0x00U, 0x00U}, .key_no = 1U, .type = MIMC_DESFIRE_KEY_TYPE_AES,
		.len = 16U};
	const struct mimc_auth with_key = {.desfire_keys = &row, .desfire_key_count = 1U};

	(void)df_file(MF_DESFIRE_FILE_STANDARD, 8U, 8U, 0x0100U); /* the write right names key 1 */
	zassert_ok(mimc_writer_check(&src));
	expect_start_refused(-EACCES);
	(void)df_file(MF_DESFIRE_FILE_STANDARD, 8U, 8U, 0x0FF0U); /* write and RW 0xF: no key */
	expect_start_refused(-EACCES);
	(void)df_file(MF_DESFIRE_FILE_STANDARD, 8U, 8U, 0x0100U);
	zassert_ok(mimc_writer_start(radio, &src, &with_key, 0U, 1U, on_write, NULL));
	zassert_equal(mimc_l3_owner(MIMC_ROLE_POLL), MIMC_L3_OWNER_WRITER);
	zassert_ok(mimc_writer_stop(radio));
}

ZTEST_SUITE(nfcs_write_refusals, NULL, NULL, before, after, NULL);
