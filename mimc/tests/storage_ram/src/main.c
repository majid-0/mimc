/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* Storage tier on the RAM backend (R2b §H.1). The backend-agnostic suite
 * "storage_api" (mimc/tests/common/storage_api) runs here too; this file adds
 * what only the RAM backend does (suite "storage_ram"): slot counts, the
 * staging slot, the slot size limit, and "the RAM store survives a session's
 * start/stop". Default product Kconfig for storage: 3 slots of 6144 B plus
 * the staging slot, 256 B line buffer.
 */

#include <errno.h>
#include <string.h>

#include <zephyr/kernel.h>
#include <zephyr/ztest.h>

#include <mimc/mimc_detect.h>
#include <mimc/mimc_device.h>
#include <mimc/mimc_radio.h>
#include <mimc/protocols/mf_plus.h>

#include "device/mimc_device_text_max.h"
#include "protocols/mf_ultralight/mf_ultralight_file.h"
#include "storage/mimc_storage.h"
#include "fixtures.h"
#include "storage_api.h"

#define RADIO_A mimc_radio_get(0)

#define SLOTS     CONFIG_MIMC_STORAGE_RAM_SLOTS
#define SLOT_SIZE CONFIG_MIMC_STORAGE_RAM_SLOT_SIZE

BUILD_ASSERT(SA_TEXT_MAX <= SLOT_SIZE, "a shared-suite text fits one slot");

static enum mimc_step stop_cb(const struct mimc_detect_event *ev, void *ctx)
{
	ARG_UNUSED(ev);
	ARG_UNUSED(ctx);
	return MIMC_STEP_STOP;
}

/* Fails if a new card beyond SLOTS is stored, or the refusal touches the
 * cards already there; an overwrite of a stored card must still work
 * (staging slot). */
ZTEST(storage_ram, test_full_enospc_keeps_old)
{
	char name[8];

	sa_fixture_device(FX_ULC, &sa_dev_a);
	sa_fixture_device(FX_UL11, &sa_dev_b);
	for (uint32_t i = 0U; i < SLOTS; i++) {
		(void)snprintk(name, sizeof(name), "s%u", i);
		zassert_ok(mimc_card_save(&sa_dev_a, name));
	}
	zassert_equal(mimc_card_save(&sa_dev_b, "new"), -ENOSPC);
	zassert_equal(mimc_card_load(&sa_dev_out, "new"), -ENOENT);
	for (uint32_t i = 0U; i < SLOTS; i++) {
		(void)snprintk(name, sizeof(name), "s%u", i);
		zassert_ok(mimc_card_load(&sa_dev_out, name));
		zassert_true(mimc_card_is_equal(&sa_dev_a, &sa_dev_out));
	}
	/* overwrite with every slot full: goes through the staging slot */
	zassert_ok(mimc_card_save(&sa_dev_b, "s0"));
	zassert_ok(mimc_card_load(&sa_dev_out, "s0"));
	zassert_true(mimc_card_is_equal(&sa_dev_b, &sa_dev_out));
}

/* Fails if the keys file can take the staging slot: with the keys file and
 * SLOTS - 1 cards stored, a new card must be -ENOSPC and an overwrite must
 * still work. */
ZTEST(storage_ram, test_keys_file_counts_against_slots)
{
	struct mimc_storage_file f = {0};
	char name[8];

	sa_fixture_device(FX_ULC, &sa_dev_a);
	sa_fixture_device(FX_UL11, &sa_dev_b);
	zassert_ok(mimc_storage_open(&f, MIMC_STORAGE_KEYS, NULL, true));
	zassert_equal(mimc_storage_write(&f, (const uint8_t *)"k\n", 2U), 2);
	zassert_ok(mimc_storage_close(&f, true));
	for (uint32_t i = 0U; i < (SLOTS - 1U); i++) {
		(void)snprintk(name, sizeof(name), "s%u", i);
		zassert_ok(mimc_card_save(&sa_dev_a, name));
	}
	zassert_equal(mimc_card_save(&sa_dev_a, "new"), -ENOSPC);
	if (SLOTS > 1U) {
		zassert_ok(mimc_card_save(&sa_dev_b, "s0"), "overwrite");
		zassert_ok(mimc_card_load(&sa_dev_out, "s0"));
		zassert_true(mimc_card_is_equal(&sa_dev_b, &sa_dev_out));
	}
	/* an empty keys file is no keys file: it frees its slot */
	zassert_ok(mimc_storage_open(&f, MIMC_STORAGE_KEYS, NULL, true));
	zassert_ok(mimc_storage_close(&f, true));
	zassert_equal(mimc_storage_open(&f, MIMC_STORAGE_KEYS, NULL, false), -ENOENT);
	zassert_ok(mimc_card_save(&sa_dev_a, "new"), "the slot is back");
}

/* Fails if a freed slot keeps the text of its old file: the keys file replaced, then emptied
 * (no keys file), a card replaced and removed, and a write discarded.
 */
ZTEST(storage_ram, test_freed_slot_keeps_no_text)
{
	struct mimc_storage_file f = {0};

	zassert_true(mimc_storage_ram_test_free_zero(), "free slots zero at the start");
	zassert_ok(mimc_storage_open(&f, MIMC_STORAGE_KEYS, NULL, true));
	zassert_equal(mimc_storage_write(&f, (const uint8_t *)"k1\n", 3U), 3);
	zassert_ok(mimc_storage_close(&f, true));
	zassert_ok(mimc_storage_open(&f, MIMC_STORAGE_KEYS, NULL, true));
	zassert_equal(mimc_storage_write(&f, (const uint8_t *)"k2\n", 3U), 3);
	zassert_ok(mimc_storage_close(&f, true));
	zassert_true(mimc_storage_ram_test_free_zero(), "the replaced keys file");
	zassert_ok(mimc_storage_open(&f, MIMC_STORAGE_KEYS, NULL, true));
	zassert_ok(mimc_storage_close(&f, true));
	zassert_true(mimc_storage_ram_test_free_zero(), "the emptied keys file");

	sa_fixture_device(FX_ULC, &sa_dev_a);
	sa_fixture_device(FX_UL11, &sa_dev_b);
	zassert_ok(mimc_card_save(&sa_dev_a, "w0"));
	zassert_ok(mimc_card_save(&sa_dev_b, "w0"));
	zassert_true(mimc_storage_ram_test_free_zero(), "the replaced card");
	zassert_ok(mimc_card_remove("w0"));
	zassert_true(mimc_storage_ram_test_free_zero(), "the removed card");

	zassert_ok(mimc_storage_open(&f, MIMC_STORAGE_KEYS, NULL, true));
	zassert_equal(mimc_storage_write(&f, (const uint8_t *)"k3\n", 3U), 3);
	zassert_ok(mimc_storage_close(&f, false));
	zassert_true(mimc_storage_ram_test_free_zero(), "the discarded write");
}

/* Fails if data beyond SLOT_SIZE is accepted, or the failed write is
 * committed or disturbs the old file of that name. */
ZTEST(storage_ram, test_oversize_enospc_keeps_old)
{
	struct mimc_storage_file f = {0};
	uint8_t chunk[64];
	size_t total = 0U;
	ssize_t n = 0;

	sa_put_raw("big", "old\n", 4U);
	(void)memset(chunk, 'x', sizeof(chunk));
	zassert_ok(mimc_storage_open(&f, MIMC_STORAGE_CARD, "big", true));
	while (total < (size_t)SLOT_SIZE) {
		n = mimc_storage_write(&f, chunk, sizeof(chunk));
		zassert_equal(n, (ssize_t)sizeof(chunk), "at %u", total);
		total += sizeof(chunk);
	}
	zassert_equal(mimc_storage_write(&f, chunk, 1U), -ENOSPC);
	zassert_equal(mimc_storage_close(&f, true), -ENOSPC, "sticky: no commit");

	zassert_ok(mimc_storage_open(&f, MIMC_STORAGE_CARD, "big", false));
	zassert_equal(mimc_storage_read(&f, chunk, sizeof(chunk)), 4);
	zassert_mem_equal(chunk, "old\n", 4U);
	zassert_equal(mimc_storage_read(&f, chunk, sizeof(chunk)), 0, "EOF");
	zassert_ok(mimc_storage_close(&f, false));
}

/* Fails if the store is lost or changed by 100 session start/stop cycles on the
 * stack's emulated radio (it lives in .bss and needs no init). */
ZTEST(storage_ram, test_survives_session_start_stop)
{
	sa_fixture_device(FX_NTAG216, &sa_dev_a);
	zassert_ok(mimc_card_save(&sa_dev_a, "p"));
	for (uint32_t i = 0U; i < 100U; i++) {
		zassert_ok(mimc_detect_start(RADIO_A, stop_cb, NULL), "start %u", i);
		zassert_ok(mimc_detect_stop(RADIO_A), "stop %u", i);
	}
	zassert_ok(mimc_card_load(&sa_dev_out, "p"));
	zassert_true(mimc_card_is_equal(&sa_dev_a, &sa_dev_out));
}

/* Fails if the default store cannot hold what the shell keeps: two cards
 * (one read, one to emulate) and the keys file (fix wave item 20). */
ZTEST(storage_ram, test_default_slots_two_cards_and_keys)
{
	struct mimc_storage_file f = {0};

	zassert_equal(SLOTS, 3, "default MIMC_STORAGE_RAM_SLOTS");
	sa_fixture_device(FX_NTAG216, &sa_dev_a);
	zassert_ok(mimc_storage_open(&f, MIMC_STORAGE_KEYS, NULL, true));
	zassert_equal(mimc_storage_write(&f, (const uint8_t *)"k\n", 2U), 2);
	zassert_ok(mimc_storage_close(&f, true));
	zassert_ok(mimc_card_save(&sa_dev_a, "read"));
	zassert_ok(mimc_card_save(&sa_dev_a, "emu"));
	zassert_ok(mimc_card_load(&sa_dev_out, "emu"));
	zassert_true(mimc_card_is_equal(&sa_dev_a, &sa_dev_out));
	/* an empty keys file is no keys file (sa_clear_store removes cards only) */
	zassert_ok(mimc_storage_open(&f, MIMC_STORAGE_KEYS, NULL, true));
	zassert_ok(mimc_storage_close(&f, true));
}

static int count_sink(void *ctx, const char *line, size_t len, bool eol)
{
	ARG_UNUSED(line);
	*(size_t *)ctx += len + (eol ? 1U : 0U); /* the file's '\n' at eol */
	return 0;
}

/* Fails if MF_UL_FILE_TEXT_MAX (behind the BUILD_ASSERT on RAM_SLOT_SIZE in
 * mimc_device_file.c and mf_ultralight_file.h) is not the exact size of the
 * largest Ultralight text this build saves, or that card does not fit one slot
 * (fix wave item 21).
 * Worst case: 10-byte UID, the longest type name, every counter and the
 * auth count at their maximum, MF_UL_FILE_TEXT_PAGES pages (492 with
 * CONFIG_MIMC_MF_ULTRALIGHT_I2C_2K, else 236).
 */
ZTEST(storage_ram, test_largest_ul_text_fits_slot)
{
	struct mf_ultralight_data *d = &sa_dev_a.data.mf_ultralight;
	const uint16_t pages = (uint16_t)MF_UL_FILE_TEXT_PAGES;
	uint16_t largest = 0U;
	size_t len = 0U;

	for (uint8_t t = 0U; t < MF_UL_TYPE_COUNT; t++) {
		largest = MAX(largest, mf_ultralight_pages_total(t));
	}
	zassert_equal(largest, MF_UL_PAGES_LARGEST, "largest card type");
	zassert_equal(pages, MIN(CONFIG_MIMC_MF_ULTRALIGHT_MAX_PAGES, MF_UL_PAGES_LARGEST));

	mimc_card_reset(&sa_dev_a);
	sa_dev_a.protocol = MIMC_PROTOCOL_MF_ULTRALIGHT;
	d->iso14443_3a.uid_len = 10U;
	d->type = MF_UL_TYPE_NANO; /* "Mifare Ultralight Nano": the longest name */
	for (uint32_t i = 0U; i < MF_UL_COUNTER_NUM; i++) {
		d->counter[i] = MF_UL_COUNTER_MAX;
	}
	d->auth_attempts = UINT32_MAX;
	d->pages_total = pages;
	d->pages_read = pages;
	zassert_ok(mimc_card_serialize(&sa_dev_a, count_sink, &len));
	TC_PRINT("largest Ultralight text: %zu B (bound %zu, slot %u)\n", len,
		 (size_t)MF_UL_FILE_TEXT_MAX(pages), SLOT_SIZE);
	zassert_equal(len, MF_UL_FILE_TEXT_MAX(pages), "the bound is exact");
	zassert_true(len <= (size_t)SLOT_SIZE);
	zassert_ok(mimc_card_save(&sa_dev_a, "big"));
	zassert_ok(mimc_card_load(&sa_dev_out, "big"));
	zassert_true(mimc_card_is_equal(&sa_dev_a, &sa_dev_out));
}

#if defined(CONFIG_MIMC_MF_ULTRALIGHT_I2C_2K)
/* Fails if the 492-page Plus 2K .nfc fixture does not round-trip whole, if a
 * partial read (pages_read < pages_total) is not saved and loaded as one, or
 * if the 485-page first-generation type cannot be saved as a 2K file.
 */
ZTEST(storage_ram, test_i2c_2k_save_load_partial_and_full)
{
	struct mf_ultralight_data *d = &sa_dev_a.data.mf_ultralight;
	static const uint8_t ver_2k[MF_UL_VERSION_SIZE] = {0x00, 0x04, 0x04, 0x05,
							   0x02, 0x01, 0x15, 0x03};

	sa_fixture_device(FX_UL_I2C_PLUS_2K, &sa_dev_a);
	zassert_equal(d->pages_total, 492U);
	zassert_ok(mimc_card_save(&sa_dev_a, "full"));
	zassert_ok(mimc_card_load(&sa_dev_out, "full"));
	zassert_true(mimc_card_is_equal(&sa_dev_a, &sa_dev_out), "full card");

	/* A partial read: every page is still saved (the Flipper Zero firmware's format), and the
	 * "Pages read" bound survives the round trip.
	 */
	d->pages_read = 256U;
	zassert_ok(mimc_card_save(&sa_dev_a, "part"));
	zassert_ok(mimc_card_load(&sa_dev_out, "part"));
	zassert_true(mimc_card_is_equal(&sa_dev_a, &sa_dev_out), "partial card");
	zassert_equal(sa_dev_out.data.mf_ultralight.pages_read, 256U);

	/* First generation: 485 pages, same page store, different type row. */
	d->type = (uint8_t)MF_UL_TYPE_NTAG_I2C_2K;
	d->pages_total = 485U;
	d->pages_read = 485U;
	(void)memcpy(d->version, ver_2k, sizeof(ver_2k));
	for (uint16_t p = 485U; p < (uint16_t)CONFIG_MIMC_MF_ULTRALIGHT_MAX_PAGES; p++) {
		(void)memset(d->page[p], 0, MF_UL_PAGE_SIZE); /* not on the 485-page card */
	}
	zassert_ok(mimc_card_save(&sa_dev_a, "i2c2k"));
	zassert_ok(mimc_card_load(&sa_dev_out, "i2c2k"));
	zassert_true(mimc_card_is_equal(&sa_dev_a, &sa_dev_out), "I2C 2K card");
	zassert_equal(sa_dev_out.data.mf_ultralight.type, MF_UL_TYPE_NTAG_I2C_2K);
}
#endif

#if defined(CONFIG_MIMC_MF_PLUS_EMULATION)
/* Fails if the opt-in Plus block store does not size the union and the RAM
 * slot, or if a 2K card's 2048 B of blocks do not survive save/load.
 */
ZTEST(storage_ram, test_mf_plus_emulation_sizes_and_roundtrip)
{
	struct mf_plus_data *d = &sa_dev_a.data.mf_plus;
	size_t len = 0U;
	int ret;

	TC_PRINT("Plus emulation: model %u B, union %u B, device %u B, text max %u B, slot %u\n",
		 (unsigned int)sizeof(struct mf_plus_data),
		 (unsigned int)sizeof(union mimc_protocol_data),
		 (unsigned int)sizeof(struct mimc_card), (unsigned int)MIMC_DEVICE_FILE_TEXT_MAX,
		 SLOT_SIZE);
	zassert_equal(SLOT_SIZE, 16384, "the emulation RAM slot");
	zassert_equal(sizeof(struct mf_plus_data), 4210U, "the gated model size");
	zassert_equal(sizeof(union mimc_protocol_data), 4216U, "the gated union size");
	zassert_equal(sizeof(struct mimc_card), 4224U, "the gated device size");
	zassert_true(sizeof(union mimc_protocol_data) >= sizeof(struct mf_plus_data),
		     "the block store sizes the union");
	zassert_true(MIMC_DEVICE_FILE_TEXT_MAX >=
			     ((size_t)1024U +
			      ((size_t)MF_PLUS_BLOCKS_4K * MF_PLUS_BLOCK_BYTES * 3U)),
		     "the text bound does not cover the blocks");

	mimc_card_reset(&sa_dev_a);
	sa_dev_a.protocol = MIMC_PROTOCOL_MF_PLUS;
	d->iso14443_4a.iso14443_3a.uid_len = 4U;
	d->iso14443_4a.iso14443_3a.uid[0] = 0x04U;
	d->iso14443_4a.iso14443_3a.uid[1] = 0x11U;
	d->iso14443_4a.iso14443_3a.uid[2] = 0x22U;
	d->iso14443_4a.iso14443_3a.uid[3] = 0x33U;
	d->iso14443_4a.iso14443_3a.atqa[0] = 0x04U;
	d->iso14443_4a.iso14443_3a.sak = 0x20U;
	d->iso14443_4a.ats[0] = 0x01U;
	d->iso14443_4a.ats_len = 1U;
	d->version[0] = 0x04U;
	d->version[1] = 0x02U;
	d->version[3] = 0x11U;
	d->version[5] = 0x16U;
	d->type = (uint8_t)MF_PLUS_TYPE_EV1;
	d->size = (uint8_t)MF_PLUS_SIZE_2K;
	d->sl = MF_PLUS_SL3;
	d->blocks_total = MF_PLUS_BLOCKS_2K;
	for (uint16_t block = 0U; block < MF_PLUS_BLOCKS_2K; block++) {
		for (uint8_t i = 0U; i < MF_PLUS_BLOCK_BYTES; i++) {
			d->blocks[block][i] = (uint8_t)(block + i + 1U);
		}
	}
	zassert_ok(mimc_card_serialize(&sa_dev_a, count_sink, &len));
	TC_PRINT("Plus 2K text: %zu B (bound %zu)\n", len, (size_t)MIMC_DEVICE_FILE_TEXT_MAX);
	zassert_true(len <= MIMC_DEVICE_FILE_TEXT_MAX);
	zassert_ok(mimc_card_save(&sa_dev_a, "plus2k"));
	ret = mimc_card_load(&sa_dev_out, "plus2k");
	zassert_ok(ret, "load %d", ret);
	zassert_true(mimc_card_is_equal(&sa_dev_a, &sa_dev_out), "block bytes");
	zassert_mem_equal(sa_dev_out.data.mf_plus.blocks, d->blocks,
			  (size_t)MF_PLUS_BLOCKS_2K * MF_PLUS_BLOCK_BYTES);
}
#else
/* The default build: the gate must not grow the model, the union, the RAM
 * slot or the .nfc text bound.
 */
ZTEST(storage_ram, test_mf_plus_default_sizes)
{
#if defined(CONFIG_MIMC_MF_ULTRALIGHT_I2C_2K)
	ztest_test_skip(); /* the 2K Ultralight variant sizes the union and slot */
#else
	TC_PRINT("Plus default: model %u B, union %u B, device %u B, text max %u B, slot %u\n",
		 (unsigned int)sizeof(struct mf_plus_data),
		 (unsigned int)sizeof(union mimc_protocol_data),
		 (unsigned int)sizeof(struct mimc_card), (unsigned int)MIMC_DEVICE_FILE_TEXT_MAX,
		 SLOT_SIZE);
	zassert_equal(sizeof(union mimc_protocol_data), sizeof(struct mf_ultralight_data),
		      "the default union is still the Ultralight member");
	zassert_equal(sizeof(struct mf_plus_data), 114U, "the default model grew");
	zassert_equal(SLOT_SIZE, 6144, "the default RAM slot grew");
#if defined(CONFIG_MIMC_MF_DESFIRE)
	zassert_equal(MIMC_DEVICE_FILE_TEXT_MAX, (size_t)MF_DESFIRE_FILE_TEXT_MAX,
		      "the default text bound grew");
#endif
#endif /* CONFIG_MIMC_MF_ULTRALIGHT_I2C_2K */
}
#endif

ZTEST_SUITE(storage_ram, NULL, NULL, sa_clear_store, NULL, NULL);
