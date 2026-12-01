/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/** @file storage_api.h
 *  Backend-agnostic storage suite (R2b §H.1), ztest suite "storage_api": the
 *  private byte-stream API (nfc_storage_*) and the public file API on top of
 *  it (mimc_card_save/load/list/remove/cat). Every storage backend's test app
 *  links storage_api.c (via its CMakeLists.txt) and adds its own suite for
 *  what only that backend does (RAM slot counts; fs atomic rename, remount,
 *  full disk). The helpers below are shared with those backend suites.
 *
 *  The app's devicetree must have zephyr-nfc-stack's emulated radio as the
 *  alias nfc-radio0 (the session callback test; boards/overlays/
 *  nfcs_emul_st25r.overlay with common/boards/nfcs_services.conf). The app may
 *  set STORAGE_API_THREAD_STACK (compile definition) for the concurrency and
 *  stack test threads.
 */

#ifndef MIMC_TESTS_COMMON_STORAGE_API_H_
#define MIMC_TESTS_COMMON_STORAGE_API_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <mimc/mimc_device.h>

#include "fixtures.h"

#ifdef __cplusplus
extern "C" {
#endif

/** Largest file text a test builds (NTAG216 saves to ~5.6 KB). */
#define SA_TEXT_MAX 6144U

#ifndef STORAGE_API_THREAD_STACK
#define STORAGE_API_THREAD_STACK 2048U
#endif

#define SA_MAX_LISTED 8U

/** A whole ".nfc" text in RAM. */
struct sa_text {
	char buf[SA_TEXT_MAX];
	size_t len;
};

struct sa_listed {
	char name[SA_MAX_LISTED][CONFIG_MIMC_STORAGE_NAME_MAX + 1];
	size_t size[SA_MAX_LISTED];
	uint32_t n;
	uint32_t stop_after; /* 0: never stop */
};

/* Shared static buffers (big: kept off the ztest stack). */
extern struct sa_text sa_txt;
extern char sa_raw[SA_TEXT_MAX + 64U];
extern struct mimc_card sa_dev_a;
extern struct mimc_card sa_dev_b;
extern struct mimc_card sa_dev_out;

/** mimc_card_serialize sink: append the part, and '\n' at eol, to a struct
 *  sa_text (asserts a part is at most MIMC_DEVICE_LINE_MAX). */
int sa_text_sink(void *ctx, const char *line, size_t len, bool eol);
/** Sink that counts lines (eols) into a uint32_t. */
int sa_count_sink(void *ctx, const char *line, size_t len, bool eol);
/** CRC-32 of the lines as a file ("\n" at each eol), into a uint32_t. */
int sa_crc_sink(void *ctx, const char *line, size_t len, bool eol);
/** CRC-32 and length of what mimc_card_save writes for @p dev (uses sa_txt). */
uint32_t sa_device_crc(const struct mimc_card *dev, size_t *len);
/** Bytes mimc_card_save writes for @p dev (uses sa_txt). */
size_t sa_device_size(const struct mimc_card *dev);
/** Parse fixture @p id into @p dev (asserts). */
void sa_fixture_device(enum fixture_id id, struct mimc_card *dev);
/** Store @p len raw bytes as card @p name through the private API (asserts). */
void sa_put_raw(const char *name, const char *data, size_t len);
/** mimc_card_list callback filling a struct sa_listed. */
int sa_list_cb(const char *name, size_t size, void *ctx);
/** Index of @p name in @p l, or -1. */
int sa_listed_find(const struct sa_listed *l, const char *name);
/** Remove every card (a ztest before() hook; @p fixture unused). */
void sa_clear_store(void *fixture);

#ifdef __cplusplus
}
#endif

#endif /* MIMC_TESTS_COMMON_STORAGE_API_H_ */
