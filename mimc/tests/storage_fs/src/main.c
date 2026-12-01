/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* Storage tier on the fs backend (LittleFS on a 16 KB sim flash at /nfc,
 * R2b §C.7). The backend-agnostic suite "storage_api"
 * (mimc/tests/common/storage_api) runs here too; this file adds what only the
 * fs backend does (suite "storage_fs"): the on-disk paths, the tmp + rename
 * atomic save under an injected mid-write failure, persistence across an
 * unmount/mount, a full disk (-ENOSPC, nothing partial left), the stale-tmp
 * sweep after a crash, and the ztest thread's stack headroom.
 *
 * The failure hook (nfc_storage_fs_test_*) exists only with
 * CONFIG_MIMC_STORAGE_FS_TEST_HOOKS, which depends on ZTEST.
 */

#include <errno.h>
#include <stdio.h>
#include <string.h>

#include <zephyr/fs/fs.h>
#include <zephyr/kernel.h>
#include <zephyr/ztest.h>

#include <mimc/mimc_device.h>

#include "storage/mimc_storage.h"
#include "fixtures.h"
#include "storage_api.h"

#define MOUNT CONFIG_MIMC_STORAGE_FS_MOUNT

FS_FSTAB_DECLARE_ENTRY(DT_NODELABEL(lfs_nfc));
#define LFS_MP (&FS_FSTAB_ENTRY(DT_NODELABEL(lfs_nfc)))

/* ---- helpers ---- */

/* fs_stat of MOUNT "/" @p file; 0 or a negative errno. */
static int stat_file(const char *file, struct fs_dirent *ent)
{
	char path[64];

	(void)snprintf(path, sizeof(path), "%s/%s", MOUNT, file);
	return fs_stat(path, ent);
}

/* Write @p data straight into MOUNT "/" @p file with the fs API (a file the
 * backend did not write: a crash leftover or a foreign file). */
static void put_fs_file(const char *file, const char *data)
{
	struct fs_file_t fp;
	char path[64];

	fs_file_t_init(&fp);
	(void)snprintf(path, sizeof(path), "%s/%s", MOUNT, file);
	zassert_ok(fs_open(&fp, path, FS_O_CREATE | FS_O_WRITE | FS_O_TRUNC), "%s", path);
	zassert_equal(fs_write(&fp, data, strlen(data)), (ssize_t)strlen(data));
	zassert_ok(fs_close(&fp));
}

/* Fails the test if any directory entry under MOUNT ends in ".tmp". */
static void assert_no_tmp(void)
{
	struct fs_dir_t dir;
	struct fs_dirent ent;
	uint32_t tmp = 0U;

	fs_dir_t_init(&dir);
	zassert_ok(fs_opendir(&dir, MOUNT));
	while ((fs_readdir(&dir, &ent) == 0) && (ent.name[0] != '\0')) {
		const size_t n = strlen(ent.name);

		if ((n > 4U) && (strcmp(&ent.name[n - 4U], ".tmp") == 0)) {
			TC_PRINT("stale: %s\n", ent.name);
			tmp++;
		}
	}
	zassert_ok(fs_closedir(&dir));
	zassert_equal(tmp, 0U, "%u .tmp files left", tmp);
}

static unsigned long free_blocks(void)
{
	struct fs_statvfs st;

	zassert_ok(fs_statvfs(MOUNT, &st));
	return st.f_bfree;
}

static void list_all(struct sa_listed *l)
{
	(void)memset(l, 0, sizeof(*l));
	zassert_ok(mimc_card_list(sa_list_cb, l));
}

static void before(void *fixture)
{
	mimc_storage_fs_test_fail_write_after(-1);
	sa_clear_store(fixture);
	assert_no_tmp();
}

/* ---- paths ---- */

/* Fails if a card is not MOUNT/<name>.nfc of the saved size, or the keys
 * file is not MOUNT/keys.txt. */
ZTEST(storage_fs, test_paths)
{
	struct mimc_storage_file f = {0};
	struct fs_dirent ent;

	sa_fixture_device(FX_ULC, &sa_dev_a);
	zassert_ok(mimc_card_save(&sa_dev_a, "c1"));
	zassert_ok(stat_file("c1.nfc", &ent));
	zassert_equal(ent.type, FS_DIR_ENTRY_FILE);
	zassert_equal(ent.size, sa_device_size(&sa_dev_a));

	zassert_ok(mimc_storage_open(&f, MIMC_STORAGE_KEYS, NULL, true));
	zassert_equal(mimc_storage_write(&f, (const uint8_t *)"ulc 00\n", 7U), 7);
	zassert_ok(mimc_storage_close(&f, true));
	zassert_ok(stat_file("keys.txt", &ent));
	zassert_equal(ent.size, 7U);

	/* an empty keys file is no keys file */
	zassert_ok(mimc_storage_open(&f, MIMC_STORAGE_KEYS, NULL, true));
	zassert_ok(mimc_storage_close(&f, true));
	zassert_equal(stat_file("keys.txt", &ent), -ENOENT);
	assert_no_tmp();
}

/* Fails if list shows a file the backend does not own as a card: a .tmp
 * (a save in progress or a crash leftover), another extension, or a .nfc
 * whose name is not a valid card name. */
ZTEST(storage_fs, test_list_only_cards)
{
	static struct sa_listed l;

	sa_put_raw("real", "x\n", 2U);
	put_fs_file("half.tmp", "partial");
	put_fs_file("notes.txt", "foreign");
	put_fs_file("bad name.nfc", "foreign");
	list_all(&l);
	zassert_equal(l.n, 1U, "listed %u", l.n);
	zassert_equal(strcmp(l.name[0], "real"), 0);
	zassert_equal(l.size[0], 2U);
	/* tidy up the foreign files (before() removes cards only) */
	zassert_ok(fs_unlink(MOUNT "/half.tmp"));
	zassert_ok(fs_unlink(MOUNT "/notes.txt"));
	zassert_ok(fs_unlink(MOUNT "/bad name.nfc"));
}

/* ---- atomic save ---- */

/* Fails if a save that fails mid-write (injected after 3 writes) replaces
 * or damages the old file, or leaves a .tmp behind, or shows in list. */
ZTEST(storage_fs, test_save_failure_keeps_old_file)
{
	static struct sa_listed l;
	struct fs_dirent ent;
	int ret;

	sa_fixture_device(FX_ULC, &sa_dev_a);
	sa_fixture_device(FX_NTAG215, &sa_dev_b);
	zassert_ok(mimc_card_save(&sa_dev_a, "a"));

	mimc_storage_fs_test_fail_write_after(3);
	ret = mimc_card_save(&sa_dev_b, "a");
	zassert_equal(ret, -EIO, "save returned %d", ret);
	zassert_ok(mimc_card_load(&sa_dev_out, "a"));
	zassert_true(mimc_card_is_equal(&sa_dev_a, &sa_dev_out), "old file intact");
	zassert_equal(stat_file("a.tmp", &ent), -ENOENT);
	assert_no_tmp();
	list_all(&l);
	zassert_equal(l.n, 1U);
	zassert_equal(strcmp(l.name[0], "a"), 0);
	zassert_equal(l.size[0], sa_device_size(&sa_dev_a));

	/* a new name that fails mid-write leaves no file at all */
	mimc_storage_fs_test_fail_write_after(3);
	zassert_equal(mimc_card_save(&sa_dev_b, "b"), -EIO);
	zassert_equal(mimc_card_load(&sa_dev_out, "b"), -ENOENT);
	assert_no_tmp();

	/* and the hook is one-shot: the next save works */
	zassert_ok(mimc_card_save(&sa_dev_b, "a"));
	zassert_ok(mimc_card_load(&sa_dev_out, "a"));
	zassert_true(mimc_card_is_equal(&sa_dev_b, &sa_dev_out));
}

/* Fails if the write error is not sticky at the storage level: close(commit)
 * after a failed write must return it and commit nothing. */
ZTEST(storage_fs, test_write_error_sticky_no_commit)
{
	struct mimc_storage_file f = {0};
	uint8_t buf[8];

	sa_put_raw("s", "old\n", 4U);
	mimc_storage_fs_test_fail_write_after(1);
	zassert_ok(mimc_storage_open(&f, MIMC_STORAGE_CARD, "s", true));
	zassert_equal(mimc_storage_write(&f, (const uint8_t *)"new\n", 4U), 4);
	zassert_equal(mimc_storage_write(&f, (const uint8_t *)"more", 4U), -EIO);
	zassert_equal(mimc_storage_write(&f, (const uint8_t *)"more", 4U), -EIO, "sticky");
	zassert_equal(mimc_storage_close(&f, true), -EIO, "no commit");
	assert_no_tmp();
	zassert_ok(mimc_storage_open(&f, MIMC_STORAGE_CARD, "s", false));
	zassert_equal(mimc_storage_read(&f, buf, sizeof(buf)), 4);
	zassert_mem_equal(buf, "old\n", 4U);
	zassert_ok(mimc_storage_close(&f, false));
}

/* ---- persistence and crash recovery ---- */

/* Fails if a saved card does not load back equal after the file system is
 * unmounted and mounted again. */
ZTEST(storage_fs, test_remount_persists)
{
	sa_fixture_device(FX_NTAG215, &sa_dev_a);
	zassert_ok(mimc_card_save(&sa_dev_a, "p"));
	zassert_ok(fs_unmount(LFS_MP));
	zassert_ok(fs_mount(LFS_MP));
	zassert_ok(mimc_card_load(&sa_dev_out, "p"));
	zassert_true(mimc_card_is_equal(&sa_dev_a, &sa_dev_out));
}

/* M2: fails if a write open with the file system gone (unmounted after first
 * use) is not -EIO: -ENOENT would read as "no such card". */
ZTEST(storage_fs, test_write_open_unmounted_eio)
{
	struct mimc_storage_file f = {0};

	sa_put_raw("m", "x\n", 2U); /* first use done */
	zassert_ok(fs_unmount(LFS_MP));
	zassert_equal(mimc_storage_open(&f, MIMC_STORAGE_CARD, "m", true), -EIO);
	zassert_equal(mimc_storage_open(&f, MIMC_STORAGE_KEYS, NULL, true), -EIO);
	zassert_equal(mimc_storage_close(&f, false), -EINVAL, "nothing open");
	zassert_ok(fs_mount(LFS_MP));
	zassert_ok(mimc_storage_open(&f, MIMC_STORAGE_CARD, "m", true), "the table was not left full");
	zassert_ok(mimc_storage_close(&f, false));
}

/* Fails if .tmp files left by a crash (a save cut off before its rename)
 * survive the backend's first use after a reboot, or the sweep touches a
 * card. The reboot is an unmount/mount plus forgetting the backend's
 * first-use state. */
ZTEST(storage_fs, test_stale_tmp_swept_at_first_use)
{
	static struct sa_listed l;
	struct fs_dirent ent;

	sa_put_raw("keep", "keep\n", 5U);
	put_fs_file("keep.tmp", "half a card");
	put_fs_file("other.tmp", "half a card");
	put_fs_file("keys.tmp", "half a keys file");
	zassert_ok(fs_unmount(LFS_MP));
	zassert_ok(fs_mount(LFS_MP));
	mimc_storage_fs_test_forget();

	list_all(&l);
	zassert_equal(l.n, 1U);
	zassert_equal(strcmp(l.name[0], "keep"), 0);
	zassert_equal(l.size[0], 5U);
	zassert_equal(stat_file("keep.tmp", &ent), -ENOENT);
	zassert_equal(stat_file("other.tmp", &ent), -ENOENT);
	zassert_equal(stat_file("keys.tmp", &ent), -ENOENT);
	assert_no_tmp();
}

/* ---- full disk ---- */

/* Fails if a save that runs out of space is not -ENOSPC, or leaves a partial
 * or .tmp file (blocks not returned), or touches the files already there;
 * an overwrite that does not fit must keep the old file too. */
ZTEST(storage_fs, test_full_disk_enospc_no_partial)
{
	static struct sa_listed l;
	char name[8];
	uint32_t saved = 0U;
	unsigned long before_fail = 0UL;
	int ret = 0;

	sa_fixture_device(FX_ULC, &sa_dev_a);
	sa_fixture_device(FX_NTAG216, &sa_dev_b);
	zassert_ok(mimc_card_save(&sa_dev_a, "old"));
	for (uint32_t i = 0U; (ret == 0) && (i < 8U); i++) {
		(void)snprintf(name, sizeof(name), "f%u", i);
		before_fail = free_blocks();
		ret = mimc_card_save(&sa_dev_b, name);
		if (ret == 0) {
			saved++;
		}
	}
	TC_PRINT("NTAG216 copies that fit beside one Ultralight C: %u\n", saved);
	zassert_equal(ret, -ENOSPC, "the disk filled up: %d", ret);
	zassert_true(saved >= 1U);
	zassert_true(free_blocks() >= before_fail, "blocks of the failed save returned");
	zassert_equal(mimc_card_load(&sa_dev_out, name), -ENOENT, "no partial file");
	assert_no_tmp();

	/* an overwrite that does not fit keeps the old file */
	before_fail = free_blocks();
	zassert_equal(mimc_card_save(&sa_dev_b, "old"), -ENOSPC);
	zassert_true(free_blocks() >= before_fail);
	zassert_ok(mimc_card_load(&sa_dev_out, "old"));
	zassert_true(mimc_card_is_equal(&sa_dev_a, &sa_dev_out));
	assert_no_tmp();

	/* every copy that fit is intact */
	list_all(&l);
	zassert_equal(l.n, saved + 1U);
	for (uint32_t i = 0U; i < saved; i++) {
		(void)snprintf(name, sizeof(name), "f%u", i);
		zassert_ok(mimc_card_load(&sa_dev_out, name));
		zassert_true(mimc_card_is_equal(&sa_dev_b, &sa_dev_out));
	}
}

/* An ISO15693 card of the build's ceiling (256 blocks of 32
 * bytes, 24.6 KB of text) does not fit the 16 KB disk. Fails if its save is not
 * -ENOSPC, leaves a partial or .tmp file, or touches the card already saved
 * under the same name (the storage layer, not a stand-in sink). */
ZTEST(storage_fs, test_oversize_15693_enospc_old_file_survives)
{
	static const uint8_t uid_small[8] = {0xE0, 0x04, 0x01, 0x08, 0x11, 0x22, 0x33, 0x44};
	static const uint8_t uid_big[8] = {0xE0, 0x04, 0x01, 0x08, 0x55, 0x66, 0x77, 0x88};
	static struct mimc_card big;
	struct iso15693_3_data *d = &big.data.iso15693_3;

	/* a small card, saved */
	mimc_card_reset(&sa_dev_a);
	sa_dev_a.protocol = MIMC_PROTOCOL_ISO15693_3;
	(void)memcpy(sa_dev_a.data.iso15693_3.uid, uid_small, sizeof(uid_small));
	sa_dev_a.data.iso15693_3.block_count = 4U;
	sa_dev_a.data.iso15693_3.block_size = 4U;
	sa_dev_a.data.iso15693_3.blocks_read = 4U;
	(void)memset(sa_dev_a.data.iso15693_3.data, 0x5A, 16U);
	zassert_ok(mimc_card_save(&sa_dev_a, "old"));

	/* the biggest card of the build */
	mimc_card_reset(&big);
	big.protocol = MIMC_PROTOCOL_ISO15693_3;
	(void)memcpy(d->uid, uid_big, sizeof(uid_big));
	d->block_count = 256U;
	d->block_size = 32U;
	d->blocks_read = 256U;
	for (size_t i = 0U; i < sizeof(d->data); i++) {
		d->data[i] = (uint8_t)(i * 7U + 1U);
	}
	zassert_equal(mimc_card_save(&big, "old"), -ENOSPC, "an overwrite that does not fit");
	zassert_equal(mimc_card_save(&big, "big"), -ENOSPC, "a new card that does not fit");
	zassert_equal(mimc_card_load(&sa_dev_out, "big"), -ENOENT, "no partial file");
	assert_no_tmp();
	zassert_ok(mimc_card_load(&sa_dev_out, "old"));
	zassert_true(mimc_card_is_equal(&sa_dev_a, &sa_dev_out), "the old card survived");
}

/* Fails if reading a file that is not there reaches fs_open(): Zephyr's fs_open() logs
 * "<err> fs: file open error (-2)" for it, and every `nfc read` of a Type A card looks up
 * the keys file, which a board without saved keys does not have (bench).
 * A missing file is a normal answer (-ENOENT), not an error line. */
ZTEST(storage_fs, test_read_of_missing_file_never_reaches_fs_open)
{
	struct mimc_storage_file f = {0};
	const uint32_t opens = mimc_storage_fs_test_open_calls();

	zassert_equal(mimc_storage_open(&f, MIMC_STORAGE_KEYS, NULL, false), -ENOENT);
	zassert_equal(mimc_storage_open(&f, MIMC_STORAGE_CARD, "nosuch", false), -ENOENT);
	zassert_equal(mimc_storage_fs_test_open_calls(), opens, "fs_open() ran for a missing file");
	/* a file that is there is still opened */
	sa_fixture_device(FX_NTAG216, &sa_dev_a);
	zassert_ok(mimc_card_save(&sa_dev_a, "there"));
	zassert_ok(mimc_card_load(&sa_dev_out, "there"));
	zassert_true(mimc_card_is_equal(&sa_dev_a, &sa_dev_out));
}

/* ---- stack ---- */

/* Fails if an NTAG216 save + load on the ztest thread leaves less than a
 * quarter of CONFIG_ZTEST_STACK_SIZE unused. Prints the headroom
 * (DEFAULTS.md). */
ZTEST(storage_fs, test_ztest_stack_headroom)
{
	size_t unused = 0U;

	sa_fixture_device(FX_NTAG216, &sa_dev_a);
	zassert_ok(mimc_card_save(&sa_dev_a, "stk"));
	zassert_ok(mimc_card_load(&sa_dev_out, "stk"));
	zassert_true(mimc_card_is_equal(&sa_dev_a, &sa_dev_out));
	zassert_ok(k_thread_stack_space_get(k_current_get(), &unused));
	TC_PRINT("ztest thread after NTAG216 save+load: %u of %u B unused\n",
		 (unsigned int)unused, (unsigned int)CONFIG_ZTEST_STACK_SIZE);
	zassert_true(unused >= (CONFIG_ZTEST_STACK_SIZE / 4U));
}

ZTEST_SUITE(storage_fs, NULL, NULL, before, NULL, NULL);
