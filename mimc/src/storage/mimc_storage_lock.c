/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* The one lock for every user of the storage backend (device/ card files and
 * keys/). The backend is not thread-safe from open to close, so each user
 * holds this lock around its whole open..close sequence; a keys write can
 * therefore never race a card save.
 *
 * k_mutex is recursive, so the owner is tracked: a list/cat callback that
 * calls back into a file function on the same thread returns -EDEADLK
 * instead of re-entering and reusing the caller's static state. A session's
 * runner thread also gets -EDEADLK: a session callback must not block on storage. */

#include <errno.h>
#include <stdbool.h>

#include <zephyr/kernel.h>
#include <zephyr/sys/__assert.h>
#include <zephyr/sys/atomic.h>

#if defined(CONFIG_MIMC_NFCS)
#include "l3/mimc_run.h"
#endif
#include "storage/mimc_storage.h"

static K_MUTEX_DEFINE(storage_lock);

/* The thread holding storage_lock; NULL when free. Set right after the lock
 * is taken and cleared right before it is released, so it equals
 * k_current_get() only on the thread that holds the lock. */
static atomic_ptr_t storage_owner = ATOMIC_PTR_INIT(NULL);

static bool on_worker(void)
{
	bool on = false;

#if defined(CONFIG_MIMC_NFCS)
	on = mimc_run_is_runner(); /* a session callback on an nfc-stack radio */
#endif
	return on;
}

int mimc_storage_lock(void)
{
	int ret = 0;

	__ASSERT_NO_MSG(!k_is_in_isr());
	if (on_worker() || (atomic_ptr_get(&storage_owner) == (void *)k_current_get())) {
		ret = -EDEADLK;
	} else {
		(void)k_mutex_lock(&storage_lock, K_FOREVER);
		(void)atomic_ptr_set(&storage_owner, (void *)k_current_get());
	}
	return ret;
}

void mimc_storage_unlock(void)
{
	(void)atomic_ptr_set(&storage_owner, NULL);
	(void)k_mutex_unlock(&storage_lock);
}
