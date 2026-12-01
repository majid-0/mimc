/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* Fix wave item 10: the suite runs on the default ztest stack (big models,
 * pollers and listeners are static). After every test this rule reads the
 * ztest thread's high-water mark and fails the test if less than a quarter
 * of the stack is left, so a new big local is caught where it lands.
 *
 * The after-rule runs on the runner (main) thread, after ztest has joined
 * the test thread (ztest.c run_test), so k_current_get() is NOT the test
 * thread. Instead the rule scans ztest's own stack buffer, ztest_thread_stack
 * (ztest.c, ZTEST_STACK_SIZE + TEST_EXTRA_STACK_SIZE): CONFIG_INIT_STACKS
 * paints it with 0xaa at every k_thread_create, so the unpainted bytes from
 * the low end are what this test used. */

#include <zephyr/kernel.h>
#include <zephyr/ztest.h>

#define STACK_FREE_MIN_PCT 25U
#define STACK_PAINT        0xaaU

K_THREAD_STACK_DECLARE(ztest_thread_stack, CONFIG_ZTEST_STACK_SIZE + CONFIG_TEST_EXTRA_STACK_SIZE);

static size_t min_unused = SIZE_MAX;

/* Painted bytes from the low end of the ztest thread's stack buffer. The
 * lowest word holds the CONFIG_STACK_SENTINEL pattern, not paint: it is
 * skipped and counted as unused (4 B: below the measurement's own noise). */
static size_t ztest_stack_unused(void)
{
	const uint8_t *buf = (const uint8_t *)K_THREAD_STACK_BUFFER(ztest_thread_stack);
	const size_t size = K_THREAD_STACK_SIZEOF(ztest_thread_stack);
	size_t i = IS_ENABLED(CONFIG_STACK_SENTINEL) ? sizeof(uint32_t) : 0U;

	while ((i < size) && (buf[i] == STACK_PAINT)) {
		i++;
	}
	return i;
}

static void stack_after(const struct ztest_unit_test *test, void *data)
{
	const size_t size = K_THREAD_STACK_SIZEOF(ztest_thread_stack);
	const size_t unused = ztest_stack_unused();

	ARG_UNUSED(data);
	if (unused < min_unused) {
		min_unused = unused;
		TC_PRINT("ztest stack: %zu of %zu B used after %s\n", size - unused, size,
			 test->name);
	}
	zassert_true((unused * 100U) >= (size * STACK_FREE_MIN_PCT),
		     "%s left %zu of %zu B ztest stack", test->name, unused, size);
}

ZTEST_RULE(ztest_stack_headroom, NULL, stack_after);
