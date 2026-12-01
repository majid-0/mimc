/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* The one definition of the listen seam's send (mimc_emul.h). The host of every listener of this
 * build is a profile of zephyr-nfc-stack, which takes each reply through the listener's capture, so
 * no session sends through this call: it answers what the header says for a call in a session that
 * does not emulate. The file exists so that a listener (which names the call on the path with no
 * capture) links wherever the protocol layer is built, with or without the stack's card emulation.
 */

#include <errno.h>
#include <stddef.h>

#include <zephyr/sys/util.h>

#include "protocols/mimc_emul.h"

int mimc_emul_send(const struct mimc_buf *tx)
{
	ARG_UNUSED(tx);

	return -EPERM;
}
