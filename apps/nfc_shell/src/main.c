/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* nfc_shell: the `nfc` shell commands (shell_nfc.c) are the whole app. */

#include <zephyr/devicetree.h>
#include <zephyr/kernel.h>
#include <zephyr/sys/printk.h>

/*
 * nRF54LM20 DK image (boards/nrf54lm20dk_nrf54lm20b_cpuapp.overlay): a missing
 * nfc-radioN alias is not an error at run time (mimc_radio_get() gives NULL),
 * so check the wiring at build time: radio 0 is the stack's ST25R3916B and
 * radio 1 the stack's NFCT. The PN7160 images (boards/pn7160_lm20.overlay)
 * name the PN7160 radio 0 and are not checked, nor are other boards (qemu).
 */
#if defined(CONFIG_BOARD_NRF54LM20DK) && defined(CONFIG_NFC_STACK_NFCT) && \
	defined(CONFIG_DT_HAS_ST_ST25R3916B_ENABLED)
BUILD_ASSERT(DT_HAS_ALIAS(nfc_radio0) &&
		     DT_NODE_HAS_COMPAT(DT_ALIAS(nfc_radio0), st_st25r3916b),
	     "LM20 DK: alias nfc-radio0 must be the st,st25r3916b node");
BUILD_ASSERT(DT_HAS_ALIAS(nfc_radio1) &&
		     (DT_NODE_HAS_COMPAT(DT_ALIAS(nfc_radio1), nordic_nrf_nfct_v2) ||
		      DT_NODE_HAS_COMPAT(DT_ALIAS(nfc_radio1), nordic_nrf_nfct)),
	     "LM20 DK: alias nfc-radio1 must be the NFCT node");
#endif

int main(void)
{
	printk("nfc_shell: type \"nfc\" for commands\n");
	return 0;
}
