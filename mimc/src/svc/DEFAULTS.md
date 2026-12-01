# svc defaults

| Kconfig symbol | Default | RAM cost | Why this value |
|---|---|---|---|
| `MIMC_SVC` | n | about 500 B with the read seam (`mimc_svc_read.c`; 412 B key buffer at the defaults of 8 Classic and 8 MIFARE DESFire keys, 52 B scan and read waits, 32 B two semaphores, 4 B busy flag; measured on the `mimc/tests/svc` build) | Off until an app selects it: a build that does not call a whole-card flow pays nothing. Depends on `MIMC_L3`, `MIMC_DEVICE` and `MIMC_KEYS`. |

Replay (`mimc_svc_replay.c`) adds the one replay slot: a flag, two pointers, the stored name
(`MIMC_STORAGE_NAME_MAX` + 1, 25 B at the default) and one mutex, about 60 B in all, and
nothing per radio (the L3 listen claim allows one replay).

Verify (`mimc_svc_verify.c`) adds no static: it uses the read's lock, waits and key buffer, and the
caller's reference and scratch devices.

`.bss` budget at default config: about 500 B (the key buffer grows with
`MIMC_MF_CLASSIC_KEYS_MAX` and `MIMC_MF_DESFIRE_KEYS_MAX`). `key_buf` is a second 412-byte key
buffer beside the shell's own (`shell_nfc.c` `key_buf`). An image pays these statics only once
something calls the module: the linker drops them while nothing does (the `apps/nfc_shell` image,
which sets `MIMC_SVC=y`, is the same size with and without this module's code).
