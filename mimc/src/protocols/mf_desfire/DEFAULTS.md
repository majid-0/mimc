# protocols/mf_desfire defaults

Every buffer is static or caller-owned (no heap). Sizes on qemu_cortex_m3 at the defaults
(reported by `mimc/tests/nfcs_desfire` `test_sizes`).

| Kconfig symbol | Default | RAM cost | Why this value |
|---|---|---|---|
| `MIMC_MF_DESFIRE` | y (depends on `MIMC_ISO14443_4A`) | 0 B in the library (no statics) | MIFARE DESFire read, child of ISO14443-4A: keyless data plus the lazy EV2 authentication handshake when the user saved AES key 0. |
| `MIMC_MF_DESFIRE_MAX_APPS` | 2 (range 1..28) | MAX_APPS x (3 B id + 444 B app) in each `struct mf_desfire_data` | More applications are counted (`apps_total`), not read. |
| `MIMC_MF_DESFIRE_MAX_FILES` | 2 (range 1..32) | MAX_FILES x 208 B per app (file header 80 B + FILE_MAX) | More files are skipped and counted (`files_skipped`). |
| `MIMC_MF_DESFIRE_FILE_MAX` | 128 (range 8..8192) | FILE_MAX B per file slot | A longer file is skipped and counted; the DK conf raises it to 2048. |
| `MIMC_MF_DESFIRE_KEYS_MAX` | 8 (range 1..32) | L3 side: MAX x 41 B + 1 B (`P.desfire`) | DESFire keys `mimc_poller_start` copies from `struct mimc_auth`; more is `-E2BIG`. The keys are the user's saved ones (`mimc_keys_lookup_desfire`), 0 when `MIMC_MF_DESFIRE` is off. |

## Caller-owned objects

| Object | Size at defaults | Formula |
|---|---|---|
| `struct mf_desfire_data` | 1000 B | 112 B (4A identity, version, free memory, PICC key settings and versions, counters, ids) + MAX_APPS x (28 + MAX_FILES x (80 + FILE_MAX)); **≤ 1104 B** = `struct mf_ultralight_data`, so `union mimc_protocol_data` does not grow (build-asserted by the suite) |
| `struct mf_desfire_listener` | 2656 B | `struct iso14443_4a_listener` + rsp `APDU_MAX` (+ parity) + the EV1 session + the EV2 session (two 176 B schedules), its 176 B original-key schedule, RndA/RndB/TI and counter, and a 72 B secured-response scratch |

Stack: no function holds a `struct mf_desfire_file` (or anything `FILE_MAX`-sized) by value:
`mf_desfire_settings_decode` decodes into a settings-only local (about 80 B: type, comm, 14
access-right sets, the type fields) and assigns the fields. The deepest frames
are the listener's `ev2_auth_part2` (two 32 B blocks, a 16 B
challenge and a 16 B IV), `h_file_settings` (44 B reply buffer, the decoder
below it), the secure exchange (66 B command buffer, 16 B MAC or
IV scratch, and the reply) and the loader's 85 B value buffer (a short line's
bytes). Enforced at build time: the library compiles with
`-Werror=frame-larger-than=192` (CMakeLists.txt), so a by-value file copy (208 B at the
defaults, more with a larger `FILE_MAX`) fails the build. No recursion.

## Text size

`MF_DESFIRE_FILE_TEXT_MAX` (`mf_desfire_file.h`): the longest `.nfc` text of a DESFire card in
this build, device header included (320 B allowance): 1200 + MAX_APPS x (869 + MAX_FILES x
(MAX(476, 382 + 3 x FILE_MAX) + 3)) = **6014 B** at the defaults, under the RAM slot (6144 B).
Checked against worst-case models (record, value, standard, transaction MAC files; every count,
flag and number at its widest) by `test_text_max_bounds_worst_case`. With FILE_MAX 2048 (the DK)
it is about 29 KB: storage streams long lines in parts.

## Wiping

`mf_desfire_listener_begin_auth` wipes the whole context before it starts. The EV1 and EV2
handshakes wipe their original-key schedule, randoms and challenge state on every exit, success
or failure; SELECT, DESELECT/HLTA, a field cycle and any error status wipe the session keys, TI
and CmdCtr. `mimc/tests/nfcs_desfire` asserts the wiped state after a bad MAC
(`test_listener_ev2_bad_mac_wipes_the_session`).

## Design notes

- The DK product conf raises `MIMC_MF_DESFIRE_FILE_MAX` to 2048.
- `MAX_APPS`, `MAX_FILES` and `FILE_MAX` bound the model, which stays within the MIFARE Ultralight union size; more is counted (`apps_total`, `files_skipped`), not read.
- Storage streams a long `.nfc` line in parts, so a large file does not need a line buffer.
