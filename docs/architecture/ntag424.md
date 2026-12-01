<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# NTAG 424 DNA

Directory: mimc/src/protocols/ntag424. Public model: mimc/include/mimc/protocols/ntag424.h.
Parent: ISO 14443-4A. Default: **off** (`CONFIG_MIMC_NTAG424=n`).

This family is the least connected one. Its reader and writer support an authenticated session,
but the public session API reaches only the keyless parts. Read this file as "what exists" and
"what is reachable".

| Capability | Code exists | Reachable through the public API |
|---|---|---|
| keyless read of the NDEF file | yes | yes, when the caller asks for this protocol by id |
| authenticated read (key 0, AES) | yes | no: the session read ignores credentials |
| write of the file | yes | no: not in the write dispatch |
| emulation, keyless | yes | yes |
| emulation with authentication | yes | no: the profile gets no keys |
| `.nfc` load and save | no | both return "not supported" |
| listed by a scan | no | a 424 is listed as Type 4 |

## Data model

`struct ntag424_data` (mimc/include/mimc/protocols/ntag424.h:42): the 4A identity,
`version[28]`, `has_version`, `uid[7]`, `uid_len`, `file_comm` (communication mode of file 2), `file_size`,
`file[256]` (the NDEF file). No key, no SDM settings, no counters.

There is no file format. Load and save return `-ENOTSUP`
(mimc/src/protocols/ntag424/ntag424_file.c). A card of this family exists only in RAM after a
read.

## Detection

The scan has no probe for this family. A test asserts that a 424 chip is reported as Type 4
(mimc/tests/nfcs_families/src/test_scan_order.c:277). The NDEF content of a 424 is therefore
normally read and written through the Type 4 family.

## READ

`ntag424_nfcs_read()` (mimc/src/protocols/ntag424/ntag424_nfcs.c:371). Native commands are sent
wrapped, as for MIFARE DESFire (mimc/src/protocols/mimc_nfcs_io.c:84).

```text
GET_VERSION                         28 bytes; UID from the version
if a key-0 AES row was given:
   AuthenticateEV2First 0x71        session keys via mimc_ev2; TI; counter = 0     (:164)
   any refusal -> no session, continue keyless
GET_FILE_SETTINGS (file 2)          reply must be exactly 7 bytes                   (:346, :361)
read file 2
   session and a protected file -> secure READ_DATA in chunks (51 MAC / 47 full)    (:287)
   else                         -> one plain READ_DATA                              (:310)
   refused -> partial card (file size 0)
```

The session entry point `ntag424_nfcs_read_card()` ignores the credentials (:403). So through
`mimc_poller_start()` the read is always keyless. The key path runs only when the function is
called directly, as tests do.

The file bytes are stored as returned. SDM / SUN data is not decoded.

## WRITE

`ntag424_nfcs_write()` (mimc/src/protocols/ntag424/ntag424_nfcs_write.c:366) writes the model's
file back to file 2 of the same card: UID check, optional authentication, size check, WRITE_DATA
in chunks (plain, MAC or full), then a read-back compare. It is not part of the write dispatch
and not listed as writable, so the public writer never calls it.

## EMULATE

Two implementations of the same card exist:

| File | Role |
|---|---|
| ntag424_nfcs_listen.c (733 lines) | the product path: a stack APDU card whose handler answers the commands directly |
| ntag424_listener.c (696 lines) | the same logic behind the 4A filter listener; used by tests as the card for the reader |

Product path (mimc/src/protocols/ntag424/ntag424_nfcs_listen.c:686):

- The model must have a UID of 4, 7 or 10 bytes and an ISO-DEP SAK.
- The profile is the APDU card of type A with the **stack's own ATS**; the model's ATS is not
  presented (:71).
- Commands answered (:645): GET_VERSION in three frames; AuthenticateEV2First with key 0;
  GET_FILE_IDS; GET_FILE_SETTINGS (7 fixed bytes); READ_DATA and WRITE_DATA on file 2 in plain,
  MAC or full mode. ISO class commands get an ISO status.
- The card is started with no keys, so authentication never succeeds. A model whose file needs
  MAC or full mode therefore serves "permission denied" for ever.
- A reader's write to a plain file is accepted without any access-rights check.
- A controller reports no field event, so the session also ends on activation and deactivation.
- Write-back copies only the file bytes and marks the card dirty (:711).

## Randomness

The reader's RndA and the listeners' RndB and TI come from `sys_csrand_get`, and the
Kconfig symbol depends on an entropy source. See [code review](code-review.md) F-14.

## Limits

File 2 only; key 0 only; 256-byte file; one secure frame per command; no access-rights table;
no SDM.

## Tests

In mimc/tests/nfcs_families (the default scenario): the reader against the test listener on
both emulated readers; the product listen handler at handler level. Both ends are mimc's own.
