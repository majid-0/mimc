<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# mimc architecture

This set describes how mimc works, written from the code at commit a1ab3763 (branch arch/v1).
Claims carry a `file:line` citation in parentheses, relative to the repository root; line
numbers are those of that commit. Some overview tables cite the file only: the suite table in
[testing](testing.md), [samples](samples.md), the board table in [shell](shell.md), and the
profile and campaign parts of [bench-tools](bench-tools.md). Where a statement could not be
proven from the code it is marked "inferred" or "not determined".

How it was checked: every cited path and line range was checked to exist; four independent
readers then compared the claims with the code and their corrections were applied. The pages
build under Sphinx with warnings as errors.

mimc is an NFC card library and a set of apps for Zephyr. It reads, writes, stores and emulates
contactless cards. It has no radio driver of its own: every frame goes through the module
zephyr-nfc-stack ("the stack", API prefix `nfcs_`).

## Big picture

```text
 apps/nfc_shell      samples/*                         host: scripts/hw_*.py, nfchw/
       |                 |                                      |  (serial, text only)
       v                 v                                      v
 +--------------------------------------------------------------------------+
 | svc      one-call flows: read card, clone, verify, list, replay          |  rank 6
 +--------------------------------------------------------------------------+
 | device   card model + .nfc text   | storage  RAM / LittleFS | keys  file |  rank 5
 +--------------------------------------------------------------------------+
 | l3       sessions: detect, poller, writer, listener, DESFire admin       |  rank 4
 |          mimc_run (one runner thread per session), claims per role       |
 +--------------------------------------------------------------------------+
 | protocols   one directory per card family: model, file, listener, reader |  rank 3
 |             + the dispatch into the families and the emulation host      |
 +--------------------------------------------------------------------------+
 | util     frame buffer, CRC, DES, AES, EV2, Crypto1, APDU, ISO-DEP, kv    |  rank 0
 +--------------------------------------------------------------------------+
                               |  public headers of the stack only (rule R18)
                               v
 +--------------------------------------------------------------------------+
 | zephyr-nfc-stack: stack.h rw.h xfer.h ce.h rf.h  -> ST25R3916B, PN7160,  |
 |                   nRF NFCT                                               |
 +--------------------------------------------------------------------------+
```

The ranks are those of the layer checker (scripts/check_nfc_layers.py:150). A file may include
a private header of its own rank or a lower one, never a higher one. See [modules](modules.md).

Three facts shape everything else:

1. **One runner thread per session.** A session (a scan, a read, a write, an emulation) is a
   thread named `mimc_run` that starts the stack and pumps `nfcs_process()`
   (mimc/src/l3/mimc_run.c:444, :758). All work on a card and all application callbacks run on
   that thread. See [run-context](run-context.md).
2. **One card struct.** `struct mimc_card` holds a protocol id, a dirty flag and a union of the
   built families' models (mimc/include/mimc/mimc_device.h:47). It is read into, written from,
   emulated from and saved as a `.nfc` text file. See [card-model](card-model.md).
3. **Capabilities decide, not chip names.** Whether a radio can read or emulate a family is
   computed from the levels (RAW, FRAME, APDU, CLASSIC_CMD) the radio states per technology
   (mimc/src/l3/mimc_radio.c:72). See [on-the-stack](on-the-stack.md).

## Files in this set

| File | Content |
|---|---|
| [modules.md](modules.md) | every directory: purpose, API, allowed dependencies, key structures |
| [run-context.md](run-context.md) | threads, locks, callbacks, deadlines; the life of a read, a write, an emulation |
| [on-the-stack.md](on-the-stack.md) | how mimc drives zephyr-nfc-stack; radios; the stack pin |
| [card-model.md](card-model.md) | `struct mimc_card`, the `.nfc` format, storage backends, write-back |
| [keys.md](keys.md) | the keys file, scoping by UID, wipe and never-print rules |
| [classic.md](classic.md) | MIFARE Classic |
| [ultralight-ntag.md](ultralight-ntag.md) | MIFARE Ultralight, NTAG21x, NTAG I2C, UL-C, UL EV1, UL AES |
| [desfire.md](desfire.md) | MIFARE DESFire: read, write, admin, emulate |
| [mf-plus.md](mf-plus.md) | MIFARE Plus |
| [ntag424.md](ntag424.md) | NTAG 424 DNA |
| [isodep-type4.md](isodep-type4.md) | ISO 14443-3A, -4A, ISO-DEP, Type 4 tag, APDU, NDEF builder |
| [emv.md](emv.md) | EMV |
| [aliro.md](aliro.md) | Aliro |
| [felica.md](felica.md) | FeliCa (NFC-F) |
| [nfc-b.md](nfc-b.md) | ISO 14443-3B and -4B |
| [nfc-v.md](nfc-v.md) | ISO 15693-3 and SLIX |
| [shell.md](shell.md) | the `nfc` shell app and its output contract |
| [samples.md](samples.md) | the samples |
| [bench-tools.md](bench-tools.md) | hardware bench scripts, rule engine, verdicts |
| [testing.md](testing.md) | test levels, emulated radios, checkers, MISRA tooling |
| [decisions.md](decisions.md) | architecture decisions, ADR style |
| [code-review.md](code-review.md) | review of 0.1.0: gaps, probable bugs, doc-vs-code mismatches, and their status |

### Where the code is organised differently from the requested list

- **ISO 14443-3A has no file of its own.** The code has a directory `iso14443_3a`, but it only
  holds the identity (UID, ATQA, SAK) and a filter listener. It is described in
  [isodep-type4.md](isodep-type4.md) with its child 4A.
- **NTAG 424 DNA got its own file** ([ntag424.md](ntag424.md)). The code has a family directory
  `ntag424` that is neither DESFire nor Type 4.
- **SLIX is in [nfc-v.md](nfc-v.md)**: it is a child of ISO 15693-3 and shares its reader and
  listener.
- **Samples got their own file** ([samples.md](samples.md)) so that [shell.md](shell.md) stays
  the contract of the shell.
- Nothing from the requested list was dropped.

## Reading guide

- To understand a running system: [run-context](run-context.md), then
  [on-the-stack](on-the-stack.md).
- To understand a card on disk: [card-model](card-model.md), then [keys](keys.md).
- To understand one family: its file. Each has the same sections: data model, READ, WRITE,
  EMULATE, per-radio differences, limits.
- To judge quality: [code review](code-review.md), then [testing](testing.md).
- The existing docs (docs/ARCHITECTURE.md, docs/NFC_STACK_MAPPING.md, the `API.md` files) were
  checked against the code. Where they are stale, [code review](code-review.md) says so. This set
  does not rely on them.

## Support at a glance

"Code path" means the code exists and is reachable through the public session API. It does not
mean hardware proof; for that see docs/hardware/SUPPORT.md and [bench-tools](bench-tools.md).

| Family | Read | Write | Emulate (which radio can carry it) |
|---|---|---|---|
| ISO 14443-3A | identity only | no | frame kind A: ST25R, NFCT |
| Ultralight / NTAG | yes | yes (user pages) | frame kind A: ST25R, NFCT |
| ISO 14443-4A | identity + ATS | no | APDU A: all three |
| Type 4 | yes | yes (NDEF file) | APDU A: all three |
| DESFire | yes | yes (files), admin | APDU A: all three, keyless |
| EMV | yes (static data) | no | APDU A: all three, static replay |
| Aliro | SELECT + AUTH0 | no | APDU A: all three, static replay |
| Classic | yes (ST25R RF link, PN7160 chip link) | yes (data blocks) | raw A with caller parity: NFCT only |
| MIFARE Plus | SL3 bitmap, SL1 label | data blocks, build option; the public "writable" query says no | APDU A, build option |
| NTAG 424 DNA | keyless through L3 | not reachable through L3 | APDU A, keyless |
| ISO 14443-3B | identity only | no | no radio |
| ISO 14443-4B | identity only | no | PN7160 only (status words) |
| FeliCa | yes (no auth) | no | ST25R with a default-off stack option |
| ISO 15693-3 / SLIX | yes | no | no radio |

Sources: the per-family files of this set.

## Glossary

| Term | Meaning |
|---|---|
| stack | zephyr-nfc-stack, the module that owns the radios (API `nfcs_*`) |
| runner | the thread `mimc_run` that pumps one session (mimc/src/l3/mimc_run.c:444) |
| session | one start..stop on one radio: detect, poller, writer, admin or listener |
| job | `struct mimc_run_job`: the callbacks a session gives the runner (mimc/src/l3/mimc_run.h:119) |
| role | POLL (reader) or LISTEN (card) (mimc/include/mimc/mimc_types.h:40) |
| claim | the per-role owner record that allows one session per role (mimc/src/l3/mimc_l3_claim.c:26) |
| RF radio | a radio with an `rf.h` handle: ST25R3916/B, NFCT (mimc/src/l3/mimc_run.c:79) |
| NCI radio | a controller reached through the stack's NCI backend only: PN7160 |
| level | what a radio offers per technology: RAW, FRAME, APDU, CLASSIC_CMD (mimc/include/mimc/mimc_types.h:48) |
| family / protocol | one card kind with an id `MIMC_PROTOCOL_*` (mimc/include/mimc/mimc_protocol.h:30) |
| parent | the protocol a family builds on, for example Type 4 on 4A on 3A (mimc/src/protocols/mimc_protocols.c:63) |
| model | the family's data struct inside `struct mimc_card` |
| listener | the card-side state machine of a family (`<family>_listener.c`) |
| run family | a family that reads or writes across several activations: Classic only (mimc/src/protocols/mimc_protocol_nfcs.c:1018, :1024) |
| hosted | a listener that runs behind a stack card-emulation profile (mimc/src/protocols/mimc_nfcs_emul.c:661) |
| frame kind | a stack profile that hands mimc each frame after collision resolution |
| transient | an error that means "card moved, try the next activation" (mimc/src/protocols/mimc_protocol_nfcs.c:58) |
| budget | `max_resets`: how many transient failures or empty rounds a session tolerates (mimc/src/l3/mimc_nfcs.c:237) |
| dirty | the flag set on a card when a reader changed it during emulation (mimc/include/mimc/mimc_device.h:47) |
| partial card | a model that holds only what could be read; a read still returns success |
| pin | the stack revision in west.yml, a full SHA |
| pair | (card radio, reader radio) in the bench tools |
