<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Modules

Every directory of the product: purpose, API, key structures, and what it may depend on.

## Build shape

- The repository is a Zephyr module named `mimc` (zephyr/module.yml: `cmake: mimc`,
  `kconfig: mimc/Kconfig`, `dts_root: mimc`).
- `menuconfig MIMC` (default n) gates everything. Inside it the Kconfig of each layer is
  sourced in the order util, protocols, l3, device, storage, keys, svc (mimc/Kconfig).
- mimc/CMakeLists.txt adds `include/` as the public include path and `src/` as the private
  shared root, then one subdirectory per layer. Private headers are written
  `"util/mimc_buf.h"`, `"protocols/mimc_protocols.h"`.
- Each layer is its own library, gated on its own Kconfig symbol.
- The include path does **not** enforce layering. The checker does.

## Layer rules (scripts/check_nfc_layers.py)

The checker is plain Python with no dependencies. It prints `path:line: Rn message` and exits
0 (clean), 1 (violations) or 2 (bad root) (scripts/check_nfc_layers.py:1113). It is run at the
end of scripts/run_suites.sh and scripts/run_all_suites.sh.

Ranks (scripts/check_nfc_layers.py:150):

| Rank | Layers |
|---|---|
| 0 | util |
| 3 | protocols |
| 4 | l3 (the table also lists scanner, poller, listener, which do not exist as directories) |
| 5 | device, storage, keys |
| 6 | svc |

Allowed private includes, as a result of R1, R6 and R16:

| A file in | may include private headers of |
|---|---|
| util | util |
| protocols/`<p>` | util, protocols (root files), its own directory, its **parent** protocol only |
| l3 | util, protocols, l3 |
| device, storage, keys | util, protocols, l3, and each other |
| svc | no other layer's private header: only public `<mimc/...>` headers that are not protocol headers, and its own files |
| apps | only public `<mimc/...>`, Zephyr, libc, app-local headers (R7, R18) |
| samples | checked by R18 only (the stack boundary); R7 does not scan them |

The rules:

| Rule | What it enforces | Check at |
|---|---|---|
| R1 | no include of a higher-rank layer inside mimc/src | scripts/check_nfc_layers.py:399 |
| R2 | every source directory has `API.md` and `DEFAULTS.md` | :499 |
| R3 | every `config MIMC_*` of a directory is named in its `DEFAULTS.md` | :499 |
| R4 | no `<zephyr/shell/...>` under mimc/src | :399 |
| R5 | a public header includes only public headers, Zephyr and libc | :472 |
| R6 | a protocol includes another protocol's headers only if it is its declared parent | :454, :463 |
| R7 | apps include only public headers, Zephyr, libc and their own files | :554 |
| R8 | no crypto name in the replay-only families (emv, aliro, felica, iso15693_3, slix, iso14443_3b, iso14443_4b) | :280 |
| R9 | `util/mimc_crypto1.h` only from mf_classic; mf_classic holds no other crypto | :323 |
| R10 | no key-recovery names anywhere (nested, darkside, mfkey, ...) | :352 |
| R12 | every public function has a row in mimc/include/mimc/API.md and a named caller | :718 |
| R13 | no test seam in public headers; test Kconfig symbols depend on ZTEST | :762 |
| R14 | function names in a module's `API.md` are declared in a header the module may see | :830 |
| R15 | `CONFIG_MIMC_<PROTOCOL>` is named only in protocol code; four listed exception files | :995, :225 |
| R16 | svc includes only public, non-protocol headers | :949 |
| R17 | public headers have an owner rank; a lower layer may not include a higher-rank header nor define its functions | :872, :168 |
| R18 | the stack is used only through its public headers | :1077 |

There is no R11. The parent table for R6 (scripts/check_nfc_layers.py:191):

```text
iso14443_3a ─┬─ mf_ultralight
             ├─ mf_classic
             └─ iso14443_4a ─┬─ type4
                             ├─ mf_desfire
                             ├─ emv
                             ├─ aliro
                             ├─ mf_plus
                             └─ ntag424
iso14443_3b ─── iso14443_4b
felica
iso15693_3 ──── slix
```

The same parents are in the protocol rows of the code (mimc/src/protocols/mimc_protocols.c:63-216).

One dependency is worth knowing: the storage lock calls `mimc_run_is_runner()` from l3 to
refuse file calls on a runner thread (mimc/src/storage/mimc_storage_lock.c:23, :40). R1 allows
it because storage (5) is above l3 (4). It means storage is not usable without l3's notion of a
runner when `CONFIG_MIMC_NFCS` is on.

## mimc/include/mimc — public API

| Header | Rank | Content |
|---|---|---|
| mimc_types.h | 0 | roles, technologies, levels, `enum mimc_step`, `struct mimc_radio_caps` |
| mimc_ndef_build.h | 0 | NDEF URI/Text builders, TLV finder |
| mimc_protocol.h | 3 | protocol ids and names (mimc/include/mimc/mimc_protocol.h:30) |
| mimc_protocol_list.h | 3 | the per-protocol blocks that build the card union |
| mimc_auth.h | 3 | `struct mimc_auth`: the credentials a session may use |
| mimc_device.h, mimc_file.h | 3 | `struct mimc_card`, text parse/serialize, file load/save |
| mimc_write_types.h | 3 | write reasons and report |
| protocols/`<p>`.h | 3 | each family's model and helpers |
| mimc_radio.h | 4 | radio lookup, caps, `mimc_protocol_supported` |
| mimc_detect.h, mimc_poller.h, mimc_writer.h, mimc_listener.h, mimc_desfire_admin.h | 4 | the session APIs |
| mimc_keys.h | 5 | the keys file |
| mimc_svc.h | 6 | one-call services |

mimc/include/mimc/API.md is an index with one row per public function and its caller (rule R12).

## mimc/src/util (rank 0)

Purpose: everything that has no state and knows no radio. `.bss` is 0 B
(mimc/src/util/DEFAULTS.md).

| File | Purpose | Notes |
|---|---|---|
| mimc_buf | static bit/byte frame buffer with parity bits; `mimc_wipe`, `mimc_mem_equal_ct` | `MIMC_BUF_DEFINE` (mimc/src/util/mimc_buf.h:49); wipe writes through a volatile pointer (mimc/src/util/mimc_buf.c:155); constant-time compare (:145) |
| mimc_crc | CRC_A, CRC_B (also ISO 15693), CRC_F, CRC-32 (MIFARE DESFire) | bitwise, no table (mimc/src/util/mimc_crc.h:39, :66, :88, :97) |
| mimc_des | DES, 2-key and 3-key 3DES CBC, CMAC | own file; single-DES tables derived from Mbed TLS (mimc/src/util/mimc_des.c:1-9) |
| mimc_aes | AES-128 ECB, CBC, CMAC | own implementation from FIPS 197 tables; not constant-time, stated in mimc/src/util/API.md |
| mimc_ev2 | EV2 secure messaging: key derivation, MACs, IVs, padding | used by DESFire and NTAG 424 (mimc/src/util/mimc_ev2.h:52) |
| mimc_crypto1 | the Classic cipher, forwards only | includable only from mf_classic (R9); no state recovery (mimc/src/util/mimc_crypto1.h) |
| mimc_apdu | ISO 7816-4 APDU parse and build, native-command wrap | mimc/src/util/mimc_apdu.c:97, :128 |
| mimc_isodep | ISO-DEP codec: ATS, RATS, PCB | no state |
| mimc_isodep_link | ISO-DEP block engine, card side and reader side | only the card side is used by product code; see [isodep-type4](isodep-type4.md) |
| mimc_kv | `.nfc` key/value line tokenizer and writers | line limit 255 (mimc/src/util/mimc_kv.h) |
| mimc_ndef_build | NDEF record builder | used by samples and the shell |

No crypto library (PSA, Mbed TLS, tinycrypt) is called anywhere in mimc.

Kconfig: `MIMC_UTIL` (default y), `MIMC_UTIL_TEST_SUPPORT` (ZTEST only).

## mimc/src/protocols (rank 3)

### Root files

| File | Purpose |
|---|---|
| mimc_protocols.c/.h | the protocol table: entry (uid, is_equal, reset), info row (name, parent, levels, features) (mimc/src/protocols/mimc_protocols.c:40, :59) |
| mimc_protocol_files.c | the file-ops table, separate so only images that use `.nfc` link file code (mimc/src/protocols/mimc_protocol_files.c:15) |
| mimc_protocol_list_*.h | union size asserts, text-size terms, name lengths |
| mimc_protocol_listen.c/.h, _listen_ctx.h | the listen-ops table (begin, step, dirty, wipe) and the union of listener contexts (mimc/src/protocols/mimc_protocol_listen.c:15) |
| mimc_protocol_nfcs.c/.h | the dispatch from l3 into the family readers, the scan, the listen dispatch (below) |
| mimc_nfcs_io.c/.h | the exchange seam `struct mimc_nfcs_io`; APDU and wrapped-native helpers |
| mimc_nfcs_emul.c/.h | the emulation host for hosted families |
| mimc_emul.c/.h | listen seam types (`struct mimc_emul_params`, events) |
| mimc_protocol_creds.c/.h | the session's copy of the credentials |
| mimc_protocol_write.c/.h | the write view and `mimc_protocol_write_supported` |

### The protocol registry

Protocol ids are fixed numbers (mimc/include/mimc/mimc_protocol.h:30-47):

| Id | Protocol | Parent | Technology |
|---|---|---|---|
| 0 | ISO14443_3A | - | A |
| 1 | MF_ULTRALIGHT | 3A | A |
| 2 | ISO14443_4A | 3A | A |
| 3 | TYPE4 | 4A | A |
| 4 | MF_DESFIRE | 4A | A |
| 5 | EMV | 4A | A |
| 6 | ALIRO | 4A | A |
| 7 | MF_CLASSIC | 3A | A |
| 8 | ISO14443_3B | - | B |
| 9 | ISO14443_4B | 3B | B |
| 10 | FELICA | - | F |
| 11 | ISO15693_3 | - | V |
| 12 | SLIX | 15693_3 | V |
| 13 | MF_PLUS | 4A | A |
| 14 | NTAG424 | 4A | A |

A family is compiled in or out by `CONFIG_MIMC_<P>`. mimc_protocol_list.h has one block per
protocol that is empty when the symbol is off (mimc/include/mimc/mimc_protocol_list.h:34-237).
3A is the exception: its block has no `#if`. MF_PLUS and NTAG424 default to off.

There is no table of write operations. Write dispatch is `#if` chains
(mimc/src/protocols/mimc_protocol_nfcs.c:686-920).

### The dispatch (mimc_protocol_nfcs.c)

| Function | Meaning |
|---|---|
| `mimc_nfcs_reads(p)` | the family can be read per target (mimc/src/protocols/mimc_protocol_nfcs.c:425) |
| `mimc_nfcs_runs(p)` | the family runs across activations: Classic only (:1018, :1024) |
| `mimc_nfcs_readable(p, target)` | this target is the right kind for the family (:509) |
| `mimc_nfcs_read(io, target, p, dev, creds)` | reset the card, read it (:571) |
| `mimc_nfcs_scan_classic(...)` | which protocols does this target have (:309) |
| `mimc_nfcs_writable`, `_write_check`, `_write` | write gate, pre-flight, write (:686, :714, :892) |
| `mimc_nfcs_run_begin/_rf/_target/_end` | Classic run (:1016-1094) |
| `mimc_nfcs_listen_profile_opts`, `_listen_event`, `_listen_stopped` | build the profile, feed events, final flush (:929, :994, :973) |
| `mimc_nfcs_uid` | copy an identifier; NFC-V bytes are reversed (:78) |
| `mimc_nfcs_transient(err)` | error class (:58) |

### The scan

`mimc_nfcs_scan_classic()` decides the protocol list of a detected card
(mimc/src/protocols/mimc_protocol_nfcs.c:309):

1. NFC-B or NFC-F target: one protocol, nothing sent (4B or 3B; FeliCa) (:247).
2. NFC-V target: SLIX if the UID says so, else 15693; nothing sent (:271).
3. A PN7160 Classic-interface target with SAK bit 0x08: Classic, nothing sent.
4. On a radio that reads Classic over the RF link: SAK bit 0x08 and not ISO-DEP: Classic,
   nothing sent (:296).
5. ISO-DEP target: on-air probes in this order: DESFire, Plus, Type 4, EMV, Aliro (:132, :202).
   A DESFire hit skips the Plus probe; a DESFire or Plus verdict skips the EMV and Aliro
   probes. Between probes the link is recovered with a re-activation if the last probe left it
   out of step (:174). A card with SAK 0x28 gets Classic appended after the ISO-DEP matches.
6. Type 2 target with SAK 08/18 and Plus built: one GET_VERSION frame; a Plus answer gives
   "Plus at SL1".
7. Type 2 target: one READ of page 0 gives MIFARE Ultralight.
8. Otherwise 3A alone. A child replaces its parent in the list.

### Family directories

Each family directory has the same file shape:

| File | Role |
|---|---|
| `<fam>.c` | model: reset, copy, compare, helpers, the table entry |
| `<fam>_file.c/.h` | `.nfc` load and save |
| `<fam>_listener.c/.h` | card-side state machine |
| `<fam>_nfcs*.c/.h` | reader, writer, and any stack glue |
| `API.md`, `DEFAULTS.md`, `Kconfig`, `CMakeLists.txt` | module docs and build |

| Directory | Lines of C (about) | Doc |
|---|---|---|
| iso14443_3a, iso14443_4a, type4 | 600, 900, 1500 | [isodep-type4](isodep-type4.md) |
| mf_ultralight | 3300 | [ultralight-ntag](ultralight-ntag.md) |
| mf_classic | 3500 | [classic](classic.md) |
| mf_desfire | 6300 | [desfire](desfire.md) |
| mf_plus | 2300 | [mf-plus](mf-plus.md) |
| ntag424 | 2400 | [ntag424](ntag424.md) |
| emv | 1650 | [emv](emv.md) |
| aliro | 950 | [aliro](aliro.md) |
| felica | 2250 | [felica](felica.md) |
| iso14443_3b, iso14443_4b | 600, 500 | [nfc-b](nfc-b.md) |
| iso15693_3, slix | 1600, 1050 | [nfc-v](nfc-v.md) |

## mimc/src/l3 (rank 4)

Purpose: the public session API and the runner.

| File | Purpose |
|---|---|
| mimc_run.c/.h | the runner: slots, thread, pump, caps (see [run-context](run-context.md)) |
| mimc_nfcs.c/.h | poll-role sessions as runner jobs: detect, list, poller, writer, DESFire admin |
| mimc_nfcs_listen.c | listen-role sessions |
| mimc_l3_claim.c/.h | the per-role claim |
| mimc_radio.c | `mimc_radio_get`, `mimc_radio_caps`, `mimc_protocol_supported`, `mimc_protocol_writable` |
| mimc_detect.c, mimc_poller.c, mimc_writer.c, mimc_listener.c, mimc_desfire_admin.c | thin public wrappers; without `CONFIG_MIMC_NFCS` a start returns `-ENODEV` |
| mimc_l3.c | a build assert: Classic or SLIX need a real entropy driver outside tests (mimc/src/l3/mimc_l3.c:20) |

Key structures: `struct run_slot` (mimc/src/l3/mimc_run.c:111), `struct mimc_run_job`
(mimc/src/l3/mimc_run.h:119), `struct nfcs_session` (mimc/src/l3/mimc_nfcs.c:55).

Kconfig (mimc/src/l3/Kconfig): `MIMC_L3` (y), `MIMC_L3_WRITER` (y), `MIMC_NFCS` (y, needs the
stack to be enabled), `MIMC_NFCS_STACK_SIZE` (4096), `MIMC_NFCS_PRIORITY` (2), `MIMC_NFCS_NCI_ROUND_MS`
(1500).

## mimc/src/device (rank 5)

Purpose: `struct mimc_card` and its `.nfc` text. See [card-model](card-model.md).

| File | Purpose |
|---|---|
| mimc_device.c | reset, accessors, uid, is_equal |
| mimc_device_text.c | the push parser and the serializer |
| mimc_device_file.c | load, save, remove, list, cat by name on the storage backend |
| mimc_device_text_max.h | the compile-time bound of a card's text |

## mimc/src/storage (rank 5)

Purpose: where card files and the keys file live.

| File | Purpose |
|---|---|
| mimc_storage.h | the backend interface: open, read, write, close(commit), list, remove |
| mimc_storage_ram.c | RAM slots with a staging slot |
| mimc_storage_fs.c | LittleFS files, atomic by temp file and rename |
| mimc_storage_lock.c | the one lock shared by card files and keys |
| mimc_storage_track.c | open-handle table: one writer per name, at most 4 handles |
| mimc_storage_name.c | the name rule |

## mimc/src/keys (rank 5)

Purpose: the keys file. One C file (mimc/src/keys/mimc_keys.c, 1767 lines). See [keys](keys.md).

## mimc/src/svc (rank 6)

Purpose: whole-card flows in one call, built on public headers only (rule R16). No thread, no
heap. Default off (`MIMC_SVC`, needs L3, device and keys).

| File | Function |
|---|---|
| mimc_svc_read.c | `mimc_svc_read_card`, `_read_card_uid`, `mimc_svc_list` |
| mimc_svc_clone.c | `mimc_svc_clone`, `_clone_card` |
| mimc_svc_verify.c | `mimc_svc_verify` |
| mimc_svc_replay.c | `mimc_svc_replay_start`, `_replay_stop` |

## apps/nfc_shell

The product app: a Zephyr shell command `nfc`. One source file of 3055 lines
(apps/nfc_shell/src/shell_nfc.c). See [shell](shell.md).

## samples

Six firmware samples and one host script. See [samples](samples.md).

## boards/overlays

| File | Purpose |
|---|---|
| nfcs_emul_st25r.overlay/.conf | emulated ST25R3916B on an emulated SPI bus as radio 0 (tests) |
| nfcs_emul_pn7160.overlay/.conf | emulated PN7160 on an emulated I2C bus as radio 0 (tests) |
| nfcs_emul_nfct.overlay/.conf | the NFCT model as radio 0 (tests) |
| nfcs_bench.overlay/.conf | all three emulated chips in one image: radio 0 ST25R, 1 NFCT, 2 PN7160 |
| st25r3916b_lm20_spi21.overlay | ST25R3916B pin map on the nRF54LM20 DK |
| nfcs_lm20_dk_st25r.overlay | the above as radio 0 |
| pn7160_i2c.overlay | PN7160 on i2c21 (cannot share an image with the ST25R on spi21) |
| pn7160_lm20_i2c22.overlay | PN7160 on i2c22 |
| nfcs_lm20_dk_readers.overlay | ST25R radio 0 + PN7160 radio 1 |
| nfcs_lm20_dk_pn7160_first.overlay | swaps the two aliases |

mimc defines no devicetree binding. mimc/dts/bindings holds only a vendor prefix file. All node
properties come from the stack's bindings.

## scripts

| Group | Files | Doc |
|---|---|---|
| bench | hw_run.py, hw_replay.py, hw_report.py, hw_bench.sh, nfchw/, hw_replay/*.toml, nfc_console.py | [bench-tools](bench-tools.md) |
| suites | run_suites.sh, run_all_suites.sh, suite_lock.sh, suites/*.txt, ncs-env.sh | [testing](testing.md) |
| checkers | check_nfc_layers.py, check_host_layers.py, check_stale.py, check_licence.py, check_release_tree.py, check_cards.py, check_api_docs.sh | [testing](testing.md) |
| MISRA | misra-check.sh, misra_health.py, cppcheck_misra_13_5_calls.py | [testing](testing.md) |
| release, docs | release/*, build_docs.sh, ci/footprint_report.py | [testing](testing.md) |
