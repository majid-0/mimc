<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Code review of release 0.1.0

A review of the library, its shell and its bench tools, read from the code at commit a1ab3763
of the development history (which is not published), followed by one round of fixes before
release 0.1.0. The Status column of the table and the **Status (2026-11-29)** line under each
heading say what that round did with each finding. The text of a finding is as it was written,
and its line numbers are those of the code before the fixes. The review itself built no firmware
and ran no test suite, bench tool or MISRA check; four read-only checkers were run once
(check_stale.py, check_licence.py, check_release_tree.py, and the docs site build), and F-37
comes from that. Open and partly fixed findings are the project's known issues.

Each finding has: what, where, evidence, impact, a suggested direction, and a confidence:

- **shown**: the cited code proves the statement;
- **inferred**: the code makes it likely, but it depends on behaviour outside the code that was
  read (a real card, the stack, timing).

Severity is about impact on a user of the library or on the trust in a test result:
**High** (wrong result or data loss possible), **Medium** (a feature is not what it seems, or a
gate can be passed wrongly), **Low** (hygiene, stale text, dead code).

The ids are stable; other files of this set refer to them.

## Summary, ranked

| Id | Sev. | Conf. | One line | Status |
|---|---|---|---|---|
| F-01 | High | shown | MIFARE DESFire write accepts a partial source card and reports it verified | fixed |
| F-02 | High | inferred | DESFire sends information commands unprotected inside an EV2 session; a real card may refuse | open, needs a real-card test |
| F-03 | High | shown | bench: known-failure blocks, expected skips and broad rules can hide a regression; nothing detects a stale one | partly fixed |
| F-04 | High | shown | run_all_suites.sh prints FAIL=0 even when four of its five checkers fail | fixed |
| F-05 | Medium | shown | a MIFARE Plus read keeps no block data, so a card read in the field cannot be emulated or cloned | fixed |
| F-06 | Medium | shown | DESFire and NTAG 424 emulation are keyless in the product; the module docs describe keyed emulation | kept by decision |
| F-07 | Medium | shown / inferred | `mimc_writer_check()` takes the poll lock on a runner thread without the guard the other calls have | fixed |
| F-08 | Medium | shown | shell keeps "emulating" after a stop that returned -EIO; the next emulate is refused | fixed |
| F-09 | Medium | shown | Classic reads try factory keys by default; the Classic docs say no built-in key exists | kept by decision |
| F-10 | Medium | shown | `ulaes` key entry documented with `uid=`; that form does not parse; the shell cannot add `ulaes` or `mfp` keys | fixed |
| F-11 | Medium | shown | one malformed line in the keys file fails the read of every card | fixed |
| F-12 | Medium | inferred | NTAG 424: file settings requested unprotected in a session and required to be 7 bytes; real and SDM tags may fail | fixed |
| F-13 | Medium | shown | emulation code for NFC-V, 3B and 4B-at-RAW can run on no radio | fixed |
| F-14 | Medium | shown | DESFire and NTAG 424 draw authentication nonces from the non-cryptographic generator | fixed |
| F-15 | Medium | shown | `nfc stop` cannot interrupt a blocking command | documented (behaviour unchanged) |
| F-16 | Medium | shown | two Classic card implementations; the documented one is dead; the live one's nonce is not generator-consistent | partly fixed |
| F-17 | Low | shown | svc discards the result of the stops | fixed |
| F-18 | Medium | shown | bench conformance configuration points at a test directory that does not exist | fixed |
| F-19 | Medium | shown / inferred | `_Refused` defined twice in the cards cases; some handlers no longer catch it | fixed |
| F-20 | Medium | shown | Type 4 file drops the card's container values; several ATS fields are clamped or cut silently | partly fixed |
| F-21 | Low | shown | key material left in a few stack buffers and in freed RAM storage slots | fixed |
| F-22 | Medium | shown | existing architecture docs are stale in load-bearing places | fixed |
| F-23 | Low | shown | dead code and unused options | partly fixed |
| F-24 | Low | shown | stack pin handling: local URL, three diverging copies, suites do not check the tree | partly fixed |
| F-25 | Medium | shown | MIFARE Plus: the public "writable" answers and the writer disagree; SL1 label shadowed by Classic; scan needs GET_VERSION | partly fixed |
| F-26 | Low | shown | Classic on the RF link: the retry budget accumulates instead of counting "in a row" | fixed |
| F-27 | Medium | shown | FeliCa: default stack frame drops multi-block replies; truncation is not saved; one IDm; no key versions | partly fixed |
| F-28 | Medium | shown / inferred | EMV: partial read by default with no marker; card number stored in clear | fixed |
| F-29 | Low | shown | replay loads into the caller's card before it knows the listener can start | fixed |
| F-30 | Medium | shown / inferred | MIFARE Ultralight: AES type emulated without protection; a lost GET_VERSION misidentifies the card | partly fixed |
| F-31 | Low | shown | test rules and tests disagree; skipped tests; unused helpers | partly fixed |
| F-32 | Low | shown / inferred | ISO 15693: strict system-info parsing; lock bits not captured; one lost reply slows the whole read | open |
| F-33 | Low | shown / inferred | DESFire admin: confirmation binds operation and UID only; random-UID cards cannot pass | partly fixed |
| F-34 | Low | shown | bench reporting: report exits 0 always; usage error reported as a crash; RESULTS.md is hand-made; stale feature list | fixed |
| F-35 | Low | shown | shell README and code differ; `nfc admin` undocumented and untested on success | fixed |
| F-36 | Low | shown | smaller items | kept by decision |
| F-37 | Low | shown | the docs site build stops in Doxygen on an undocumented struct member | fixed |

---

## F-01 MIFARE DESFire write accepts a partial source

**Status (2026-11-29):** fixed. A write refuses a source with skipped applications or files, as the admin path does. (33839c25, 7726771b)

- **What.** The write pre-flight checks each file's data length but never `apps_total` against
  `app_count` nor `files_skipped`. A card that was read partially because it exceeds the build
  limits is written as if whole, and the report says `verified`.
- **Where.** mimc/src/protocols/mf_desfire/mf_desfire_nfcs_write.c:119-154. The admin path does
  check: mimc/src/protocols/mf_desfire/mf_desfire_nfcs_admin.c:196.
- **Evidence.** grep of the write file for `apps_total` and `files_skipped`: no hit.
- **Impact.** At the default limits (2 applications, 2 files) a larger card is half-written and
  reported as a success.
- **Direction.** Refuse a source with skipped items as PARTIAL_FILE, as the admin does.
- **Confidence.** shown.

## F-02 MIFARE DESFire: plain information commands inside an EV2 session

**Status (2026-11-29):** open, needs a real-card test. No change; mimc's own card answers these commands plain, so only a real EV2 or EV3 card can show it.

- **What.** After a successful authentication the reader sends GET_KEY_SETTINGS,
  GET_KEY_VERSION, GET_FILE_IDS and GET_FILE_SETTINGS through the plain path and parses them as
  plain. The write setup does the same. The admin path sends the same commands with a MAC.
- **Where.** mimc/src/protocols/mf_desfire/mf_desfire_nfcs.c:590, :636, :821, :852 (`df_native`);
  compare `ad_info` in mimc/src/protocols/mf_desfire/mf_desfire_nfcs_admin.c:292.
- **Evidence.** mimc's own listener answers these commands plain, so every test passes; no test
  uses a real card.
- **Impact.** If a real EV2/EV3 card expects a MAC on these commands once authenticated, the
  keyed read and the write setup fail on hardware, and the session is lost. The support matrix
  already lists DESFire write as "mock only".
- **Direction.** Check against the card's data sheet and a real card; align with the admin path.
- **Confidence.** inferred.

## F-03 Bench verdicts can hide a regression

**Status (2026-11-29):** partly fixed. Known-failure blocks take an expiry date, expired ones and unused rules and blocks are listed, and expected skips are listed by reason; no baseline of expected pairs and no pass-rate bound, by decision. (fe1a2f31, fa4f9797)

- **What.** (a) A row with a known-failure tag is left out of new failures, of the pass
  criteria and of the matrix, with no pass-rate threshold. (b) Nothing reports a rule or known
  block that was never used, or a known failure that no longer fails. (c) A capability that
  disappears turns into the skip "no capable coupled pair", which is an expected skip; the
  planned-versus-executed check cannot see it because skips are not planned. (d) Rule matching
  is first match in file order with no overlap check; some rules are broad (any value equal to
  a constant; counters within a fixed margin).
- **Where.** scripts/nfchw/rules.py:56, :124; scripts/hw_replay/rules.toml (`[[known]]`,
  `[[expected_skip]]`); scripts/nfchw/cases/common.py:280; scripts/nfchw/support.py:225.
- **Impact.** A radio that loses a protocol, or a failure that matches a known pattern for a
  new reason, can leave the report at PASS. The support matrix keeps an old "supported" when a
  newer run simply has no row for the feature.
- **Direction.** Keep a baseline of expected pairs and fail on a shrink; report unused rules and
  known blocks; give known blocks a rate bound and an expiry.
- **Confidence.** shown.

## F-04 run_all_suites.sh ignores four checker results

**Status (2026-11-29):** fixed. Every checker's exit code now fails the run. (6391de6b)

- **What.** Only the suites and check_nfc_layers.py set the failure flag. check_cards.py,
  check_release_tree.py, check_host_layers.py and check_licence.py only print their exit code.
- **Where.** scripts/run_all_suites.sh:167-173.
- **Impact.** `FAIL=0` and exit 0 with a failing licence, cards, release-tree or host-layer
  check. The header of the script says FAIL=0 means green. check_stale.py, the API docs check
  and the MISRA run are not part of this script at all.
- **Direction.** Feed every checker's exit code into the flag.
- **Confidence.** shown.

## F-05 MIFARE Plus read keeps no data

**Status (2026-11-29):** fixed. In the emulation build a Plus read keeps the verified block bytes, so a read card emulates. (74e7c796, 1a7a2c1b)

- **What.** `read_sector()` decrypts each block, marks it in the bitmap, and wipes the bytes.
  The model's block store, present in the emulation build, is never filled by a read.
- **Where.** mimc/src/protocols/mf_plus/mf_plus_nfcs.c:334-347.
- **Impact.** A Plus card read in the field saves as a bitmap. Emulating it serves zeros.
  Block data can only come from a hand-made file.
- **Direction.** Decide: either store the blocks in the emulation build, or document Plus read
  as "presence and access map only".
- **Confidence.** shown.

## F-06 Keyless emulation of MIFARE DESFire and NTAG 424

**Status (2026-11-29):** kept by decision. Emulation stays keyless; the module docs and Kconfig help now say so. (8a334db5)

- **What.** The listen hooks start both listeners without keys. Every authentication is
  refused; only free-read content is served. The keyed listeners are reachable only from tests.
  The module docs and Kconfig help describe EV1/EV2 handshakes as part of the emulation.
- **Where.** mimc/src/protocols/mf_desfire/mf_desfire_listener.c:1424;
  mimc/src/protocols/ntag424/ntag424_nfcs_listen.c:686; only MIFARE Plus receives keys
  (mimc/src/protocols/mimc_nfcs_emul.c:634).
- **Impact.** An emulated card with protected files is not usable by a reader that
  authenticates. The reader-side keyed code is tested only against a listener configuration the
  product never uses.
- **Direction.** Either pass key rows as for Plus, or state the limit in the public header and
  the module docs.
- **Confidence.** shown.

## F-07 `mimc_writer_check()` has no runner guard

**Status (2026-11-29):** fixed. Mimc_writer_check() refuses a session callback with -EBUSY. (fbb39ff8)

- **What.** The function locks the poll role. Starts and stops refuse to run on a runner
  thread; this function does not.
- **Where.** mimc/src/l3/mimc_writer.c:34-59; compare mimc/src/l3/mimc_nfcs.c:137, :196.
- **Impact.** If a session callback calls it while another thread is inside a stop (which holds
  the poll lock and waits for the runner), both wait for ever. The header says "not worker";
  the code does not enforce it. It is also a pure time-of-check: it returns `-EBUSY` for the
  application's own running session.
- **Direction.** Add the same guard as the other calls.
- **Confidence.** missing guard: shown; the deadlock: inferred (needs an application that makes
  that call).

## F-08 Shell: stale "emulating" state

**Status (2026-11-29):** fixed. Nfc stop clears the emulating state when the replay ended with -EIO; tested. (2d2a9926, 1eb44ed4)

- **What.** When the listener stop returns `-EIO` and nothing was changed, the service ends the
  replay, but the shell keeps `emu.active`. The shell comment says "the replay goes on", which
  contradicts the service.
- **Where.** apps/nfc_shell/src/shell_nfc.c:2264-2279; mimc/src/svc/mimc_svc_replay.c:136-153.
- **Impact.** The next `nfc emulate` prints "Already emulating ...; nfc stop first" until a
  second `nfc stop`. The bench would see an emulate failure after a radio error.
- **Direction.** Clear the shell state whenever the service ended the replay.
- **Confidence.** shown.

## F-09 Classic factory keys versus the docs

**Status (2026-11-29):** kept by decision. Factory keys stay on by default; the Classic docs and the shell README now say a read also tries them. (6b4f5ed2, 80f72e9c)

- **What.** With the default `CONFIG_MIMC_KEYS_CLASSIC_FACTORY=y`, a Classic read appends three
  published factory keys. The Classic `API.md` and Kconfig help say no built-in key exists and
  only saved keys are tried.
- **Where.** mimc/src/keys/mimc_keys.c:1237-1242; mimc/src/protocols/mf_classic/API.md:6.
- **Impact.** Keys the user did not give are sent to a card; they also use up to three of the
  eight key slots. The behaviour is described correctly in the keys module docs only.
- **Direction.** Align the Classic docs; consider whether the default should be off.
- **Confidence.** shown.

## F-10 `ulaes` entry syntax; shell cannot add two key kinds

**Status (2026-11-29):** fixed. The docs give the bare UID form and the shell adds ulaes and mfp keys. (416612cb, e432cbb7, dcc5d7fe, 29859aed)

- **What.** The header and the keys `API.md` document `ulaes <hex> [uid=<hex>]`. The parser
  takes a bare UID token for this kind, and writes it bare. A line written as documented is
  malformed. Separately, the shell's `keys add` offers `ulpwd`, `ulc`, `classic`, `desfire`
  only, though a write asks the keys module for a `ulaes` key and a replay for `mfp` rows.
- **Where.** mimc/include/mimc/mimc_keys.h:23; mimc/src/keys/mimc_keys.c:462-481;
  apps/nfc_shell/src/shell_nfc.c:3068-3075.
- **Impact.** A documented line breaks the keys file (and with F-11, every read). Ultralight
  AES writes and Plus emulation cannot be set up from the shell.
- **Confidence.** shown.

## F-11 A bad keys line blocks every read

**Status (2026-11-29):** fixed. The keys file is read only for a family that uses saved keys, mimc_keys_clear() and nfc keys clear exist, a rewrite drops a line too long to read; unknown kinds still fail closed, by decision. (3f4f74d3, 9c06dded)

- **What.** `mimc_keys_auth_for()` parses the keys file for every card except one with an
  8-byte identifier, whatever the family, and fails closed on any malformed line. An unknown
  kind is malformed. Add and remove also abort on a line that is too long, so the file cannot be
  repaired through the API; there is no clear-all.
- **Where.** mimc/src/keys/mimc_keys.c:1293-1312, :451-483, :1437-1441.
- **Impact.** One bad line stops reads of Type 4, EMV and other keyless cards through svc and
  the shell. A keys file written by a newer build with a new kind does the same.
- **Direction.** Skip the lookup for families that use no key; tolerate unknown kinds; add a
  way to clear the file.
- **Confidence.** shown.

## F-12 NTAG 424 file settings

**Status (2026-11-29):** fixed. GetFileSettings is MACed under a session and takes the length the SDM options give; not tried on a real tag. (bdf800a0)

- **What.** GET_FILE_SETTINGS is sent without a MAC even when a session is open, and any reply
  that is not exactly 7 bytes is an error.
- **Where.** mimc/src/protocols/ntag424/ntag424_nfcs.c:346-368.
- **Impact.** On a real tag in a session the command may be refused; the session is then wiped
  and the read becomes silently keyless. A tag with SDM enabled returns a longer settings
  reply, which fails the whole read. Tests use mimc's own card and cannot show either.
- **Confidence.** inferred.

## F-13 Emulation code no radio can run

**Status (2026-11-29):** fixed. The NFC-V listeners and the NFC-B frame profile are built only with their emulation options; docs follow. (8ccd4188, 8717ee50)

- **What.** The listeners and profiles for ISO 15693, SLIX, 3B and 4B at RAW level are built,
  and "is there a profile" answers yes, but no radio of the stack has the matching listen
  ability. FeliCa listen needs a stack option that is off by default.
- **Where.** mimc/src/protocols/mimc_nfcs_emul.c:39-46, :359, :365;
  mimc/src/protocols/mimc_protocol_nfcs.c:472-481.
- **Impact.** About 1700 lines of NFC-V listeners, plus the NFC-B ones, are exercised only by
  unit tests; a start returns the
  stack's refusal. Not a defect, but the support claims must not be read from the code.
- **Confidence.** shown.

## F-14 Nonces from the non-cryptographic generator

**Status (2026-11-29):** fixed. DESFire and NTAG 424 draw nonces and the transaction identifier from the cryptographic source. (2c5c9b5b)

- **What.** DESFire and NTAG 424 draw RndA, RndB and the transaction identifier with
  `sys_rand32_get`. Ultralight and Plus use `sys_csrand_get` and their Kconfig depends on an
  entropy source; DESFire and NTAG 424 have no such dependency.
- **Where.** mimc/src/protocols/mf_desfire/mf_desfire_nfcs.c:195;
  mimc/src/protocols/mf_desfire/mf_desfire_listener.c:318, :458, :469;
  mimc/src/protocols/ntag424/ntag424_nfcs.c:95;
  mimc/src/protocols/ntag424/ntag424_nfcs_listen.c:144, :217.
- **Impact.** Authentication strength depends on what `sys_rand32_get` is in the build. A build
  assert demands a real entropy driver, but only when Classic or SLIX is built
  (mimc/src/l3/mimc_l3.c:20-25); the DK images enable one. A build with DESFire or NTAG 424 and
  neither of those two has no such check. The inconsistency between families is the finding.
- **Confidence.** shown.

## F-15 `nfc stop` cannot interrupt

**Status (2026-11-29):** documented (behaviour unchanged). README and help say nfc stop cannot interrupt a running command. (8ada780e)

- **What.** Every blocking handler holds `app_lock` for its whole run and `nfc stop` takes it
  first.
- **Where.** apps/nfc_shell/src/shell_nfc.c:66, :2255.
- **Impact.** A `read` with a long timeout ties up the shell until it ends. Only Ctrl-C in paste
  mode is handled.
- **Confidence.** shown.

## F-16 Two Classic cards

**Status (2026-11-29):** partly fixed. The live card draws its nonce along the card generator and API.md describes it; the unused listener file is still in the tree. (f6d78a4b, d2be9c9b)

- **What.** mf_classic_listener.c is compiled and registered in the listen table, but the
  listen dispatch routes Classic to the other implementation (`mfc_card`). No product or test
  code calls the first one. The Classic `API.md` "Listener" section describes it, not the live
  one. The two differ: NAK values; what happens after a NAK; and the card nonce, which the live
  card takes straight from the random source while the dead one derives it from the card's
  generator function.
- **Where.** mimc/src/protocols/mimc_protocol_listen.c:38;
  mimc/src/protocols/mimc_protocol_nfcs.c:938;
  mimc/src/protocols/mf_classic/mf_classic_nfcs_card.c:218;
  mimc/src/protocols/mf_classic/mf_classic_listener.c:39.
- **Impact.** About 700 dead lines and a doc for them. A reader that checks whether a nonce
  belongs to the classic generator sequence will see the emulated card as a different card
  generation (inferred).
- **Confidence.** shown.

## F-17 svc discards stop results

**Status (2026-11-29):** fixed. A scan, read or list that succeeded returns its stop's -EIO; the header says the deadline does not cover the stops. (359bc787, 11f41e06)

- **Where.** mimc/src/svc/mimc_svc_read.c:112, :151, :248.
- **Impact.** A stop that reports "the chip may not be idle" (`-EIO`) is invisible to the
  caller. Also, the deadline does not cover the joins, which the header does not say.
- **Confidence.** shown.

## F-18 Conformance configuration is orphaned

**Status (2026-11-29):** fixed. The conformance suites and profile are removed; the preflight refuses a conformance run with no test root. (882af328, 2ebb426f)

- **What.** boards.toml points the conformance stage at mimc/tests/hal_conformance_dk, which is
  not in the tree. The profile and the flag still run twister; preflight still demands a build
  for it. The docs disagree with each other on whether a suite is configured.
- **Where.** scripts/hw_replay/boards.toml:133.
- **Confidence.** shown.

## F-19 `_Refused` defined twice

**Status (2026-11-29):** fixed. The pull refusal has its own class; the update refusal stays a ValueError. (69e8fb6f)

- **What.** The class is defined as a `ValueError` subclass and later again as a plain
  `Exception` subclass. The second wins at import. Code that catches `ValueError` around
  functions raising `_Refused` no longer catches it.
- **Where.** scripts/nfchw/cases/cards.py:110, :1487.
- **Impact.** A refusal while writing card metadata would surface as an unexpected error
  instead of a clean refusal (which paths are hit: inferred).
- **Confidence.** shown for the shadowing.

## F-20 Type 4 file and ATS losses

**Status (2026-11-29):** partly fixed. An emulation start now logs the ATS TB(1) nibbles it states as 8; the container defaults, the 19-byte ATS and the clamps are unchanged. (2c7dd372)

- **What.** (a) A Type 4 file stores only the message; on load the container gets defaults, so
  a read-only card or one with another file id is emulated as open with the default id. (b)
  The stack keeps at most 19 ATS bytes, so longer historical bytes never reach mimc on a read. (c) More than
  15 historical bytes in a loaded card make the emulation start fail. (d) FWI and SFGI above 8
  are clamped on emulation; TC(1) is always the stack's.
- **Where.** mimc/src/protocols/type4/type4_file.c:44-52, :176-201;
  mimc/src/protocols/mimc_protocol_nfcs.c:94-104;
  mimc/src/protocols/mimc_nfcs_emul.c:421-456.
- **Confidence.** shown.

## F-21 Wipe gaps

**Status (2026-11-29):** fixed. The parsed entry, decoded key and entry line are wiped after use, and the RAM backend wipes a slot it frees. (dc6e4c60, 404981f4)

- **What.** Not wiped after use: the parsed entry in `lookup_locked` and `mimc_keys_list`, the
  scratch buffer of `build_line`, the entry line of `mimc_keys_add`. The RAM storage backend
  marks a slot free without zeroing it, so the old keys file text stays in memory.
- **Where.** mimc/src/keys/mimc_keys.c:642-656, :1363-1368, :1502-1518, :1542-1548;
  mimc/src/storage/mimc_storage_ram.c:215-224, :255-258.
- **Confidence.** shown.

## F-22 Stale documentation

**Status (2026-11-29):** fixed. Each stale row is corrected in the docs, headers, Kconfig help and overlay comments. (d6804d5b, 3f9910f3, 3ec1cbc5, f7662793, df2f8263, 21977da7, 203b525c, 21b37749, c93c6618, c39b8cfe, 404ce21c)

Load-bearing mismatches between existing docs and the code:

| Doc | Says | Code |
|---|---|---|
| docs/NFC_STACK_MAPPING.md:11, :104-107 | the `rf.h` tier is not used; no frame is sent at that tier | Classic sends frames through `nfcs_rf_transceive`; the runner claims the radio (mimc/src/l3/mimc_run.c:425) |
| docs/NFC_STACK_MAPPING.md (rows) | "generated from the code" | misses `nfcs_select`, `nfcs_targets`, `nfcs_last_fault`, `nfcs_rw_vendor` and others |
| docs/ARCHITECTURE.md:139-147 | the layer checker enforces the threading rules | the checker has no such rule |
| docs/ARCHITECTURE.md:29-31, :181 | util list; 256-byte line buffer | `mimc_aes`, `mimc_ev2` missing; the default is 258 |
| docs/contracts/MIFARE_MERGE.md:58-65, :163-168 (folded into CONTRIBUTING.md on 2026-11-30) | Apache-2.0 headers; Crypto1 file is Apache-2.0 | all code is GPL-3.0; that file is GPL-3.0-only |
| CREDITS.md:48-50, docs/PROVENANCE.md:950 | a path under mimc/src/hal | no such directory |
| README.md:12-14 | the two older driver modules | not in the workspace (west.yml:3-5) |
| docs/contracts/MODULE_DOCS.md:3, API_RULES.md:10, :21 | `core/`, HAL backends, `nfc_` names | none exist |
| mimc/include/mimc/API.md:41, :53; mimc/src/util/API.md; public headers | `NFC_PROTOCOL_*`, `<nfc/protocols/..>`, `nfc_*` names, "worker" | `MIMC_PROTOCOL_*`, `<mimc/protocols/..>`, `mimc_*`, the runner |
| mimc/src/protocols/mimc_nfcs_emul.c:17-19 (comment) | the ST25R does not send the 4-bit reply | it does (mimc/src/l3/mimc_run.c:86-88) |
| mimc/src/protocols/mf_desfire/Kconfig, ntag424/Kconfig (help) | "no file writes", "no native writes" | writers exist |
| docs/MISRA.md | suppression never inline; one record "approved" | the script passes `--inline-suppr`; the record says it waits for approval |
| overlay comments in boards/overlays | a wrapper node with a `mimc,` compatible | mimc has no binding |

`mimc_wipe` and `mimc_mem_equal_ct`, the two main secret-handling helpers, have no entry in the
util `API.md`.

- **Impact.** The presence of module docs is enforced; their truth is not. A reader of the old
  docs gets a design (HAL, core, worker) that no longer exists.
- **Confidence.** shown.

## F-23 Dead code and unused options

**Status (2026-11-29):** partly fixed. Mimc_nfcs_polls(), the two NoCRC FeliCa helpers and the two 4A/4B retry options are dropped; the other items stay, by decision. (b85c901d, 4e70a714, df498fa7)

| Item | Where |
|---|---|
| the reader-side ISO-DEP engine (`mimc_isodep_pcd_*`) | mimc/src/util/mimc_isodep_link.c:57-329; callers only in tests |
| the 4A listener's own RATS/PPS/block path at RAW and FRAME level | reachable only from tests |
| `mimc_nfcs_polls()` | mimc/src/protocols/mimc_protocol_nfcs.c:441; no caller |
| `mf_ultralight_nfcs_write_range` | tests only (`_read_range` is live: it is the body of the whole-card read) |
| `felica_frame_build_nocrc`, `felica_frame_parse_nocrc` | mimc/src/protocols/felica/felica_frame.c:49, :87; no caller |
| `iso14443_4b_nfcs_apdu` | tests only |
| `CONFIG_MIMC_ISO14443_4A_RETRIES`, `CONFIG_MIMC_ISO14443_4B_RETRIES` | read by no code |
| the `no_ack` path | no radio sets it (mimc/src/l3/mimc_run.c:88) |
| `MIMC_WRITE_F_CONFIG` | accepted by the wrapper, always refused below (mimc/src/l3/mimc_nfcs.c:846) |
| mf_classic_listener.c | see F-16 |
| ntag424_listener.c | a near copy of the product listener, used as a test card |
| mimc/tests/common/stack_rule, probe | included by no suite |
| scripts/ci/footprint_report.py | called by nothing |
| layer table entries scanner, poller, listener | scripts/check_nfc_layers.py:150 |
| `ndef.h`, `ndef_wkt.h` in the R18 allow-list | included nowhere |

## F-24 Stack pin handling

**Status (2026-11-29):** partly fixed. The suite runners name the stack tree, warn off the pin or with changes and honour the cache override, and west.yml pins the stack of this round; the pin logic is still in three scripts. (6b97889e, 87eb4931)

- west.yml on this branch uses a `file://` URL to a clone on one machine (west.yml:34).
- The pin logic exists three times (hw_bench.sh, run_suites.sh, run_all_suites.sh) and the
  copies differ: only one honours the cache override, only one warns when the tree is not the
  pin or is dirty.
- The suite runners build against whatever `NFC_STACK_MODULE` points to, with no check.
- Two revisions of the stack are in use around this tree: this branch pins f7c700d7, a later
  one (25d78b0a) is cached beside it. Their public headers are identical; six internal files
  differ by a few lines.
- **Confidence.** shown.

## F-25 MIFARE Plus reachability

**Status (2026-11-29):** partly fixed. Plus writes are refused in every build, the SL1 label under Classic and the scan without an ATS fallback are documented, and SL2 is stated as not detected; the scan behaviour is unchanged. (ea02c3c6, 0fb3e105, c8b68e36)

- Two lists of "writable" disagree. `mimc_protocol_writable()` and `mimc_writer_check()` say
  no for Plus (mimc/src/protocols/mimc_protocol_write.c:17, mimc/src/l3/mimc_writer.c:41);
  `mimc_writer_start()` consults neither and writes Plus in the emulation build
  (mimc/src/l3/mimc_nfcs.c:842-847; mimc/src/protocols/mimc_protocol_nfcs.c:700). The shell
  checks first, so from the shell a Plus write is refused.
- With Classic built, a card with SAK 0x08/0x18 is claimed by the Classic rule before the Plus
  SL1 probe can label it (mimc/src/protocols/mimc_protocol_nfcs.c:322-371). The Plus `API.md`
  says the label is always given.
- The scan detects Plus by GET_VERSION only; the historical-bytes fallback exists only inside a
  read. A Plus that refuses GET_VERSION is listed as Type 4 or 4A.
- No code detects SL2, though the docs say "detect-only".
- **Confidence.** shown.

## F-26 Classic RF budget

**Status (2026-11-29):** fixed. A Classic card activated again on the RF link starts the miss count again. (96ee53b9)

- **What.** On the RF link the family calls the session's budget function once per four missed
  polls. The session counter is reset only on the per-target path, never on this path.
- **Where.** mimc/src/protocols/mf_classic/mf_classic_nfcs_session.c:186-215;
  mimc/src/l3/mimc_nfcs.c:237, :556.
- **Impact.** Several short card removals during one long read add up and can end it earlier
  than "in a row" suggests.
- **Confidence.** shown.

## F-27 FeliCa limits

**Status (2026-11-29):** partly fixed. A build that listens on NFC-F asserts the stack's card frame of 256 bytes; truncation not saved, one IDm and no key versions are unchanged. (f792f7c2)

- A listener reply larger than the stack's card frame buffer is dropped silently. The stack
  default is 64 bytes; a 4-block read answer is 79. mimc sets no minimum
  (mimc/src/protocols/mimc_nfcs_emul.c:323-343).
- `truncated` is not saved; a file of a truncated card looks complete. At the default ceilings
  (4 areas, 8 services, 16 public blocks) most Standard cards are truncated, and the walk of a
  system stops at the first full list (mimc/src/protocols/felica/felica_nfcs.c:279-282).
- Only one IDm is stored though a Standard card answers each system with its own.
- Key versions are never read, so a replay answers "unknown" to Request Service.
- A timeout in the middle of the service search is taken as "the card has no such command" and
  shortens the model silently (:245-248) (inferred).
- **Confidence.** shown unless marked.

## F-28 EMV

**Status (2026-11-29):** fixed. A read stopped at the record ceiling is marked as cut short, in the model and the file; the clear storage of the card number and the status word are documented. (d93f85cc, 400959a9, 58f1a345)

- The default record ceiling is 4; reaching it returns success with no marker
  (mimc/src/protocols/emv/emv_nfcs.c:277-300) (how many records typical cards have: inferred).
- The model and the file hold the card number, expiry, name and track data in clear. Only the
  replay masks, and only the discretionary part. This is by design and should be stated where
  users see it.
- An unparsable command gets a different status word than in the Aliro listener; the docs
  describe only one.
- **Confidence.** shown.

## F-29 Replay overwrites the caller's card first

**Status (2026-11-29):** fixed. A replay checks the listen role first and leaves the caller's card untouched on refusal. (7cdd0596, 1d7ca9a1)

- **Where.** mimc/src/svc/mimc_svc_replay.c:89-95.
- **What.** The file is loaded into the caller's card before the listener start is tried. If
  the listen role is busy, the call fails with the card already overwritten. The header's
  "card untouched" holds only for "a replay is already active".
- **Confidence.** shown.

## F-30 MIFARE Ultralight

**Status (2026-11-29):** partly fixed. The emulated Ultralight AES card refuses the pages from AUTH0 and the docs say it has no AES handshake; the lost GET_VERSION and counter points are unchanged. (fa39538b, 4474fb09)

- The AES type has no protection feature in the type table, so the emulation serves every page
  without authentication while the real card protects them
  (mimc/src/protocols/mf_ultralight/mf_ultralight.c:67;
  mimc/src/protocols/mf_ultralight/mf_ultralight_listener.c:203). shown.
- If GET_VERSION is lost twice the card is read as a plain Ultralight or NTAG203 with a wrong
  size; a later write is refused as a type mismatch (inferred).
- Counters are read after the pages; if the stack re-activated in between, a
  password-protected counter is read unauthenticated and stored as 0 (inferred).
- The default-password probe sends a password the user did not give (guarded by the attempt
  limit). shown; a behaviour to know.

## F-31 Test rules versus tests

**Status (2026-11-29):** partly fixed. The test rules now name the storage-write wrap and the larger stacks and drop the thread analyzer, and run_suites.sh runs a suite on every platform that lists it; the skipped svc cases remain. (5b0cadae, 0609d7f6)

- A rule says mimc symbols are never wrapped; one suite wraps `mimc_storage_write`
  (mimc/tests/nfcs_families/CMakeLists.txt:90).
- A rule says the test stack stays at its default size; ten suites raise it.
- A rule asks for the thread analyzer in session tests; it is enabled nowhere.
- The svc suite skips three cases (Classic through svc, replay read-back); skips count as not
  failed (mimc/tests/svc/src/main.c:718, :739, :1591).
- run_suites.sh runs a suite on one platform only, so targeted runs skip the small-platform
  variants of the keys and file suites.
- **Confidence.** shown.

## F-32 ISO 15693

**Status (2026-11-29):** open. No change.

- GET SYSTEM INFO must have exactly the length the four basic flags predict; a card with
  further fields is treated as malformed and read as UID only (inferred from the standard).
- Lock state of DSFID and AFI is not read on plain cards; the file then says "not locked".
- One lost reply to a multi-block read switches the rest of the read to single blocks.
- The emulated card ignores the option flag on writes and the slot flag in inventory (moot
  while no radio listens).
- **Where.** mimc/src/protocols/iso15693_3/iso15693_3_nfcs.c:103-146, :203-206.

## F-33 MIFARE DESFire admin

**Status (2026-11-29):** partly fixed. The confirmation binds application, file and key number, and the docs say a write has no rollback; random-identifier cards and the wrong-card-first case are unchanged. (57feb657, 0777b73f)

- The confirmation binds the operation and the UID, not the application, file or key number
  (mimc/src/l3/mimc_desfire_admin.c:30). shown.
- A card in random-identifier mode can never match a typed or saved UID (inferred).
- A wrong card presented first ends the session instead of waiting for the right one
  (mimc/src/l3/mimc_nfcs.c:906-920). shown; possibly intended.
- The write path does not roll back standard files it overwrote; `cleanup_incomplete` covers
  only created files and an open transaction. shown.

## F-34 Bench reporting

**Status (2026-11-29):** fixed. Hw_report exits 1 on FAIL, a child usage error prints its message, a serial error during discovery is a PROBLEM line, mock suites of missing directories are dropped and RESULTS.md is labelled a dated snapshot. (808d3ed6, b35bf882, 34f355c6, 5dd663bc, 1d1f9e3b)

- hw_report.py always exits 0; the verdict is only in the text and JSON.
- hw_run.py reports a usage error of the child as "crashed".
- docs/hardware/RESULTS.md is a pasted report of an older commit; no script generates it.
- features.toml names test directories that no longer exist for most features, so the "mock"
  level rests on an old record.
- A serial error during discovery is not caught and ends as a traceback.

## F-35 Shell documentation

**Status (2026-11-29):** fixed. The README lists every command, documents nfc admin and drops nfc tap and the missing symbol. (353714c6, 7c9f3f10)

- The README names a command `nfc tap` and a Kconfig symbol `MIMC_CORE_MAX_SESSIONS`; neither
  exists. It omits `select`, `clone`, `verify`, `write`, `admin`, `replay`, `version`, `ndef`
  from its command list.
- `nfc admin` has no README section and no test of a success path.
- `nfc info` help promises a card table that is not printed.
- The error-name table lacks some codes, which print as `(?)`.

## F-36 Smaller items

**Status (2026-11-29):** kept by decision. Left as is; only the wording of test comments and checker messages was changed. (10e4dde1)

- The 3A family is unconditional in the protocol list while it has a Kconfig symbol that other
  code tests (mimc/include/mimc/mimc_protocol_list.h:34-40). A build with 3A off is not
  covered (inferred).
- Mixed SPDX tags inside the device module: two sources are GPL-3.0-only, their public header
  is GPL-3.0-or-later.
- Duplicate DESFire or Plus key entries are accepted on add and then make every lookup for that
  slot fail with "not unique" (mimc/src/keys/mimc_keys.c:911-913).
- Classic lookups cap silently at the limit; DESFire and Plus lookups return an error.
- The stale-temp-file sweep of the LittleFS backend deletes any `*.tmp` in the mount directory
  (mimc/src/storage/mimc_storage_fs.c:160-188).
- Aliro: a SELECT answer over 128 bytes is stored cut and replayed cut; the SELECT answer is not
  shape-checked on load; the transcript duplicates the other fields.
- `run_lock` is one mutex for all radios and is held during joins, so a slow stop on one radio
  delays the others (mimc/src/l3/mimc_run.c:791-820).
- The 3B reader drops the optional extended ATQB byte; a 4B card whose ATTRIB answer has a
  non-zero CID is refused.
- No build check ties the 3A listener buffer to the 4A block size.
- Phase and ticket tokens remain in test comments and checker messages.

## F-37 The docs site build fails

**Status (2026-11-29):** fixed. The member is documented and the site build passes. (656c7f2a, 2e096b43)

- **What.** scripts/build_docs.sh runs Doxygen with warnings as errors. With the Doxygen
  installed on the machine used here it stops on `cards[]` of `struct mimc_detect_list`, which
  has no comment.
- **Where.** mimc/include/mimc/mimc_detect.h:132; docs/conf.py:68.
- **Evidence.** The build was run once; the error names that member. The pages of this set were
  then built alone with Sphinx and MyST, warnings as errors, and passed.
- **Impact.** The site, and scripts/check_api_docs.sh which uses the same Doxygen step, cannot
  pass on this commit with that Doxygen version (another version may differ).
- **Confidence.** shown.

Other checker results on this tree, for the record: check_licence.py and check_release_tree.py
report only the local workflow files; check_stale.py reports many lines on the tree, none on a
page of this set (its rule S5 reports the stack's enable symbol in every board configuration).

## Verification coverage

The independent check of this report confirmed F-01, F-04 to F-11, F-13 to F-16, F-19, F-22,
F-23 (corrected), F-25 (corrected), F-26, F-27 and the labels of F-02 and F-12. These rest on
one reader's pass and my own spot checks, not on a second full check: F-17, F-18 (the twister
half), F-20(a), F-21, F-24, F-28, F-30 to F-36.

## Not determined

- Whether any suite, checker or the MISRA run passes at this commit: nothing was run.
- Real-card behaviour behind F-02, F-12, F-25, F-30 and F-32.
- The stack's abort latency, which bounds how far a stop overshoots a deadline.
- What `sys_rand32_get` resolves to on the product boards (F-14).
- Whether the stack returns a specific error for more than 15 historical bytes (F-20c).
