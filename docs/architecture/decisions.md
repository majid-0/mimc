<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Architecture decisions

Decisions that can be identified from the code, its comments and the existing docs. Each has:
context, decision, consequences, alternatives. "Source" says where the decision or its reason is
stated. Where the reason is not written down, the entry says "reason not stated" and gives the
reading that fits the code.

---

## AD-01: No radio layer in mimc; the stack owns the radios

**Context.** An NFC library needs drivers for three very different chips: an analog front end
(ST25R3916B), an NCI controller (PN7160) and an SoC peripheral (NFCT).

**Decision.** mimc contains no driver, no hardware abstraction and no devicetree binding. It
uses zephyr-nfc-stack through its public headers only.

**Source.** docs/ARCHITECTURE.md:5-6; rule R18 (scripts/check_nfc_layers.py:1077); the comment
at the head of mimc/src/l3/mimc_run.c:6-12.

**Consequences.**
- A defect in a radio is fixed in the stack and picked up by a new pin; mimc carries no
  workaround (CONTRIBUTING.md, code rules).
- mimc must repeat a few facts the stack has no query for: the list of chip compatibles
  (mimc/src/l3/mimc_run.c:63-74) and the capabilities of the NCI backend (:657).
- The docs and comments that spoke of a HAL were corrected ([code review](code-review.md) F-22).

**Alternatives.** A HAL inside mimc with one backend per chip. The older docs describe exactly
that design; it was replaced.

---

## AD-02: One runner thread per session

**Context.** The stack must be pumped; card work is slow; applications need callbacks.

**Decision.** Each session creates one thread that starts the stack, pumps it, runs all card
work and all callbacks, and is joined by the stop.

**Source.** mimc/src/l3/mimc_run.h:6-14; docs/ARCHITECTURE.md:140-145.

**Consequences.**
- Card code is plain sequential code with no locking, because one thread runs it.
- The session state can be static and unlocked ([run-context](run-context.md)).
- A callback cannot stop its own session or call a file function; both are refused with a clear
  error instead of deadlocking.
- Stop is synchronous: after it returns no callback can run.
- Four thread stacks of 4 KB are reserved, one per possible radio.

**Alternatives.** The system work queue (would block other users during a long card exchange);
one permanent thread for all radios (would serialise two radios that should work at once).

---

## AD-03: One claim per role, not per radio

**Context.** How many sessions may run at once?

**Decision.** One poll-role session and one listen-role session in the whole system. The claim
is an owner field under a mutex per role.

**Source.** mimc/src/l3/mimc_l3_claim.c:24-29; mimc/src/l3/API.md:48-51 states why a mutex and
not an atomic: a stop must not interleave with a start.

**Consequences.**
- All session state is single and static: no pools, fixed RAM.
- One board can read with one radio what it emulates with another.
- Two readers cannot read two cards at the same time.
- A session that ended on its own still holds the claim until the application stops it.

**Alternatives.** Per-radio session state (more RAM, real parallel reads).

---

## AD-04: Capabilities decide, not chip names

**Context.** "Can this radio emulate Classic?" could be answered with a table of chips.

**Decision.** Each family states the levels it can use per technology; each radio states the
levels it offers; the answer is the intersection plus a few feature bits.

**Source.** mimc/src/l3/mimc_radio.c:72-131; mimc/src/protocols/mimc_protocols.c:59-220; the
comment at mimc/src/l3/mimc_nfcs.c:163.

**Consequences.**
- A stack update that gives a radio a new ability changes mimc's answers with no code change.
  The ST25R sending 4-bit frames as a card is the example: the hook for a radio that cannot is
  kept but set to "none" (mimc/src/l3/mimc_run.c:86-88).
- For the NCI radio, where the stack states nothing, mimc keeps a hand-written table that must
  be reviewed at each pin.

---

## AD-05: The stack pin is a full SHA in west.yml

**Context.** mimc's behaviour depends on the stack revision.

**Decision.** west.yml names the stack with a 40-hex revision. Build scripts refuse a short or
symbolic revision and build against a cached worktree of exactly that commit.

**Source.** west.yml:9-12, :33-36; scripts/hw_bench.sh:269-324; docs/BUILD_AND_TEST.md:91.

**Consequences.**
- A bench result names the stack it ran on.
- A stack change reaches mimc only by a deliberate repin commit.
- The old driver modules must be kept out of the build because they define the same devicetree
  compatibles.

---

## AD-06: The Flipper `.nfc` file format

**Context.** A card on disk needs a format.

**Decision.** Use the text format of Flipper Zero NFC device files, version 4, with the same
device type names where the family exists there.

**Source.** README.md:3-4; mimc/include/mimc/mimc_device.h:103;
mimc/include/mimc/mimc_protocol.h:9-10, :50-55; CREDITS.md:15-18.

**Consequences.**
- Files move between mimc and other tools that use the format; public fixture files can be used
  as test data.
- The format is a dump: secrets a card held are in the file ([keys](keys.md)).
- Families that do not exist upstream (EMV as implemented here, Aliro, Plus, NTAG 424) use
  mimc's own names, so those files are not portable.
- The parser is stricter than a key-lookup reader (order, duplicates). A file another tool
  accepts may be refused.

**Alternatives.** A binary format (smaller, faster, not human-readable, no interchange).

---

## AD-07: A card model is a union sized by the largest family

**Context.** No heap is allowed. A card can be any family.

**Decision.** `struct mimc_card` is a tagged union. Build asserts keep every model at or below
the MIFARE Ultralight model at the default limits; per-family Kconfig limits bound what is stored.

**Source.** mimc/src/protocols/mimc_protocol_list_size.h:27-86.

**Consequences.**
- Any card fits one static struct of about 1.1 KB at the defaults.
- Families with large cards get small default limits (MIFARE DESFire: 2 applications, 2 files, 128
  bytes). The product images raise them.
- A card larger than the limits is stored partially and still reported as a success. The
  partial markers must be respected by every consumer; the DESFire writer refuses a source
  with skipped applications or files ([code review](code-review.md) F-01).

---

## AD-08: Partial reads succeed

**Context.** Many cards cannot be read completely: protected pages, unknown keys, model limits.

**Decision.** A read returns success with a model that says what is missing. Only a failure of
the exchange itself is an error.

**Source.** stated per family, for example mimc/src/protocols/mf_desfire/API.md ("a card is
never failed for exceeding a bound") and the Ultralight reader
(mimc/src/protocols/mf_ultralight/mf_ultralight_nfcs.c:710).

**Consequences.** Useful results from protected cards; an emulation of a partial card protects
the same pages. The burden moves to the consumers: writers refuse a partial source, the shell
prints `read/total`.

---

## AD-09: Emulation hosts mimc's own listener; the stack's tag emulation is not used

**Context.** The stack can emulate a Type 2 and a Type 4 tag by itself.

**Decision.** mimc defines frame, raw and APDU profiles and answers every command with its own
per-family listener. The stack does only collision resolution, CRC and, at APDU level, ISO-DEP.

**Source.** mimc/src/protocols/mimc_nfcs_emul.c:1-60; mimc/src/protocols/mimc_protocol_nfcs.c:468-472.

**Consequences.**
- An emulated card behaves like the stored card: counters count, passwords lock, files have
  access rights, writes are recorded.
- mimc carries a card-side implementation of every family (about a third of the family code).
- The handler runs inside the stack's pump and must be fast.
- The stack has no "send then go idle" action, so a NAK needs a two-step dance
  (mimc/src/protocols/mimc_nfcs_emul.c:243-275).

**Alternatives.** Emulation at raw level for everything (needs timing mimc cannot guarantee
from a thread); the stack's generic tags (no card-specific behaviour).

---

## AD-10: The listener works on a copy; write-back sets a dirty flag

**Context.** A reader may write to an emulated card while the application holds the card
struct.

**Decision.** The emulator copies the model at start. Changes are copied back on field-off,
deactivation and stop, and `dirty` is set. The application saves and clears the flag.

**Source.** mimc/src/protocols/mimc_nfcs_emul.c:604-611; mimc/include/mimc/mimc_listener.h:73.

**Consequences.** The application's card is consistent between flushes; nothing is saved to
storage from the runner thread (which may not take the storage lock anyway); a crash before the
stop loses the reader's changes.

---

## AD-11: One deadline for a whole service read

**Context.** A read through svc is a scan, a key lookup and a read.

**Decision.** The caller gives one timeout. One time point is computed at entry and used for
every wait.

**Source.** mimc/src/svc/mimc_svc_read.c:192; the shell passes its timeout argument.

**Consequences.** The caller's bound is simple and holds for the waits. A slow scan leaves less
for the read. The joins at the stops are not bounded by it. Separately, a card that leaves ends
the read early through the retry budget (3).

---

## AD-12: Credentials are copied for a session and wiped before the callback

**Context.** Keys must not live longer than needed.

**Decision.** A session copies the caller's keys at the start and wipes its copy before the one
event is delivered. A family reader drops a key a card refused from that copy, so it is not
sent to the next card (for example mimc/src/protocols/mf_desfire/mf_desfire_nfcs.c:1066).

**Source.** mimc/src/l3/mimc_nfcs.c:17-19, :83-87, :599;
mimc/src/protocols/mimc_protocol_creds.c:56.

**Consequences.** The caller may wipe its own buffer right after the start. Tests can assert
that the copy is zero after a session.

---

## AD-13: Keys are scoped by UID; no key recovery

**Context.** Which keys are tried on which card?

**Decision.** An entry may carry a UID and then applies only to that card; scoped entries come
first. mimc tries only keys the user saved (plus, for a Classic read, three published factory
keys). It implements no key recovery, and a checker rule forbids even the names of such
attacks.

**Source.** mimc/src/keys/API.md:112; rules R9 and R10 (scripts/check_nfc_layers.py:323, :352);
mimc/src/util/mimc_crypto1.h.

**Consequences.** A card with unknown keys is read partially. The factory-key default is in
tension with the "only keys the user saved" statements ([code review](code-review.md) F-09).

---

## AD-14: Payment and access families are replay-only and contain no cryptography

**Context.** EMV and Aliro cards answer some commands without authentication.

**Decision.** mimc reads only that static data, replays it byte for byte, never computes a
cryptogram or key, and refuses to store cryptogram fields. A checker rule and a link-time check
keep cryptography out of those modules. The Aliro reader uses a constant ephemeral key on
purpose.

**Source.** rule R8 (scripts/check_nfc_layers.py:280); mimc/src/protocols/emv/emv_listener.c:6-11;
mimc/src/protocols/aliro/API.md; the track-masking help text in mimc/src/protocols/emv/Kconfig.

**Consequences.** A real terminal declines the EMV replay; a real lock rejects the Aliro replay.
That is the stated intent.

---

## AD-15: A destructive MIFARE DESFire command needs a typed UID and is sent once

**Context.** Format, delete and key change cannot be undone.

**Decision.** The caller must confirm with the card's UID; the card must match a saved, whole
read; the command is marked as sent before it goes out and is never repeated.

**Source.** mimc/src/l3/mimc_desfire_admin.c:30; mimc/src/l3/mimc_nfcs.c:880-883;
mimc/src/protocols/mf_desfire/mf_desfire_nfcs_admin.c:559.

**Consequences.** A lost answer leaves "sent, not done": the state is reported as unknown
instead of risking a second destructive command on another card.

---

## AD-16: Bench verdicts come from rules, not from exact equality

**Context.** A read of an emulated card is never byte-identical to the source: frame sizes are
clamped, counters rise, protected pages are missing.

**Decision.** Compare the parsed files and explain each expected difference with a named rule
that carries a reason. Unexplained differences fail. Understood failures are listed as "known"
with a tracking reference. Skips need an expected reason.

**Source.** scripts/hw_replay/rules.toml; scripts/nfchw/rules.py.

**Consequences.** Every tolerated difference is written down with a why. The verdict is only as
strict as the rules; broad rules and known blocks can hide regressions
([code review](code-review.md) F-03).

**Alternatives.** Golden files per pair (many files, no reasons); exact equality (always red).

---

## AD-17: The bench is black-box through the shell

**Context.** Hardware tests could be firmware test suites or host-driven.

**Decision.** The host drives the product shell image over serial and parses text. No test
firmware.

**Source.** scripts/hw_replay.py:4; scripts/nfchw/commands.py.

**Consequences.** What is tested is what ships. The shell's printed lines become a contract
that a test compares with the host patterns. Timing visible to the host is coarse. The shell
has no end marker, hence the sentinel command.

---

## AD-18: Module documents and Kconfig defaults are checked

**Decision.** Every source directory has an `API.md` and a `DEFAULTS.md`; every Kconfig symbol
appears in the latter; every public function has an index row with a named caller.

**Source.** docs/contracts/MODULE_DOCS.md; rules R2, R3, R12, R14.

**Consequences.** The presence of docs is enforced; their truth is not. Several were stale
([code review](code-review.md) F-22, fixed).

---

## AD-19: Licence GPL-3.0

**Decision.** The code is GPL-3.0-or-later; files derived from GPL-3.0-only sources are
GPL-3.0-only.

**Source.** README.md:120; CREDITS.md; docs/THIRD_PARTY_LICENCES.md. Why GPL was chosen is not
stated; the consequence of the derived files is (the image as a whole is GPL version 3).
