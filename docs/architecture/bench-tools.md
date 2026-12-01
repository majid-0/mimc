<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Hardware bench tools

The bench is black-box: host scripts type `nfc ...` commands on a serial console and parse the
printed lines. No test code runs on the board. The device under test is the shell app
([shell](shell.md)).

## The pieces

```text
scripts/hw_bench.sh         build and flash the bench images against the pinned stack
scripts/hw_run.py           watchdog around one run: preflight, sleep and stall detection
  └─ scripts/hw_replay.py   CLI, profiles and campaigns, result files
       └─ scripts/nfchw/    the engine
            transport.py      serial line client
            commands.py       every command string and result pattern (the shell contract)
            ids.py            case ids
            diff.py           compare two .nfc texts
            rules.py          rule engine, known failures, expected skips
            cards.py          real-card catalogue: strip and join secrets
            support.py        support matrix
            cases/            one module per kind of case
scripts/hw_report.py        read result files, apply the criteria, write the report
scripts/hw_replay/*.toml    configuration: boards, profiles, rules, features, conformance
```

Layer rules for these scripts are checked by scripts/check_host_layers.py: `serial` is imported
only by transport.py; a literal shell command string appears only in commands.py; case modules
import only the shared case module.

## The idea of a case

A **pair** is (card radio, reader radio), normally two radios of the same board. The three
antennas of the DK are stacked, so radios of one board are coupled by default.

A read case (scripts/nfchw/cases/read.py:55):

```text
1. stop every board outside the pair; clean both boards
2. card board:    nfc put hwrsrc      paste the fixture
                  nfc cat hwrsrc      the canonical source text
3. reader board:  nfc keys add ...    keys taken from the fixture itself
4. card board:    nfc emulate hwrsrc <card radio>
5. reader board:  nfc read hwrdst <reader radio> <seconds>
6. both:          nfc stop
7. reader board:  nfc cat hwrdst      what the reader saved
   card board:    nfc cat hwrsrc      the card after emulation (write-back)
8. compare source with the read-back (side "reader") and with the card after (side "card")
9. always: remove the cards and the added keys; check nothing is left on the device
```

The comparison is on parsed `key: value` lines, ignoring order, case and comments
(scripts/nfchw/diff.py:20-54).

## Talking to the shell

scripts/nfchw/transport.py:

- one serial port per board; lines are stripped of terminal escape codes, prompts and Zephyr
  log lines (:37-39, :156);
- `expect` reads until a line matches the "ok" pattern (returns), a "fail" pattern (raises
  StepFailed) or time runs out (raises StepTimeout) (:174);
- **variable-length output** (`cat`, `ls`): the tool sends the command and then a sentinel
  command `nfc rm hwrend`, and reads until `Remove failed`. The shell has no end marker, and a
  card of that name never exists (:216, scripts/nfchw/commands.py:75);
- `put` waits for the paste prompt, sends the lines with a delay of 20 ms each, then `END`
  (:224);
- key arguments are redacted in the tool's own log (:60, :127).

Default timeouts (scripts/nfchw/cases/common.py:650): step 8 s, put 30 s, read 10 s plus 5 s
grace.

## Kinds of case

| Kind | What it does | Module |
|---|---|---|
| read | above | cases/read.py |
| write | the card radio emulates a blank target built from the fixture; the reader runs `nfc write`; the card after is compared | cases/write.py:519 |
| write-refusal | the target has another UID and other data; the reader must refuse; the card must be unchanged | cases/write.py |
| generation | emulate, read, emulate the copy, read, ... N times; each copy must equal the previous | cases/chains.py:90 |
| pingpong | two radios swap roles each hop | cases/chains.py:203 |
| real | an operator places a real tag on each reader; reads are compared with each other | cases/manual.py:197 |
| manual reader | a radio emulates; an operator checks with a phone and answers pass/fail/skip | cases/manual.py:106 |
| card-clone | attended: read a real card on every capable radio; write the committed dump only when all reads agree | cases/cards.py:339 |
| card-replay | unattended: emulate a committed real-card dump, read it back, compare | cases/cards.py:931 |
| card-verify | after a faithful replay: `nfc verify` must say equal, and different after a one-byte change | cases/cards.py:1350 |
| conformance | run a Zephyr twister device test and judge its log | cases/conformance.py |
| soak | loop reads and a write for N minutes; check the uptime never drops | hw_replay.py |

Case id: `<kind>:<name>@<card>,<reader>`, for example `read:ultralight/x.nfc@dk0/1,dk0/0`
(scripts/nfchw/ids.py:45).

## Verdicts

Vocabulary (scripts/nfchw/rules.py:26-27):

| Verdict | Meaning |
|---|---|
| PASS | no difference |
| PASS-EXPECTED | differences exist and every one is covered by a rule |
| FAIL | at least one difference no rule covers; or a cleanup left something on the device |
| FAIL-READ / FAIL-WRITE | the read or write step printed a failure line |
| ERROR | another step failed, a step timed out, or an internal error |
| FLAKY | with `--repeat`, some runs passed and some did not |
| SKIP | not run, with a reason |

There is no XFAIL. "Known" is not a verdict; it is a tag on a bad row.

### The rule engine (scripts/hw_replay/rules.toml)

A `[[rule]]` explains one expected difference (scripts/nfchw/rules.py:96-224):

| Field | Meaning |
|---|---|
| `id`, `why`, `source` | name and reason |
| `side` | which comparison: reader (default), card, cross, generation, write, pingpong |
| `protocols`, `device_types`, `card_names` | where it applies |
| `keys` / `key_regex` | which file keys |
| `when_flags`, `when_no_keys` | conditions |
| `expect` | a predicate on (source value, result value) |

Predicates: `any`, `const`, `le_source`, `ge_source` (with a maximum delta), `minus`,
`mask_clear`, `zeros`, `beyond_pages_read`, `fsci_clamp`, `fsci_fixed`, `rid_random`,
`mrt_widened`, `key_version_unknown`, `tb1_fwi_floor`.

Matching: for each difference, the **first** rule in file order that applies, matches the key
and satisfies its predicate is recorded (:124). There are 23 rules: 14 reader, 1 card, 2
generation, 5 pingpong, 1 cross.

Examples of what rules encode: an emulated ISO-DEP card presents 106 kbit/s only; the frame
size is clamped to the radio; an NTAG's NFC counter rises when it is read; pages behind a
password are not read without the key; a PN7160 presents a random identifier.

Then the verdict (scripts/nfchw/cases/read.py:164-175):

```text
(differences include strict differences of the put check: what the board stored vs the fixture)
differences with no rule?   -> FAIL
differences, all covered?   -> PASS-EXPECTED  (rule ids listed in the row)
no differences              -> PASS
```

### Known failures

A `[[known]]` block names a failure that is understood and tracked (scripts/nfchw/rules.py:56).
It matches a **bad** row by case kind, radios, protocol, verdict, and a pattern on the failure
summary; every bad run of the row must match. One block ships: K-F1 (PN7160 reader timing out
on writes to an ST25R-emulated NTAG).

Effect: the row stays bad in the result file, and the run still exits non-zero. The **report**
moves it from "new failures" to "known failures", leaves it out of the matrix, and does not
count it against the pass criteria. A known block may carry an `expires` date; the report lists
the blocks past it.

### Expected skips

A SKIP whose reason matches one of 14 `[[expected_skip]]` patterns is fine (for example "no
capable coupled pair", "needs operator", "type not writable"). Any other SKIP is unexpected and
fails the report; the report lists the expected skips by reason.

### What the engine does not check

- that a rule was used at all (a stale rule is silent; the report does list a known block that no
  row matched);
- that a known failure still fails (one that now passes simply passes);
- that the set of capable pairs did not shrink (a lost capability becomes an expected skip).

See [code review](code-review.md) F-03.

## Configuration files

| File | Content |
|---|---|
| boards.toml | one `[[board]]` with its serial port and radios (index, name); coupling; manual readers and cards. Capabilities are **not** here: they are read from `nfc info` at run time |
| profiles.toml | named campaigns: lists of stages (mode, fixtures, pair, repeat, chains, minutes) |
| rules.toml | rules, known failures, expected skips, key layouts for stripping, the `put` check |
| features.toml | the 63 features the support matrix scores: `<radio>:<protocol>:<operation>` |
| conformance.toml | which twister cases must pass, expected skips, timing limits |

Profiles: `smoke` (5 min), `functional` (45 min), `stress` (270 min), `soak` (95 min),
`known-rates`, `cards` (attended), `verify`.

## A campaign, end to end

```text
1. hw_bench.sh --radio three-radio build | flash          by hand
2. hw_run.py --results DIR -- --profile P
     preflight: clean git tree, results dir fresh, serial port free, on AC power,
                tools present, disk space                     -> refusal: exit 64
     spawn hw_replay.py; keep the host awake; every 5 s check:
        host slept? (clock drift or gap)   stalled? (log silent 10 awake minutes)
        over the wall or awake cap?
3. hw_replay.py --profile P
     validate all stages; open the boards; nfc radios / nfc info
     plan every stage; write campaign.json with the planned case ids
     per stage: run its cases; write <stage>/results.json after EVERY case
4. hw_run.py: wrapper verdict (completed, stalled, capped, host-slept, crashed);
              run.<n>.json; then hw_report.py -> report.md, report.json
5. optional: an evidence record under docs/hardware/evidence
6. by hand:  hw_report.py --support --render -> support-matrix.toml, SUPPORT.md, README block
```

`--resume` skips complete stages and reruns rows that overlapped a host sleep.

### Result files

- `results.json` (schema 2): meta (commit, rules hash, radios), counts, sections, one row per
  case with id, verdict, summary, differences, rules used, repeats, known tag.
- `campaign.json`: stages, their status, the planned ids.
- `run.<n>.json`: the wrapper's verdict and sleep events.

### Exit codes

| Tool | Codes |
|---|---|
| hw_replay.py | 0 all passed; 1 a bad row; 2 usage or config; 3 a radio missing or not ready; 4 nothing run |
| hw_run.py | the child's code (0, 1, 3, 4) when completed; 64 refused, 65/66 capped, 67 stalled, 68 host slept, 69 crashed (also for a child code 2 or any other) |
| hw_report.py | 1 on a FAIL verdict, else 0; 2 for bad input or unwritable output |

### The final verdict

hw_report.py applies five criteria. The overall result is FAIL if any is FAIL or "unknown",
else "pending" if any is pending, else PASS; a criterion that does not apply is N/A
(scripts/hw_report.py:438-546):

1. the **last** wrapper invocation of each results directory is "completed" (an earlier
   crashed invocation does not fail it; no wrapper record at all is "unknown");
2. every planned case id has an executed row, and every stage is complete;
3. no new failure, no unexpected skip, no row that overlapped a host sleep;
4. all conformance runs pass (planned conformance cases with no rows also fail it);
5. soak: uptime strictly rises every loop, no reset row, and the mean read time of the last
   loops is not more than 10 % above that of the first loops.

So two different answers exist for one run. The **exit code** says whether any row was bad,
known ones included. The **report verdict** says whether anything unexpected happened. A stress
run with the known failures present exits 1 and can still report PASS.

## The support matrix

scripts/nfchw/support.py derives, per feature, the best evidence level from the committed
evidence files:

| Level | Meaning | "Supported"? |
|---|---|---|
| real-card | proven with a real card or phone | yes |
| radio-to-radio | proven between two radios | yes |
| mock | only the emulated-chip suites pass | no |
| none | nothing | no |

A passing row grants features by its kind (:137): a read grants the reader's "read" (and with
it "clone") and the card radio's "emulate"; a write grants the reader's "write"; a card replay
also grants "replay"; a card verify grants "verify". Rows with a real card or a manual reader
grant at the real-card level. A row grants only if every repeat passed and it has no known tag.
A known block limited to named fixtures neither grants nor fails; it adds an "except" note.

## Real cards

A real card is two committed files, `cards/<label>.nfc` and `cards/<label>.card.toml`, plus an
entry in a git-ignored local key file.

- The committed dump is **stripped**: secret bytes replaced, personal numbers masked
  (scripts/nfchw/cards.py).
- The metadata file records protocol, provenance, a checksum of the dump, and tables of reads
  and replays.
- For a replay the tool joins the secrets back in memory, puts the full text on the board,
  reads back, strips the read-back and compares it with the committed dump.
- scripts/check_cards.py verifies the committed pair: no key bytes, checksum matches, the key
  file is ignored by git.

## hw_bench.sh

`hw_bench.sh --radio <st25r|pn7160|pn7160-stack|three-radio> build|flash|list`, board
nRF54LM20 DK.

| Radio option | Image | Radios |
|---|---|---|
| st25r | apps/nfc_shell | ST25R3916B + NFCT |
| three-radio | apps/nfc_shell with the three-radio overlay | ST25R3916B, NFCT, PN7160 |
| pn7160-stack | apps/nfc_shell with the PN7160 overlay | PN7160 + NFCT |
| pn7160 | the driver's own sample | needs `--driver` |

- The stack comes from the west.yml pin as a cached git worktree; see
  [on-the-stack](on-the-stack.md).
- A successful build writes a stamp with a hash of the sources; `flash` refuses when the stamp
  is missing or does not match, unless forced (scripts/hw_bench.sh:129).
- `--log` adds the diagnostics configuration; the default bench image has no logging because
  its timing is the tested one.

## Suite runners

run_suites.sh and run_all_suites.sh run the automated suites, not the bench. See
[testing](testing.md).
