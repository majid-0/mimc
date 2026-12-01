# Hardware test results: schemas and case IDs

Reference for every tool that writes or reads a hardware-test result: the replay tool in
`scripts/hw_replay.py`, the profile runner, the run wrapper `scripts/hw_run.py` and the report
generator `scripts/hw_report.py`. The tools read the v2 formats described here and nothing older.

## Case IDs

`<case_kind>:<name>@<card>,<reader>`; without a pair `@-`. Radio refs are `board/index`
(`dk0/0`), the same refs `meta.radios` names. The ID carries no chain length, repeat count or
conformance run number: `repeats` and `run` carry multiplicity, so several rows may share one ID.

| case_kind | name | pair | example |
|---|---|---|---|
| `read` | fixture path (`kind = "replay"`) | card, reader | `read:type4/Type4_1200.nfc@dk0/0,dk0/2` |
| `write` | fixture path | card, reader | `write:flipper_ours/Ntag215.nfc@dk0/1,dk0/0` |
| `write-refusal` | fixture path | card, reader | `write-refusal:flipper_ours/Ntag215.nfc@dk0/1,dk0/0` |
| `generation` | fixture path | card, reader | `generation:type4/Type4_1200.nfc@dk0/1,dk0/0` |
| `pingpong` | fixture path | card, reader | `pingpong:type4/Type4_1200.nfc@dk0/0,dk0/2` |
| `real` | fixture path | card (`manual/...`), reader | `real:type4/Type4_1200.nfc@manual/phone,dk0/0` |
| `card-clone` | `cards/<label>.nfc` | `-`, reader | `card-clone:cards/lbl.nfc@-,dk0/0` |
| `card-replay` | `cards/<label>.nfc` | card, reader | `card-replay:cards/lbl.nfc@dk0/1,dk0/0` |
| `card-verify` | `cards/<label>.nfc` | card, reader | `card-verify:cards/lbl.nfc@dk0/1,dk0/0` |
| `conformance` | suite id | suite `dut,peer` | `conformance:nfct_dut@dk0/1,dk0/0` |
| `conformance` | `restore` | `-` | `conformance:restore@-` |
| `soak-reset` | board id | `-` | `soak-reset:dk0@-` |

`case_id(row) -> str` and `parse_case_id(s) -> (case_kind, name, card, reader)` in
`scripts/hw_replay.py` are the only implementation; `hw_report` imports them. A `-` means the
part is absent (a SKIP row with no pair).

A `card-clone` ID names the reader of the attended clone and no card: its pair is `@-,<reader>`
(every other row with card `-` is still `@-`); a `card-clone` row without a reader is `@-`. The
name is `cards/<label>.nfc` whatever `--cards-dir` is; the label matches `[a-z0-9_]{1,32}`.
Clone rows use `kind = "real"` (section `real_cards`).

Each `card-clone` row of a written card is also one `[[read]]` table of `cards/<label>.card.toml`
`radio` is the radio name, `case_id` the row's ID, `agrees_with` the names of the
radios whose read matched it, and `result` maps the row verdict: PASS and PASS-EXPECTED ->
`PASS`; FAIL, FAIL-READ and ERROR -> `FAIL`; SKIP -> `SKIP` with `reason` = the row summary. The
support matrix credits `result = "PASS"` only. Nothing is written unless two good reads agree.
A label that already has a dump is read as for a new label, then compared with the
committed dump and with its key file entry: a read with the same text (by sha256) and the same
secrets only refreshes the `[[read]]` tables (the `[[replay]]` tables, `sha256`, `commit` and
`date` stay), and a read that differs is FAIL `differs from the committed dump` or FAIL
`keys differ from keys.local.toml` and writes nothing. With `--cards-update` a different text
rewrites the dump, its `sha256` and the key file entry and drops the `[[replay]]` tables, and a
key-only difference replaces the key file entry (the produced fields plus the stored ones that
still fit the dump) and keeps the dump, `sha256` and `[[replay]]` tables; a dump that does not
match its `sha256`, or a card.toml that is not what a clone writes, is ERROR whatever the flag. A first clone of a label that already has a key entry fails with `keys differ from keys.local.toml` when a produced key differs from the stored one, adds a produced key that is not stored, and without a successful write restores the key file and removes the files it created; a host crash between the dump and the card.toml leaves a dump that no longer matches a sha256, which the next run reports, and the operator restores the dump from git.

A MIFARE Classic card file also has the root key `classic_keys`, after `keys`:
`"<sector>:<types>,..."` with the sectors ascending and `<types>` one of `A`, `B` or `AB`, a
sector with no known key left out, and an empty string when no sector was opened (for example
`classic_keys = "0:AB,1:A,15:B"`; grammar `^(|\d{1,2}:(A|B|AB)(,\d{1,2}:(A|B|AB))*)$`, every
sector below the sector count of the dump's `Mifare Classic type`). It says which key type opened a
sector; the keys are in the local key file. It is computed from the secrets the clone produced
(the trailer of each sector), never from the key file, and holds no key byte. A refresh keeps it
(and adds it to a card file written before it existed), an update with `--cards-update` rewrites
it from the new read, and a pull keeps it. A card of another type has no such key;
`check_cards.py` reports `CD1 bad value for 'classic_keys'` for a value outside the grammar and
`CD1 unknown key 'classic_keys'` on another type.

A `card-replay` row (`--mode cards-replay`, `kind = "replay"`) is one committed card
put on the card board (keys from `keys.local.toml` joined in memory), replayed (`nfc replay`) and
read by the other radio of the pair; the stripped read-back is judged against the committed dump
with the reader-side rules. A label without a capable coupled pair is one SKIP row
`no capable coupled pair for <protocol>` (`@-`); a keyed card without its key entry is SKIP
`keys not available`, a card that needs a key kind the shell cannot add is SKIP
`key kind not addable over the shell` (both `[[expected_skip]]`). Key bytes are compared in memory
only: the note `keys match: yes|no|n/a`, and `no` is FAIL `keys differ from keys.local.toml`.
The report matrix credits a passing `card-replay` row like a `read` row: E to the card radio, R
to the reader radio. With `--cards-record` each row is one `[[replay]]` table of the card.toml
(`card_radio`, `reader_radio` names, `result` mapped as for `[[read]]`, `reason` on SKIP, `rules`,
`device_verify`, `card_changed`, `case_id`, `date`, `commit`), one per pair, sorted by name.

A `card-verify` row (`kind = "replay"`) follows each `card-replay` row of a pair with a
card and a reader (`--dry-run` lists both IDs); it judges the firmware's `nfc verify`. It runs only
after a plain PASS replay (no rule used); else SKIP `not byte-faithful`, and a replay SKIP gives
the same SKIP text (`keys not available`, `key kind not addable over the shell`). Check A: the
unchanged card (keys joined in memory) is put on the reader board as the reference and on the
card board, replayed, and `nfc verify` must say `equal` (else FAIL
`device verify said <word> for an unchanged card`). Check B: the card board's copy is changed by
one user-data byte (byte 0 XOR 01 of the highest MIFARE Ultralight/NTAG user page `4..last_user_page`,
or of the highest Classic data block, never block 0 or a trailer; the last byte of a Type 4
NDEF message, same length), replayed, read (else FAIL-READ `read failed: ...`), and `nfc verify`
must say `different` (`equal` is FAIL `device verify said equal for a changed copy`). Any other
protocol is SKIP `no one-byte change defined for <Device type>`, decided before anything is put
(both SKIP texts are `[[expected_skip]]`). No `Verified` line is ERROR `verify failed: <line>`.
PASS needs both checks; `device_verify` is check B's answer, judged on this row only. The row has
no `card_changed`, is never a `[[replay]]` table, and is not counted in the report matrix (only
its `Rows` table lists it). Cleanup always stops both boards and removes the three cards and
the keys the row added.

## results.json (v2)

Top level:
`schema_version: 2`, `meta`, `counts`, `summary`, `sections`, `results`.

`meta`: `started` (real start) and `started_epoch` (the same instant as epoch seconds),
`ended` and `ended_epoch` (null while partial), `partial`, `commit`, `argv`, `rules_file`,
`rules_sha256`, `radios`, `profile`, `stage` (null outside a profile).

Row: `kind`, the verdict and summary fields, `case_kind`, `case_id`, `t_start`, `t_end` (epoch wall
seconds), `run` (conformance rows: 1-based run number under `--conformance-runs`), `known` (tag or null, filled from the `[[known]]` blocks in rules.toml), and `repeats` `{runs, pass, bad: [{verdict, summary}]}` always
present (1/1 for one run; `bad` lists every failing run, not only the first).

`card_label` : the card label (`lbl` for `cards/lbl.nfc`); present only on rows whose
`case_kind` starts with `card-`, absent on every other row.

`device_verify`: the firmware's `nfc verify` answer during the replay, `equal`,
`different`, or `n/a` (the command failed, timed out or is unknown; a note `verify: <line>`);
recorded, never part of the verdict of a `card-replay` row (a `card-verify` row judges it). Present only on `card-*` rows. `card_changed`:
true when the device's stored copy after `nfc stop`, stripped, differs from the committed dump (a
reader wrote to the emulated card); present only on `card-replay` rows. When true, the stripped
and masked copy is kept as `<results dir>/cards-changed/<label>@<card>,<reader>.nfc` (`/` of a
radio ref written `_`, `lbl@dk0_1,dk0_0.nfc`), with the sidecar `<same name>.base`: one
line, the sha256 (64 lower-case hex) of the committed dump that was put; an empty marker `<same name>.keys-changed` is
written whenever `keys match` is `no`, with or without the copy. `cards/` itself is never written
by a replay (only `--cards-record` adds its `[[replay]]` tables).
The pull is explicit: `hw_replay.py --cards-pull LABEL --from DIR --pair C:R` is the only
way a changed device copy reaches `cards/`, and nothing else changes a dump after the clone. It
opens no board and takes no other mode or run flag (`--cards-pull cannot be combined with
<flag>`, rc 2). Beside every kept copy the replay writes `<copy name>.base`, the `sha256` of the
dump it put; the pull needs it and refuses (rc 2, nothing written) when it is missing or
malformed, or differs from the dump's current `sha256`, so two copies made from one dump cannot
overwrite each other. It also refuses a `.keys-changed` marker for the pair (a marker without a
copy refuses as `key bytes changed`), a copy that is not stripped and masked, a copy of another
card, a card file that fails the `check_cards.py` schema checks or whose `type` is not the
dump's, a dump that holds key bytes, and a leftover `.<name>.tmp` file. Otherwise it rewrites
the dump, sets `sha256`, drops the `[[replay]]` tables and prints the changed key names, never a
value. `commit`, `date` and the `[[read]]` tables stay as they are: they record the attended
clone, which a pull does not undo. A failed write or an interrupt puts both files back byte for
byte; a kill of the host between the two writes leaves a dump that no longer matches its card
file (the next pull and `check_cards.py` report it; restore both from git). `keys.local.toml` is
never opened.

Written after every case, atomically (temp file + `os.replace`), `partial: true` until the end;
SIGINT and SIGTERM both write the partial file. `--resume` adds
`superseded: [row ...]`: rows replaced by a rerun, never counted.

A soak run writes one `DIR/loop-NNN/results.json` per loop (no top-level `results.json`), and
each loop's `meta.uptime_ms` maps every board id to its `kernel uptime` reply (null when the
reply timed out). A lower reply, or a missing one, adds a row with `case_kind`/`case_id`
`soak-reset:<board>@-`: verdict FAIL, summary `uptime <before> ms -> <after> ms`, or verdict
ERROR, summary `kernel uptime timed out`.

## campaign.json

Written by a profile run (`--profile NAME`): `profile`, `profiles_sha256`, `commit`,
`stages: [{id, status, planned: [case_id ...], dir}]`. `status` is one of
`todo | running | complete | failed`. `planned` holds the IDs of every row the stage will
execute, never a SKIP row: read IDs plus the `generation:`/`pingpong:` IDs where that chain
would run (ping-pong only where both radios read and emulate; only the chain IDs when the
stage selects chains), write IDs plus `write-refusal:` IDs where a refusal check exists, one
`conformance:<suite>@<dut>,<peer>` per suite (`runs` does not multiply it), or one soak loop's
read IDs plus its `write_case`.

A profile has the keys `description`, `budget_min`, `stage` and `evidence`; any other key is an
error (`profile 'p': unknown key '<k>'`). `evidence = true` makes its `cards-replay` stage record
the `[[replay]]` tables of each `card.toml` (as `--cards-record`). A stage of mode `cards-clone`
or `cards-replay` takes only `id`, `mode`, `cards` (a list of card labels) and, for replay,
`pair`. Without `cards`, clone takes the labels that already have a `cards/<label>.card.toml`
and replay every label with a dump and a `card.toml`; with an empty cards directory the stage
plans nothing and is skipped. `planned` holds `card-clone:cards/<label>.nfc@-,<reader>` IDs for
a clone stage and, per capable pair, the `card-replay:` ID followed by its `card-verify:` twin
for a replay stage. `hw_run.py` refuses a profile with a `cards-clone` stage unless `--attended`
is given.

## run.<n>.json

One per wrapper invocation `n = 1, 2, ...` (with `--resume`): `verdict`, `exit`, `child_rc`,
`argv`, `commit`, `start`, `end`, `wall_s`, `awake_s`, `slept_s`,
`sleep_events: [{start, end, seconds, signal: drift|gap}]`, `events: [{t, what}]` (cap, stall,
signal sent), `invocation`, `tick_s`, and `report_rc`. The file is created at
the start with the final keys null, rewritten atomically when a sleep window or an event
appears, filled at the end, and rewritten once more with `report_rc` after `hw_report.py` runs:
`report_rc` is `int` (the report's exit code: 0, or 1 when its verdict is FAIL, or 2 for a usage or write error) or `null` when the report could not start; it
never changes the verdict or `exit`. `sleep_events` are flushed as they occur, so a killed
wrapper keeps them; readers (`hw_replay --resume`, `hw_report`) read every `run.*.json` of the
directory.

Verdict `completed` needs a `report:` line in `run.log` and complete results. For a single run that means a final `DIR/results.json` (`partial: false`). A `--profile NAME` or `--profile=NAME` run is judged by `campaign.json` instead: every stage `complete`, and every stage's `results.json` final. A soak stage has no stage-level `results.json`; its `loop-NNN/results.json` files are read instead, and at least one must exist.

A `refused` invocation (verdict `refused`, exit 64) adds `refused`: `list[str]`, the reasons in
this order. All checks always run; several reasons are all printed, one line each, as
`hw_run: refused: <reason>` on stderr:

1. `results dir not fresh: <RES> already has <names>` (`results.json`, then `campaign.json`,
   only those present)
2. `--resume needs <RES>/campaign.json`
3. `not a git repository: <cwd>`
4. `worktree not clean`
5. `worktree HEAD <H8> is not <expect-sha>`
6. `board file <path>: section "## <holder>" has no "- HARDWARE: <holder> |" line`
7. `board file <path>: section "## <name>" holds the hardware (<X>)`
8. `board file <path>: cannot read the file`
9. `serial port busy: <port>`
10. `no serial port: give --port or a [[board]] port in <BOARDS_TOML>`
11. `caffeinate not found in PATH`
12. `pmset not found in PATH`
13. `not on AC power`
14. `west not found in PATH`
15. `pyserial is not importable`
16. `build-hw/three-radio is missing (conformance needs it to restore the shell image)`
17. `conformance test root <test_root> is not in the repository ([conformance].test_root of <BOARDS_TOML>)`
18. `only <free:.1f> GB free in <RES>, need <min:.1f> GB`

`--board-file` without `--holder` (or the reverse) exits 2 with
`hw_run: --board-file and --holder must be given together`; `--expect-sha ""` exits 2 with
`hw_run: --expect-sha needs a commit id`. Neither writes a run file.

## report.json

Written by the report generator: the overall `verdict`, `criteria`
(`{id, name, result, detail}`), `files` (`{path, schema, executed, skipped, superseded}`),
`malformed` (paths), `matrix` (`radios`, `names`, `cells: {protocol: {radio: {R|E|W: [pass,
runs]}}}`), `rows` (`{case_id, pass, runs}`), and the later sections (`new_failures`,
`known_failures`, `suspect`, `chains`, `conformance`, `soak`, `time`, `not_run`). Every table
of the report is filled by the report generator.

## Pass criteria

Used by the report and the shipped profiles; a criterion whose stage a profile does not plan
is N/A, not FAIL.

1. last wrapper invocation completed: the LAST `run.<n>.json` verdict is `completed`; earlier
   invocations are listed with their verdicts.
2. no planned case left unrun: "Not run" is empty; the executed case IDs equal the `planned`
   of every stage in campaign.json.
3. no new failure, unexpected SKIP or suspect row: rows with a non-known failure are 0,
   unexpected SKIP is 0, and suspect rows (overlapping a sleep window) are 0; clear them with
   `--resume`.
4. conformance runs all pass: Conformance: every run of every configured suite PASS, no finding
   (no suites are configured, so it is N/A).
5. soak uptime rises, read time steady: Soak: uptime rises every loop (no reset); the last-5
   mean read time is within +10 % of the first 5.

A criterion whose stage the profile does not plan (soak in stress, conformance in soak) is
N/A, not FAIL. A run always exits rc 1 while K-F1 rows exist: that is a PASS when
1-4 hold. A host sleep is never a failure by itself: use `--resume`.
