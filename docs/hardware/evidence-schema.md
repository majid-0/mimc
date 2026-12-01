# Evidence files

The committed evidence records (JSON files in the `evidence` directory next to this file) and the
support matrix built from them are described here. Run results are described in results-schema.md and stay outside the repository;
only the trimmed evidence records are committed, so the matrix can be regenerated from the
repository alone. The feature list the records are matched against is
`scripts/hw_replay/features.toml`.

## Mock record

`docs/hardware/evidence/mock-<date>-<sha7>.json`, written by
`scripts/hw_report.py --mock-evidence SUITES_LOG -o PATH [--mock-commit SHA] [--mock-date YYYY-MM-DD]`
from a saved log of `scripts/run_suites.sh` or `scripts/run_all_suites.sh`. The commit defaults to
`git rev-parse --short=7 HEAD` and the date to today. The file is JSON with `indent=1`, sorted keys
and a trailing newline, so the same log always gives the same bytes.

| Key | Content |
|---|---|
| `schema` | `1` |
| `kind` | `"mock"` |
| `commit` | the short SHA the suites ran on |
| `date` | `YYYY-MM-DD` |
| `suites` | `{"mimc/tests/<dir>": "PASS" \| "FAIL"}`, one entry per suite line of the log |

A suite line is `<dir> [<platform>] | <tail>`, with an optional `FAIL ` prefix (written by
`run_all_suites.sh`). The suite is `PASS` when the line has no `FAIL ` prefix and the tail is
`<n> of <m>` with n equal to m and above 0. Anything else is `FAIL`, including an empty tail (the
run printed no `executed` line). When a directory appears twice, the later line wins. Lines that
are not suite lines (error lines, `layers exit`, `FAIL=<0|1>`) are ignored. A log with no suite
line is an error (rc 2).

A feature has the `mock` level when every suite in its `mock_suites` is `PASS` in the newest mock
record. `mock` is not supported: it is printed as "not supported (mock only)".

## Evidence record

`docs/hardware/evidence/<date>-<profile>-<sha7>.json`, written by
`scripts/hw_report.py DIR --evidence OUTDIR` from one completed, preflighted profile run.
`scripts/hw_run.py` runs it after the report for a profile with `evidence = true`, into
`<repo root>/docs/hardware/evidence`; nothing is staged or committed. `<date>` is the first
10 characters of the earliest `meta.started`, `<sha7>` the first 7 characters of the commit. The
file is JSON with `indent=1`, sorted keys and a trailing newline, so the same results always give
the same bytes. A file that exists with the same content is left alone; other content is refused.

| Key | Content |
|---|---|
| `schema` | `1` |
| `commit` | `meta.commit` of the results |
| `profile` | `meta.profile` of the results |
| `date` | `YYYY-MM-DD` |
| `radios` | radio ref to name, from `meta.radios`; a printed device name `<chip>@<unit>` is written as its radio of `features.toml` (`st25r` `nfc-st25r`, `nfct` `nfc-ce`, `pn7160` `nfc-pn7160`) |
| `cases` | one entry per case ID, see below |

A case entry has `case_kind`, `protocol` (the row's `proto` or null), `pass` and `runs` (summed
over the rows of the ID), `verdict`, `known` (the tag from the rules, else null; a stored `known`
is ignored) and `suspect` (any row overlaps a sleep window of a `run.<n>.json`). Case kinds that
start with `card-` add `card_label`; `card-replay` and `card-verify` add `device_verify`. A value
on which the rows of an ID disagree is `mixed`. `verdict` is the first bad verdict among ERROR,
FAIL, FAIL-WRITE, FAIL-READ, FLAKY; else `SKIP` when every row is SKIP; else `PASS-EXPECTED` when
any row is; else `PASS`. No summary, diff, note, timing, key, UID, path or hex is written.

### Refusals

Exit code 2, nothing written; every failing reason is printed, in this order, each as
`hw_report: evidence refused: <reason>`:

- `no run.<n>.json under <DIR> (run it with hw_run.py)`
- `the last invocation (run.<n>.json) is <verdict>, not completed`
- `results carry no commit`
- `results of several commits (<a>, <b>)`
- `no profile in the results`
- `results of several profiles (<a>, <b>)`
- `<DIR> has no preflight.ok (run without preflight)`
- `<DIR>/preflight.ok names <x>, the run's commit is <y>`
- `run.<n>.json unreadable`
- `results.json unreadable: <path under DIR>` (not JSON, wrong types, no `meta`, a row that is not an object, a wrong `schema_version`) and `no results.json read under <DIR>`
- `<DIR>/preflight.ok is not a commit id`
- `<field> of <case id | case #k | meta> is not allowed` (the value itself is never printed), and `the record holds a path or a hex run`
- `internal error (<exception class>)`
- `<path> exists with other content`

Every value copied into the record is checked before anything is written: `commit` `[0-9a-f]{7,40}`,
`profile` `[a-z0-9-]{1,32}`, `date` from a `meta.started` of the form `YYYY-MM-DD HH:MM:SS`, `case_kind`
and `verdict` from fixed sets (an unknown verdict word is refused, never counted as a pass),
`device_verify` `equal|different|mixed`, `card_label` `[a-z0-9_]{1,32}`, `protocol` a name known
to the rules, `known` an id of `rules.toml`, radio refs and names by pattern, and a case ID that
parses and rebuilds to itself. The serialized text must hold no run of 12 or more hex digits,
`/Users/` or `/home/`. The output path is always built from the checked date, profile and commit.

`--evidence` takes exactly one results DIR (`hw_report: --evidence takes exactly one results DIR`).

## The marker file `DIR/preflight.ok`

`hw_run.py` writes one line, the 8-character short SHA its preflight checked, when the preflight
passed. It is never written with `--no-preflight` (an old one is removed), and then no evidence is
written (`evidence skipped: run without preflight`). `hw_report --evidence` reads it strictly (lowercase hex, one optional newline, nothing else) and compares it with the
run's commit by prefix: they match when one is a prefix of the other and the shorter has at
least 7 characters. The marker is the only proof of a clean tree at the expected SHA.

## support-matrix.toml

`docs/hardware/support-matrix.toml`, written only by
`scripts/hw_report.py --support [--features F] [--evidence-dir D] [--cards-dir D] [-o OUT]`
(defaults `scripts/hw_replay/features.toml`, `docs/hardware/evidence`, `cards`, the matrix
itself). It is a pure function of committed files: features sorted by id, strings written by
`json.dumps`, no timestamp other than the evidence dates. A second run changes nothing.

Inputs. Evidence records are the files named `<date>-<profile>-<sha7>.json`, ordered by (`date`,
file name), newest last. Of the `mock-*.json` records only the newest by (`date`, name) is read.
A missing evidence or cards directory is empty. Errors (rc 2, nothing written):
`hw_report: features file not found: <path>`, `hw_report: features: duplicate id '<id>'`,
`hw_report: evidence <file>: unsupported schema <n>`, `hw_report: evidence <file>: not JSON`,
`hw_report: --support takes no results DIR`.

Levels: `real-card` > `radio-to-radio` > `mock` > `none`. Only `real-card` and `radio-to-radio`
are supported. A row's radios are named through the record's `radios` (R the reader, C the card,
P the row's `protocol`):

| Case kind | Grants |
|---|---|
| `read` (board reader) | `read(R,P)` and `emulate(C,P)` at `radio-to-radio` |
| `read`, reader `manual/*` | `emulate(C,P)` at `real-card` (a phone or other reader read the emulation) |
| `real` | `read(R,P)` at `real-card` |
| `card-clone` | `read(R,P)` at `real-card`, only while `cards/<card_label>.card.toml` has a `[[read]]` of radio R with `result = "PASS"` |
| `card-replay` | `read(R,P)`, `emulate(C,P)` and `replay(C)` at `radio-to-radio` |
| `card-verify` | `verify(R)` at `radio-to-radio` |
| `write` | `write(R,P)` at `radio-to-radio` (no case writes a physical card) |

Every row that grants `read(R,P)` also grants `clone(R)` at the same kind. `write-refusal`,
`generation`, `pingpong` and `conformance` rows count nowhere. A row grants when its verdict is
PASS or PASS-EXPECTED, `pass == runs`, `known` is null and `suspect` is false. A row fails the
features it would grant when its verdict is ERROR, FAIL, FAIL-WRITE, FAIL-READ or FLAKY, when
`pass < runs`, or when it has a `known` tag (a known row never fails a service). SKIP and suspect
rows count nowhere.

Per feature and kind, the newest file with a granting or failing row decides: `pass` without a
failing row, else `fail`. The level is the highest kind decided `pass`; else `mock` when the
feature's `mock_suites` are all `PASS` in the newest mock record; else `none`.

| Key | Content |
|---|---|
| `schema` | `1` (top level) |
| `id`, `radio`, `protocol`, `operation` | from `features.toml` |
| `level` | `real-card`, `radio-to-radio`, `mock` or `none` |
| `supported` | true for `real-card` and `radio-to-radio` |
| `commit`, `date` | of the deciding file of the level (the mock record for `mock`), else `""` |
| `note` | the first that applies: `known <tag>: <case id>`, `regressed in <file>: <case id>` (an older file passed that kind, the newest failed it), `failed in <file>: <case id>` (the smallest failing ID), else `""` |
| `config` | only for a feature with a `config` in `features.toml` (`"three_radio_lm20"`): copied as is; rendered as `(three-radio DK image only)` after the cell word whatever the note |
| `evidence` | `[[feature.evidence]]` tables, one per deciding file of each kind, in level order (`real-card`, `radio-to-radio`, then `mock` when the level is `mock`): `file`, `kind`, `result` (`pass` or `fail`), `cases` (sorted IDs of the rows that granted or failed; for `mock` the suite dirs). `evidence = []` when there is none |

Stdout has one line per feature whose level differs from the existing OUT (absent = `none`),
sorted: `<feature>: <old> -> <new> (<case id>)`, the smallest case ID of its hardware evidence,
`-` when none.
