# scripts/

Everything here runs from the repo root after `source scripts/ncs-env.sh` (it puts west,
Twister and the NCS Python on PATH). Each script explains itself at the top of the file.

## Run the tests

| Script | What it is for |
|---|---|
| `run_all_suites.sh [dir] [name]` | Every Twister suite (`suites/unit.txt` on qemu_cortex_m3, `suites/mps2.txt` on mps2/an385), then the layer, cards and release tree checks. Green is `FAIL=0` and `layers exit 0`. |
| `suites/unit.txt`, `suites/mps2.txt` | The suite lists: one suite directory per line, `#` starts a comment; a suite runs on `mps2/an385` (4 MB RAM) when it is past 88 % of `qemu_cortex_m3`'s 64 KB. `check_stale.py` S7 keeps them in step with the `testcase.yaml` files. |
| `run_suites.sh <name> <dir...>` | A targeted run: only the given suite dirs, each on its CI platform (`mps2/an385` if in `suites/mps2.txt`, else qemu_cortex_m3), same environment as `run_all_suites.sh`, then the layer check. Green is `FAIL=0`. |
| `suite_lock.sh <cmd...>` | Runs a command only when no other locked one runs. Use it for every full run: parallel QEMU runs cause false timeouts. |
| `check_cards.py [--root DIR] [--public-release [--write]]` | The `cards/` directory rules CD1..CD5 (pairs and `.card.toml` schema, no key bytes in a dump, `sha256`, the key file git-ignored and untracked, every personal card listed in `docs/CARD_PRIVACY.md`); `--public-release` prints the personal cards, with `--write` it fills the list in `docs/CARD_PRIVACY.md`. |
| `check_release_tree.py [--root DIR] [--manifest F] [--list-excluded]` | The release tree rules R1..R4 of `release/manifest.toml`: R1 an excluded path (expired notes and specs, vendor PDFs, the CI workflows, build output, caches, the key file), R2 a top-level entry the manifest does not ship, R3 a file over `max_file_kb`, R4 a shipped text file that names an excluded document directory. In a git work tree only tracked files count; any other directory is walked. `--list-excluded` prints the tracked files the manifest excludes (the archive and removal list). Exit 0 clean, 1 violations, 2 bad usage. |
| `release/archive.sh OUTDIR [--name N] [--tickets DIR] [--paths-from F]`, `--verify OUTDIR` | Writes the release archive outside the work tree: `N-history.bundle` (every ref), `N-excluded.zip` (every tracked file the release removes: `check_release_tree.py --list-excluded` plus the personal card pairs, and `--tickets DIR` under `tickets/`), `N-excluded.paths`, `SHA256SUMS`; then the restore test (mirror clone, `git fsck`, same refs, commit count and trees; every zip member equal to `git show`). No key file is ever archived. Exit 0 ok, 1 a restore check failed, 2 bad usage. |
| `check_licence.py [--root DIR] [--provenance FILE] [--list]` | The GPL-readiness gate, rules L1..L8: `LICENSE` and the README sentence, one SPDX line per source, build and config file with the id its row in the provenance table (`--provenance`) allows, `.reuse/dep5` or sidecar coverage of data files, upstream copyright lines and modification notices in copied or derived files, the crapto1 row, `CREDITS.md`, `license_config.yml`, our copyright line, and the linked-licence report; `--list` prints every file with the id found. Works on a plain directory (no git). |
| `release/provenance_rows.py [--root DIR]`, `release/relicense.py [--root DIR]` | For files added after the licence switch: the first adds an `independent` row to `docs/PROVENANCE.md` for every source, build and config file without one (and drops rows of removed files); the second gives each file the SPDX id of its row and the copyright line. Run them in that order, review the added rows, then run `check_licence.py`. |
| `check_api_docs.sh [DOXYFILE]` | Runs doxygen on `mimc/Doxyfile` (warnings are errors, output in a temp directory) and prints every warning: an undocumented public function, parameter or return fails the gate. Exit 0 clean, 1 warnings, 2 doxygen not installed. |
| `build_docs.sh [OUT_DIR]` | Builds the documentation site (`docs/conf.py`: Sphinx, Breathe over the Doxygen XML, MyST) as HTML in `OUT_DIR`, warnings as errors. The Python comes from `NFC_DOCS_PYTHON` (a venv with `docs/requirements.txt`; nothing is installed). See `docs/BUILD_AND_TEST.md` section 9. |
| `check_host_layers.py [--root DIR]` | The bench-script layers: HL1 (import rules between the `nfchw` modules, `hw_run.py` and `hw_report.py`; `serial` only in `transport.py`) and HL2 (shell command strings only in `nfchw/commands.py`). |
| `check_nfc_layers.py` | The layer rules R1..R18 (R18 only nfc-stack's public headers; util < protocols < l3 < device/storage/keys < svc < app; R12 the public surface, R13 no test seam in public headers, R14 backticked library names in `API.md` resolve: library names only, not drivers, Zephyr or Flipper names, R15 a protocol's Kconfig symbol only in the protocol layer and the list headers). |
| `check_stale.py [--report] [--rule ID ...] [--comment-only-since REV]` | The staleness rules S1..S14 of `stale_rules.toml` (old paths and names, finished task numbers, old driver pins, ruling ids in product code, removed Kconfig symbols, history banners, CI suite lists, orphan fixtures and scripts, dead links, the retired HW-test method, process words in product comments (S12), phase or task tokens in test names and test file names (S13, S13P), links from kept docs to docs dropped at the cut (S14, a ratchet: it fails only in the docs listed in its `scope_enforced`)). Every rule is `enforce = true` except the S14 ratchet; plans listed under `[active_plans]` are exempt from S2, S4, S6, S10 and S11 (they name files they will create); `--report` lists every rule, its hit count and every hit, exit 0. `--comment-only-since REV` proves a sweep touched only comments. |
| `stale_rules.toml` | The rule table, history-file list, old driver SHAs and removed Kconfig symbols that `check_stale.py` reads. |
| `misra-check.sh` | The MISRA C:2012 run (cppcheck addon); exit 0 is the gate. |
| `cppcheck_misra_13_5_calls.py` | The cppcheck addon `misra-check.sh` loads for Rule 13.5 on calls with side effects in the right operand of `&&` / `||`. |
| `misra_health.py` | The health check of a `misra-check.sh` run: that every file in scope was analysed and the addon rules fired. |
| `scripts/nfc/mf_classic_generate_nfc.py` | Writes the deterministic Flipper-format MIFARE Classic `.nfc` fixtures (1K, 4K, Mini; 4 and 7 byte UIDs). |
| `tests/` | pytest for these scripts: `python3 -m pytest scripts/tests` (no hardware needed). The scripts need Python 3.11+ and its standard library; the tests also need pytest, the one development dependency (`python3 -m pip install pytest`), and the bench scripts pyserial. |

Typical local check before a merge:

```sh
source scripts/ncs-env.sh
scripts/suite_lock.sh scripts/run_all_suites.sh . mycheck
python3 -m pytest scripts/tests
```

## Hardware bench (nRF54LM20 DK)

| Script | What it is for |
|---|---|
| `hw_run.py` | The one way to run a campaign: `hw_run.py --results DIR -- --profile <p>` runs a profile of `hw_replay/profiles.toml` under a watchdog (sleep windows from wall/monotonic drift and wall gaps, stall detection on awake time, wall and awake caps), holds `caffeinate`, writes `run.<n>.json`, runs `hw_report.py` at the end and exits with the verdict code; `--resume` continues an interrupted campaign. |
| `hw_report.py` | Reads the results directories of a run (results.json v2, `run.<n>.json`, `campaign.json`; superseded rows ignored) and writes the case-ID rows, the radio x protocol matrix, the failure, suspect and not-run tables, the five pass criteria and a JSON mirror. It also renders the support matrix. |
| `hw_replay.py` + `hw_replay/` | The stage runner behind every profile, black-box over the `nfc` shell: replays fixture `.nfc` files through every card radio / reader radio pair, real cards across readers, phone (manual) runs, conformance runs, write cases, ping-pong and generation chains. One pair at a time: every other board gets `nfc stop` before each case, so a third coupled radio stays idle. Boards and parties in `hw_replay/boards.toml`, profiles in `hw_replay/profiles.toml`, expected differences and known failures with reasons in `hw_replay/rules.toml`. See `docs/hardware/HOWTO.md`. |
| `hw_bench.sh` | Builds and flashes the DK images (ST25R, NFCT, PN7160, and `--radio three-radio`: one `nfc_shell` image with the ST25R = 0, NFCT = 1, PN7160 on i2c22 = 2, built on the `west.yml` pin of zephyr-nfc-stack). Keeps a private clone of the stack at that pin in `~/.cache/nfc-hw-bench`. Every build is pristine; `flash` refuses a stale or failed build. |
| `nfc_console.py "CMD" ...` | Sends `nfc` shell commands to the DK over serial and prints the replies (quick bench steps by hand). |
| `nfchw/` | The host package of the hardware bench: `transport.py` (serial transport, `Shell`), `commands.py` (the shell command and reply-matcher constants), and later `ids.py`, `diff.py`, `rules.py`, cases. `hw_replay.py` re-exports every moved name. |

## Lessons kept here on purpose

- Do not keep test scripts in `/tmp` or a scratchpad: macOS deletes files there after a few days
  (it removed the old suite scripts on 2026-11-17 and a run then printed nothing).
- Never delete a `build-suites/<name>` or `build-hw/<name>` dir while a run of that name is going.
- One full suite at a time (`suite_lock.sh`).
