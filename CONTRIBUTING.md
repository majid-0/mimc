# Contributing to mimc

Thank you for helping. This page says how a change gets in.

## Pull requests

1. Fork the repository and branch from `main`.
2. Keep one topic per pull request, with a short subject line that says what changes
   (`area: what`, for example `mf_classic: refuse a sector trailer with bad access bits`).
3. Open the pull request against `main`. It is squash-merged, so the history stays linear.
4. Say in the description what you changed, why, and which tests you ran.

Bug reports and feature requests go in GitHub issues. Security problems do not: see
[SECURITY.md](SECURITY.md).

## Sign your commits (DCO)

Every commit must carry a `Signed-off-by:` line (`git commit -s`). With it you certify the
[Developer Certificate of Origin 1.1](https://developercertificate.org/): that you wrote the
change, or have the right to submit it under this project's licence.

## Code rules

- C code follows MISRA C:2012 (`docs/MISRA.md`, `scripts/misra-check.sh`) and the style of the
  file you change.
- Write from the specifications and application notes. Do not copy code from other NFC
  implementations (Flipper Zero, Proxmark and crapto1, libnfc, NXP sample code). They are
  references for behaviour and file formats, and a comment may cite them. The one exception is
  `mimc/src/util/mimc_crypto1.c` and `.h`, a credited port of the Crypto1 cipher under
  GPL-3.0-only (see [CREDITS.md](CREDITS.md)); because of it the built image as a whole is
  GPL-3.0-only. Test vectors from a published document are cited data: name the document.
  Flipper `.nfc` files may be copied as data; record the upstream commit of each copy.
- New files are GPL-3.0-or-later and start with our copyright line and an SPDX line. A file
  derived from a GPL-3.0-only source stays GPL-3.0-only. Each new file gets a row in
  [docs/PROVENANCE.md](docs/PROVENANCE.md)
  (`python3 scripts/release/provenance_rows.py` adds it; `python3 scripts/release/relicense.py`
  writes the header).
- Commits, comments and files carry no AI or tool attribution and no `Co-Authored-By` line.
- Comments say why the code does what it does, not its history. Source, Kconfig and build files
  carry no ticket, task or phase references (`scripts/check_stale.py`, rules S2 and S4).
- Layers (`scripts/check_nfc_layers.py`, rules R1 to R18, the table in
  [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)): a file includes only its own or lower layers;
  every source directory has an `API.md` and a `DEFAULTS.md`, and every `MIMC_*` symbol is listed
  in `DEFAULTS.md`; public headers include only `<mimc/...>`; no test seam in
  `mimc/include/**`; every public function has a row in `mimc/include/mimc/API.md`.
- Keys: the Crypto1 code stays confined to its own files, and nothing in the tree recovers keys
  (R9, R10). Keys never appear in logs, test messages or docs; session keys are wiped on every
  exit path.
- No heap and no mutable statics in library code; every context is owned by the caller.
- Each module has a ztest suite under `mimc/tests/` that is listed in `scripts/suites/`; every
  fixture is referenced by a suite, every script is named in `scripts/README.md`, and Markdown
  links resolve (`scripts/check_stale.py`, rules S7 to S10). A script under `scripts/nfc/` comes
  with a pytest in `scripts/tests/`.
- A defect in a radio driver of zephyr-nfc-stack is fixed in the stack and picked up by a new
  pin in `west.yml`. mimc carries no workaround for it.
- Never commit card dumps of real cards, keys, UIDs or serial numbers. `cards/` holds only its
  README in this repository.

## Tests to run

The full set is in [docs/BUILD_AND_TEST.md](docs/BUILD_AND_TEST.md), section 7. At least run:

```bash
python3 -m pip install pytest        # the only Python package the script tests need
python3 -m pytest scripts/tests -q
python3 scripts/check_nfc_layers.py
python3 scripts/check_licence.py
python3 scripts/check_release_tree.py
python3 scripts/check_stale.py
scripts/run_suites.sh <suite> <dir>...   # the Twister suites your change touches
```

A fix comes with a test that fails before it and passes after it.

## Licence of contributions

mimc is GPL-3.0 (see [README.md](README.md), section Licence). By submitting a contribution you
agree that it is licensed under GPL-3.0-or-later, like the rest of our own files; a change to a
GPL-3.0-only file stays GPL-3.0-only.
