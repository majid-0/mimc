# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later
"""features.toml, features_from_readme and the mock evidence record."""

import json
import re
import sys
import tomllib
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "scripts"))

import hw_report  # noqa: E402
from nfchw.support import SERVICE_SUITES, features_from_readme  # noqa: E402

DATA = REPO / "scripts" / "tests" / "data" / "hw_support"
SERVICES = ("clone", "replay", "verify")
# Every suite a feature names exists.
ALLOWED_MISSING_SUITES = set()

BLOCKS = """intro text
<!-- nfc-info:st25r -->
```
ISO14443-3A  read:yes  emulate:no  write:no
Aliro  read:yes  emulate:yes  write:no  (CSA Aliro 1.0 (26-42802-001))
Type 4 Tag  read:no  emulate:no  write:yes
```
<!-- nfc-info:nfct -->
```
Mifare Classic  read:no  emulate:yes  write:no
```
<!-- nfc-info:pn7160 -->
```
SLIX  read:no  emulate:no  write:no
```
<!-- nfc-info:other -->
```
EMV  read:yes  emulate:yes  write:yes
```
"""


def test_features_toml_matches_readme():
    shipped = tomllib.loads(
        (REPO / "scripts" / "hw_replay" / "features.toml").read_text()
    )["feature"]
    derived = features_from_readme((REPO / "README.md").read_text())
    ids = [f["id"] for f in shipped]
    assert ids == sorted(ids)
    assert len(set(ids)) == len(ids)
    for f in shipped:
        assert f["id"] == f"{f['radio']}:{f['protocol']}:{f['operation']}", f["id"]
    readme = [f for f in shipped if "config" not in f]
    assert [f["id"] for f in readme] == sorted(f["id"] for f in derived)
    protocol = [f for f in readme if f["protocol"] != "-"]
    assert all(f["operation"] in ("read", "emulate", "write") for f in protocol)
    for radio in ("nfc-st25r", "nfc-ce", "nfc-pn7160"):
        ops = {f["operation"] for f in protocol if f["radio"] == radio}
        want = []
        if "read" in ops:
            want += ["clone", "verify"]
        if "emulate" in ops:
            want.append("replay")
        rows = [f for f in readme if f["radio"] == radio and f["protocol"] == "-"]
        assert sorted(f["operation"] for f in rows) == sorted(want), radio
        assert all(f["mock_suites"] == list(SERVICE_SUITES) for f in rows)
    for f in shipped:
        for suite in f["mock_suites"]:
            if suite in ALLOWED_MISSING_SUITES and not (REPO / suite).is_dir():
                continue
            assert (REPO / suite / "testcase.yaml").is_file(), (f["id"], suite)


def test_every_mock_suite_of_features_toml_exists():
    shipped = tomllib.loads(
        (REPO / "scripts" / "hw_replay" / "features.toml").read_text()
    )["feature"]
    for f in shipped:
        for suite in f["mock_suites"]:
            assert (REPO / suite / "testcase.yaml").is_file(), (f["id"], suite)


def test_features_from_readme_parses_every_block():
    got = features_from_readme(BLOCKS)
    protocol = [f["id"] for f in got if f["protocol"] != "-"]
    assert protocol == [
        "nfc-st25r:ISO14443-3A:read",
        "nfc-st25r:Aliro:read",
        "nfc-st25r:Aliro:emulate",
        "nfc-st25r:Type 4 Tag:write",
        "nfc-ce:Mifare Classic:emulate",
    ]
    services = [f["id"] for f in got if f["protocol"] == "-"]
    assert services == [
        "nfc-st25r:-:clone",
        "nfc-st25r:-:replay",
        "nfc-st25r:-:verify",
        "nfc-ce:-:replay",
    ]
    one = next(f for f in got if f["id"] == "nfc-st25r:Aliro:emulate")
    assert one == {
        "id": "nfc-st25r:Aliro:emulate",
        "radio": "nfc-st25r",
        "protocol": "Aliro",
        "operation": "emulate",
        "mock_suites": ["mimc/tests/nfcs_apps", "mimc/tests/nfcs_families"],
    }
    assert not any("EMV" in f["id"] or "SLIX" in f["id"] for f in got)


def _run(tmp_path, capsys, log, *extra, name="mock.json"):
    out = tmp_path / name
    rc = hw_report.main(["--mock-evidence", str(log), "-o", str(out), *extra])
    return rc, out, capsys.readouterr().err


def test_mock_record_from_run_suites_log(tmp_path, capsys):
    rc, out, err = _run(
        tmp_path,
        capsys,
        DATA / "suites_run_suites.log",
        "--mock-commit",
        "abcdef0",
        "--mock-date",
        "2026-11-21",
    )
    assert (rc, err) == (0, "")
    text = out.read_text()
    assert text.endswith("\n")
    rec = json.loads(text)
    assert rec == {
        "schema": 1,
        "kind": "mock",
        "commit": "abcdef0",
        "date": "2026-11-21",
        "suites": {
            "mimc/tests/emv": "FAIL",
            "mimc/tests/mf_ultralight": "PASS",
            "mimc/tests/pair_ultralight": "FAIL",
            "mimc/tests/type4": "PASS",
        },
    }
    assert text == json.dumps(rec, indent=1, sort_keys=True) + "\n"
    assert re.search(r'^ "commit"', text, re.M)


def test_mock_record_from_run_all_suites_log(tmp_path, capsys):
    rc, out, err = _run(
        tmp_path,
        capsys,
        DATA / "suites_run_all.log",
        "--mock-commit",
        "abcdef0",
        "--mock-date",
        "2026-11-21",
    )
    assert (rc, err) == (0, "")
    assert json.loads(out.read_text())["suites"] == {
        "mimc/tests/emv": "FAIL",
        "mimc/tests/mf_ultralight": "PASS",
        "mimc/tests/pair_ultralight": "PASS",
        "mimc/tests/type4": "PASS",
    }


def test_mock_evidence_errors_and_determinism(tmp_path, capsys):
    empty = tmp_path / "empty.log"
    empty.write_text("")
    trailer = tmp_path / "trailer.log"
    trailer.write_text("layers exit 0\nFAIL=0\n")
    for log in (empty, trailer):
        rc, out, err = _run(tmp_path, capsys, log)
        assert (rc, err) == (2, f"hw_report: no suite lines in {log}\n")
        assert not out.exists()
    rc = hw_report.main(
        ["--mock-evidence", str(DATA / "suites_run_all.log"), str(tmp_path)]
    )
    assert rc == 2
    assert (
        capsys.readouterr().err == "hw_report: --mock-evidence takes no results DIR\n"
    )
    extra = ("--mock-commit", "abcdef0", "--mock-date", "2026-11-21")
    outs = [
        _run(tmp_path, capsys, DATA / "suites_run_all.log", *extra, name=f"{i}.json")[1]
        for i in (1, 2)
    ]
    assert outs[0].read_bytes() == outs[1].read_bytes()


def test_mock_evidence_defaults_stdout_and_unreadable_log(tmp_path, capsys):
    import datetime
    import subprocess

    log = DATA / "suites_run_all.log"
    assert hw_report.main(["--mock-evidence", str(log)]) == 0
    rec = json.loads(capsys.readouterr().out)
    head = subprocess.run(
        ["git", "rev-parse", "--short=7", "HEAD"],
        cwd=REPO,
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()
    assert rec["commit"] == head
    assert re.fullmatch("[0-9a-f]{7}", rec["commit"])
    assert rec["date"] == datetime.date.today().isoformat()
    missing = tmp_path / "nope.log"
    assert hw_report.main(["--mock-evidence", str(missing)]) == 2
    err = capsys.readouterr().err
    assert err.startswith(f"hw_report: cannot read {missing}: ")


def test_parse_suites_log_pass_rule_and_foreign_lines():
    from nfchw.support import parse_suites_log

    text = "\n".join(
        [
            "FAIL mimc/tests/a [qemu_cortex_m3] | 5 of 5",
            "mimc/tests/b [qemu_cortex_m3] | 0 of 0",
            "mimc/tests/c [qemu_cortex_m3] | 7 of 7",
            "mimc/tests/c [qemu_cortex_m3] | 6 of 7",
            "mimc/tests/d [qemu_cortex_m3] | ",
            "mimc/tests/e [qemu_cortex_m3] |",
            "apps/nfc_shell/tests [mps2/an385] | 392 of 392",
            "FAIL=0",
        ]
    )
    assert parse_suites_log(text) == {
        "mimc/tests/a": "FAIL",
        "mimc/tests/b": "FAIL",
        "mimc/tests/c": "FAIL",
        "mimc/tests/d": "FAIL",
        "mimc/tests/e": "FAIL",
    }
    assert parse_suites_log(
        "mimc/tests/c [x] | 6 of 7\nmimc/tests/c [x] | 7 of 7\n"
    ) == {"mimc/tests/c": "PASS"}


LISTEN_ONLY = """<!-- nfc-info:st25r -->
```
ISO14443-3A  read:yes  emulate:yes  write:no
```
<!-- nfc-info:nfct -->
```
ISO14443-3A  read:no  emulate:yes  write:no
NTAG/Ultralight  read:no  emulate:yes  write:no
```
<!-- nfc-info:pn7160 -->
```
ISO14443-3A  read:yes  emulate:no  write:no
```
"""


def _shipped():
    return tomllib.loads(
        (REPO / "scripts" / "hw_replay" / "features.toml").read_text()
    )["feature"]


def test_listen_only_radio_has_no_clone_or_verify_feature():
    services = {
        f["id"] for f in features_from_readme(LISTEN_ONLY) if f["protocol"] == "-"
    }
    assert services == {
        "nfc-st25r:-:clone",
        "nfc-st25r:-:replay",
        "nfc-st25r:-:verify",
        "nfc-ce:-:replay",
        "nfc-pn7160:-:clone",
        "nfc-pn7160:-:verify",
    }
    shipped = _shipped()
    ids = {f["id"] for f in shipped}
    assert "nfc-ce:-:clone" not in ids and "nfc-ce:-:verify" not in ids
    assert "nfc-ce:-:replay" in ids
    for radio in ("nfc-st25r", "nfc-pn7160"):
        assert {f"{radio}:-:{o}" for o in SERVICES} <= ids
    # one row per README row, plus the rows of a bench image only
    derived = features_from_readme((REPO / "README.md").read_text())
    assert len([f for f in shipped if "config" not in f]) == len(derived)


def _readme_check(shipped):
    derived = {f["id"] for f in features_from_readme((REPO / "README.md").read_text())}
    for f in shipped:
        assert ("config" in f) != (f["id"] in derived), f["id"]


def test_config_only_feature():
    # A row that names a bench image (`config`) is never a row of the README, and a row of the
    # README never names one.
    shipped = _shipped()
    _readme_check(shipped)
    stray = {
        "id": "nfc-pn7160:FeliCa:emulate",
        "radio": "nfc-pn7160",
        "protocol": "FeliCa",
        "operation": "emulate",
        "mock_suites": ["mimc/tests/nfcs_nfcbf"],
    }
    try:
        _readme_check(shipped + [stray])
    except AssertionError:
        pass
    else:
        raise AssertionError("a hand row without config passed as a README row")
