# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later
"""hw_report --support: the support matrix from features, evidence, card files and mock record."""

import json
import shutil
import sys
import tomllib
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "scripts"))

import hw_report  # noqa: E402

DATA = REPO / "scripts" / "tests" / "data" / "hw_support"
E1 = "2026-11-21-cards-aaaaaaa.json"
E2 = "2026-11-28-verify-bbbbbbb.json"
E3 = "2026-12-05-verify-ccccccc.json"
MOCK = "mock-2026-11-20-ddddddd.json"
CLONE = "card-clone:cards/tag1.nfc@-,dk0/0"
REPLAY = "card-replay:cards/tag1.nfc@dk0/1,dk0/0"
VERIFY = "card-verify:cards/tag1.nfc@dk0/1,dk0/0"
WRITE = "write:flipper_ours/Ntag215.nfc@dk0/1,dk0/2"
ST_READ = "nfc-st25r:NTAG/Ultralight:read"
CE_EMU = "nfc-ce:NTAG/Ultralight:emulate"
PN_WRITE = "nfc-pn7160:NTAG/Ultralight:write"
PN_READ = "nfc-pn7160:NTAG/Ultralight:read"
NT_SUITES = ["mimc/tests/mf_ultralight", "mimc/tests/pair_ultralight"]


def bench(tmp_path, *files, card=True):
    """tmp evidence and cards dirs holding the named data files."""
    ev, cards = tmp_path / "evidence", tmp_path / "cards"
    shutil.rmtree(ev, ignore_errors=True)
    shutil.rmtree(cards, ignore_errors=True)
    ev.mkdir()
    cards.mkdir()
    for name in files:
        shutil.copy(DATA / "evidence" / name, ev / name)
    if card:
        shutil.copy(DATA / "cards" / "tag1.card.toml", cards / "tag1.card.toml")
    return ev


def case(kind, verdict="PASS", proto="NTAG/Ultralight", p=1, r=1, **kw):
    c = {"case_kind": kind, "protocol": proto, "verdict": verdict, "pass": p}
    return c | {"runs": r, "known": None, "suspect": False} | kw


def edit(ev, name, add=None, drop=()):
    """Add or drop case rows of the evidence file `name` in `ev`."""
    path = ev / name
    rec = json.loads(path.read_text())
    rec["cases"].update(add or {})
    for cid in drop:
        del rec["cases"][cid]
    path.write_text(json.dumps(rec, indent=1, sort_keys=True) + "\n")


def run(tmp_path, capsys, features=DATA / "features.toml", rules=None):
    out = tmp_path / "m.toml"
    extra = ["--rules", str(rules)] if rules else []
    rc = hw_report.main(
        [
            "--support",
            *extra,
            "--features",
            str(features),
            "--evidence-dir",
            str(tmp_path / "evidence"),
            "--cards-dir",
            str(tmp_path / "cards"),
            "-o",
            str(out),
        ]
    )
    cap = capsys.readouterr()
    assert (rc, cap.err) == (0, "")
    return {f["id"]: f for f in tomllib.loads(out.read_text())["feature"]}, cap.out


def ev(kind, file, result, cases):
    return {"kind": kind, "file": file, "result": result, "cases": cases}


def test_levels_from_evidence(tmp_path, capsys):
    bench(tmp_path, E1, MOCK)
    m, _ = run(tmp_path, capsys)
    assert len(m) == 9
    st = m[ST_READ]
    assert (st["level"], st["supported"], st["note"]) == ("real-card", True, "")
    assert (st["commit"], st["date"]) == ("aaaaaaa1", "2026-11-21")
    assert st["evidence"] == [
        ev("real-card", E1, "pass", [CLONE]),
        ev("radio-to-radio", E1, "pass", [REPLAY]),
    ]
    want = {
        CE_EMU: "radio-to-radio",
        PN_WRITE: "radio-to-radio",
        "nfc-st25r:-:clone": "real-card",
        "nfc-ce:-:replay": "radio-to-radio",
        "nfc-st25r:-:verify": "radio-to-radio",
        PN_READ: "mock",
        "nfc-st25r:Type 4 Tag:read": "mock",
        "nfc-ce:Type 4 Tag:emulate": "mock",
    }
    assert {k: m[k]["level"] for k in want} == want
    assert m[PN_WRITE]["evidence"] == [ev("radio-to-radio", E1, "pass", [WRITE])]
    assert m["nfc-st25r:-:verify"]["evidence"] == [
        ev("radio-to-radio", E1, "pass", [VERIFY])
    ]
    for fid in (PN_READ, "nfc-st25r:Type 4 Tag:read"):
        f = m[fid]
        assert (f["supported"], f["commit"], f["date"]) == (
            False,
            "ddddddd",
            "2026-11-20",
        )
        assert f["evidence"] == [ev("mock", MOCK, "pass", f["evidence"][0]["cases"])]
    assert m[PN_READ]["evidence"][0]["cases"] == NT_SUITES
    clone = m["nfc-st25r:-:clone"]["evidence"]
    assert clone == [
        ev("real-card", E1, "pass", [CLONE]),
        ev("radio-to-radio", E1, "pass", [REPLAY]),
    ]
    manual = "write:flipper_ours/Ntag215.nfc@manual/x,dk0/2"
    st_write = "write:flipper_ours/Ntag215.nfc@dk0/1,dk0/0"
    edit(tmp_path / "evidence", E1, {manual: case("write"), st_write: case("write")})
    m, _ = run(tmp_path, capsys)
    assert m[PN_WRITE]["level"] == "radio-to-radio"
    assert m[PN_WRITE]["evidence"] == [
        ev("radio-to-radio", E1, "pass", [WRITE, manual])
    ]
    # a plain write row grants no service
    assert m["nfc-st25r:-:clone"]["evidence"] == clone


def test_known_suspect_skip_never_grant(tmp_path, capsys):
    e = bench(tmp_path, E1, MOCK)
    flaky = "write:flipper_ours/Ntag215.nfc@dk0/0,dk0/2"
    edit(
        e,
        E1,
        {
            flaky: case("write", "FLAKY", p=28, r=30, known="K-F1"),
            "read:ntag/s.nfc@dk0/1,dk0/2": case("read", suspect=True),
            "read:ntag/k.nfc@dk0/1,dk0/2": case("read", "SKIP", p=0, r=0),
        },
    )
    m, _ = run(tmp_path, capsys)
    w = m[PN_WRITE]
    assert (w["level"], w["supported"]) == ("mock", False)
    assert w["note"] == f"known K-F1: {flaky}"
    assert w["evidence"][0] == ev("radio-to-radio", E1, "fail", sorted([flaky, WRITE]))
    assert (m[PN_READ]["level"], m[PN_READ]["note"]) == ("mock", "")
    assert [x["kind"] for x in m[PN_READ]["evidence"]] == ["mock"]
    # a known row of a protocol feature never fails a service
    edit(
        e,
        E1,
        {"card-replay:cards/k.nfc@dk0/1,dk0/0": case("card-replay", known="K-4B")},
    )
    m, _ = run(tmp_path, capsys)
    assert (m["nfc-ce:-:replay"]["level"], m["nfc-ce:-:replay"]["note"]) == (
        "radio-to-radio",
        "",
    )
    assert m[CE_EMU]["note"] == "known K-4B: card-replay:cards/k.nfc@dk0/1,dk0/0"


def test_newest_evidence_decides_and_regression(tmp_path, capsys):
    bench(tmp_path, E1, E2, MOCK)
    m, _ = run(tmp_path, capsys)
    st = m[ST_READ]
    assert (st["level"], st["supported"]) == ("mock", False)
    assert st["note"] == f"regressed in {E2}: {CLONE}"
    assert st["evidence"] == [
        ev("real-card", E2, "fail", [CLONE]),
        ev("radio-to-radio", E2, "fail", [REPLAY]),
        ev("mock", MOCK, "pass", NT_SUITES),
    ]
    e = bench(tmp_path, E1, E2, E3, MOCK)
    assert run(tmp_path, capsys)[0][ST_READ] == st
    e = bench(tmp_path, E1, E3, MOCK)
    assert run(tmp_path, capsys)[0][ST_READ]["level"] == "real-card"
    e = bench(tmp_path, E1, E2, E3, MOCK)
    edit(
        e,
        E3,
        {CLONE: case("card-clone", card_label="tag1"), REPLAY: case("card-replay")},
    )
    st = run(tmp_path, capsys)[0][ST_READ]
    assert (st["level"], st["commit"], st["date"], st["note"]) == (
        "real-card",
        "ccccccc1",
        "2026-12-05",
        "",
    )
    assert [x["file"] for x in st["evidence"]] == [E3, E3]


def test_failure_of_one_kind_keeps_the_other(tmp_path, capsys):
    e = bench(tmp_path, E1, E2, MOCK)
    edit(e, E2, drop=[REPLAY])
    st = run(tmp_path, capsys)[0][ST_READ]
    assert (st["level"], st["supported"]) == ("radio-to-radio", True)
    assert st["note"] == f"regressed in {E2}: {CLONE}"
    assert (st["commit"], st["date"]) == ("aaaaaaa1", "2026-11-21")
    assert st["evidence"] == [
        ev("real-card", E2, "fail", [CLONE]),
        ev("radio-to-radio", E1, "pass", [REPLAY]),
    ]


def test_card_clone_needs_its_card_file(tmp_path, capsys):
    bench(tmp_path, E1, MOCK, card=False)
    st = run(tmp_path, capsys)[0][ST_READ]
    assert st["level"] == "radio-to-radio"
    assert [x["kind"] for x in st["evidence"]] == ["radio-to-radio"]
    card = tmp_path / "cards" / "tag1.card.toml"
    card.write_text(
        (DATA / "cards" / "tag1.card.toml").read_text().replace('"PASS"', '"FAIL"')
    )
    assert run(tmp_path, capsys)[0][ST_READ]["level"] == "radio-to-radio"
    shutil.copy(DATA / "cards" / "tag1.card.toml", card)
    assert run(tmp_path, capsys)[0][ST_READ]["level"] == "real-card"
    other = (DATA / "cards" / "tag1.card.toml").read_text()
    card.write_text(other.replace('"nfc-st25r"', '"nfc-pn7160"'))
    assert run(tmp_path, capsys)[0][ST_READ]["level"] == "radio-to-radio"


def test_manual_reader_grants_real_card_emulate(tmp_path, capsys):
    e = bench(tmp_path, E3, MOCK)
    phone = "read:type4/x.nfc@dk0/1,manual/phone"
    real = "real:tag9@manual/tag9,dk0/0"
    t4 = {"proto": "Type 4 Tag"}
    edit(e, E3, {phone: case("read", **t4), real: case("real", **t4)})
    m, _ = run(tmp_path, capsys)
    ce = m["nfc-ce:Type 4 Tag:emulate"]
    assert (ce["level"], ce["supported"]) == ("real-card", True)
    assert ce["evidence"] == [ev("real-card", E3, "pass", [phone])]
    st = m["nfc-st25r:Type 4 Tag:read"]
    assert st["level"] == "real-card"
    assert st["evidence"] == [ev("real-card", E3, "pass", [real])]
    assert m["nfc-st25r:-:clone"]["evidence"] == [ev("real-card", E3, "pass", [real])]
    assert len(m) == 9 and not any("manual" in k for k in m)
    edit(e, E3, {phone: case("read", "FAIL", p=0, **t4)})
    ce = run(tmp_path, capsys)[0]["nfc-ce:Type 4 Tag:emulate"]
    assert (ce["level"], ce["note"]) == ("mock", f"failed in {E3}: {phone}")


def test_mock_level_and_missing_record(tmp_path, capsys):
    e = bench(tmp_path, MOCK)
    rec = json.loads((e / MOCK).read_text())
    rec["suites"]["mimc/tests/pair_ultralight"] = "FAIL"
    (e / MOCK).write_text(json.dumps(rec))
    m, _ = run(tmp_path, capsys)
    for fid in (ST_READ, CE_EMU, PN_WRITE, PN_READ):
        assert (m[fid]["level"], m[fid]["evidence"]) == ("none", [])
        assert (m[fid]["commit"], m[fid]["date"]) == ("", "")
    t4 = m["nfc-st25r:Type 4 Tag:read"]
    assert (t4["level"], t4["supported"]) == ("mock", False)
    assert t4["evidence"] == [ev("mock", MOCK, "pass", ["mimc/tests/type4"])]
    older = e / "mock-2026-11-30-eeeeeee.json"
    older.write_text(json.dumps(rec | {"date": "2026-11-19", "suites": {}}))
    assert run(tmp_path, capsys)[0]["nfc-st25r:Type 4 Tag:read"]["level"] == "mock"
    older.write_text(json.dumps(rec | {"date": "2026-11-29", "suites": {}}))
    assert run(tmp_path, capsys)[0]["nfc-st25r:Type 4 Tag:read"]["level"] == "none"
    bench(tmp_path)
    m, _ = run(tmp_path, capsys)
    assert {f["level"] for f in m.values()} == {"none"}


def test_deterministic_and_change_lines(tmp_path, capsys):
    e = bench(tmp_path, E1, MOCK)
    _, out = run(tmp_path, capsys)
    assert out.splitlines() == [
        f"nfc-ce:-:replay: none -> radio-to-radio ({REPLAY})",
        f"nfc-ce:NTAG/Ultralight:emulate: none -> radio-to-radio ({REPLAY})",
        "nfc-ce:Type 4 Tag:emulate: none -> mock (-)",
        "nfc-pn7160:NTAG/Ultralight:read: none -> mock (-)",
        f"nfc-pn7160:NTAG/Ultralight:write: none -> radio-to-radio ({WRITE})",
        f"nfc-st25r:-:clone: none -> real-card ({CLONE})",
        f"nfc-st25r:-:verify: none -> radio-to-radio ({VERIFY})",
        f"nfc-st25r:NTAG/Ultralight:read: none -> real-card ({CLONE})",
        "nfc-st25r:Type 4 Tag:read: none -> mock (-)",
    ]
    first = (tmp_path / "m.toml").read_bytes()
    assert first.startswith(
        b"# Copyright 2026 Majid Ahmed\n# SPDX-License-Identifier: GPL-3.0-or-later\n"
    )
    assert b"\nschema = 1\n" in first
    assert run(tmp_path, capsys)[1] == ""
    assert (tmp_path / "m.toml").read_bytes() == first
    shutil.copy(DATA / "evidence" / E2, e / E2)
    assert run(tmp_path, capsys)[1].splitlines() == [
        f"nfc-ce:-:replay: radio-to-radio -> mock ({REPLAY})",
        f"nfc-ce:NTAG/Ultralight:emulate: radio-to-radio -> mock ({REPLAY})",
        f"nfc-st25r:-:clone: real-card -> mock ({CLONE})",
        f"nfc-st25r:NTAG/Ultralight:read: real-card -> mock ({CLONE})",
    ]
    # a feature absent from the existing OUT counts as none
    (tmp_path / "m.toml").write_text("schema = 1\n")
    lines = run(tmp_path, capsys)[1].splitlines()
    assert lines[0] == f"nfc-ce:-:replay: none -> mock ({REPLAY})"
    assert len(lines) == 9


def test_support_errors(tmp_path, capsys):
    def err(*argv):
        rc = hw_report.main(["--support", "-o", str(tmp_path / "m.toml"), *argv])
        return rc, capsys.readouterr().err

    missing = tmp_path / "nope.toml"
    assert err("--features", str(missing)) == (
        2,
        f"hw_report: features file not found: {missing}\n",
    )
    dup = tmp_path / "dup.toml"
    dup.write_text((DATA / "features.toml").read_text() * 2)
    assert err("--features", str(dup)) == (
        2,
        f"hw_report: features: duplicate id '{ST_READ}'\n",
    )
    e = bench(tmp_path, E1)
    rec = json.loads((e / E1).read_text())
    (e / E2).write_text(json.dumps(rec | {"schema": 2}))
    feats = ("--features", str(DATA / "features.toml"), "--evidence-dir", str(e))
    assert err(*feats) == (2, f"hw_report: evidence {E2}: unsupported schema 2\n")
    (e / E2).write_text("{")
    assert err(*feats) == (2, f"hw_report: evidence {E2}: not JSON\n")
    assert err(*feats, str(tmp_path)) == (
        2,
        "hw_report: --support takes no results DIR\n",
    )
    assert not (tmp_path / "m.toml").exists()
    # a missing evidence or cards dir is empty
    rc = hw_report.main(
        [
            "--support",
            "--features",
            str(DATA / "features.toml"),
            "--evidence-dir",
            str(tmp_path / "no-ev"),
            "--cards-dir",
            str(tmp_path / "no-cards"),
            "-o",
            str(tmp_path / "m.toml"),
        ]
    )
    assert (rc, capsys.readouterr().err) == (0, "")
    m = tomllib.loads((tmp_path / "m.toml").read_text())["feature"]
    assert {f["level"] for f in m} == {"none"}


def test_support_defaults_reproduce_the_committed_matrix(tmp_path, capsys, monkeypatch):
    monkeypatch.chdir(tmp_path)
    out = tmp_path / "m.toml"
    assert hw_report.main(["--support", "-o", str(out)]) == 0
    capsys.readouterr()
    committed = REPO / "docs" / "hardware" / "support-matrix.toml"
    assert out.read_bytes() == committed.read_bytes()
    m = {f["id"]: f for f in tomllib.loads(out.read_text())["feature"]}
    f4b = m["nfc-pn7160:ISO14443-4B:emulate"]
    assert (f4b["level"], f4b["note"], "config" in f4b) == ("radio-to-radio", "", False)


def test_card_clone_id_of_case_id_names_the_reader():
    from nfchw.ids import case_id
    from nfchw.support import row_grants

    row = {"case_kind": "card-clone", "fixture": "cards/tag1.nfc"}
    cid = case_id(row | {"card": "-", "reader": "dk0/0"})
    assert cid == CLONE
    radios = {"dk0/0": "nfc-st25r"}
    reads = {"tag1": {"nfc-st25r"}}
    clone = {"protocol": "NTAG/Ultralight", "card_label": "tag1"}
    assert row_grants(cid, clone, radios, reads) == [
        (ST_READ, "real-card"),
        ("nfc-st25r:-:clone", "real-card"),
    ]


# ---- fixture-scoped known rows (R1) and unconfirmed regressions (R2) ----
F = "nfc-ce:NTAG/Ultralight:emulate"
A_ROW = "read:a.nfc@dk0/1,dk0/2"
B_ROW = "read:b.nfc@dk0/1,dk0/2"
X_ROW = "read:x.nfc@dk0/1,dk0/2"
RADIOS = {"dk0/0": "nfc-st25r", "dk0/1": "nfc-ce", "dk0/2": "nfc-pn7160"}


def planted(tmp_path, files, scoped=True, mock=True):
    """tmp dirs with one feature F, the evidence `files` {name: {case id: row}}, rules K-X/K-Y."""
    ev = tmp_path / "evidence"
    shutil.rmtree(ev, ignore_errors=True)
    ev.mkdir()
    (tmp_path / "cards").mkdir(exist_ok=True)
    for i, (name, cases) in enumerate(sorted(files.items())):
        rec = {"schema": 1, "commit": f"c{i}", "date": name[:10], "radios": RADIOS}
        (ev / name).write_text(json.dumps(rec | {"cases": cases}))
    if mock:
        shutil.copy(DATA / "evidence" / MOCK, ev / MOCK)
    feat = tmp_path / "f.toml"
    feat.write_text(
        f'[[feature]]\nid = "{F}"\nradio = "nfc-ce"\nprotocol = "NTAG/Ultralight"\n'
        f'operation = "emulate"\nmock_suites = {json.dumps(NT_SUITES)}\n'
    )
    rules = tmp_path / "rules.toml"
    fx = 'fixtures = ["x.nfc"]\n' if scoped else ""
    tag = "K-X" if scoped else "K-Y"
    rules.write_text(f'[[known]]\nid = "{tag}"\ncase_kinds = ["read"]\n{fx}\n')
    return feat, rules


def planted_run(tmp_path, capsys, files, **kw):
    feat, rules = planted(tmp_path, files, **kw)
    return run(tmp_path, capsys, feat, rules)[0][F]


def three_rows(known="K-X"):
    return {
        A_ROW: case("read"),
        B_ROW: case("read"),
        X_ROW: case("read", "ERROR", p=0, known=known),
    }


def test_fixture_known_row_is_excluded(tmp_path, capsys):
    f = planted_run(tmp_path, capsys, {E1: three_rows()})
    assert (f["level"], f["supported"]) == ("radio-to-radio", True)
    assert f["note"] == f"except {X_ROW} (known K-X)"


def test_unscoped_known_still_denies(tmp_path, capsys):
    f = planted_run(tmp_path, capsys, {E1: three_rows("K-Y")}, scoped=False)
    assert f["level"] != "radio-to-radio"
    assert f["note"] == f"known K-Y: {X_ROW}"


def test_all_rows_known_stays_denied(tmp_path, capsys):
    f = planted_run(tmp_path, capsys, {E1: {X_ROW: three_rows()[X_ROW]}})
    assert (f["level"], f["supported"]) == ("mock", False)
    assert f["note"] == f"except {X_ROW} (known K-X)"


def test_intermittent_regression_is_unconfirmed(tmp_path, capsys):
    bad = {A_ROW: case("read", "FAIL-READ", p=4, r=5)}
    f = planted_run(tmp_path, capsys, {E1: {A_ROW: case("read", p=5, r=5)}, E2: bad})
    assert (f["level"], f["supported"]) == ("radio-to-radio", True)
    assert f["note"] == f"regression unconfirmed in {E2}: {A_ROW}"


def test_full_failure_regresses(tmp_path, capsys):
    bad = {A_ROW: case("read", "FAIL-READ", p=0, r=1)}
    f = planted_run(tmp_path, capsys, {E1: {A_ROW: case("read", p=5, r=5)}, E2: bad})
    assert f["supported"] is False
    assert f["note"] == f"regressed in {E2}: {A_ROW}"


def test_two_failing_files_confirm(tmp_path, capsys):
    bad = {A_ROW: case("read", "FAIL-READ", p=4, r=5)}
    f = planted_run(
        tmp_path,
        capsys,
        {E1: {A_ROW: case("read", p=5, r=5)}, E2: bad, E3: bad},
    )
    assert f["supported"] is False
    assert f["note"] == f"regressed in {E3}: {A_ROW}"
