# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later
"""hw_report: case-ID rows, the radio x protocol matrix, and the JSON mirror."""

import json
import re
import shutil
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "scripts"))
sys.path.insert(0, str(REPO / "scripts" / "tests"))

import hw_replay  # noqa: E402
import hw_report  # noqa: E402
from hwtest_helpers import REPORT_KEYS  # noqa: E402

D = "scripts/tests/data/hw_report"
R = "scripts/hw_replay/rules.toml"


@pytest.fixture(autouse=True)
def _cwd(monkeypatch):
    monkeypatch.chdir(REPO)


def report_md(tmp_path, dirs=None, name="report.md"):
    out = tmp_path / name
    assert (
        hw_report.main(
            [
                *(dirs or [D]),
                "-o",
                str(out),
                "--json",
                str(tmp_path / "r.json"),
                "--rules",
                R,
            ]
        )
        in (0, 1)
    )
    return out.read_text()


def body(md, heading):
    lines = md.splitlines()
    start = lines.index(f"## {heading}") + 1
    out = []
    for line in lines[start:]:
        if line.startswith("## "):
            break
        if line.strip():
            out.append(line)
    return out


def test_reads_v2(tmp_path, capsys):
    js_path = tmp_path / "r.json"
    out = tmp_path / "r.md"
    assert (
        hw_report.main(
            [
                f"{D}/t2-felica",
                f"{D}/t1-write",
                f"{D}/v2-superseded",
                "-o",
                str(out),
                "--json",
                str(js_path),
                "--rules",
                R,
            ]
        )
        in (0, 1)
    )
    js = json.loads(js_path.read_text())
    assert js["files"] == [
        {
            "path": f"{D}/t1-write/results.json",
            "schema": 2,
            "executed": 8,
            "skipped": 1,
            "superseded": 0,
        },
        {
            "path": f"{D}/t2-felica/results.json",
            "schema": 2,
            "executed": 4,
            "skipped": 10,
            "superseded": 0,
        },
        {
            "path": f"{D}/v2-superseded/results.json",
            "schema": 2,
            "executed": 1,
            "skipped": 0,
            "superseded": 1,
        },
    ]
    ids = {r["case_id"] for r in js["rows"]}
    assert len(ids) == 13
    for cid in ids:
        assert re.match(r"^[a-z-]+:.+@.+$", cid)
    assert {
        "write-refusal:flipper_ours/Ntag215.nfc@dk0/0,dk0/2",
        "write-refusal:flipper_ours/Ntag213_locked.nfc@dk0/0,dk0/2",
        "write:flipper_ours/Ntag215.nfc@dk0/0,dk0/2",
        "read:felica/Felica_lite_v4.nfc@dk0/0,dk0/2",
        "read:type4/Type4_uri.nfc@dk0/0,dk0/2",
    } <= ids


def test_superseded_rows_ignored(tmp_path):
    js_path = tmp_path / "r.json"
    assert (
        hw_report.main(
            [
                f"{D}/v2-superseded",
                "--json",
                str(js_path),
                "-o",
                str(tmp_path / "r.md"),
                "--rules",
                R,
            ]
        )
        in (0, 1)
    )
    js = json.loads(js_path.read_text())
    assert js["rows"] == [
        {"case_id": "read:type4/Type4_uri.nfc@dk0/0,dk0/2", "pass": 3, "runs": 3}
    ]
    assert js["matrix"]["cells"]["Type 4 Tag"] == {
        "dk0/0": {"E": [3, 3]},
        "dk0/2": {"R": [3, 3]},
    }
    assert js["files"][0]["superseded"] == 1
    md = (tmp_path / "r.md").read_text()
    assert "| FeliCa |" not in md
    assert "| Type 4 Tag | E 3/3 (100.0%) | R 3/3 (100.0%) |" in md


HEADINGS = [
    "Verdict",
    "Radio x protocol",
    "New failures",
    "Known failures",
    "Suspect rows",
    "Rows",
    "Chains",
    "Conformance",
    "Soak",
    "Time",
    "Not run",
]


def test_headings_in_fixed_order(tmp_path):
    md = report_md(tmp_path)
    assert [ln[3:] for ln in md.splitlines() if ln.startswith("## ")] == HEADINGS
    assert md.splitlines()[0] == "# Hardware test report"
    for heading in HEADINGS:
        assert body(md, heading), heading
    empty = tmp_path / "empty"
    empty.mkdir()
    out = tmp_path / "empty.md"
    assert hw_report.main([str(empty), "-o", str(out)]) in (0, 1)
    assert [
        ln[3:] for ln in out.read_text().splitlines() if ln.startswith("## ")
    ] == HEADINGS


def test_matrix_felica_cells(tmp_path):
    md = report_md(tmp_path, [f"{D}/t2-felica"])
    assert body(md, "Radio x protocol") == [
        "| protocol | dk0/0 (nfc-st25r) | dk0/2 (nfc-pn7160) |",
        "|---|---|---|",
        "| FeliCa | E 20/20 (100.0%) | R 20/20 (100.0%) |",
        "R = read (radio was the reader), E = emulate (radio was the card), W = write (radio wrote); known failures, suspect rows and chain rows (pingpong, generation) excluded.",
    ]
    data = json.loads((REPO / D / "t2-felica/results.json").read_text())
    rows = [r for r in data["results"] if r["verdict"] != "SKIP"]
    assert sum(r["repeats"]["pass"] for r in rows) == 20
    assert sum(r["repeats"]["runs"] for r in rows) == 20
    js = json.loads((tmp_path / "r.json").read_text())
    assert js["matrix"]["cells"]["FeliCa"] == {
        "dk0/0": {"E": [20, 20]},
        "dk0/2": {"R": [20, 20]},
    }


def test_matrix_roles_and_exclusions(tmp_path):
    md = report_md(
        tmp_path,
        [
            f"{D}/t1-write",
            f"{D}/t2-felica",
            f"{D}/t6-gen",
            f"{D}/v2-superseded",
        ],
    )
    assert body(md, "Radio x protocol") == [
        "| protocol | dk0/0 (nfc-st25r) | dk0/1 (nfc-ce) | dk0/2 (nfc-pn7160) |",
        "|---|---|---|---|",
        "| FeliCa | E 21/21 (100.0%) | - | R 21/21 (100.0%) |",
        "| Mifare Classic | R 1/1 (100.0%); W 1/1 (100.0%) | E 1/1 (100.0%) | - |",
        "| NTAG/Ultralight | E 1/1 (100.0%) | - | R 1/1 (100.0%); W 2/2 (100.0%) |",
        "| Type 4 Tag | E 4/4 (100.0%) | - | R 4/4 (100.0%); W 1/1 (100.0%) |",
        "R = read (radio was the reader), E = emulate (radio was the card), W = write (radio wrote); known failures, suspect rows and chain rows (pingpong, generation) excluded.",
    ]


def test_rows_pass_runs(tmp_path):
    js_path = tmp_path / "r.json"
    assert (
        hw_report.main(
            [
                f"{D}/t2-felica",
                f"{D}/t6-gen",
                "-o",
                str(tmp_path / "r.md"),
                "--json",
                str(js_path),
                "--rules",
                R,
            ]
        )
        in (0, 1)
    )
    js = json.loads(js_path.read_text())
    rows = {r["case_id"]: r for r in js["rows"]}
    assert rows["read:felica/Felica_standard.nfc@dk0/0,dk0/2"]["pass"] == 6
    assert rows["read:felica/Felica_standard.nfc@dk0/0,dk0/2"]["runs"] == 6
    assert rows["generation:felica/Felica_standard.nfc@dk0/0,dk0/2"]["pass"] == 1
    assert rows["generation:felica/Felica_standard.nfc@dk0/0,dk0/2"]["runs"] == 1
    md = (tmp_path / "r.md").read_text()
    rows_body = body(md, "Rows")
    assert rows_body[0] == "Case IDs: 11"
    assert rows_body[1:3] == ["| case ID | pass/runs |", "|---|---|"]
    ids = [ln.split("|")[1].strip() for ln in rows_body[3:14]]
    assert ids == sorted(ids)
    assert len(ids) == 11

    a = tmp_path / "a"
    b = tmp_path / "b"
    shutil.copytree(REPO / D / "t2-felica", a)
    shutil.copytree(REPO / D / "t2-felica", b)
    js2 = tmp_path / "r2.json"
    assert (
        hw_report.main(
            [
                str(a),
                str(b),
                "-o",
                str(tmp_path / "r2.md"),
                "--json",
                str(js2),
                "--rules",
                R,
            ]
        )
        in (0, 1)
    )
    data = json.loads(js2.read_text())
    assert len(data["rows"]) == 4
    assert all(r["pass"] == 10 and r["runs"] == 10 for r in data["rows"])
    assert body((tmp_path / "r2.md").read_text(), "Rows")[0] == "Case IDs: 4"


def test_pass_runs_without_pass_count(tmp_path):
    src = json.loads((REPO / D / "t2-felica/results.json").read_text())
    rows = []
    for i, (verdict, repeats) in enumerate(
        [
            ("PASS", {}),
            ("PASS-EXPECTED", {}),
            ("FAIL-READ", {}),
            ("ERROR", {}),
            ("FLAKY", {"runs": 30, "pass": 27}),
            ("PASS", {"runs": 5, "pass": 5}),
        ]
    ):
        rows.append(
            {
                "fixture": f"x/{chr(97 + i)}.nfc",
                "proto": "FeliCa",
                "card": "dk0/0",
                "reader": "dk0/2",
                "kind": "replay",
                "verdict": verdict,
                "summary": "",
                "repeats": repeats,
            }
        )
    d = tmp_path / "norepeats"
    d.mkdir()
    (d / "results.json").write_text(
        json.dumps(
            {"schema_version": 2, "meta": src["meta"], "results": rows}, indent=1
        )
    )
    js = tmp_path / "r.json"
    assert (
        hw_report.main(
            [str(d), "-o", str(tmp_path / "r.md"), "--json", str(js), "--rules", R]
        )
        in (0, 1)
    )
    got = [(r["pass"], r["runs"]) for r in json.loads(js.read_text())["rows"]]
    assert got == [(1, 1), (1, 1), (0, 1), (0, 1), (27, 30), (5, 5)]


def test_json_matches_markdown(tmp_path):
    js_path = tmp_path / "r.json"
    out = tmp_path / "r.md"
    assert (
        hw_report.main(
            [
                f"{D}/t2-felica",
                f"{D}/t6-gen",
                "-o",
                str(out),
                "--json",
                str(js_path),
                "--rules",
                R,
            ]
        )
        in (0, 1)
    )
    js = json.loads(js_path.read_text())
    assert set(js) == REPORT_KEYS
    assert [(c["id"], c["name"]) for c in js["criteria"]] == [
        (1, "last wrapper invocation completed"),
        (2, "no planned case left unrun"),
        (3, "no new failure, unexpected SKIP or suspect row"),
        (4, "conformance runs all pass"),
        (5, "soak uptime rises, read time steady"),
    ]
    assert all(set(c) == {"id", "name", "result", "detail"} for c in js["criteria"])
    md = out.read_text()
    rows_body = body(md, "Rows")
    md_rows = [
        (ln.split("|")[1].strip(), tuple(ln.split("|")[2].strip().split("/")))
        for ln in rows_body[3:-1]
    ]
    assert [
        (r["case_id"], (str(r["pass"]), str(r["runs"]))) for r in js["rows"]
    ] == md_rows
    assert js["matrix"]["radios"] == ["dk0/0", "dk0/1", "dk0/2"]
    assert js["matrix"]["names"] == {
        "dk0/0": "nfc-st25r",
        "dk0/1": "nfc-ce",
        "dk0/2": "nfc-pn7160",
    }
    for _proto, cells in js["matrix"]["cells"].items():
        for _radio, roles in cells.items():
            for role, (p, n) in roles.items():
                assert f"{role} {p}/{n} (" in md
    assert js["malformed"] == []
    assert rows_body[-1] == "Malformed: none"


def test_case_id_comes_from_hw_replay(tmp_path, monkeypatch):
    assert hw_report.case_id is hw_replay.case_id
    assert hw_report.parse_case_id is hw_replay.parse_case_id
    monkeypatch.setattr(
        hw_report, "case_id", lambda row: "X:" + str(row.get("fixture")) + "@-"
    )
    js = tmp_path / "r.json"
    assert (
        hw_report.main(
            [
                f"{D}/t2-felica",
                "-o",
                str(tmp_path / "r.md"),
                "--json",
                str(js),
                "--rules",
                R,
            ]
        )
        in (0, 1)
    )
    ids = [r["case_id"] for r in json.loads(js.read_text())["rows"]]
    assert ids and all(i.startswith("X:") for i in ids)
    assert len([i for i in ids if not i.startswith("X:real")]) >= 4


def test_empty_dir_all_none(tmp_path):
    empty = tmp_path / "empty"
    empty.mkdir()
    js = tmp_path / "r.json"
    assert (
        hw_report.main([str(empty), "-o", str(tmp_path / "r.md"), "--json", str(js)])
        in (0, 1)
    )
    data = json.loads(js.read_text())
    assert body((tmp_path / "r.md").read_text(), "Radio x protocol") == ["none"]
    assert body((tmp_path / "r.md").read_text(), "Rows") == ["none"]
    assert data["rows"] == [] and data["files"] == []
    assert data["matrix"] == {"radios": [], "names": {}, "cells": {}}
    other = tmp_path / "other"
    other.mkdir()
    (other / "report.md").write_text("x")
    (other / "run.log").write_text("y")
    assert hw_report.main([str(other), "-o", str(tmp_path / "o.md")]) in (0, 1)
    assert body((tmp_path / "o.md").read_text(), "Rows") == ["none"]


def test_malformed_files_listed_not_fatal(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    m = Path("tmp/m")
    shutil.copytree(REPO / D / "t2-felica", m / "t2-felica")
    for name, text in {
        "bad1/results.json": '{"meta": {}, "results": [',
        "bad2/results.json": '{"schema_version": 2, "meta": {}}',
        "bad3/results.json": '{"schema_version": 2, "meta": {}, "results": [{"fixture": "x", "card": "a", "reader": "b"}]}',
        "bad4/campaign.json": "[1, 2",
    }.items():
        p = m / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
    js = tmp_path / "r.json"
    assert (
        hw_report.main(["tmp/m", "-o", str(tmp_path / "r.md"), "--json", str(js)]) in (0, 1)
    )
    data = json.loads(js.read_text())
    assert data["malformed"] == [
        "tmp/m/bad1/results.json",
        "tmp/m/bad2/results.json",
        "tmp/m/bad3/results.json",
        "tmp/m/bad4/campaign.json",
    ]
    rows = body((tmp_path / "r.md").read_text(), "Rows")
    assert (
        rows[-1]
        == "Malformed: tmp/m/bad1/results.json; tmp/m/bad2/results.json; tmp/m/bad3/results.json; tmp/m/bad4/campaign.json"
    )
    assert rows[0] == "Case IDs: 4"


def test_output_streams_and_usage(tmp_path, monkeypatch, capsys):
    assert hw_report.main([f"{D}/t2-felica"]) in (0, 1)
    cap = capsys.readouterr()
    assert cap.out.startswith("# Hardware test report")
    assert cap.err == ""

    out = tmp_path / "o.md"
    assert hw_report.main([f"{D}/t2-felica", "-o", str(out)]) in (0, 1)
    cap = capsys.readouterr()
    assert cap.out == "" and cap.err == "" and out.exists()

    with pytest.raises(SystemExit) as exc:
        hw_report.main([])
    assert exc.value.code == 2
    assert "usage:" in capsys.readouterr().err

    monkeypatch.chdir(tmp_path)
    assert hw_report.main(["tmp/does-not-exist"]) == 2
    assert capsys.readouterr().err == "hw_report: not a directory: tmp/does-not-exist\n"
    odir = Path("tmp/odir")
    odir.mkdir(parents=True)
    js = Path("tmp/js.json")
    assert hw_report.main(["tmp", "-o", "tmp/odir", "--json", str(js)]) == 2
    cap = capsys.readouterr()
    assert cap.err.startswith("hw_report: cannot write tmp/odir: ")
    assert not js.exists()


def test_data_has_no_key_material():
    root = REPO / D
    for p in root.rglob("*"):
        if not p.is_file():
            continue
        text = p.read_text()
        assert "/Users/" not in text
        if p.suffix == ".json":
            data = json.loads(text)

            def walk(o, key=None):
                if isinstance(o, dict):
                    for k, v in o.items():
                        walk(v, k)
                elif isinstance(o, list):
                    for v in o:
                        walk(v, key)
                elif isinstance(o, str) and key not in (
                    "commit",
                    "rules_sha256",
                    "profiles_sha256",
                ):
                    assert not re.search(r"[0-9a-fA-F]{12,}", o), (p, key)
                if key == "rules_file" and isinstance(o, str):
                    assert o.startswith("~/")

            walk(data)
        else:
            assert not re.search(r"[0-9a-fA-F]{12,}", text), p


def test_report_rejects_v1_results(tmp_path):
    d = tmp_path / "old"
    d.mkdir()
    src = json.loads((REPO / D / "t2-felica/results.json").read_text())
    del src["schema_version"]
    (d / "results.json").write_text(json.dumps(src))
    js = tmp_path / "r.json"
    out = tmp_path / "r.md"
    assert hw_report.main([str(d), "-o", str(out), "--json", str(js)]) in (0, 1)
    want = f"{d}/results.json: unsupported format (v1)"
    assert body(out.read_text(), "Rows") == ["none", f"Malformed: {want}"]
    data = json.loads(js.read_text())
    assert data["malformed"] == [want]
    assert data["rows"] == [] and data["files"] == []


def test_report_case_kind_has_no_notes_fallback(tmp_path):
    d = tmp_path / "v2"
    d.mkdir()
    src = json.loads((REPO / D / "t2-felica/results.json").read_text())
    row = dict(src["results"][0], kind="write", notes=["refusal case: another UID"])
    del row["case_kind"]
    row["fixture"] = "x/a.nfc"
    (d / "results.json").write_text(
        json.dumps({"schema_version": 2, "meta": src["meta"], "results": [row]})
    )
    js = tmp_path / "r.json"
    assert (
        hw_report.main([str(d), "-o", str(tmp_path / "r.md"), "--json", str(js)]) in (0, 1)
    )
    ids = [r["case_id"] for r in json.loads(js.read_text())["rows"]]
    assert ids == [f"write:x/a.nfc@{row['card']},{row['reader']}"]


def test_fixtures_are_v2():
    data = REPO / D
    files = sorted(data.rglob("results.json"))
    assert len(files) == 21
    bad = [
        str(f.relative_to(REPO))
        for f in files
        if json.loads(f.read_text()).get("schema_version") != 2
    ]
    assert bad == []
    assert [str(f) for f in data.rglob("*run" + ".meta")] == []


def test_exit_code_follows_the_verdict(tmp_path):
    # FAIL verdict: exit 1. Any other verdict: exit 0.
    assert hw_report.main([f"{D}/skips", "-o", str(tmp_path / "f.md")]) == 1
    assert "Verdict: FAIL" in (tmp_path / "f.md").read_text()
    assert hw_report.main([f"{D}/runs", "-o", str(tmp_path / "p.md")]) == 0
    assert "Verdict: FAIL" not in (tmp_path / "p.md").read_text()
