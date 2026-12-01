# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later
"""hw_report time, soak and criteria 1/5."""

import json
import shutil
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "scripts"))
sys.path.insert(0, str(REPO / "scripts" / "tests"))

import hw_report  # noqa: E402
import test_hw_report as t5  # noqa: E402

D = "scripts/tests/data/hw_report"
R = "scripts/hw_replay/rules.toml"
META = json.loads((REPO / D / "v2-superseded/results.json").read_text())["meta"]


@pytest.fixture(autouse=True)
def _cwd(monkeypatch):
    monkeypatch.chdir(REPO)


def body(md, heading):
    return t5.body(md, heading)


def report(tmp_path, dirs):
    out = tmp_path / "r.md"
    js = tmp_path / "r.json"
    rc = hw_report.main([*dirs, "-o", str(out), "--json", str(js), "--rules", R])
    return rc, out.read_text(), json.loads(js.read_text())


def crit(md, n):
    return next(ln for ln in body(md, "Verdict") if ln.startswith(f"- Criterion {n} ("))


def mkrun(d, name="run.1.json", **kw):
    d.mkdir(parents=True, exist_ok=True)
    data = {
        "verdict": "completed",
        "exit": 0,
        "child_rc": 0,
        "argv": [],
        "commit": "0123abcd",
        "start": 2000.0,
        "end": 2600.0,
        "wall_s": 600.0,
        "awake_s": 600.0,
        "slept_s": 0.0,
        "sleep_events": [],
        "events": [],
        "invocation": int(name.split(".")[1]),
        "tick_s": 5.0,
    }
    data.update(kw)
    (d / name).write_text(json.dumps(data, indent=1))
    return d


def soak_loop(root, n, started, uptime, means, reset=None):
    d = root / f"loop-{n:03d}"
    d.mkdir(parents=True, exist_ok=True)
    rows = []
    for fx, proto, total in [
        ("felica/Felica_standard.nfc", "FeliCa", means[0]),
        ("type4/Type4_1200.nfc", "Type 4 Tag", means[1]),
    ]:
        rows.append(
            {
                "fixture": fx,
                "proto": proto,
                "card": "dk0/0",
                "reader": "dk0/2",
                "kind": "replay",
                "case_kind": "read",
                "verdict": "PASS",
                "summary": "identical",
                "t_start": started,
                "t_end": started + 1,
                "repeats": {"runs": 1, "pass": 1, "bad": []},
                "timings": {"total": total},
                "notes": [],
            }
        )
    rows.append(
        {
            "fixture": "flipper_ours/Ntag215.nfc",
            "proto": "NTAG/Ultralight",
            "card": "dk0/0",
            "reader": "dk0/2",
            "kind": "write",
            "case_kind": "write",
            "verdict": "PASS",
            "summary": "identical",
            "t_start": started,
            "t_end": started + 1,
            "repeats": {"runs": 1, "pass": 1, "bad": []},
            "timings": {"total": 14.0},
            "notes": [],
        }
    )
    if reset:
        rows.append(reset)
    meta = dict(META)
    meta["started_epoch"] = started
    meta["uptime_ms"] = uptime if isinstance(uptime, dict) else {"dk0": uptime}
    (d / "results.json").write_text(
        json.dumps({"schema_version": 2, "meta": meta, "results": rows}, indent=1)
    )


def test_legacy_meta_ignored(tmp_path):
    d = tmp_path / "old"
    shutil.copytree(REPO / D / "runs", d)
    suffix = "run" + ".meta"
    (d / ("x." + suffix)).write_text("start 1 epoch 1000\nend 2 epoch 2000 rc 0\n")
    (d / suffix).write_text("start 1 epoch 1000\nend 2 epoch 2000 rc 0\n")
    _rc, md, js = report(tmp_path, [str(d)])
    time = body(md, "Time")
    sources = [ln.split("|")[1].strip() for ln in time if ln.startswith(f"| {d}/")]
    assert sources == [f"{d}/run.1.json", f"{d}/run.2.json"]
    assert suffix not in "\n".join(time)
    assert time[-1] == "Malformed: none"
    assert js["time"]["malformed"] == []
    assert [r["source"] for r in js["time"]["rows"]] == sources


def test_time_excludes_sleep_and_sums_invocations(tmp_path):
    _rc, md, _ = report(tmp_path, [f"{D}/runs"])
    assert body(md, "Time") == [
        "| source | invocation | verdict | wall s | awake s | slept s |",
        "|---|---|---|---|---|---|",
        f"| {D}/runs/run.1.json | 1 | host-slept | 700 | 400 | 300 |",
        f"| {D}/runs/run.2.json | 2 | completed | 600 | 600 | 0 |",
        "Total: wall 1300 s, awake 1000 s, slept 300 s",
        f"Not completed: {D}/runs/run.1.json (host-slept)",
        "Malformed: none",
    ]

    b = tmp_path / "b"
    b.mkdir()
    data = json.loads((REPO / D / "runs/run.1.json").read_text())
    data["awake_s"] = 999.0
    (b / "run.1.json").write_text(json.dumps(data))
    (b / "run.2.json").write_text((REPO / D / "runs/run.2.json").read_text())
    _rc, md, _ = report(tmp_path, [str(b)])
    assert "Total: wall 1300 s, awake 1000 s, slept 300 s" in body(md, "Time")


def test_criterion_1_last_invocation(tmp_path):
    _rc, md, js = report(tmp_path, [f"{D}/runs"])
    assert crit(md, 1) == (
        f"- Criterion 1 (last wrapper invocation completed): PASS (last: {D}/runs/run.2.json completed; earlier: {D}/runs/run.1.json host-slept)"
    )
    assert js["criteria"][0] == {
        "id": 1,
        "name": "last wrapper invocation completed",
        "result": "PASS",
        "detail": f"last: {D}/runs/run.2.json completed; earlier: {D}/runs/run.1.json host-slept",
    }

    b = tmp_path / "b"
    b.mkdir()
    (b / "run.1.json").write_text((REPO / D / "runs/run.1.json").read_text())
    data = json.loads((REPO / D / "runs/run.2.json").read_text())
    data.update(verdict="stalled", exit=67)
    (b / "run.2.json").write_text(json.dumps(data))
    _rc, md, _ = report(tmp_path, [str(b)])
    assert crit(md, 1).endswith(
        f"FAIL (last: {b}/run.2.json stalled; earlier: {b}/run.1.json host-slept)"
    )
    assert "Verdict: FAIL" in body(md, "Verdict")

    c = mkrun(tmp_path / "c")
    _rc, md, _ = report(tmp_path, [str(c)])
    assert crit(md, 1).endswith(f"PASS (last: {c}/run.1.json completed; earlier: none)")

    d = mkrun(tmp_path / "d")
    data = json.loads((REPO / D / "runs/run.2.json").read_text())
    data.update(
        verdict=None, exit=None, end=None, wall_s=None, slept_s=None, awake_s=None
    )
    (d / "run.2.json").write_text(json.dumps(data))
    _rc, md, _ = report(tmp_path, [str(d)])
    assert crit(md, 1).endswith(
        f"FAIL (last: {d}/run.2.json incomplete; earlier: {d}/run.1.json completed)"
    )
    assert f"| {d}/run.2.json | 2 | incomplete | - | - | - |" in body(md, "Time")
    assert "Malformed: none" in body(md, "Time")

    for verdict in ("capped-wall", "capped-awake", "refused", "crashed", "host-slept"):
        e = mkrun(tmp_path / verdict / "e", verdict=verdict)
        _rc, md, _ = report(tmp_path / verdict, [str(e)])
        assert crit(md, 1).endswith(
            f"FAIL (last: {e}/run.1.json {verdict}; earlier: none)"
        )


def test_run_json_numeric_order_and_incomplete_verdict(tmp_path):
    n = tmp_path / "n"
    n.mkdir()
    (n / "run.2.json").write_text(
        json.dumps(
            {
                "verdict": "completed",
                "exit": 0,
                "wall_s": 1.0,
                "slept_s": 0.0,
                "invocation": 2,
            }
        )
    )
    (n / "run.9.json").write_text(
        json.dumps(
            {
                "verdict": "completed",
                "exit": 0,
                "wall_s": 1.0,
                "slept_s": 0.0,
                "invocation": 9,
            }
        )
    )
    (n / "run.10.json").write_text(
        json.dumps(
            {
                "verdict": "stalled",
                "exit": 67,
                "wall_s": 1.0,
                "slept_s": 0.0,
                "invocation": 10,
            }
        )
    )
    _rc, md, _ = report(tmp_path, [str(n)])
    assert crit(md, 1).endswith(
        f"FAIL (last: {n}/run.10.json stalled; earlier: {n}/run.2.json completed, {n}/run.9.json completed)"
    )
    rows = [ln for ln in body(md, "Time") if ln.startswith(f"| {n}/")]
    assert [ln.split("|")[1].strip() for ln in rows] == [
        f"{n}/run.2.json",
        f"{n}/run.9.json",
        f"{n}/run.10.json",
    ]


def test_no_run_json_is_unknown_and_fail(tmp_path):
    for dirs, _label in [
        ([f"{D}/t2-felica"], "tmp/a"),
        ([f"{D}/runs", f"{D}/t2-felica"], "tmp/b"),
    ]:
        _rc, md, js = report(tmp_path, dirs)
        assert crit(md, 1).endswith("unknown (no run.json)")
        assert js["criteria"][0] == {
            "id": 1,
            "name": "last wrapper invocation completed",
            "result": "unknown",
            "detail": "no run.json",
        }
        assert js["verdict"] == "FAIL"
        assert "Verdict: FAIL" in body(md, "Verdict")


def test_malformed_run_json_listed(tmp_path):
    r = tmp_path / "r"
    r.mkdir()
    (r / "run.1.json").write_text('{"verdict": "comp')
    (r / "run.2.json").write_text("[1]")
    (r / "run.3.json").write_text(
        json.dumps({"verdict": "completed", "invocation": 3, "wall_s": 1.0})
    )
    (r / "run.4.json").write_text(
        json.dumps(
            {"verdict": "completed", "invocation": 4, "wall_s": 1.0, "slept_s": 0.0}
        )
    )
    _rc, md, _ = report(tmp_path, [str(r)])
    assert f"Malformed: {r}/run.1.json; {r}/run.2.json; {r}/run.3.json" in body(
        md, "Time"
    )
    rows = [ln for ln in body(md, "Time") if ln.startswith(f"| {r}/")]
    assert len(rows) == 1 and "run.4.json" in rows[0]
    assert crit(md, 1).endswith(f"PASS (last: {r}/run.4.json completed; earlier: none)")


def test_time_per_stage_rows(tmp_path):
    s = tmp_path / "s"
    (s / "reads").mkdir(parents=True)
    (s / "writes").mkdir()
    (s / "campaign.json").write_text(
        json.dumps(
            {
                "profile": "p",
                "profiles_sha256": "0",
                "commit": "0123abcd",
                "stages": [
                    {
                        "id": "reads",
                        "status": "complete",
                        "planned": [],
                        "dir": "reads",
                    },
                    {
                        "id": "writes",
                        "status": "failed",
                        "planned": [],
                        "dir": "writes",
                    },
                ],
            },
            indent=1,
        )
    )
    for sid, start, end in (("reads", 1000.0, 1700.0), ("writes", 1800.0, None)):
        meta = dict(META)
        meta["started_epoch"] = start
        meta["ended_epoch"] = end
        (s / sid / "results.json").write_text(
            json.dumps({"schema_version": 2, "meta": meta, "results": []}, indent=1)
        )
    mkrun(
        s,
        "run.1.json",
        wall_s=1000.0,
        slept_s=400.0,
        sleep_events=[
            {"start": 1200.0, "end": 1500.0, "seconds": 300.0, "signal": "drift"},
            {"start": 1650.0, "end": 1750.0, "seconds": 100.0, "signal": "gap"},
        ],
    )
    _rc, md, _ = report(tmp_path, [str(s)])
    lines = [ln for ln in body(md, "Time") if ln.startswith("| ")]
    assert lines[1:] == [
        f"| {s}/run.1.json | 1 | completed | 1000 | 600 | 400 |",
        "| stage reads | - | complete | 700 | 350 | 350 |",
        "| stage writes | - | failed | - | - | - |",
    ]
    assert "Total: wall 1000 s, awake 600 s, slept 400 s" in body(md, "Time")


def test_soak_section_and_criterion_5(tmp_path):
    _rc, md, js = report(tmp_path, [f"{D}/soak"])
    assert body(md, "Soak") == [
        "| loop | dir | uptime dk0 ms | read mean s | reads |",
        "|---|---|---|---|---|",
        f"| 1 | {D}/soak/loop-001 | 16300000 | 7.50 | 2 |",
        f"| 2 | {D}/soak/loop-002 | 16900000 | 7.50 | 2 |",
        f"| 3 | {D}/soak/loop-003 | 17500000 | 7.50 | 2 |",
    ]
    assert crit(md, 5).endswith("PASS (3 loops, uptime rising, read mean +0.0%)")
    assert js["soak"]["change_pct"] == 0.0

    _rc, md, _ = report(tmp_path, [f"{D}/soak-reset"])
    assert crit(md, 5).endswith(
        "FAIL (uptime dropped at loop 3 on dk0: 16900000 -> 5000)"
    )
    assert "Verdict: FAIL" in body(md, "Verdict")
    assert "soak-reset:dk0@-" in "\\n".join(body(md, "New failures"))


def test_criterion_5_boundaries(tmp_path):
    def make(name, means, uptimes):
        root = tmp_path / name / "soak"
        for i, (mean, up) in enumerate(zip(means, uptimes), 1):
            soak_loop(root, i, 1000.0 * i, up, (mean, mean))
        return tmp_path / name

    cases = [
        (
            "a",
            [10.0, 10.0, 11.0],
            [100, 200, 300],
            "PASS (3 loops, uptime rising, read mean +10.0%)",
        ),
        (
            "b",
            [10.0, 10.0, 11.01],
            [100, 200, 300],
            "FAIL (read mean +10.1%, limit +10%)",
        ),
        (
            "c",
            [10.0, 10.0, 10.0],
            [100, 100, 200],
            "FAIL (uptime did not rise at loop 2 on dk0: 100 -> 100)",
        ),
        ("d", [10.0], [100], "PASS (1 loop, uptime rising, read mean n/a)"),
        (
            "e",
            [10.0] * 7 + [11.5] * 5,
            [100 * (i + 1) for i in range(12)],
            "FAIL (read mean +15.0%, limit +10%)",
        ),
        (
            "f",
            # window means 10.0 and 10.9; the single first/last loops (9.0, 11.8) would be +31%
            [9.0, 10.0, 10.0, 10.0, 11.0] + [99.0] * 2 + [10.0, 10.9, 10.9, 10.9, 11.8],
            [100 * (i + 1) for i in range(12)],
            "PASS (12 loops, uptime rising, read mean +9.0%)",
        ),
    ]
    for name, means, ups, want in cases:
        if name == "e":
            means = [10.0] * 5 + [10.0] * 2 + [11.5] * 5
        root = make(name, means, ups)
        _rc, md, _ = report(tmp_path / name, [str(root / "soak")])
        assert crit(md, 5).endswith(want), (name, crit(md, 5))


def test_soak_reset_row_and_order_by_started_epoch(tmp_path):
    root = tmp_path / "o"
    soak_loop(root, 2, 1000.0, 100, (5.0, 5.0))
    soak_loop(root, 1, 2000.0, 200, (5.0, 5.0))
    # rename so path order is opposite to epoch order
    (root / "loop-001").rename(root / "loop-a")
    (root / "loop-002").rename(root / "loop-b")
    _rc, md, _ = report(tmp_path, [str(root)])
    lines = [ln for ln in body(md, "Soak") if ln.startswith("| ")]
    assert [ln.split("|")[1].strip() for ln in lines[1:]] == ["1", "2"]
    assert "loop-b" in lines[1] and "loop-a" in lines[2]
    assert crit(md, 5).endswith("PASS (2 loops, uptime rising, read mean +0.0%)")
    reset = {
        "kind": "soak-reset",
        "case_kind": "soak-reset",
        "fixture": "dk0",
        "card": "-",
        "reader": "-",
        "proto": None,
        "verdict": "ERROR",
        "summary": "reset detected",
        "t_start": 2000.0,
        "t_end": 2001.0,
        "known": None,
        "repeats": {
            "runs": 1,
            "pass": 0,
            "bad": [{"verdict": "ERROR", "summary": "reset detected"}],
        },
        "timings": {},
        "notes": [],
    }
    p = root / "loop-a/results.json"
    data = json.loads(p.read_text())
    data["results"].append(reset)
    p.write_text(json.dumps(data, indent=1))
    _rc, md, _ = report(tmp_path, [str(root)])
    assert crit(md, 5).endswith("FAIL (soak-reset row ERROR: reset detected)")


def test_criterion_5_na_without_soak(tmp_path):
    _rc, md, js = report(tmp_path, [f"{D}/t2-felica"])
    assert body(md, "Soak") == ["none"]
    assert crit(md, 5).endswith("N/A (no soak loops)")
    assert js["criteria"][4]["result"] == "N/A"

    d = tmp_path / "p"
    d.mkdir()
    campaign = {
        "profile": "p",
        "profiles_sha256": "0",
        "commit": "0123abcd",
        "stages": [
            {
                "id": "a",
                "status": "todo",
                "planned": ["read:type4/Type4_1200.nfc@dk0/0,dk0/2"],
                "dir": "a",
            }
        ],
    }
    (d / "campaign.json").write_text(json.dumps(campaign, indent=1))
    _rc, md, _ = report(tmp_path, [str(d)])
    assert crit(md, 5).endswith("N/A (no soak loops)")


def test_verdict_pass_only_when_all_five_hold(tmp_path):
    d = tmp_path / "ok"
    (d / "reads").mkdir(parents=True)
    (d / "run.1.json").write_text(
        json.dumps(
            {
                "verdict": "completed",
                "exit": 0,
                "wall_s": 1.0,
                "slept_s": 0.0,
                "invocation": 1,
            }
        )
    )
    (d / "campaign.json").write_text(
        json.dumps(
            {
                "profile": "p",
                "profiles_sha256": "0",
                "commit": "0123abcd",
                "stages": [
                    {
                        "id": "reads",
                        "status": "complete",
                        "planned": ["read:type4/Type4_uri.nfc@dk0/0,dk0/2"],
                        "dir": "reads",
                    }
                ],
            },
            indent=1,
        )
    )
    meta = dict(META)
    meta["started_epoch"] = 1000.0
    meta["ended_epoch"] = 1010.0
    (d / "reads/results.json").write_text(
        json.dumps(
            {
                "schema_version": 2,
                "meta": meta,
                "results": [
                    {
                        "fixture": "type4/Type4_uri.nfc",
                        "proto": "Type 4 Tag",
                        "card": "dk0/0",
                        "reader": "dk0/2",
                        "kind": "replay",
                        "case_kind": "read",
                        "verdict": "PASS",
                        "summary": "identical",
                        "t_start": 1000.0,
                        "t_end": 1001.0,
                        "repeats": {"runs": 1, "pass": 1, "bad": []},
                        "timings": {},
                    }
                ],
            },
            indent=1,
        )
    )
    _rc, md, js = report(tmp_path, [str(d)])
    results = [c["result"] for c in js["criteria"]]
    assert results == ["PASS", "PASS", "PASS", "N/A", "N/A"]
    assert "Verdict: PASS" in body(md, "Verdict")
    assert js["verdict"] == "PASS"

    for change in ("run", "row", "missing"):
        b = tmp_path / change
        b.mkdir()
        for p in d.iterdir():
            if p.is_dir():
                (b / p.name).mkdir()
                for q in p.iterdir():
                    (b / p.name / q.name).write_text(q.read_text())
            else:
                (b / p.name).write_text(p.read_text())
        if change == "run":
            data = json.loads((b / "run.1.json").read_text())
            data["verdict"] = "crashed"
            (b / "run.1.json").write_text(json.dumps(data))
        elif change == "row":
            data = json.loads((b / "reads/results.json").read_text())
            data["results"][0]["verdict"] = "ERROR"
            (b / "reads/results.json").write_text(json.dumps(data))
        else:
            data = json.loads((b / "reads/results.json").read_text())
            data["results"] = []
            (b / "reads/results.json").write_text(json.dumps(data))
        _rc, md, js = report(tmp_path / change, [str(b)])
        assert js["verdict"] == "FAIL", change


def test_time_row_for_a_stalled_hw_run(tmp_path):
    d = tmp_path / "D"
    d.mkdir()
    (d / "run.1.json").write_text(
        json.dumps(
            {
                "verdict": "stalled",
                "exit": 67,
                "invocation": 1,
                "wall_s": 30.0,
                "awake_s": 30.0,
                "slept_s": 0.0,
                "sleep_events": [],
                "events": [{"t": 1.0, "what": "stall"}],
                "tick_s": 0.2,
            }
        )
    )
    (d / "results.json").write_text(
        json.dumps(
            {
                "schema_version": 2,
                "meta": META,
                "results": [
                    {
                        "fixture": "x/a.nfc",
                        "proto": "FeliCa",
                        "card": "dk0/0",
                        "reader": "dk0/2",
                        "kind": "replay",
                        "case_kind": "read",
                        "verdict": "PASS",
                        "summary": "identical",
                        "t_start": 1.0,
                        "t_end": 2.0,
                        "repeats": {"runs": 1, "pass": 1, "bad": []},
                        "timings": {},
                    }
                ],
            },
            indent=1,
        )
    )
    _rc, md, js = report(tmp_path, [str(d)])
    lines = [ln for ln in body(md, "Time") if ln.startswith("| ")]
    assert lines[1] == f"| {d}/run.1.json | 1 | stalled | 30 | 30 | 0 |"
    assert js["time"]["invocations"][0] == {
        "source": f"{d}/run.1.json",
        "invocation": 1,
        "verdict": "stalled",
        "wall_s": 30.0,
        "awake_s": 30.0,
        "slept_s": 0.0,
    }


def _reset_row(summary="kernel uptime timed out"):
    return {
        "kind": "soak-reset",
        "case_kind": "soak-reset",
        "fixture": "dk1",
        "card": "-",
        "reader": "-",
        "proto": None,
        "verdict": "ERROR",
        "summary": summary,
        "t_start": 2000.0,
        "t_end": 2001.0,
        "known": None,
        "repeats": {
            "runs": 1,
            "pass": 0,
            "bad": [{"verdict": "ERROR", "summary": summary}],
        },
        "timings": {},
        "notes": [],
    }


def test_soak_two_boards_columns_and_criterion_5(tmp_path):
    root = tmp_path / "s"
    for i, (a, b) in enumerate([(100, 500), (200, 600), (300, 700)], 1):
        soak_loop(root, i, 1000.0 * i, {"dk1": b, "dk0": a}, (5.0, 5.0))
    _rc, md, js = report(tmp_path, [str(root)])
    assert body(md, "Soak") == [
        "| loop | dir | uptime dk0 ms | uptime dk1 ms | read mean s | reads |",
        "|---|---|---|---|---|---|",
        f"| 1 | {root}/loop-001 | 100 | 500 | 5.00 | 2 |",
        f"| 2 | {root}/loop-002 | 200 | 600 | 5.00 | 2 |",
        f"| 3 | {root}/loop-003 | 300 | 700 | 5.00 | 2 |",
    ]
    assert crit(md, 5).endswith("PASS (3 loops, uptime rising, read mean +0.0%)")
    assert js["soak"]["loops"][2]["uptime_ms"] == {"dk0": 300, "dk1": 700}


def test_soak_second_board_drop_fails_naming_board(tmp_path):
    root = tmp_path / "s"
    for i, (a, b) in enumerate([(100, 500), (200, 600), (300, 50)], 1):
        soak_loop(root, i, 1000.0 * i, {"dk0": a, "dk1": b}, (5.0, 5.0))
    _rc, md, js = report(tmp_path, [str(root)])
    assert crit(md, 5).endswith("FAIL (uptime dropped at loop 3 on dk1: 600 -> 50)")
    assert js["verdict"] == "FAIL"
    # equal on the second board is "did not rise"
    root2 = tmp_path / "t"
    for i, (a, b) in enumerate([(100, 500), (200, 500)], 1):
        soak_loop(root2, i, 1000.0 * i, {"dk0": a, "dk1": b}, (5.0, 5.0))
    _rc, md, _ = report(tmp_path, [str(root2)])
    assert crit(md, 5).endswith(
        "FAIL (uptime did not rise at loop 2 on dk1: 500 -> 500)"
    )


def test_soak_null_uptime_skipped_and_reset_row_fails(tmp_path):
    root = tmp_path / "s"
    ups = [(100, 500), (200, None), (300, 700)]
    for i, (a, b) in enumerate(ups, 1):
        soak_loop(
            root,
            i,
            1000.0 * i,
            {"dk0": a, "dk1": b},
            (5.0, 5.0),
            reset=_reset_row() if i == 2 else None,
        )
    _rc, md, _ = report(tmp_path, [str(root)])
    assert body(md, "Soak")[2:] == [
        f"| 1 | {root}/loop-001 | 100 | 500 | 5.00 | 2 |",
        f"| 2 | {root}/loop-002 | 200 | - | 5.00 | 2 |",
        f"| 3 | {root}/loop-003 | 300 | 700 | 5.00 | 2 |",
    ]
    assert crit(md, 5).endswith("FAIL (soak-reset row ERROR: kernel uptime timed out)")
    # without the reset row the null is only skipped, never compared
    root2 = tmp_path / "t"
    for i, (a, b) in enumerate(ups, 1):
        soak_loop(root2, i, 1000.0 * i, {"dk0": a, "dk1": b}, (5.0, 5.0))
    _rc, md, _ = report(tmp_path, [str(root2)])
    assert crit(md, 5).endswith("PASS (3 loops, uptime rising, read mean +0.0%)")


def test_new_failure_in_a_stage_keeps_criterion_1_and_time(tmp_path):
    """A new-failure row must not change which dirs criterion 1 and Time read."""
    top = mkrun(tmp_path / "campaign")
    stage = top / "reads"
    stage.mkdir()
    shutil.copy(REPO / D / "flaky/results.json", stage / "results.json")
    _rc, md, _ = report(tmp_path, [str(top)])
    assert body(md, "New failures") != ["none"]
    assert crit(md, 1).endswith(
        f"PASS (last: {top}/run.1.json completed; earlier: none)"
    )
    assert f"| {top}/run.1.json | 1 | completed | 600 | 600 | 0 |" in md
