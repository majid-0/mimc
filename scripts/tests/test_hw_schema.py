# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later
"""results.json v2: meta, row times/repeats, incremental and atomic writes, signals."""

import json
import os
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import hw_replay as hr  # noqa: E402
import nfchw.cases.common  # noqa: E402
from hwtest_helpers import (  # noqa: E402
    results_meta,
    RULES,
    UL11,
    cfg_file,
    mkargs,
    results_json,
)
from hwtest_helpers import two_radio_setup as setup  # noqa: E402

REPO = Path(__file__).resolve().parents[2]


# ---- tests


def test_schema_version_and_meta(tmp_path):
    fx, _, _, shells = setup(tmp_path, {"a.nfc": UL11})
    assert hr.run(mkargs(tmp_path, fx, cfg_file(tmp_path)), shells) == 0
    d = results_json(tmp_path)
    assert d["schema_version"] == 2
    m = d["meta"]
    assert m["started"] <= m["ended"]
    assert m["partial"] is False
    assert isinstance(m["argv"], list)
    assert len(m["rules_sha256"]) == 64
    assert m["profile"] is None and m["stage"] is None


def test_started_is_the_start(tmp_path, monkeypatch):
    fx, _, _, shells = setup(tmp_path, {"a.nfc": UL11})
    stamps = iter([1000.0 + i for i in range(20)])
    monkeypatch.setattr(nfchw.cases.common, "_wall_now", lambda: next(stamps, 2000.0))
    assert hr.run(mkargs(tmp_path, fx, cfg_file(tmp_path)), shells) == 0
    d = results_json(tmp_path)
    assert d["meta"]["started_epoch"] == 1000.0
    rows = [r for r in d["results"] if r["verdict"] != "SKIP"]
    assert rows and rows[0]["t_start"] > d["meta"]["started_epoch"]


def test_row_times_match_patched_clock(tmp_path, monkeypatch):
    """Row times equal the clock values returned at each case's start and end.

    The heartbeat adds `_wall_now` calls between them, so the patched clock records the
    caller: `run` is the run start and the per-case start, `stamp` is the per-case end.
    Scope of this change extended on review.
    """
    fx, _, _, shells = setup(
        tmp_path,
        {
            "a.nfc": UL11,
            "b.nfc": UL11.replace("04 01 02 03 04 05 06", "04 0A 0B 0C 0D 0E 0F"),
        },
    )
    ticks = iter(1000.0 + i for i in range(100))
    calls = []

    def clock():
        v = next(ticks)
        calls.append((sys._getframe(1).f_code.co_name, v))
        return v

    monkeypatch.setattr(nfchw.cases.common, "_wall_now", clock)
    assert hr.run(mkargs(tmp_path, fx, cfg_file(tmp_path)), shells) == 0
    d = results_json(tmp_path)
    rows = [r for r in d["results"] if r["verdict"] != "SKIP"]
    starts = [v for name, v in calls if name == "run"]
    ends = [v for name, v in calls if name == "stamp"]
    assert d["meta"]["started_epoch"] == starts[0]
    assert [r["t_start"] for r in rows] == starts[1 : 1 + len(rows)]
    assert [r["t_end"] for r in rows] == ends[: len(rows)]
    assert d["meta"]["ended_epoch"] > rows[-1]["t_end"]


def test_rows_have_times_and_repeats(tmp_path):
    fx, _, _, shells = setup(
        tmp_path,
        {
            "a.nfc": UL11,
            "b.nfc": UL11.replace("04 01 02 03 04 05 06", "04 0A 0B 0C 0D 0E 0F"),
        },
    )
    assert hr.run(mkargs(tmp_path, fx, cfg_file(tmp_path)), shells) == 0
    d = results_json(tmp_path)
    for row in d["results"]:
        assert row["t_start"] <= row["t_end"]
        assert row["t_start"] >= d["meta"]["started_epoch"]
        assert row["t_end"] <= d["meta"]["ended_epoch"]
        assert set(row["repeats"]) == {"runs", "pass", "bad"}
    rows = [r for r in d["results"] if r["verdict"] != "SKIP"]
    assert len(rows) == 2
    assert rows[0]["t_start"] < rows[1]["t_start"]
    passed = [r for r in d["results"] if r["verdict"] == "PASS"]
    assert passed and passed[0]["repeats"] == {"runs": 1, "pass": 1, "bad": []}


def test_single_failing_run_has_one_bad(tmp_path):
    fx, w, _, shells = setup(tmp_path, {"a.nfc": UL11})
    w.fail_read = True
    assert hr.run(mkargs(tmp_path, fx, cfg_file(tmp_path)), shells) == 1
    row = [r for r in results_json(tmp_path)["results"] if r["verdict"] != "SKIP"][0]
    assert row["repeats"]["runs"] == 1 and row["repeats"]["pass"] == 0
    assert len(row["repeats"]["bad"]) == 1
    assert set(row["repeats"]["bad"][0]) == {"verdict", "summary"}
    assert row["repeats"]["bad"][0]["verdict"] == row["verdict"]


def test_flaky_keeps_every_bad_run(tmp_path):
    outs = [
        hr.Result("a.nfc", "NTAG/Ultralight", "dk0/1", "dk0/0", "FAIL-READ", "one"),
        hr.Result("a.nfc", "NTAG/Ultralight", "dk0/1", "dk0/0", "ERROR", "two"),
        hr.Result("a.nfc", "NTAG/Ultralight", "dk0/1", "dk0/0", "PASS", ""),
    ]
    merged = hr.merge_repeats(outs)
    hr.write_reports(
        tmp_path / "res",
        [merged],
        results_meta(),
        RULES,
    )
    row = results_json(tmp_path)["results"][0]
    assert row["verdict"] == "FLAKY"
    assert row["repeats"]["runs"] == 3 and row["repeats"]["pass"] == 1
    assert [b["summary"] for b in row["repeats"]["bad"]] == ["one", "two"]


def test_written_after_each_case(tmp_path, monkeypatch):
    fx, _, _, shells = setup(
        tmp_path,
        {
            "a.nfc": UL11,
            "b.nfc": UL11 + "Pages total: 20\n",
            "c.nfc": UL11.replace("04 01 02 03 04 05 06", "04 0A 0B 0C 0D 0E 0F"),
        },
    )
    orig = hr.run_case
    calls = []

    def boom(c, *a, **k):
        calls.append(c)
        if len(calls) == 3:
            raise OSError("case 3 dies")
        return orig(c, *a, **k)

    monkeypatch.setattr(hr, "run_case", boom)
    with pytest.raises(OSError):
        hr.run(mkargs(tmp_path, fx, cfg_file(tmp_path)), shells)
    d = results_json(tmp_path)
    assert len([r for r in d["results"] if r["verdict"] != "SKIP"]) == 2
    assert d["meta"]["partial"] is True


def test_sigterm_writes_partial(tmp_path):
    fx, _, _, _ = setup(tmp_path, {"a.nfc": UL11, "b.nfc": UL11 + "Pages total: 20\n"})
    helper = tmp_path / "helper.py"
    res = tmp_path / "res"
    helper.write_text(
        textwrap.dedent(
            f"""
            import sys, time
            sys.path.insert(0, {str(REPO / "scripts")!r})
            sys.path.insert(0, {str(REPO / "scripts" / "tests")!r})
            import hw_replay as hr
            from fake_nfc_shell import FakeBoard, World

            ALL = {{"NTAG/Ultralight": (True, True)}}
            w = World()
            d0 = FakeBoard(w, "dk0", [(0, "nfc-st25r", {{"NTAG/Ultralight": (True, False)}}),
                                      (1, "nfc-ce", {{"NTAG/Ultralight": (False, True)}})])
            shells = {{"dk0": hr.Shell(d0, "dk0", drain_quiet_s=0, poll_s=0, line_delay_s=0)}}
            hr.open_shells = lambda *a, **k: shells
            orig = hr.run_case
            def slow(c, *a, **k):
                r = orig(c, *a, **k)
                time.sleep(0.4)
                return r
            hr.run_case = slow
            sys.exit(hr.main(["--config", {cfg_file(tmp_path)!r}, "--fixtures", {str(fx)!r},
                              "--results", {str(res)!r}, "--only", "*.nfc"]))
            """
        )
    )
    env = {**os.environ, "PYTHONPATH": ""}
    p = subprocess.Popen(
        [sys.executable, "-u", str(helper)],
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
        env=env,
    )
    try:
        for line in p.stdout:
            if "[1/" in line:
                p.terminate()
                break
        p.wait(timeout=20)
    finally:
        p.kill()
    d = json.loads((res / "results.json").read_text())
    assert d["meta"]["partial"] is True
    assert d["results"] and all(r["verdict"] != "SKIP" for r in d["results"])


def test_atomic_write(tmp_path, monkeypatch):
    fx, _, _, shells = setup(tmp_path, {"a.nfc": UL11})
    calls = []
    orig = hr.os.replace

    def rec(src, dst):
        calls.append((str(src), str(dst)))
        return orig(src, dst)

    monkeypatch.setattr(hr.os, "replace", rec)
    assert hr.run(mkargs(tmp_path, fx, cfg_file(tmp_path)), shells) == 0
    assert any(d.endswith("results.json") for _, d in calls)
