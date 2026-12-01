# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later
"""--mode write with --repeat N: N runs per write and refusal row, merged like reads."""

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import hw_replay as hr  # noqa: E402
import nfchw.cases.common  # noqa: E402
import test_hw_replay as base  # noqa: E402
import test_hw_replay_write as wr  # noqa: E402


def setup(tmp_path):
    fx, w, d0, shells = wr.make(tmp_path, {"n.nfc": wr.ul_text(dev="NTAG215")})
    return fx, w, d0, shells


def run_write(tmp_path, fx, shells, name="res", **kw):
    args = base.mkargs(tmp_path, fx, base.cfg_file(tmp_path, ""), name=name, **kw)
    args.mode = "write"
    return hr.run(args, shells), tmp_path / name / "results.json"


def rows(path):
    return json.loads(path.read_text())["results"]


def test_write_repeat_runs_n_times(tmp_path, monkeypatch):
    fx, _, d0, shells = setup(tmp_path)
    calls = {"n": 0}
    orig = d0.c_write

    def counting(a):
        calls["n"] += 1
        return orig(a)

    monkeypatch.setattr(d0, "c_write", counting)
    rc, path = run_write(tmp_path, fx, shells, repeat=3)
    assert rc == 0
    write_rows = [r for r in rows(path) if r["case_kind"] == "write"]
    assert [r["case_id"] for r in write_rows] == ["write:n.nfc@dk0/1,dk0/0"]
    assert write_rows[0]["repeats"]["runs"] == 3
    assert calls["n"] == 3


def test_write_refusal_repeat(tmp_path, monkeypatch):
    fx, _, d0, shells = setup(tmp_path)
    calls = {"n": 0}
    orig = d0.c_write

    def counting(a):
        calls["n"] += 1
        return orig(a)

    monkeypatch.setattr(d0, "c_write", counting)
    rc, path = run_write(tmp_path, fx, shells, repeat=3, write_refusal=True)
    assert rc == 0
    got = {r["case_id"]: r for r in rows(path)}
    assert set(got) == {
        "write:n.nfc@dk0/1,dk0/0",
        "write-refusal:n.nfc@dk0/1,dk0/0",
    }
    assert got["write:n.nfc@dk0/1,dk0/0"]["repeats"]["runs"] == 3
    assert got["write-refusal:n.nfc@dk0/1,dk0/0"]["repeats"]["runs"] == 3
    assert calls["n"] == 6


def test_writer_still_tags_refusal(tmp_path):
    fx, _, _, shells = setup(tmp_path)
    rc, path = run_write(tmp_path, fx, shells, write_refusal=True)
    assert rc == 0
    got = {r["case_id"]: r["case_kind"] for r in rows(path)}
    assert got == {
        "write:n.nfc@dk0/1,dk0/0": "write",
        "write-refusal:n.nfc@dk0/1,dk0/0": "write-refusal",
    }


def test_write_flaky(tmp_path, monkeypatch):
    fx, w, d0, shells = setup(tmp_path)
    orig = d0.c_write
    state = {"n": 0}

    def flaky(a):
        state["n"] += 1
        if state["n"] == 2:
            w.write_corrupt = 5
        try:
            return orig(a)
        finally:
            w.write_corrupt = None

    monkeypatch.setattr(d0, "c_write", flaky)
    rc, path = run_write(tmp_path, fx, shells, repeat=3)
    assert rc == 1
    row = [r for r in rows(path) if r["case_kind"] == "write"][0]
    assert row["verdict"] == "FLAKY"
    assert row["repeats"]["runs"] == 3 and row["repeats"]["pass"] == 2
    assert row["repeats"]["bad"] == [
        {"verdict": "FAIL", "summary": "1 data pages differ from the fixture"}
    ]


def test_write_repeat_default_is_one(tmp_path, monkeypatch):
    fx, _, _, shells = setup(tmp_path)
    seen = {"n": 0}
    orig = hr.merge_repeats

    def counting(outs):
        seen["n"] += 1
        return orig(outs)

    monkeypatch.setattr(nfchw.cases.common, "merge_repeats", counting)
    rc, path = run_write(tmp_path, fx, shells)
    assert rc == 0
    row = [r for r in rows(path) if r["case_kind"] == "write"][0]
    assert row["repeats"] == {"runs": 1, "pass": row["repeats"]["pass"], "bad": []}
    assert seen["n"] == 1


def test_write_repeat_card_clean_between_runs(tmp_path, monkeypatch):
    fx, w, d0, shells = setup(tmp_path)
    calls = {"n": 0}
    leftovers = []
    orig = hr.run_write_mode_case

    def watching(*a, **k):
        calls["n"] += 1
        r = orig(*a, **k)
        leftovers.append([n for n in d0.files if n.startswith("hwr")])
        return r

    monkeypatch.setattr(hr, "run_write_mode_case", watching)
    rc, _ = run_write(tmp_path, fx, shells, repeat=3)
    assert rc == 0
    assert calls["n"] == 3
    assert leftovers == [[], [], []]
    assert not [n for n in d0.files if n.startswith("hwr")]
    assert w.emulating is None


T4_EMPTY = (
    base.HDR + "Device type: Type 4 Tag\nUID: 04 A1 B2 C3 D4 E5 F6\n"
    "ATQA: 00 44\nSAK: 20\n"
)


def test_write_repeat_skip_runs_once(tmp_path, monkeypatch):
    fx, _, _, shells = setup(tmp_path)
    calls = {"n": 0}

    def skip(c, sh, rules, cfg, a, refusal=False):
        calls["n"] += 1
        return hr.Result(
            c.fixture.rel,
            c.proto,
            c.card.id,
            c.reader.id,
            "SKIP",
            "deterministic skip",
            kind="write",
        )

    merges = {"n": 0}
    omerge = hr.merge_repeats

    def counting_merge(outs):
        merges["n"] += 1
        return omerge(outs)

    monkeypatch.setattr(hr, "run_write_mode_case", skip)
    monkeypatch.setattr(nfchw.cases.common, "merge_repeats", counting_merge)
    rc, path = run_write(tmp_path, fx, shells, repeat=3)
    assert merges["n"] == 1
    assert rc == 4
    row = [r for r in rows(path) if r["case_kind"] == "write"][0]
    assert row["verdict"] == "SKIP"
    assert row["repeats"]["runs"] == 1 and row["repeats"]["bad"] == []
    assert calls["n"] == 1
