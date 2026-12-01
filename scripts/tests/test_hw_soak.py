# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later
"""Soak: loops for N minutes, kernel uptime, reset rows and the profile stage."""

import json
import os
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import hw_replay as hr  # noqa: E402
from hwtest_helpers import PN, drop_radio_on_first_read, host_slept_run  # noqa: E402
import nfchw.cases.common  # noqa: E402
import test_hw_profile_run as tr  # noqa: E402
import test_hw_replay as base  # noqa: E402
import test_hw_replay_write as wr  # noqa: E402
from fake_nfc_shell import FakeBoard  # noqa: E402

T0 = 1_700_000_000.0
P4 = base.UL11 + "Page 4: 01 02 03 04\n"


@pytest.fixture
def soak_clock(monkeypatch):
    monkeypatch.setenv("TZ", "UTC")
    time.tzset()
    clock = {"t": T0}
    monkeypatch.setattr(nfchw.cases.common, "_wall_now", lambda: clock["t"])
    yield clock
    time.tzset()


def rig(tmp, clock, files=None, extra_cfg="", **kw):
    Path(tmp).mkdir(parents=True, exist_ok=True)
    fx, w, d0, shells, _ = base.three_radio_setup(
        tmp,
        files
        if files is not None
        else {"a.nfc": P4, "n.nfc": wr.ul_text(dev="NTAG215")},
    )
    d0.write_protos = {"NTAG/Ultralight"}
    w.write_w5 = True
    if clock is not None:
        orig = d0.c_read

        def advancing(a):
            clock["t"] += 60.0
            return orig(a)

        d0.c_read = advancing
    cfgp = base.cfg_file(tmp, tr.RADIOS + extra_cfg)
    opts = {
        "only": ["a.nfc"],
        "pair": ["dk0/1:dk0/0"],
        "results": str(Path(tmp) / "soak"),
    }
    opts.update(kw)
    args = base.mkargs(tmp, fx, cfgp, **opts)
    return fx, w, d0, shells, cfgp, args


def loops(tmp):
    root = Path(tmp) / "soak"
    return sorted(
        p.name for p in root.iterdir() if p.is_dir() and p.name.startswith("loop-")
    )


def rj(tmp, k):
    return json.loads(
        (Path(tmp) / "soak" / f"loop-{k:03d}" / "results.json").read_text()
    )


def reads(d0):
    return [c.split()[3] for c in d0.log if c.startswith("nfc read ")]


def hb_lines(capsys):
    return [ln for ln in capsys.readouterr().out.splitlines() if ln.startswith("HB ")]


def runjson(d, n, windows):
    (Path(d) / f"run.{n}.json").write_text(json.dumps(host_slept_run(T0, n, windows)))


def test_soak_loops_until_time(tmp_path, soak_clock, capsys):
    for i, (minutes, n) in enumerate([(3, 3), (2, 2), (2.5, 3), (1, 1), (0.01, 1)]):
        soak_clock["t"] = T0
        _, _, d0, shells, _, args = rig(
            tmp_path / str(i), soak_clock, soak_minutes=minutes
        )
        assert hr.run(args, shells) == 0
        assert loops(tmp_path / str(i)) == [f"loop-{k:03d}" for k in range(1, n + 1)]
        assert sorted(os.listdir(tmp_path / str(i) / "soak")) == [
            f"loop-{k:03d}" for k in range(1, n + 1)
        ]
        for k in range(1, n + 1):
            rows = [
                r for r in rj(tmp_path / str(i), k)["results"] if r["verdict"] != "SKIP"
            ]
            assert [r["case_id"] for r in rows] == ["read:a.nfc@dk0/1,dk0/0"]
            assert rows[0]["t_start"] == T0 + 60 * (k - 1)
            assert rows[0]["t_end"] == T0 + 60 * k
        assert len(reads(d0)) == n


def test_soak_last_loop_finishes(tmp_path, soak_clock):
    _, _, _, shells, _, args = rig(
        tmp_path,
        soak_clock,
        pair=["dk0/1:dk0/0", "dk0/1:dk0/2"],
        soak_minutes=1,
    )
    assert hr.run(args, shells) == 0
    assert loops(tmp_path) == ["loop-001"]
    rows = [r for r in rj(tmp_path, 1)["results"] if r["verdict"] != "SKIP"]
    assert [r["case_id"] for r in rows] == [
        "read:a.nfc@dk0/1,dk0/0",
        "read:a.nfc@dk0/1,dk0/2",
    ]
    assert rows[1]["t_end"] == T0 + 120


def test_soak_records_uptime(tmp_path, soak_clock):
    _, _, d0, shells, _, args = rig(tmp_path, soak_clock, soak_minutes=3)
    assert hr.run(args, shells) == 0
    ups = [rj(tmp_path, k)["meta"]["uptime_ms"] for k in (1, 2, 3)]
    assert ups == [{"dk0": 60000 * k} for k in (1, 2, 3)]
    assert all(isinstance(v, int) for up in ups for v in up.values())
    for k in (1, 2, 3):
        assert not [
            r
            for r in rj(tmp_path, k)["results"]
            if r["case_id"].startswith("soak-reset:")
        ]
    seq = [
        "uptime" if c.startswith("kernel uptime") else "read"
        for c in d0.log
        if c.startswith("nfc read ") or c.startswith("kernel uptime")
    ]
    assert seq == ["read", "uptime"] * 3


def test_soak_reset_is_a_fail_row(tmp_path, soak_clock, capsys):
    _, _, d0, shells, _, args = rig(tmp_path, soak_clock, soak_minutes=3)
    orig = d0.c_kernel_uptime
    calls = {"n": 0}

    def wobble(a):
        orig(a)
        calls["n"] += 1
        if calls["n"] == 1:
            d0.uptime_ms = 5000

    d0.c_kernel_uptime = wobble
    assert hr.run(args, shells) == 1
    rows = rj(tmp_path, 2)["results"]
    reset = [r for r in rows if r["case_id"] == "soak-reset:dk0@-"]
    assert len(reset) == 1
    row = reset[0]
    assert row["case_kind"] == "soak-reset" and row["verdict"] == "FAIL"
    assert row["summary"] == "uptime 60000 ms -> 5000 ms"
    assert row["card"] == "-" and row["reader"] == "-"
    assert row["t_start"] <= row["t_end"]
    assert rj(tmp_path, 2)["meta"]["uptime_ms"] == {"dk0": 5000}
    assert not [
        r for r in rj(tmp_path, 1)["results"] if r["case_id"].startswith("soak-reset:")
    ]
    assert not [
        r for r in rj(tmp_path, 3)["results"] if r["case_id"].startswith("soak-reset:")
    ]
    assert (
        "[soak-reset] dk0: FAIL uptime 60000 ms -> 5000 ms" in capsys.readouterr().out
    )


def test_soak_uptime_equal_is_not_a_reset(tmp_path, soak_clock):
    _, _, d0, shells, _, args = rig(tmp_path, soak_clock, soak_minutes=3)
    d0.uptime_step = 0
    assert hr.run(args, shells) == 0
    for k in (1, 2, 3):
        data = rj(tmp_path, k)
        assert data["meta"]["uptime_ms"] == {"dk0": 60000}
        assert not [
            r for r in data["results"] if r["case_id"].startswith("soak-reset:")
        ]


def test_soak_reset_names_the_board(tmp_path, soak_clock):
    world = base.World()
    fx = tmp_path / "fix"
    fx.mkdir(parents=True)
    (fx / "a.nfc").write_text(P4)
    (fx / "n.nfc").write_text(wr.ul_text(dev="NTAG215"))
    d0 = FakeBoard(
        world,
        "dk0",
        [
            (0, "nfc-st25r", {**base.ST25R, "Type 4 Tag": (True, True)}),
            (1, "nfc-ce", {**base.NFCT, "Type 4 Tag": (False, True)}),
            (2, "nfc-pn7160", PN),
        ],
    )
    d1 = FakeBoard(world, "dk1", [])
    shells = {
        "dk0": hr.Shell(d0, "dk0", drain_quiet_s=0, poll_s=0, line_delay_s=0),
        "dk1": hr.Shell(d1, "dk1", drain_quiet_s=0, poll_s=0, line_delay_s=0),
    }
    d0.write_protos = {"NTAG/Ultralight"}
    orig_read = d0.c_read

    def advancing(a):
        soak_clock["t"] += 60.0
        return orig_read(a)

    d0.c_read = advancing
    orig = d1.c_kernel_uptime
    calls = {"n": 0}

    def wobble(a):
        orig(a)
        calls["n"] += 1
        if calls["n"] == 1:
            d1.uptime_ms = 5000

    d1.c_kernel_uptime = wobble
    cfgp = base.cfg_file(tmp_path, tr.RADIOS + '[[board]]\nid="dk1"\nport="y"\n')
    args = base.mkargs(
        tmp_path,
        fx,
        cfgp,
        only=["a.nfc"],
        pair=["dk0/1:dk0/0"],
        soak_minutes=3,
        results=str(tmp_path / "soak"),
    )
    assert hr.run(args, shells) == 1
    for k in (1, 2, 3):
        up = rj(tmp_path, k)["meta"]["uptime_ms"]
        assert set(up) == {"dk0", "dk1"}
        assert up["dk0"] == 60000 * k
    assert [rj(tmp_path, k)["meta"]["uptime_ms"]["dk1"] for k in (1, 2, 3)] == [
        60000,
        5000,
        65000,
    ]
    resets = [
        (k, r)
        for k in (1, 2, 3)
        for r in rj(tmp_path, k)["results"]
        if r["case_id"].startswith("soak-reset:")
    ]
    assert len(resets) == 1 and resets[0][0] == 2
    assert resets[0][1]["case_id"] == "soak-reset:dk1@-"
    assert resets[0][1]["summary"] == "uptime 60000 ms -> 5000 ms"


def test_soak_uptime_unreadable_is_error_row(tmp_path, soak_clock):
    _, _, d0, shells, _, args = rig(tmp_path, soak_clock, soak_minutes=1)
    d0.c_kernel_uptime = lambda a: None
    assert hr.run(args, shells) == 1
    data = rj(tmp_path, 1)
    assert data["meta"]["uptime_ms"] == {"dk0": None}
    reset = [r for r in data["results"] if r["case_id"] == "soak-reset:dk0@-"]
    assert len(reset) == 1 and reset[0]["verdict"] == "ERROR"
    assert reset[0]["summary"] == "kernel uptime timed out"
    read = [r for r in data["results"] if r["case_id"] == "read:a.nfc@dk0/1,dk0/0"]
    assert read and read[0]["verdict"] == "PASS"

    _, _, d0, shells, _, args = rig(tmp_path / "b", soak_clock, soak_minutes=3)
    orig = d0.c_kernel_uptime
    calls = {"n": 0}

    def silent_second(a):
        calls["n"] += 1
        if calls["n"] == 2:
            return None
        return orig(a)

    d0.c_kernel_uptime = silent_second
    soak_clock["t"] = T0
    assert hr.run(args, shells) == 1
    assert rj(tmp_path / "b", 2)["meta"]["uptime_ms"] == {"dk0": None}
    assert not [
        r
        for r in rj(tmp_path / "b", 3)["results"]
        if r["case_id"].startswith("soak-reset:")
    ]


def test_soak_write_case(tmp_path, soak_clock):
    _, _, d0, shells, _, args = rig(
        tmp_path,
        soak_clock,
        soak_minutes=2,
        soak_write="write:n.nfc@dk0/1,dk0/0",
    )
    assert hr.run(args, shells) == 0
    assert loops(tmp_path) == ["loop-001", "loop-002"]
    for k in (1, 2):
        rows = [r for r in rj(tmp_path, k)["results"] if r["verdict"] != "SKIP"]
        assert [r["case_id"] for r in rows] == [
            "read:a.nfc@dk0/1,dk0/0",
            "write:n.nfc@dk0/1,dk0/0",
        ]
        assert rows[1]["verdict"] == "PASS"
        assert not [
            r
            for r in rj(tmp_path, k)["results"]
            if r["case_id"].startswith("write-refusal:")
        ]
    assert len([c for c in d0.log if c.startswith("nfc write ")]) == 2


def test_soak_argument_errors(tmp_path, soak_clock, capsys):
    cases = [
        (
            {"soak_write": "write:n.nfc@dk0/1,dk0/0"},
            2,
            "--soak-write needs --soak-minutes\n",
        ),
        ({"soak_minutes": -1}, 2, "--soak-minutes must be >= 0\n"),
        ({"soak_minutes": 1, "mode": "write"}, 2, "--soak-minutes needs --mode read\n"),
        (
            {"soak_minutes": 1, "soak_write": "read:a.nfc@dk0/1,dk0/0"},
            2,
            "--soak-write needs a write: case ID\n",
        ),
        (
            {"soak_minutes": 1, "soak_write": "write:nosuch.nfc@dk0/1,dk0/0"},
            4,
            "no case matches --soak-write write:nosuch.nfc@dk0/1,dk0/0\n",
        ),
    ]
    for i, (kw, rc, err) in enumerate(cases):
        _, _, d0, shells, _, args = rig(tmp_path / str(i), soak_clock, **kw)
        assert hr.run(args, shells) == rc
        assert capsys.readouterr().err == err
        assert not (tmp_path / str(i) / "soak").exists()
        assert d0.log == []


def test_soak_off_by_default(tmp_path, soak_clock, capsys):
    for i, kw in enumerate(({}, {"soak_minutes": 0})):
        _, _, d0, shells, _, args = rig(tmp_path / str(i), soak_clock, **kw)
        assert hr.run(args, shells) == 0
        assert (tmp_path / str(i) / "soak" / "results.json").exists()
        assert not loops(tmp_path / str(i))
        assert not [c for c in d0.log if c.startswith("kernel uptime")]
        assert (
            "uptime_ms"
            not in json.loads(
                (tmp_path / str(i) / "soak" / "results.json").read_text()
            )["meta"]
        )
        assert not [
            ln for ln in capsys.readouterr().out.splitlines() if "soak loop" in ln
        ]


def test_soak_heartbeat(tmp_path, soak_clock, capsys):
    _, _, _, shells, _, args = rig(tmp_path, soak_clock, soak_minutes=3)
    assert hr.run(args, shells) == 0
    out = capsys.readouterr().out
    hbs = [ln for ln in out.splitlines() if ln.startswith("HB ") and "soak loop" in ln]
    assert hbs == [
        "HB 22:13:20 soak loop 1",
        "HB 22:14:20 soak loop 2",
        "HB 22:15:20 soak loop 3",
    ]
    pos = 0
    for k in (1, 2, 3):
        hb_at = out.index(hbs[k - 1], pos)
        rep_at = out.index(f"report: {tmp_path}/soak/loop-{k:03d}/report.md", pos)
        assert hb_at < rep_at
        pos = rep_at


def test_soak_radio_missing_aborts(tmp_path, soak_clock, capsys):
    _, _, d0, shells, _, args = rig(tmp_path, soak_clock, soak_minutes=3)
    drop_radio_on_first_read(d0)
    assert hr.run(args, shells) == 3
    assert loops(tmp_path) == ["loop-001"]
    assert "PROBLEM dk0/2 (nfc-pn7160): not ready" in capsys.readouterr().err
    assert rj(tmp_path, 1)["meta"]["uptime_ms"] == {"dk0": 60000}


def test_soak_profile_stage(tmp_path, soak_clock):
    text = (
        "[samples.s]\nfixtures=['a.nfc']\n[profile.p]\n"
        "[[profile.p.stage]]\nid='k1'\nmode='soak'\nsamples='s'\n"
        "pair=['dk0/1:dk0/0']\nminutes=2\n"
        "write_case='write:n.nfc@dk0/1,dk0/0'\n"
    )
    profiles = tmp_path / "profiles.toml"
    profiles.write_text(text)
    fx, _, _, shells, cfgp, args = rig(
        tmp_path,
        soak_clock,
        only=[],
        pair=[],
        profile="p",
        profiles=str(profiles),
        results=str(tmp_path / "dir"),
    )
    assert hr.run(args, shells) == 0
    assert sorted(os.listdir(tmp_path / "dir")) == ["campaign.json", "k1"]
    assert sorted(os.listdir(tmp_path / "dir" / "k1")) == [
        "loop-001",
        "loop-002",
    ]
    campaign = json.loads((tmp_path / "dir" / "campaign.json").read_text())
    assert campaign["stages"][0] == {
        "id": "k1",
        "status": "complete",
        "planned": ["read:a.nfc@dk0/1,dk0/0", "write:n.nfc@dk0/1,dk0/0"],
        "dir": "k1",
    }
    for k in (1, 2):
        data = json.loads(
            (tmp_path / "dir" / "k1" / f"loop-{k:03d}" / "results.json").read_text()
        )
        assert [r["case_id"] for r in data["results"] if r["verdict"] != "SKIP"] == [
            "read:a.nfc@dk0/1,dk0/0",
            "write:n.nfc@dk0/1,dk0/0",
        ]
        assert data["meta"]["profile"] == "p" and data["meta"]["stage"] == "k1"
        assert "dk0" in data["meta"]["uptime_ms"]
    stage = {
        "id": "k1",
        "mode": "soak",
        "samples": "s",
        "minutes": 2,
        "write_case": "write:n.nfc@dk0/1,dk0/0",
    }
    ns = hr.stage_args(
        base.mkargs(tmp_path, fx, cfgp), stage, {"s": {"fixtures": ["a.nfc"]}}
    )
    assert ns.soak_minutes == 2 and ns.soak_write == "write:n.nfc@dk0/1,dk0/0"


def test_real_entry_cli_soak(tmp_path, soak_clock):
    _, _, _, shells, _, args = rig(tmp_path, soak_clock, soak_minutes=1)
    args.shell_factory = lambda *a: shells
    assert hr.run(args, None) == 0
    assert loops(tmp_path) == ["loop-001"]
    assert rj(tmp_path, 1)["meta"]["uptime_ms"] == {"dk0": 60000}


def test_real_entry_profile_soak(tmp_path, soak_clock):
    text = (
        "[samples.s]\nfixtures=['a.nfc']\n[profile.p]\n"
        "[[profile.p.stage]]\nid='k1'\nmode='soak'\nsamples='s'\n"
        "pair=['dk0/1:dk0/0']\nminutes=1\nwrite_case='write:n.nfc@dk0/1,dk0/0'\n"
    )
    profiles = tmp_path / "profiles.toml"
    profiles.write_text(text)
    _, _, _, shells, _, args = rig(
        tmp_path,
        soak_clock,
        only=[],
        pair=[],
        profile="p",
        profiles=str(profiles),
        results=str(tmp_path / "dir"),
    )
    args.shell_factory = lambda *a: shells
    assert hr.run(args, None) == 0
    campaign = json.loads((tmp_path / "dir" / "campaign.json").read_text())
    assert campaign["stages"][0]["planned"] == [
        "read:a.nfc@dk0/1,dk0/0",
        "write:n.nfc@dk0/1,dk0/0",
    ]
    assert os.listdir(tmp_path / "dir" / "k1") == ["loop-001"]


def test_main_soak_run(tmp_path, soak_clock, monkeypatch):
    fx, _, _, shells, cfgp, _ = rig(tmp_path, soak_clock)
    monkeypatch.setattr(hr, "open_shells", lambda *a: shells)
    rc = hr.main(
        [
            "--config",
            cfgp,
            "--fixtures",
            str(fx),
            "--only",
            "a.nfc",
            "--pair",
            "dk0/1:dk0/0",
            "--soak-minutes",
            "1",
            "--results",
            str(tmp_path / "soak"),
        ]
    )
    assert rc == 0
    assert loops(tmp_path) == ["loop-001"]


def test_soak_unopened_board_is_ignored(tmp_path, soak_clock):
    _, _, _, shells, _, args = rig(
        tmp_path,
        soak_clock,
        soak_minutes=1,
        extra_cfg='[[board]]\nid="dk1"\nport="y"\n',
    )
    assert hr.run(args, shells) == 0
    data = rj(tmp_path, 1)
    assert data["meta"]["uptime_ms"] == {"dk0": 60000}
    assert not [r for r in data["results"] if r["case_id"] == "soak-reset:dk1@-"]


def test_soak_empty_selection_is_rc4(tmp_path, soak_clock):
    _, _, _, shells, _, args = rig(tmp_path, soak_clock, only=["zzz"], soak_minutes=1)
    assert hr.run(args, shells) == 4
    assert loops(tmp_path) == ["loop-001"]


def test_soak_reset_uses_the_previous_loop(tmp_path, soak_clock):
    _, _, d0, shells, _, args = rig(tmp_path, soak_clock, soak_minutes=3)
    values = iter([60000, 5000, 10000])
    orig = d0.c_kernel_uptime

    def sequence(a):
        d0.uptime_ms = next(values)
        return orig(a)

    d0.c_kernel_uptime = sequence
    assert hr.run(args, shells) == 1
    assert [rj(tmp_path, k)["meta"]["uptime_ms"]["dk0"] for k in (1, 2, 3)] == [
        60000,
        5000,
        10000,
    ]
    assert (
        len(
            [
                r
                for r in rj(tmp_path, 2)["results"]
                if r["case_id"] == "soak-reset:dk0@-"
            ]
        )
        == 1
    )
    assert not [
        r for r in rj(tmp_path, 3)["results"] if r["case_id"] == "soak-reset:dk0@-"
    ]


def test_soak_resume_reopens_for_the_next_stage(tmp_path, soak_clock, monkeypatch):
    text = (
        "[samples.s]\nfixtures=['a.nfc']\n[profile.p]\n"
        "[[profile.p.stage]]\nid='k1'\nmode='soak'\nsamples='s'\n"
        "pair=['dk0/1:dk0/0']\nminutes=1\n"
        "[[profile.p.stage]]\nid='s2'\nmode='read'\nsamples='s'\n"
        "pair=['dk0/1:dk0/0']\n"
    )
    profiles = tmp_path / "profiles.toml"
    profiles.write_text(text)
    _, _, d0, shells, _, args = rig(
        tmp_path,
        soak_clock,
        only=[],
        pair=[],
        profile="p",
        profiles=str(profiles),
        results=str(tmp_path / "dir"),
    )
    opens = []
    closes = []
    orig_close = d0.close

    def factory(cfg, boards, a):
        opens.append(1)
        return shells

    def closing():
        closes.append(1)
        return orig_close()

    monkeypatch.setattr(d0, "close", closing)
    args.shell_factory = factory
    assert hr.run(args, None) == 0
    assert (len(opens), len(closes)) == (2, 2)

    p = tmp_path / "dir" / "k1" / "loop-001" / "results.json"
    data = json.loads(p.read_text())
    for row in data["results"]:
        row["t_start"], row["t_end"] = T0 + 100, T0 + 110
    p.write_text(json.dumps(data))
    runjson(tmp_path / "dir", 1, [(T0 + 105, T0 + 106)])
    campaign = json.loads((tmp_path / "dir" / "campaign.json").read_text())
    campaign["stages"][1]["status"] = "running"
    (tmp_path / "dir" / "campaign.json").write_text(json.dumps(campaign))
    s2 = tmp_path / "dir" / "s2" / "results.json"
    s2_data = json.loads(s2.read_text())
    s2_data["results"] = []
    s2.write_text(json.dumps(s2_data))
    soak_clock["t"] = T0 + 1000
    args.resume = True
    assert hr.run(args, None) == 0
    assert (len(opens), len(closes)) == (4, 4)


def test_soak_guard_real_entry_opens(tmp_path, soak_clock, monkeypatch):
    logs = tmp_path / "logs"
    (logs / "x" / "sc.poll").mkdir(parents=True)
    (logs / "x" / "sc.poll" / "handler.log").write_text(tr.GOOD)
    text = (
        "[samples.s]\nfixtures=['a.nfc']\n[profile.p]\n"
        "[[profile.p.stage]]\nid='s1'\nmode='read'\nsamples='s'\n"
        "pair=['dk0/1:dk0/0']\n"
        "[[profile.p.stage]]\nid='k1'\nmode='soak'\nsamples='s'\n"
        "pair=['dk0/1:dk0/0']\nminutes=1\n"
        "[[profile.p.stage]]\nid='c1'\nmode='conformance'\nruns=1\n"
    )
    profiles = tmp_path / "profiles.toml"
    profiles.write_text(text)
    _, _, d0, shells, _, args = rig(
        tmp_path,
        soak_clock,
        only=[],
        pair=[],
        profile="p",
        profiles=str(profiles),
        results=str(tmp_path / "dir"),
        conformance_logs=str(logs),
    )
    opens = []
    closes = []
    orig_close = d0.close

    def factory(cfg, boards, a):
        opens.append(1)
        return shells

    def closing():
        closes.append(1)
        return orig_close()

    monkeypatch.setattr(d0, "close", closing)
    args.shell_factory = factory
    assert hr.run(args, None) == 0
    assert (len(opens), len(closes)) == (3, 3)

    # make the soak loop suspect and resume: only the soak branch opens
    stage_dir = tmp_path / "dir" / "k1"
    p = stage_dir / "loop-001" / "results.json"
    data = json.loads(p.read_text())
    for row in data["results"]:
        row["t_start"], row["t_end"] = T0 + 100, T0 + 110
    p.write_text(json.dumps(data))
    runjson(tmp_path / "dir", 1, [(T0 + 105, T0 + 106)])
    seen_none = []
    orig_sl = hr._soak_loop

    def spy(*a, **k):
        seen_none.append(a[1] is None)
        return orig_sl(*a, **k)

    monkeypatch.setattr(hr, "_soak_loop", spy)
    soak_clock["t"] = T0 + 1000
    args.resume = True
    assert hr.run(args, None) == 0
    assert (len(opens), len(closes)) == (4, 4)
    assert seen_none and not any(seen_none)


def test_resume_soak_loop_in_window(tmp_path, soak_clock, capsys):
    text = (
        "[samples.s]\nfixtures=['a.nfc']\n[profile.p]\n"
        "[[profile.p.stage]]\nid='k1'\nmode='soak'\nsamples='s'\n"
        "pair=['dk0/1:dk0/0']\nminutes=3\n"
    )
    profiles = tmp_path / "profiles.toml"
    profiles.write_text(text)
    _, _, d0, shells, _, args = rig(
        tmp_path,
        soak_clock,
        only=[],
        pair=[],
        profile="p",
        profiles=str(profiles),
        results=str(tmp_path / "dir"),
    )
    assert hr.run(args, shells) == 0
    stage_dir = tmp_path / "dir" / "k1"
    assert sorted(os.listdir(stage_dir)) == ["loop-001", "loop-002", "loop-003"]
    for k in (1, 2, 3):
        p = stage_dir / f"loop-{k:03d}" / "results.json"
        data = json.loads(p.read_text())
        for row in data["results"]:
            row["t_start"], row["t_end"] = T0 + 100 * k, T0 + 100 * k + 10
        p.write_text(json.dumps(data))
    old2 = json.loads((stage_dir / "loop-002" / "results.json").read_text())
    b1 = (stage_dir / "loop-001" / "results.json").read_bytes()
    b3 = (stage_dir / "loop-003" / "results.json").read_bytes()
    runjson(tmp_path / "dir", 1, [(T0 + 205, T0 + 206)])
    d0.log.clear()
    d0.uptime_ms = 240000
    soak_clock["t"] = T0 + 1000
    capsys.readouterr()
    args.shell_factory = lambda *a: shells
    args.resume = True
    assert hr.run(args, None) == 0
    assert reads(d0) == ["0"]
    assert sorted(os.listdir(stage_dir)) == ["loop-001", "loop-002", "loop-003"]
    assert (stage_dir / "loop-001" / "results.json").read_bytes() == b1
    assert (stage_dir / "loop-003" / "results.json").read_bytes() == b3
    new = json.loads((stage_dir / "loop-002" / "results.json").read_text())
    read = [r for r in new["results"] if r["verdict"] != "SKIP"][0]
    assert read["t_start"] == T0 + 1000 and read["t_end"] == T0 + 1060
    assert new["superseded"] == old2["results"]
    assert new["meta"]["uptime_ms"] == {"dk0": 240000}
    assert not [r for r in new["results"] if r["case_id"].startswith("soak-reset:")]
    out = capsys.readouterr().out
    assert [ln for ln in out.splitlines() if ln.startswith("stage ")] == [
        "stage k1: resuming, 1 of 3 loops to run"
    ]
    assert [ln for ln in out.splitlines() if ln.startswith("HB ")] == [
        "HB 22:30:00 soak loop 2"
    ]
    campaign = json.loads((tmp_path / "dir" / "campaign.json").read_text())
    assert campaign["stages"][0]["status"] == "complete"


def test_real_soak_profile_is_judged_ok_by_hw_run(tmp_path, soak_clock, capsys):
    """Contract: what a real soak profile writes is what hw_run.results_ok accepts."""
    import hw_run

    text = (
        "[samples.s]\nfixtures=['a.nfc']\n[profile.p]\n"
        "[[profile.p.stage]]\nid='k1'\nmode='soak'\nsamples='s'\n"
        "pair=['dk0/1:dk0/0']\nminutes=2\n"
    )
    profiles = tmp_path / "profiles.toml"
    profiles.write_text(text)
    _, _, _, shells, _, args = rig(
        tmp_path,
        soak_clock,
        only=[],
        pair=[],
        profile="p",
        profiles=str(profiles),
        results=str(tmp_path / "dir"),
    )
    args.shell_factory = lambda *a: shells
    assert hr.run(args, None) == 0
    # the wrapper saves the child's stdout as run.log
    (tmp_path / "dir" / "run.log").write_text(capsys.readouterr().out)
    assert hw_run.results_ok(0, tmp_path / "dir", profile=True) is True
