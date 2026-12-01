# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later
"""--conformance-runs N: N runs, a restore after each, per-run rows and heartbeats."""

import json
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import hw_replay as hr  # noqa: E402
import nfchw.cases.common  # noqa: E402
import test_hw_matrix as mx  # noqa: E402
import test_hw_replay as base  # noqa: E402
from hwtest_helpers import RESTORE, conf_args, count_closes, logs_mode_args  # noqa: E402

PREFIX = "HB 22:13:20 "
SUITE = {
    1: ("st25r_poll_dut", "sc.poll", "dk0/0", "dk0/1"),
    2: ("nfct_dut", "sc.nfct", "dk0/1", "dk0/0"),
}


@pytest.fixture
def clock(monkeypatch):
    monkeypatch.setenv("TZ", "UTC")
    time.tzset()
    monkeypatch.setattr(nfchw.cases.common, "_wall_now", lambda: 1_700_000_000.0)
    yield
    time.tzset()


def toml(tmp, suites, restore=True, settle=4):
    t = (
        '[[board.radio]]\nindex=0\nname="nfc-st25r"\n'
        '[[board.radio]]\nindex=1\nname="nfc-ce"\n'
        '[[board.radio]]\nindex=2\nname="nfc-pn7160"\n'
        f"[conformance]\nserial_board='dk0'\nboard='b'\nfixture='f'\n"
        f"out='{tmp / 'tw'}'\n"
    )
    if restore:
        t += "restore=[" + ",".join(repr(x) for x in RESTORE) + "]\n"
        t += f"restore_settle_s={settle}\n"
    for i in range(1, suites + 1):
        sid, scen, dut, peer = SUITE[i]
        t += (
            f"[[conformance.suite]]\nid='{sid}'\nscenario='{scen}'\n"
            f"dut='{dut}'\npeer='{peer}'\n"
        )
    return t


def rig(
    tmp,
    monkeypatch,
    n=None,
    suites=2,
    restore=True,
    settle=4,
    factory_effect=None,
    on_west=None,
):
    Path(tmp).mkdir(parents=True, exist_ok=True)
    fx, _, d0, shells, _ = base.three_radio_setup(tmp, {"a.nfc": base.UL11})
    cfgp = base.cfg_file(tmp, toml(tmp, suites, restore, settle))
    events = []
    monkeypatch.setattr(hr, "_settle_sleep", lambda s: events.append(("sleep", s)))

    def conf_run(cmd, env, cwd, timeout):
        if cmd[0] == "west":
            out = Path(cmd[cmd.index("-O") + 1])
            sid = out.name
            events.append(("twister", sid, out))
            if on_west:
                on_west(sid)
            scen = dict((v[0], v[1]) for v in SUITE.values())[sid]
            log = out / "x" / scen / "handler.log"
            log.parent.mkdir(parents=True, exist_ok=True)
            log.write_text(mx.SAMPLE_LOG)
            return 0, ""
        events.append(("restore",))
        return 0, ""

    def factory(cfg, boards, args):
        events.append(("factory",))
        if factory_effect:
            factory_effect(d0)
        return shells

    close_calls = count_closes(d0, monkeypatch)
    monkeypatch.setattr(hr, "_settle_sleep", lambda s: events.append(("sleep", s)))
    kw = {}
    if n is not None:
        kw["conformance_runs"] = n
    args = conf_args(tmp, fx, cfgp, conf_run=conf_run, shell_factory=factory, **kw)
    return args, shells, d0, events, close_calls, fx


def run_rig(args, shells):
    return hr.run(args, shells)


def rows(tmp):
    return json.loads((tmp / "res" / "results.json").read_text())["sections"][
        "conformance"
    ]


def ids_runs(tmp):
    return [(r["case_id"], r["run"]) for r in rows(tmp)]


def test_three_runs_three_restores(tmp_path, monkeypatch):
    args, shells, _, events, close_calls, _ = rig(tmp_path, monkeypatch, n=3, suites=2)
    assert run_rig(args, shells) == 1
    a = "conformance:st25r_poll_dut@dk0/0,dk0/1"
    b = "conformance:nfct_dut@dk0/1,dk0/0"
    assert ids_runs(tmp_path) == [(a, 1), (b, 1), (a, 2), (b, 2), (a, 3), (b, 3)]
    assert not [r for r in rows(tmp_path) if r["case_id"] == "conformance:restore@-"]
    out = tmp_path / "tw"
    flat = []
    for k in range(1, 4):
        flat += [
            ("twister", "st25r_poll_dut", out / f"run-{k}" / "st25r_poll_dut"),
            ("twister", "nfct_dut", out / f"run-{k}" / "nfct_dut"),
            ("restore",),
            ("sleep", 4.0),
            ("factory",),
        ]
    assert events == flat
    assert close_calls["n"] == 3
    dirs = [e[2] for e in events if e[0] == "twister"]
    assert dirs == [
        out / f"run-{k}" / s
        for k in range(1, 4)
        for s in ("st25r_poll_dut", "nfct_dut")
    ]
    assert len(set(dirs)) == 6


def test_restore_failure_stops_the_loop(tmp_path, capsys, monkeypatch):
    args, shells, _, events, _, _ = rig(tmp_path, monkeypatch, n=3, suites=2)
    calls = {"n": 0}
    orig = args.conf_run

    def failing(cmd, env, cwd, timeout):
        if cmd[0] != "west":
            calls["n"] += 1
            if calls["n"] == 1:
                events.append(("restore",))
                return 1, ""
        return orig(cmd, env, cwd, timeout)

    args.conf_run = failing
    assert run_rig(args, shells) == 1
    out = tmp_path / "tw"
    assert events == [
        ("twister", "st25r_poll_dut", out / "run-1" / "st25r_poll_dut"),
        ("twister", "nfct_dut", out / "run-1" / "nfct_dut"),
        ("restore",),
    ]
    got = rows(tmp_path)
    assert len(got) == 3
    assert [(got[0]["run"], got[1]["run"])] == [(1, 1)]
    rr = got[2]
    assert rr["case_id"] == "conformance:restore@-"
    assert rr["verdict"] == "ERROR" and rr["summary"] == "restore command exited 1"
    assert rr["run"] == 1 and rr["t_start"] <= rr["t_end"]
    assert "run 2/3" not in capsys.readouterr().out


def test_radio_check_failure_stops_the_loop(tmp_path, capsys, monkeypatch):
    state = {"n": 0}

    def effect(d0):
        state["n"] += 1
        if state["n"] == 2:
            d0.radios = d0.radios[:2]

    args, shells, _, events, _, _ = rig(
        tmp_path, monkeypatch, n=3, suites=2, factory_effect=effect
    )
    assert run_rig(args, shells) == 1
    tw = [e for e in events if e[0] == "twister"]
    assert len(tw) == 4
    got = rows(tmp_path)
    assert [(r["case_id"], r["run"]) for r in got[:4]] == [
        ("conformance:st25r_poll_dut@dk0/0,dk0/1", 1),
        ("conformance:nfct_dut@dk0/1,dk0/0", 1),
        ("conformance:st25r_poll_dut@dk0/0,dk0/1", 2),
        ("conformance:nfct_dut@dk0/1,dk0/0", 2),
    ]
    rr = got[-1]
    assert rr["case_id"] == "conformance:restore@-" and rr["run"] == 2
    assert rr["summary"] == (
        "radios not ready after restore: dk0/2 (nfc-pn7160): configured but the "
        "board does not report it"
    )
    assert "run 3/3" not in capsys.readouterr().out


def test_runs_with_logs_mode(tmp_path, capsys, clock, monkeypatch):
    logs = tmp_path / "logs"
    for scen in ("sc.poll", "sc.nfct"):
        (logs / "x" / scen).mkdir(parents=True)
        (logs / "x" / scen / "handler.log").write_text(mx.SAMPLE_LOG)
    fx, _, _, shells, _ = base.three_radio_setup(tmp_path, {"a.nfc": base.UL11})
    cfgp = base.cfg_file(tmp_path, toml(tmp_path, 2))
    events = []
    args = logs_mode_args(tmp_path, fx, cfgp, logs, events, conformance_runs=2)
    assert run_rig(args, shells) == 1
    assert events == []
    got = rows(tmp_path)
    assert [(r["case_id"], r["run"]) for r in got] == [
        ("conformance:st25r_poll_dut@dk0/0,dk0/1", 1),
        ("conformance:nfct_dut@dk0/1,dk0/0", 1),
        ("conformance:st25r_poll_dut@dk0/0,dk0/1", 2),
        ("conformance:nfct_dut@dk0/1,dk0/0", 2),
    ]
    assert got[0]["verdict"] == got[2]["verdict"]
    assert got[0]["summary"] == got[2]["summary"]
    assert got[0]["log"] == got[2]["log"]
    lines = [ln for ln in capsys.readouterr().out.splitlines() if ln.startswith("HB ")]
    expected = []
    for k in (1, 2):
        expected += [
            PREFIX + f"conf st25r_poll_dut run {k}/2",
            PREFIX + f"conf nfct_dut run {k}/2",
        ]
    assert lines == expected


def test_runs_default_one(tmp_path, capsys, clock, monkeypatch):
    for name, n in (("absent", None), ("one", 1)):
        args, shells, _, events, _, _ = rig(tmp_path / name, monkeypatch, n=n, suites=2)
        assert run_rig(args, shells) == 1
        got = rows(tmp_path / name)
        assert len(got) == 2
        assert [r["run"] for r in got] == [1, 1]
        assert all(isinstance(r["t_start"], float) for r in got)
        out = tmp_path / name / "tw"
        tw = [e[2] for e in events if e[0] == "twister"]
        assert tw == [
            out / "run-1" / "st25r_poll_dut",
            out / "run-1" / "nfct_dut",
        ]
        assert [e for e in events if e[0] == "restore"] == [("restore",)]
        assert [e for e in events if e[0] == "sleep"] == [("sleep", 4.0)]
        assert len([e for e in events if e[0] == "factory"]) == 1
        hbl = [
            ln for ln in capsys.readouterr().out.splitlines() if ln.startswith("HB ")
        ]
        assert PREFIX + "conf st25r_poll_dut run 1/1" in hbl
    one, absent = rows(tmp_path / "one"), rows(tmp_path / "absent")

    def key(rs, root):
        out = []
        for r in rs:
            d = {k: v for k, v in r.items() if k not in ("run", "t_start", "t_end")}
            if "log" in d:
                d["log"] = d["log"].replace(str(root), "")
            out.append(d)
        return out

    assert key(one, tmp_path / "one") == key(absent, tmp_path / "absent")


def test_conf_heartbeat_per_run(tmp_path, capsys, clock, monkeypatch):
    snaps = []
    state = {"pos": 0}

    def on_west(sid):
        state["pos"] += 1
        k = (state["pos"] - 1) // 2 + 1
        snap = [
            ln for ln in capsys.readouterr().out.splitlines() if ln.startswith("HB ")
        ]
        snaps.append(snap)
        assert snap[-1] == PREFIX + f"conf {sid} run {k}/3"

    args, shells, _, _, _, _ = rig(
        tmp_path, monkeypatch, n=3, suites=2, on_west=on_west
    )
    assert run_rig(args, shells) == 1
    expected = []
    for k in range(1, 4):
        expected += [
            PREFIX + f"conf st25r_poll_dut run {k}/3",
            PREFIX + f"conf nfct_dut run {k}/3",
        ]
    got = []
    for snap in snaps:
        got.extend(snap)
    assert got == expected


def test_conf_rows_have_times(tmp_path, monkeypatch):
    ticks = iter(1_700_000_000.0 + i for i in range(200))
    args, shells, _, _, _, _ = rig(tmp_path, monkeypatch, n=2, suites=2)
    monkeypatch.setattr(nfchw.cases.common, "_wall_now", lambda: next(ticks))
    assert run_rig(args, shells) == 1
    got = rows(tmp_path)
    for r in got:
        assert isinstance(r["t_start"], float) and isinstance(r["t_end"], float)
        assert 1_700_000_000.0 <= r["t_start"] < r["t_end"]
    for i in range(len(got) - 1):
        assert got[i]["t_end"] <= got[i + 1]["t_start"]
    assert got[2]["t_start"] > got[1]["t_end"]

    monkeypatch.undo()  # real clock for the second run
    args, shells, *_ = rig(tmp_path / "real", monkeypatch, n=2, suites=2)
    assert run_rig(args, shells) == 1
    for r in rows(tmp_path / "real"):
        assert isinstance(r["t_start"], float) and isinstance(r["t_end"], float)
        assert r["t_start"] <= r["t_end"]


def test_run_k_ignores_earlier_runs_logs(tmp_path, monkeypatch):
    calls = {"n": 0}
    fx, _, _, shells, _ = base.three_radio_setup(tmp_path, {"a.nfc": base.UL11})
    cfgp = base.cfg_file(tmp_path, toml(tmp_path, 1))
    events = []
    monkeypatch.setattr(hr, "_settle_sleep", lambda s: events.append(("sleep", s)))

    def conf_run(cmd, env, cwd, timeout):
        if cmd[0] == "west":
            calls["n"] += 1
            out = Path(cmd[cmd.index("-O") + 1])
            events.append(("twister", out.name, out))
            if calls["n"] == 1:
                log = out / "x" / "sc.poll" / "handler.log"
                log.parent.mkdir(parents=True, exist_ok=True)
                log.write_text(mx.SAMPLE_LOG)
            return 0, ""
        events.append(("restore",))
        return 0, ""

    args = conf_args(
        tmp_path,
        fx,
        cfgp,
        conformance_runs=2,
        conf_run=conf_run,
        shell_factory=lambda *a: (events.append(("factory",)), shells)[1],
    )
    assert hr.run(args, shells) == 1
    got = rows(tmp_path)
    assert [r["run"] for r in got] == [1, 2]
    assert got[0]["verdict"] == "FAIL"
    assert got[1]["verdict"] == "ERROR" and got[1]["summary"].startswith(
        "no handler.log under "
    )
    out = tmp_path / "tw"
    assert events == [
        ("twister", "st25r_poll_dut", out / "run-1" / "st25r_poll_dut"),
        ("restore",),
        ("sleep", 4.0),
        ("factory",),
        ("twister", "st25r_poll_dut", out / "run-2" / "st25r_poll_dut"),
        ("restore",),
        ("sleep", 4.0),
        ("factory",),
    ]


def test_unset_restore_runs_all_and_one_error_row(tmp_path, monkeypatch):
    args, shells, _, events, _, _ = rig(
        tmp_path, monkeypatch, n=3, suites=1, restore=False
    )
    assert run_rig(args, shells) == 1
    assert len([e for e in events if e[0] == "twister"]) == 3
    assert not [e for e in events if e[0] in ("restore", "sleep", "factory")]
    got = rows(tmp_path)
    assert [r["run"] for r in got] == [1, 2, 3, 3]
    assert not [e for e in events if e[0] == "factory"]
    rr = got[-1]
    assert rr["case_id"] == "conformance:restore@-"
    cfg = hr.load_toml(Path(args.config))
    assert rr["summary"] == hr.restore_warning(cfg)


def test_interrupt_in_run_2_keeps_run_1_rows(tmp_path, monkeypatch):
    calls = {"n": 0}
    fx, _, _, shells, _ = base.three_radio_setup(tmp_path, {"a.nfc": base.UL11})
    cfgp = base.cfg_file(tmp_path, toml(tmp_path, 1))
    events = []
    monkeypatch.setattr(hr, "_settle_sleep", lambda s: events.append(("sleep", s)))

    def conf_run(cmd, env, cwd, timeout):
        if cmd[0] == "west":
            calls["n"] += 1
            out = Path(cmd[cmd.index("-O") + 1])
            events.append(("twister", calls["n"]))
            if calls["n"] == 2:
                raise KeyboardInterrupt
            log = out / "x" / "sc.poll" / "handler.log"
            log.parent.mkdir(parents=True, exist_ok=True)
            log.write_text(mx.SAMPLE_LOG)
            return 0, ""
        events.append(("restore",))
        return 0, ""

    args = base.mkargs(
        tmp_path,
        fx,
        cfgp,
        only=["zzz"],
        conformance=True,
        conformance_runs=3,
        conf_run=conf_run,
        shell_factory=lambda *a: (events.append(("factory",)), shells)[1],
    )
    with pytest.raises(KeyboardInterrupt):
        hr.run(args, shells)
    data = json.loads((tmp_path / "res" / "results.json").read_text())
    assert data["meta"]["partial"] is True
    got = data["sections"]["conformance"]
    assert [r["run"] for r in got] == [1]
    assert events == [
        ("twister", 1),
        ("restore",),
        ("sleep", 4.0),
        ("factory",),
        ("twister", 2),
        ("restore",),
    ]


def test_global_time_sleep_not_patched(tmp_path, monkeypatch):
    orig = time.sleep
    args, shells, *_ = rig(tmp_path, monkeypatch, n=1, suites=1)
    assert run_rig(args, shells) == 1
    assert time.sleep is orig


def test_conformance_runs_validation(tmp_path, capsys):
    fx, _, _, shells, _ = base.three_radio_setup(tmp_path, {"a.nfc": base.UL11})
    cfgp = base.cfg_file(tmp_path, toml(tmp_path, 1))
    for n in (0, -1):
        args = base.mkargs(tmp_path, fx, cfgp, conformance=True, conformance_runs=n)
        assert hr.run(args, shells) == 2
        assert capsys.readouterr().err == "--conformance-runs must be >= 1\n"
        assert not (tmp_path / "res" / "results.json").exists()
    calls = []
    args = base.mkargs(
        tmp_path,
        fx,
        cfgp,
        conformance=False,
        conformance_logs=None,
        conformance_runs=3,
        conf_run=lambda *a: calls.append(a),
    )
    assert hr.run(args, shells) == 2
    assert (
        capsys.readouterr().err
        == "--conformance-runs needs --conformance or --conformance-logs\n"
    )
    assert calls == [] and not (tmp_path / "res" / "results.json").exists()
