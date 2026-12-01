# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later
"""Heartbeat lines: per repeat, hop and generation, and while a subprocess runs."""

import argparse
import inspect
import io
import json
import os
import re
import shutil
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
import test_hw_replay_write as wr  # noqa: E402
import test_hw_write_repeat as wrp  # noqa: E402

P4 = base.UL11 + "Page 4: 01 02 03 04\n"
PREFIX = "HB 22:13:20 "
HB_RE = re.compile(r"^HB \d\d:\d\d:\d\d read:\S+ rep [123]/3$")


@pytest.fixture
def clock(monkeypatch):
    monkeypatch.setenv("TZ", "UTC")
    time.tzset()
    monkeypatch.setattr(nfchw.cases.common, "_wall_now", lambda: 1_700_000_000.0)
    yield
    time.tzset()


def three(tmp, files):
    return base.three_radio_setup(tmp, files)


def A(tmp, fx, **kw):
    return base.mkargs(tmp, fx, base.cfg_file(tmp, ""), **kw)


def hb(capsys):
    return [ln for ln in capsys.readouterr().out.splitlines() if ln.startswith("HB ")]


def test_hb_per_repeat(tmp_path, capsys, clock):
    fx, _, _, shells, _ = three(tmp_path, {"a.nfc": base.UL11})
    args = A(tmp_path, fx, pair=["dk0/1:dk0/0"], repeat=3)
    assert hr.run(args, shells) == 0
    cap = capsys.readouterr()
    lines = [ln for ln in cap.out.splitlines() if ln.startswith("HB ")]
    assert lines == [
        PREFIX + "read:a.nfc@dk0/1,dk0/0 rep 1/3",
        PREFIX + "read:a.nfc@dk0/1,dk0/0 rep 2/3",
        PREFIX + "read:a.nfc@dk0/1,dk0/0 rep 3/3",
    ]
    assert all(HB_RE.match(ln) for ln in lines)
    assert "HB " not in cap.err


def test_hb_one_line_per_executed_case_at_defaults(tmp_path, capsys, clock):
    fx, _, _, shells, _ = three(
        tmp_path,
        {"a.nfc": base.UL11, "b.nfc": base.UL11, "sig.nfc": base.SIGNAL},
    )
    args = A(tmp_path, fx, pair=["dk0/1:dk0/0"])
    assert hr.run(args, shells) == 0
    assert hb(capsys) == [PREFIX + "read:a.nfc@dk0/1,dk0/0 rep 1/1"]


def test_hb_per_hop_and_generation(tmp_path, capsys, clock):
    fx, _, _, shells, _ = three(tmp_path, {"a.nfc": P4})
    assert hr.run(A(tmp_path, fx, pair=["dk0/0:dk0/2"], pingpong=3), shells) == 0
    lines = hb(capsys)
    hops = [ln for ln in lines if " hop " in ln]
    assert hops == [
        PREFIX + "pingpong:a.nfc@dk0/0,dk0/2 hop 1/3",
        PREFIX + "pingpong:a.nfc@dk0/0,dk0/2 hop 2/3",
        PREFIX + "pingpong:a.nfc@dk0/0,dk0/2 hop 3/3",
    ]
    assert not any(" gen " in ln for ln in lines)
    assert hr.run(A(tmp_path, fx, pair=["dk0/0:dk0/2"], generations=3), shells) == 0
    lines = hb(capsys)
    gens = [ln for ln in lines if " gen " in ln]
    assert gens == [
        PREFIX + "generation:a.nfc@dk0/0,dk0/2 gen 1/3",
        PREFIX + "generation:a.nfc@dk0/0,dk0/2 gen 2/3",
        PREFIX + "generation:a.nfc@dk0/0,dk0/2 gen 3/3",
    ]
    assert not any(" hop " in ln for ln in lines)


def test_hb_full_order_repeat_generations_pingpong(tmp_path, capsys, clock):
    fx, _, _, shells, _ = three(tmp_path, {"a.nfc": P4})
    args = A(
        tmp_path,
        fx,
        pair=["dk0/0:dk0/2"],
        repeat=2,
        generations=2,
        pingpong=2,
    )
    assert hr.run(args, shells) == 0
    lines = hb(capsys)
    pid = "a.nfc@dk0/0,dk0/2"
    expected_units = [
        ("read", "rep 1/2"),
        ("read", "rep 2/2"),
        ("generation", "rep 1/2"),
        ("generation", "gen 1/2"),
        ("generation", "gen 2/2"),
        ("generation", "rep 2/2"),
        ("generation", "gen 1/2"),
        ("generation", "gen 2/2"),
        ("pingpong", "rep 1/2"),
        ("pingpong", "hop 1/2"),
        ("pingpong", "hop 2/2"),
        ("pingpong", "rep 2/2"),
        ("pingpong", "hop 1/2"),
        ("pingpong", "hop 2/2"),
    ]
    assert lines == [PREFIX + f"{k}:{pid} {lab}" for k, lab in expected_units]


class Spy(io.StringIO):
    def __init__(self):
        super().__init__()
        self.events = []

    def write(self, s):
        self.events.append(("w", s))
        return super().write(s)

    def flush(self):
        self.events.append(("f",))


def test_hb_printed_before_the_work_and_flushed(tmp_path, monkeypatch, clock):
    fx, _, d0, shells, _ = three(tmp_path, {"a.nfc": base.UL11})
    args = A(tmp_path, fx, pair=["dk0/1:dk0/0"], repeat=3)
    spy = Spy()
    monkeypatch.setattr(sys, "stdout", spy)
    orig = d0.c_read

    def reading(a):
        spy.events.append(("read",))
        return orig(a)

    monkeypatch.setattr(d0, "c_read", reading)
    assert hr.run(args, shells) == 0
    hb_texts = [PREFIX + f"read:a.nfc@dk0/1,dk0/0 rep {k}/3" for k in (1, 2, 3)]
    relevant = []
    for e in spy.events:
        if e[0] == "read":
            relevant.append("read")
        elif e[0] == "w" and e[1].rstrip("\n") in hb_texts:
            relevant.append(e[1].rstrip("\n"))
    assert relevant == [
        hb_texts[0],
        "read",
        hb_texts[1],
        "read",
        hb_texts[2],
        "read",
    ]
    # after every HB write (and its newline), a flush follows before any non-newline event
    for i, e in enumerate(spy.events):
        if e[0] == "w" and e[1].rstrip("\n") in hb_texts:
            j = i + 1
            while j < len(spy.events) and spy.events[j] == ("w", "\n"):
                j += 1
            assert spy.events[j] == ("f",)


def test_hb_write_repeat(tmp_path, capsys, clock):
    fx, _, _, shells = wr.make(tmp_path, {"n.nfc": wr.ul_text(dev="NTAG215")})
    assert wrp.run_write(tmp_path, fx, shells, name="a", repeat=2)[0] == 0
    assert hb(capsys) == [
        PREFIX + "write:n.nfc@dk0/1,dk0/0 rep 1/2",
        PREFIX + "write:n.nfc@dk0/1,dk0/0 rep 2/2",
    ]
    assert (
        wrp.run_write(tmp_path, fx, shells, name="b", repeat=2, write_refusal=True)[0]
        == 0
    )
    lines = hb(capsys)
    assert lines == [
        PREFIX + "write:n.nfc@dk0/1,dk0/0 rep 1/2",
        PREFIX + "write:n.nfc@dk0/1,dk0/0 rep 2/2",
        PREFIX + "write-refusal:n.nfc@dk0/1,dk0/0 rep 1/2",
        PREFIX + "write-refusal:n.nfc@dk0/1,dk0/0 rep 2/2",
    ]


def test_hb_write_skip_runs_once(tmp_path, monkeypatch, capsys, clock):
    fx, _, _, shells = wrp.setup(tmp_path)

    def skip(c, sh, rules, cfg, a, refusal=False):
        return hr.Result(
            c.fixture.rel, c.proto, c.card.id, c.reader.id, "SKIP", "x", kind="write"
        )

    monkeypatch.setattr(hr, "run_write_mode_case", skip)
    rc, _ = wrp.run_write(tmp_path, fx, shells, repeat=3)
    assert rc == 4
    assert hb(capsys) == [PREFIX + "write:n.nfc@dk0/1,dk0/0 rep 1/3"]


def test_run_process_heartbeat(tmp_path, capsys, clock):
    rc, out = hr._run_process(["sleep", "2.5"], {}, None, 10, hb_s=1)
    assert (rc, out) == (0, "")
    lines = hb(capsys)
    assert lines[:2] == [
        PREFIX + "wait sleep 1s",
        PREFIX + "wait sleep 2s",
    ]
    assert 2 <= len(lines) <= 3
    rc, out = hr._run_process([shutil.which("sleep"), "1.2"], {}, None, 10, hb_s=1)
    assert (rc, out) == (0, "")
    lines = hb(capsys)
    assert lines[0] == PREFIX + "wait sleep 1s"
    assert 1 <= len(lines) <= 2


def test_run_process_timeout_kills(tmp_path, capsys):
    pidfile = tmp_path / "pid"
    cmd = ["sh", "-c", f"echo $$ > {pidfile}; exec sleep 30"]
    t0 = time.monotonic()
    rc, out = hr._run_process(cmd, {}, None, 1, hb_s=1)
    elapsed = time.monotonic() - t0
    assert (rc, out) == (127, "TimeoutExpired")
    assert 1.0 <= elapsed < 5.0
    assert len(hb(capsys)) <= 1
    pid = int(pidfile.read_text())
    with pytest.raises(ProcessLookupError):
        os.kill(pid, 0)


def test_run_process_result_env_cwd_and_big_output(tmp_path, monkeypatch, capsys):
    assert inspect.signature(hr._run_process).parameters["hb_s"].default == 30
    rc, out = hr._run_process(
        ["sh", "-c", "echo out; echo err >&2; exit 3"], {}, None, 10
    )
    assert (rc, out) == (3, "out\nerr\n")
    assert hr._run_process(["sh", "-c", "echo $FOO"], {"FOO": "bar"}, None, 10) == (
        0,
        "bar\n",
    )
    monkeypatch.setenv("NCS_ROOT", str(tmp_path))
    py = sys.executable
    rc, out = hr._run_process([py, "-c", "import os;print(os.getcwd())"], {}, None, 10)
    assert out.strip() == os.path.realpath(tmp_path)
    other = tmp_path / "other"
    other.mkdir()
    rc, out = hr._run_process(
        [py, "-c", "import os;print(os.getcwd())"], {}, str(other), 10
    )
    assert out.strip() == os.path.realpath(other)
    t0 = time.monotonic()
    rc, out = hr._run_process([py, "-c", "print('x'*200000)"], {}, None, 10)
    assert rc == 0 and len(out) == 200001
    assert time.monotonic() - t0 < 5.0
    assert hr._run_process(["/no/such/prog"], {}, None, 10) == (
        127,
        "FileNotFoundError",
    )


def test_run_process_signature_and_disabled_heartbeat(tmp_path, capsys):
    sig = inspect.signature(hr._run_process)
    assert sig.parameters["hb_s"].kind is inspect.Parameter.KEYWORD_ONLY
    assert sig.parameters["hb_s"].default == 30
    assert list(sig.parameters)[:4] == ["cmd", "env", "cwd", "timeout"]
    assert hr._run_process(["sleep", "1.2"], {}, None, 10, hb_s=0) == (0, "")
    assert hb(capsys) == []
    calls = []

    def r(cmd, env, cwd, timeout):
        calls.append((tuple(cmd), env, cwd, timeout))
        return 0, ""

    cfgs = json.loads(json.dumps(mx.CONF_CFG))
    hr.run_conformance(
        cfgs,
        {},
        argparse.Namespace(conf_run=r, conformance_logs=None),
        {"dk0": "/dev/x"},
    )
    assert calls and all(len(c) == 4 for c in calls)
    calls.clear()
    fx, _, _, shells, _ = three(tmp_path, {"a.nfc": base.UL11})
    cfgp = base.cfg_file(
        tmp_path,
        '[conformance]\nrestore=["true"]\nserial_board="dk0"\nboard="b"\nfixture="f"\ntest_root="t"\n'
        '[[conformance.suite]]\nid="s"\nscenario="sc"\ndut="dk0/0"\npeer="dk0/1"\n',
    )
    args = base.mkargs(
        tmp_path, fx, cfgp, pair=["dk0/1:dk0/0"], conformance=True, conf_run=r
    )
    hr.run(args, shells)
    assert len(calls) >= 2 and all(len(c) == 4 for c in calls)


def test_hb_never_prints_keys(tmp_path, capsys, clock):
    _, shells, _, _ = base.classic_setup(tmp_path)
    args = A(
        tmp_path,
        tmp_path / "fix",
        pair=["dk0/0:dk0/1"],
        repeat=2,
        generations=2,
        pingpong=2,
        verbose=False,
    )
    hr.run(args, shells)
    cap = capsys.readouterr()
    lines = [ln for ln in cap.out.splitlines() if ln.startswith("HB ")]
    assert lines
    pat = re.compile(
        r"^HB \d\d:\d\d:\d\d (read|generation|pingpong):c\.nfc@dk0/[01],dk0/[01] "
        r"(rep|hop|gen) \d+/\d+$"
    )
    assert all(pat.match(ln) for ln in lines)
    for secret in ("AABBCCDDEEFF", "112233445566"):
        assert secret not in cap.out and secret not in cap.err
