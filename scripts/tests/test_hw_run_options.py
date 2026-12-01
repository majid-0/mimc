# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later
"""hw_run options, verdicts for rc 3/partial, the caps and the wrapper's own
signals."""

import json
import os
import signal
import subprocess
import sys
import time
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
DATA = Path(__file__).resolve().parent / "data" / "hw_run"
CHILD = DATA / "fake_child.py"

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import hw_run as hr  # noqa: E402
from hwtest_helpers import run_env as env_for  # noqa: E402
from hwtest_helpers import wrapper_argv  # noqa: E402


def command(
    tmp_path,
    mode,
    results=None,
    stall_min="0.02",
    wall_max_min=None,
    awake_max_min=None,
    term_grace="1",
    child=None,
    extra=(),
):
    d = Path(results) if results is not None else tmp_path / "d"
    cmd = wrapper_argv(
        child if child is not None else f"{sys.executable} {CHILD} {mode}",
        d,
        stall_min,
        term_grace,
    )
    if wall_max_min is not None:
        cmd += ["--wall-max-min", wall_max_min]
    if awake_max_min is not None:
        cmd += ["--awake-max-min", awake_max_min]
    cmd += list(extra)
    return cmd, d


def run_wrapper(tmp_path, mode, **kwargs):
    cmd, d = command(tmp_path, mode, **kwargs)
    cp = subprocess.run(
        cmd,
        cwd=REPO,
        env=env_for(tmp_path),
        capture_output=True,
        text=True,
        timeout=15,
    )
    return cp, d


def run_json(d, n=1):
    return json.loads((d / f"run.{n}.json").read_text())


def test_rc3_is_completed_3(tmp_path):
    cp, d = run_wrapper(tmp_path, "rc3")
    assert cp.returncode == 3
    r = run_json(d)
    assert r["verdict"] == "completed"
    assert r["exit"] == 3
    assert r["child_rc"] == 3
    assert not (d / "results.json").exists()


def test_partial_results_is_crashed(tmp_path):
    cp, d = run_wrapper(tmp_path, "partial")
    assert cp.returncode == 69
    r = run_json(d)
    assert r["verdict"] == "crashed"
    assert r["child_rc"] == 1


def test_wall_cap_exit_65(tmp_path):
    cp, d = run_wrapper(tmp_path, "silent", stall_min="10", wall_max_min="0.02")
    assert cp.returncode == 65
    r = run_json(d)
    assert r["verdict"] == "capped-wall"
    assert [e["what"].split()[0] for e in r["events"]] == ["cap-wall", "SIGINT"]
    assert r["wall_s"] >= 1.0
    assert (d / "child.interrupted").exists()


def test_awake_cap_exit_66(tmp_path):
    cp, d = run_wrapper(
        tmp_path,
        "silent",
        stall_min="10",
        awake_max_min="0.02",
        wall_max_min="600",
    )
    assert cp.returncode == 66
    r = run_json(d)
    assert r["verdict"] == "capped-awake"
    assert [e["what"].split()[0] for e in r["events"]] == ["cap-awake", "SIGINT"]
    assert r["awake_s"] >= 1.0


def test_defaults_and_usage(capsys):
    args = hr.parse_args(["--results", "D"])
    assert args.wall_max_min == 600.0
    assert args.awake_max_min == 480.0
    assert args.stall_min == 10.0
    assert args.tick_s == 5.0
    assert args.drift_s == 2.0
    assert args.gap_s == 30.0
    assert args.term_grace_s == 60.0
    assert args.resume is False
    assert args.no_preflight is False
    assert args.child is None
    assert args.results == "D"
    assert args.child_args == []

    args = hr.parse_args(["--results", "D", "--", "--only", "x", "--repeat", "3"])
    assert args.child_args == ["--only", "x", "--repeat", "3"]

    assert hr.default_child() == [
        sys.executable,
        str(Path(hr.__file__).with_name("hw_replay.py")),
    ]

    with pytest.raises(SystemExit) as exit_info:
        hr.parse_args([])
    assert exit_info.value.code == 2
    assert "--results" in capsys.readouterr().err

    with pytest.raises(SystemExit) as exit_info:
        hr.parse_args(["--results", "D", "--tick-s", "abc"])
    assert exit_info.value.code == 2

    with pytest.raises(SystemExit) as exit_info:
        hr.parse_args(["--results", "D", "--resum"])
    assert exit_info.value.code == 2


def test_results_dir_created(tmp_path):
    missing = tmp_path / "a" / "b" / "c"
    cp, d = run_wrapper(tmp_path, "pass", results=missing)
    assert cp.returncode == 0
    assert d == missing
    assert (d / "run.1.json").exists()
    assert (d / "run.log").exists()


def test_atomic_tmp_not_counted(tmp_path):
    d = tmp_path / "d"
    d.mkdir()
    (d / "run.1.json.tmp").write_text("{}")
    cp, d = run_wrapper(tmp_path, "pass")
    assert cp.returncode == 0
    assert run_json(d)["invocation"] == 1
    assert not (d / "run.1.json.tmp").exists()
    assert not (d / "run.2.json").exists()


def _wrapper_interrupted(tmp_path, sig, name):
    cmd, d = command(tmp_path, "silent", stall_min="10")
    wrapper = subprocess.Popen(
        cmd,
        cwd=REPO,
        env=env_for(tmp_path),
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    deadline = time.time() + 10
    while not (d / "child.pid").exists() and time.time() < deadline:
        time.sleep(0.05)
    assert (d / "child.pid").exists()
    child_pid = int((d / "child.pid").read_text())
    wrapper.send_signal(sig)
    rc = wrapper.wait(timeout=10)
    assert rc == 69
    r = run_json(d)
    assert r["verdict"] == "crashed"
    assert r["exit"] == 69
    assert any(e["what"].split()[0] == name for e in r["events"])
    with pytest.raises(ProcessLookupError):
        os.kill(child_pid, 0)


def test_wrapper_sigint_writes_crashed(tmp_path):
    _wrapper_interrupted(tmp_path, signal.SIGINT, "SIGINT")


def test_wrapper_sigterm_writes_crashed(tmp_path):
    _wrapper_interrupted(tmp_path, signal.SIGTERM, "SIGTERM")


def test_wrapper_spawn_error_writes_crashed(tmp_path):
    cmd, d = command(tmp_path, "pass", child="/nonexistent/no-such-child")
    cp = subprocess.run(
        cmd,
        cwd=REPO,
        env=env_for(tmp_path),
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert cp.returncode == 69
    r = run_json(d)
    assert r["verdict"] == "crashed"
    assert r["exit"] == 69
    assert r["child_rc"] is None
    assert r["events"][0]["what"].startswith("FileNotFoundError: ")


def test_wall_s_clamped():
    assert hr._wall_s(100.0, 40.0) == 0.0
    assert hr._wall_s(1.0, 2.5) == 1.5
