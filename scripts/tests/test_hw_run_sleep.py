# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later
"""hw_run sleep windows, incremental run.json, status line and the report step."""

import json
import os
import re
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
from hwtest_helpers import REPORT_KEYS  # noqa: E402
from hwtest_helpers import run_env as env_for  # noqa: E402
from hwtest_helpers import wrapper_argv  # noqa: E402

NULL_KEYS = ("verdict", "exit", "child_rc", "end", "wall_s", "awake_s", "slept_s")


def command(
    tmp_path,
    mode,
    results=None,
    child=None,
    stall_min="0.03",
    gap_s="1",
    term_grace="1",
    extra=(),
):
    d = Path(results) if results is not None else tmp_path / "d"
    cmd = wrapper_argv(
        child if child is not None else f"{sys.executable} {CHILD} {mode}",
        d,
        stall_min,
        term_grace,
        gap_s,
    )
    cmd += list(extra)
    return cmd, d


def wait_for(path, timeout=10):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if Path(path).exists():
            return True
        time.sleep(0.05)
    return False


def run_json(d, n=1):
    return json.loads((d / f"run.{n}.json").read_text())


@pytest.fixture
def spawn(tmp_path):
    procs = []

    def start(mode, cwd=None, **kwargs):
        cmd, d = command(tmp_path, mode, **kwargs)
        proc = subprocess.Popen(
            cmd,
            cwd=str(cwd) if cwd is not None else REPO,
            env=env_for(tmp_path),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            start_new_session=True,
        )
        procs.append(proc)
        return proc, d

    yield start
    for proc in procs:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass
        try:
            proc.kill()
        except (ProcessLookupError, PermissionError):
            pass
        try:
            proc.wait(timeout=2)
        except subprocess.TimeoutExpired:
            pass


def test_sigstop_simulates_sleep(spawn):
    proc, d = spawn("tick")
    assert wait_for(d / "child.pid") and wait_for(d / "run.1.json")
    time.sleep(1.5)
    os.killpg(proc.pid, signal.SIGSTOP)
    time.sleep(3.0)
    os.killpg(proc.pid, signal.SIGCONT)
    assert proc.wait(timeout=15) == 0
    r = run_json(d)
    assert r["verdict"] == "completed"
    assert r["events"] == []
    assert len(r["sleep_events"]) == 1
    window = r["sleep_events"][0]
    assert window["signal"] == "gap"
    assert 2.6 <= window["seconds"] <= 3.6
    assert abs((window["end"] - window["start"]) - window["seconds"]) < 1e-6
    assert r["start"] <= window["start"] <= window["end"] <= r["end"]
    assert abs(r["slept_s"] - window["seconds"]) < 1e-6
    assert abs(r["awake_s"] - (r["wall_s"] - r["slept_s"])) < 1e-6
    assert r["awake_s"] < r["wall_s"] - 2.5


def test_sleep_event_flushed_before_exit(spawn):
    proc, d = spawn("tick")
    assert wait_for(d / "run.1.json")
    for _ in range(5):
        r = run_json(d)
        assert {k: r[k] for k in NULL_KEYS} == {k: None for k in NULL_KEYS}
        assert r["sleep_events"] == []
        assert r["events"] == []
        assert r["invocation"] == 1
        assert r["tick_s"] == 0.2
        time.sleep(0.2)
    os.killpg(proc.pid, signal.SIGSTOP)
    time.sleep(2.0)
    os.killpg(proc.pid, signal.SIGCONT)
    deadline = time.time() + 5
    while time.time() < deadline and not run_json(d)["sleep_events"]:
        time.sleep(0.1)
    r = run_json(d)
    assert proc.poll() is None
    assert 1.6 <= r["sleep_events"][0]["seconds"] <= 2.6
    assert {k: r[k] for k in NULL_KEYS} == {k: None for k in NULL_KEYS}
    assert proc.wait(timeout=15) == 0
    assert run_json(d)["verdict"] == "completed"


def test_killed_wrapper_keeps_sleep_events(spawn):
    proc, d = spawn("tick")
    assert wait_for(d / "child.pid") and wait_for(d / "run.1.json")
    time.sleep(1.0)
    os.killpg(proc.pid, signal.SIGSTOP)
    time.sleep(2.0)
    os.killpg(proc.pid, signal.SIGCONT)
    deadline = time.time() + 5
    while time.time() < deadline and not run_json(d)["sleep_events"]:
        time.sleep(0.1)
    assert run_json(d)["sleep_events"]
    os.kill(proc.pid, signal.SIGKILL)
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        pass
    proc.wait(timeout=5)
    r = run_json(d)
    assert len(r["sleep_events"]) == 1
    assert r["sleep_events"][0]["signal"] == "gap"
    assert r["verdict"] is None
    assert r["end"] is None
    assert r["exit"] is None


def test_stall_event_flushed_while_child_alive(spawn):
    proc, d = spawn("ignore-int", stall_min="0.02", term_grace="5")
    assert wait_for(d / "child.pid")
    deadline = time.time() + 6
    while time.time() < deadline:
        if (d / "run.1.json").exists():
            events = run_json(d).get("events") or []
            if len(events) >= 2:
                break
        time.sleep(0.1)
    r = run_json(d)
    assert [e["what"].split()[0] for e in r["events"]] == ["stall", "SIGINT"]
    assert proc.poll() is None
    child_pid = int((d / "child.pid").read_text())
    os.kill(child_pid, 0)
    assert r["verdict"] is None
    assert all(e["what"].split()[0] != "SIGTERM" for e in r["events"])


def test_report_written_after_child(spawn, tmp_path):
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    proc, d = spawn("pass", cwd=elsewhere)
    assert proc.wait(timeout=15) == 0
    assert (d / "report.md").exists()
    text = (d / "report.md").read_text()
    assert text.splitlines()[0] == "# Hardware test report"
    assert len([line for line in text.splitlines() if line.startswith("## ")]) == 11
    js = json.loads((d / "report.json").read_text())
    assert set(js) == REPORT_KEYS
    r = run_json(d)
    assert r["report_rc"] == 0
    assert r["commit"] is None
    assert proc.stderr.read() == ""


def test_report_runs_after_crash_and_cap(spawn, tmp_path):
    proc, d = spawn("raise", results=tmp_path / "a")
    assert proc.wait(timeout=15) == 69
    assert run_json(d)["verdict"] == "crashed"
    assert (d / "report.md").exists()
    assert run_json(d)["report_rc"] == 1

    proc, d = spawn("silent", results=tmp_path / "b", stall_min="0.02")
    assert proc.wait(timeout=15) == 67
    assert run_json(d)["verdict"] == "stalled"
    assert (d / "report.md").exists()
    assert (d / "report.json").exists()
    assert run_json(d)["report_rc"] == 1
    assert "## Time" in (d / "report.md").read_text()


def test_report_fail_verdict_is_not_a_report_failure(spawn, tmp_path):
    # A FAIL verdict makes hw_report exit 1; the wrapper records it and stays quiet.
    proc, d = spawn("raise", results=tmp_path / "a")
    assert proc.wait(timeout=15) == 69
    assert run_json(d)["report_rc"] == 1
    assert "hw_report failed" not in proc.stderr.read()


def test_report_failure_never_changes_verdict(spawn, tmp_path):
    d = tmp_path / "d"
    d.mkdir()
    (d / "report.md").mkdir()
    proc, d = spawn("pass", results=d)
    assert proc.wait(timeout=15) == 0
    r = run_json(d)
    assert r["verdict"] == "completed"
    assert r["exit"] == 0
    assert r["report_rc"] == 2
    assert proc.stderr.read() == "hw_run: hw_report failed with rc 2\n"


def test_report_rc_null_when_report_cannot_start(monkeypatch, tmp_path):
    def boom(*args, **kwargs):
        raise OSError("no report")

    monkeypatch.setattr(hr.subprocess, "run", boom)
    assert hr._run_report(tmp_path) is None


def test_status_line_per_minute(monkeypatch):
    monkeypatch.setenv("TZ", "UTC")
    time.tzset()
    base = 1795003200.0
    status = hr.Status(start_wall=base, log_size=0)
    for i in range(1, 12):
        assert status.update(base + 5.0 * i, 5.0 * i, 0.0, 100 * i) is None
    assert (
        status.update(base + 60.0, 60.0, 0.0, 1200)
        == "hw_run 12:01 awake 1 min, slept 0 min, log +1200"
    )
    assert (
        status.update(base + 3665.0, 65.0, 3600.0, 1300)
        == "hw_run 13:01 awake 1 min, slept 60 min, log +100"
    )
    assert status.update(base + 3670.0, 70.0, 3600.0, 1400) is None
    for k in range(1, 12):
        assert (
            status.update(
                base + 3665.0 + 5.0 * k, 65.0 + 5.0 * k, 3600.0, 1300 + 100 * k
            )
            is None
        )
    assert (
        status.update(base + 3725.0, 125.0, 3600.0, 2500)
        == "hw_run 13:02 awake 2 min, slept 60 min, log +1200"
    )

    fast = hr.Status(start_wall=0.0, log_size=0, interval_s=0.5)
    got = [fast.update(0.2 * i, 0.0, 0.0, 0) for i in range(1, 10)]
    assert [i for i, line in enumerate(got, 1) if line] == [3, 6, 9]

    monkeypatch.setenv("TZ", "UTC-3")
    time.tzset()
    local = hr.Status(start_wall=base, log_size=0)
    assert (
        local.update(base + 60.0, 60.0, 0.0, 1200)
        == "hw_run 15:01 awake 1 min, slept 0 min, log +1200"
    )


def test_status_lines_reach_stdout(monkeypatch, capsys, tmp_path):
    monkeypatch.setattr(hr, "STATUS_INTERVAL_S", 0.5)
    monkeypatch.setenv("PATH", str(DATA / "bin") + os.pathsep + os.environ["PATH"])
    monkeypatch.setenv("FAKE_CAFFEINATE_ARGS", str(tmp_path / "caff.args"))
    cmd, d = command(tmp_path, "tick")
    assert hr.main(cmd[2:]) == 0
    lines = [line for line in capsys.readouterr().out.splitlines() if line]
    assert 5 <= len(lines) <= 9
    pattern = re.compile(r"^hw_run \d\d:\d\d awake \d+ min, slept 0 min, log \+\d+$")
    assert all(pattern.match(line) for line in lines)
    total = sum(int(line.rsplit("+", 1)[1]) for line in lines)
    assert total <= (d / "run.log").stat().st_size
    assert total >= len("child started\n")


def test_second_signal_force_stops(spawn):
    proc, d = spawn("ignore-int", stall_min="10", term_grace="6")
    assert wait_for(d / "child.pid")
    child_pid = int((d / "child.pid").read_text())
    proc.send_signal(signal.SIGINT)
    time.sleep(0.5)
    proc.send_signal(signal.SIGTERM)
    started = time.time()
    assert proc.wait(timeout=5) == 69
    assert time.time() - started < 2.0
    r = run_json(d)
    assert r["verdict"] == "crashed"
    assert [e["what"].split()[0] for e in r["events"]] == ["SIGINT", "SIGTERM"]
    with pytest.raises(ProcessLookupError):
        os.kill(child_pid, 0)


def test_exception_message_kept(spawn):
    proc, d = spawn("pass", child="/nonexistent/no-such-child")
    assert proc.wait(timeout=15) == 69
    r = run_json(d)
    event = r["events"][0]["what"]
    assert event.startswith("FileNotFoundError: ")
    assert len(event) <= 200
    assert proc.stderr.read() == f"hw_run: crashed: {event}\n"


def test_wall_s_real_entry(spawn):
    proc, d = spawn("pass")
    assert proc.wait(timeout=15) == 0
    r = run_json(d)
    assert r["wall_s"] >= 0.0
    assert r["wall_s"] == r["end"] - r["start"]
