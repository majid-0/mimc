# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later
"""hw_run.py as a process: CLI, child, caffeinate, signals and run.<n>.json."""

import json
import os
import re
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
DATA = Path(__file__).resolve().parent / "data" / "hw_run"
CHILD = DATA / "fake_child.py"

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import hw_run as hr  # noqa: E402
from hwtest_helpers import RUN_JSON_KEYS  # noqa: E402
from hwtest_helpers import run_env as env_for  # noqa: E402
from hwtest_helpers import wrapper_argv  # noqa: E402

KEYS = RUN_JSON_KEYS


def run_wrapper(
    tmp_path,
    mode,
    child_args=(),
    resume=False,
    stall_min="0.02",
    term_grace="1",
    preexec=None,
):
    d = tmp_path / "d"
    cmd = wrapper_argv(f"{sys.executable} {CHILD} {mode}", d, stall_min, term_grace)
    if resume:
        cmd.append("--resume")
    cmd.append("--")
    cmd.extend(child_args)
    started = time.monotonic()
    cp = subprocess.run(
        cmd,
        cwd=REPO,
        env=env_for(tmp_path),
        preexec_fn=preexec,
        capture_output=True,
        text=True,
        timeout=15,
    )
    return cp, d, tmp_path / "caff.args", time.monotonic() - started


def run_json(d, n):
    return json.loads((d / f"run.{n}.json").read_text())


def test_pass_child_completed(tmp_path):
    cp, d, _, _ = run_wrapper(tmp_path, "pass", ["--only", "x"])
    assert cp.returncode == 0
    r = run_json(d, 1)
    assert set(r) == KEYS
    assert r["verdict"] == "completed"
    assert r["exit"] == 0
    assert r["child_rc"] == 0
    assert r["invocation"] == 1
    assert r["tick_s"] == 0.2
    assert r["sleep_events"] == []
    assert r["events"] == []
    assert r["slept_s"] == 0.0
    assert r["awake_s"] == r["wall_s"]
    assert 0 <= r["wall_s"] < 5
    assert abs((r["end"] - r["start"]) - r["wall_s"]) < 0.05
    assert re.fullmatch(r"[0-9a-f]{8}", r["commit"])
    assert r["argv"] == [
        sys.executable,
        str(CHILD),
        "pass",
        "--only",
        "x",
        "--results",
        str(d),
    ]
    assert json.loads((d / "child.argv.json").read_text()) == [
        "pass",
        "--only",
        "x",
        "--results",
        str(d),
    ]
    log = (d / "run.log").read_text()
    assert "child started" in log
    assert f"report: {d}/report.md" in log
    assert (d / "child.sigint").read_text() == "default"
    assert (d / "child.sigterm").read_text() == "default"


def test_crash_child_is_crashed(tmp_path):
    cp, d, _, _ = run_wrapper(tmp_path, "raise")
    assert cp.returncode == 69
    r = run_json(d, 1)
    assert r["verdict"] == "crashed"
    assert r["exit"] == 69
    assert r["child_rc"] == 1
    assert r["events"] == []
    log = (d / "run.log").read_text()
    assert "RuntimeError: boom" in log
    assert "child started" in log


def test_usage_error_child_is_crashed_and_its_message_is_shown(tmp_path):
    cp, d, _, _ = run_wrapper(tmp_path, "usage")
    assert cp.returncode == 69
    r = run_json(d, 1)
    assert r["verdict"] == "crashed"
    assert r["child_rc"] == 2
    assert (
        "hw_run: child exited with rc 2: "
        "hw_replay.py: error: unrecognized arguments: --bogus"
    ) in cp.stderr


def test_silent_child_is_stalled_and_interrupted(tmp_path):
    cp, d, _, _ = run_wrapper(tmp_path, "silent")
    assert cp.returncode == 67
    r = run_json(d, 1)
    assert r["verdict"] == "stalled"
    assert r["exit"] == 67
    assert r["child_rc"] == 130
    assert [e["what"].split()[0] for e in r["events"]] == ["stall", "SIGINT"]
    assert 1.1 <= r["events"][0]["t"] - r["start"] <= 2.0
    assert (d / "child.interrupted").exists()
    assert 1.2 <= r["wall_s"] <= 5.0


def test_sigint_reaches_child_when_wrapper_ignores_it(tmp_path):
    def ignore_signals():
        signal.signal(signal.SIGINT, signal.SIG_IGN)
        signal.signal(signal.SIGTERM, signal.SIG_IGN)

    cp, d, _, _ = run_wrapper(tmp_path, "silent", preexec=ignore_signals)
    assert cp.returncode == 67
    assert (d / "child.sigint").read_text() == "default"
    assert (d / "child.sigterm").read_text() == "default"
    assert (d / "child.interrupted").exists()


def test_term_after_grace(tmp_path):
    cp, d, _, _ = run_wrapper(tmp_path, "ignore-int", term_grace="0.5")
    assert cp.returncode == 67
    r = run_json(d, 1)
    assert [e["what"].split()[0] for e in r["events"]] == [
        "stall",
        "SIGINT",
        "SIGTERM",
    ]
    assert 0.4 <= r["events"][2]["t"] - r["events"][1]["t"] <= 0.9
    assert r["child_rc"] == -15
    assert not (d / "child.interrupted").exists()
    assert r["wall_s"] <= 6.0


def test_caffeinate_holds_child_pid(tmp_path):
    cp, d, caff, elapsed = run_wrapper(tmp_path, "pass")
    assert cp.returncode == 0
    pid = (d / "child.pid").read_text()
    assert caff.read_text() == f"-ims -w {pid}\n"
    assert elapsed < 5
    assert shutil.which("caffeinate", path=env_for(tmp_path)["PATH"]) == str(
        DATA / "bin" / "caffeinate"
    )


def test_second_invocation_is_run_2(tmp_path):
    cp, d, _, _ = run_wrapper(tmp_path, "pass", ["--only", "x"])
    assert cp.returncode == 0
    b1 = (d / "run.1.json").read_bytes()
    argv1 = json.loads((d / "child.argv.json").read_text())
    assert "--resume" not in argv1

    cp, d, _, _ = run_wrapper(tmp_path, "pass", ["--only", "x"], resume=True)
    assert cp.returncode == 0
    r2 = run_json(d, 2)
    assert r2["invocation"] == 2
    assert r2["verdict"] == "completed"
    assert (d / "run.1.json").read_bytes() == b1
    assert json.loads((d / "child.argv.json").read_text()) == [
        "pass",
        "--only",
        "x",
        "--resume",
        "--results",
        str(d),
    ]
    assert (d / "run.log").read_text().count("child started") == 2


def test_n_is_max_plus_one(tmp_path):
    d = tmp_path / "d"
    d.mkdir()
    (d / "run.1.json").write_text("{}")
    (d / "run.3.json").write_text("{}")
    cp, d, _, _ = run_wrapper(tmp_path, "pass")
    assert cp.returncode == 0
    assert run_json(d, 4)["invocation"] == 4
    assert (d / "run.1.json").read_text() == "{}"
    assert (d / "run.3.json").read_text() == "{}"
    assert not (d / "run.2.json").exists()


def test_fail_row_child_completed_exit_1(tmp_path):
    cp, d, _, _ = run_wrapper(tmp_path, "fail-row")
    assert cp.returncode == 1
    r = run_json(d, 1)
    assert r["verdict"] == "completed"
    assert r["exit"] == 1
    assert r["child_rc"] == 1


def test_profile_run_ok_verdict_through_main(tmp_path):
    cp, d, _, _ = run_wrapper(tmp_path, "profile", ["--profile", "smoke"])
    assert cp.returncode == 0
    r = run_json(d, 1)
    assert r["verdict"] == "completed"
    assert r["exit"] == 0
    assert r["child_rc"] == 0
    assert (d / "campaign.json").exists()
    assert not (d / "results.json").exists()


def test_single_run_still_reads_results_json(tmp_path):
    # the "profile" child writes no DIR/results.json, so without --profile
    # the single-run path must judge it crashed, exactly as before.
    cp, d, _, _ = run_wrapper(tmp_path, "profile", ["--only", "x"])
    assert cp.returncode == hr.EXIT_CODES["crashed"]
    r = run_json(d, 1)
    assert r["verdict"] == "crashed"
    assert r["exit"] == hr.EXIT_CODES["crashed"]
    assert r["child_rc"] == 0


def test_profile_soak_layout_is_completed(tmp_path):
    cp, d, _, _ = run_wrapper(tmp_path, "profile-soak", ["--profile", "soak"])
    r = run_json(d, 1)
    assert (r["verdict"], r["exit"], cp.returncode) == ("completed", 0, 0)


def test_profile_soak_partial_loop_is_crashed(tmp_path):
    cp, d, _, _ = run_wrapper(tmp_path, "profile-soak-partial", ["--profile", "soak"])
    r = run_json(d, 1)
    assert r["verdict"] == "crashed"
    assert cp.returncode == hr.EXIT_CODES["crashed"]


def test_profile_stage_without_any_results_is_not_ok(tmp_path):
    d = tmp_path / "d"
    (d / "k1").mkdir(parents=True)
    (d / "campaign.json").write_text(
        json.dumps({"stages": [{"dir": "k1", "status": "complete"}]})
    )
    assert hr.results_ok(0, d, profile=True) is False


def test_profile_equals_form_is_a_profile_run(tmp_path):
    cp, d, _, _ = run_wrapper(tmp_path, "profile", ["--profile=smoke"])
    r = run_json(d, 1)
    assert (r["verdict"], r["exit"], cp.returncode) == ("completed", 0, 0)


def test_profile_name_forms():
    assert hr._profile_name(["--profile", "soak"]) == "soak"
    assert hr._profile_name(["--profile=stress", "--resume"]) == "stress"
    assert hr._profile_name(["--only", "x"]) is None
    assert hr._profile_name(["--profile"]) is None


def test_hw_run_is_executable():
    assert os.access(REPO / "scripts" / "hw_run.py", os.X_OK)


def test_results_ok_non_utf8_run_log(tmp_path):
    d = tmp_path / "d"
    d.mkdir()
    (d / "results.json").write_text('{"meta": {"partial": false}, "results": []}')
    (d / "run.log").write_bytes(b"\xff\xfe report: x\nreport: y\n")
    assert hr.results_ok(0, d) is True


def test_backward_wall_step_clamped():
    w = hr.Watch(stall_s=10.0)
    assert w.step(hr.Tick(10000.0, 0.0, 5)) == []
    assert w.step(hr.Tick(6400.0, 5.0, 5)) == []
    assert w.awake_s >= 0.0
    assert w.step(hr.Tick(6405.0, 10.0, 5)) == []
    assert w.step(hr.Tick(6410.0, 15.0, 5)) == [hr.Event("stall", 6410.0, 6410.0)]
