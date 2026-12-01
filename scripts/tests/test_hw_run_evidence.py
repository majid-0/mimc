# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later
"""hw_run: DIR/preflight.ok and the evidence step after the report."""

import json
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "scripts"))
sys.path.insert(0, str(REPO / "scripts" / "tests"))

import hw_report  # noqa: E402
import hw_run as hr  # noqa: E402
import test_hw_run_preflight as pf  # noqa: E402
from hwtest_helpers import RUN_JSON_KEYS  # noqa: E402

CHILD = pf.CHILD
RUN_KEYS = RUN_JSON_KEYS


def setup(tmp_path, monkeypatch):
    w = pf.world(tmp_path, monkeypatch)
    profiles = w.tmp / "profiles.toml"
    profiles.write_text(
        '[profile.p]\nevidence = true\n[[profile.p.stage]]\nid = "a"\nmode = "read"\nruns = 1\n'
        '[profile.q]\n[[profile.q.stage]]\nid = "a"\nmode = "read"\nruns = 1\n'
    )
    monkeypatch.setattr(hr, "PROFILES_TOML", profiles)
    monkeypatch.setenv("FAKE_EVIDENCE_COMMIT", w.H8)
    return w


def args(w, profile, *flags):
    base = pf.argv(w)
    base[1] = f"{sys.executable} {CHILD} evidence"
    return base + list(flags) + ["--", "--profile", profile]


def git(w, *a):
    return subprocess.run(
        ["git", "-C", str(w.repo), *a], capture_output=True, text=True
    ).stdout


def test_hw_run_runs_evidence_for_profile(tmp_path, monkeypatch):
    w = setup(tmp_path, monkeypatch)
    before = git(w, "log", "--oneline").count("\n")
    assert hr.main(args(w, "p")) == 0
    assert (w.RES / "preflight.ok").read_text() == f"{w.H8}\n"
    evidence = (
        w.repo / "docs" / "hardware" / "evidence" / f"2026-11-20-cards-{w.H[:7]}.json"
    )
    assert evidence.is_file()
    assert json.loads(evidence.read_text())["commit"] == w.H8
    assert git(w, "log", "--oneline").count("\n") == before
    assert git(w, "status", "--porcelain", "-uall").splitlines() == [
        "?? docs/hardware/evidence/" + evidence.name
    ]
    assert git(w, "diff", "--cached", "--name-only") == ""
    assert set(pf.load(w)) == RUN_KEYS
    assert pf.load(w)["verdict"] == "completed"

    # a profile without `evidence = true`: the marker is written, no evidence
    pf.fresh(w)
    evidence.unlink()
    (w.repo / "docs" / "hardware" / "evidence").rmdir()
    assert hr.main(args(w, "q")) == 0
    assert (w.RES / "preflight.ok").read_text() == f"{w.H8}\n"
    assert not (w.repo / "docs" / "hardware" / "evidence").exists()
    assert set(pf.load(w)) == RUN_KEYS


def test_no_preflight_runs_no_evidence(tmp_path, monkeypatch, capsys):
    w = setup(tmp_path, monkeypatch)
    capsys.readouterr()
    assert hr.main(args(w, "p", "--no-preflight")) == 0
    assert (
        "evidence skipped: run without preflight\n"
        in capsys.readouterr().out.splitlines(keepends=True)
    )
    assert not (w.RES / "preflight.ok").exists()
    assert not (w.repo / "docs").exists()
    assert set(pf.load(w)) == RUN_KEYS
    assert "evidence_rc" not in pf.load(w)
    out = w.tmp / "ev"
    assert hw_report.main([str(w.RES), "--evidence", str(out)]) == 2
    assert capsys.readouterr().err == (
        f"hw_report: evidence refused: {w.RES} has no preflight.ok (run without preflight)\n"
    )
    assert not out.exists()


def test_hw_run_subprocess_writes_marker_and_evidence(tmp_path, monkeypatch):
    # the real entry: a separate hw_run process with the fake child
    w = setup(tmp_path, monkeypatch)
    code = (
        "import sys; sys.path.insert(0, sys.argv[1]); import hw_run; "
        "hw_run.have_module = lambda name: True; "
        "hw_run.PROFILES_TOML = sys.argv[2]; "
        "sys.exit(hw_run.main(sys.argv[3:]))"
    )
    proc = subprocess.run(
        [
            sys.executable,
            "-c",
            code,
            str(REPO / "scripts"),
            str(w.tmp / "profiles.toml"),
        ]
        + args(w, "p"),
        cwd=w.repo,
        capture_output=True,
        text=True,
        env={
            "PATH": str(w.bin),
            "FAKE_EVIDENCE_COMMIT": w.H8,
            "FAKE_CAFFEINATE_ARGS": str(w.tmp / "caff.args"),
            "FAKE_LSOF_ARGS": str(w.tmp / "lsof.args"),
        },
    )
    assert (proc.returncode, proc.stderr) == (0, "")
    assert (w.RES / "preflight.ok").read_text() == f"{w.H8}\n"
    names = sorted(
        p.name for p in (w.repo / "docs" / "hardware" / "evidence").iterdir()
    )
    assert names == [f"2026-11-20-cards-{w.H[:7]}.json"]
    assert set(pf.load(w)) == RUN_KEYS


def test_evidence_can_be_written_afterwards_for_a_saved_run(tmp_path, monkeypatch):
    # a profile without `evidence = true` leaves a preflighted run dir; the evidence
    # is written later by hand, into a directory of the caller's choice
    w = setup(tmp_path, monkeypatch)
    assert hr.main(args(w, "q")) == 0
    assert not (w.repo / "docs").exists()
    saved = w.tmp / "saved"
    w.RES.rename(saved)
    out = w.tmp / "later"
    assert hw_report.main([str(saved), "--evidence", str(out)]) == 0
    assert [p.name for p in out.iterdir()] == [f"2026-11-20-cards-{w.H[:7]}.json"]
    assert json.loads(next(out.iterdir()).read_text())["profile"] == "cards"
    assert not (w.repo / "docs").exists()


def test_evidence_step_accepts_profile_equals_form(tmp_path, monkeypatch):
    w = setup(tmp_path, monkeypatch)
    cmd = pf.argv(w)
    cmd[1] = f"{sys.executable} {CHILD} evidence"
    assert hr.main(cmd + ["--", "--profile=p"]) == 0
    evidence = w.repo / "docs" / "hardware" / "evidence"
    assert [p.name for p in evidence.iterdir()] == [f"2026-11-20-cards-{w.H[:7]}.json"]


def test_unreadable_commit_removes_an_old_marker(tmp_path, monkeypatch):
    w = setup(tmp_path, monkeypatch)
    w.RES.mkdir()
    (w.RES / "preflight.ok").write_text("deadbeef\n")
    monkeypatch.setattr(hr, "_commit", lambda: None)
    assert hr.main(args(w, "q")) == 0
    assert not (w.RES / "preflight.ok").exists()


def test_evidence_step_failure_is_one_line_and_changes_nothing(
    tmp_path, monkeypatch, capsys
):
    w = setup(tmp_path, monkeypatch)

    def boom():
        raise RuntimeError("no root")

    monkeypatch.setattr(hr, "_repo_root", boom)
    capsys.readouterr()
    assert hr.main(args(w, "p")) == 0
    lines = [ln for ln in capsys.readouterr().out.splitlines() if "evidence" in ln]
    assert lines == ["evidence step failed: RuntimeError"]
    assert (
        (w.RES / "run.log").read_text().endswith("evidence step failed: RuntimeError\n")
    )
    assert pf.load(w)["verdict"] == "completed"
    assert set(pf.load(w)) == RUN_KEYS
    assert not (w.repo / "docs").exists()


def test_evidence_step_failure_before_the_report_is_one_line(
    tmp_path, monkeypatch, capsys
):
    w = setup(tmp_path, monkeypatch)

    def boom(name):
        raise ValueError("bad profiles file")

    monkeypatch.setattr(hr, "_profile_wants_evidence", boom)
    capsys.readouterr()
    assert hr.main(args(w, "p")) == 0
    lines = [ln for ln in capsys.readouterr().out.splitlines() if "evidence" in ln]
    assert lines == ["evidence step failed: ValueError"]
    assert pf.load(w)["verdict"] == "completed"
