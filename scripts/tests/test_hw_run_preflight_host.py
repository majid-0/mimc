# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later
"""hw_run preflight host checks: port, tools, AC, env, build and disk."""

import json
import shutil
import subprocess
import sys
from collections import namedtuple
from pathlib import Path
from types import SimpleNamespace

import pytest

REPO = Path(__file__).resolve().parents[2]
DATA = Path(__file__).resolve().parent / "data" / "hw_run"
CHILD = DATA / "fake_child.py"

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import hw_run as hr  # noqa: E402

BOARD_TEXT = """# BOARD
## WRITE  (updated 2026-11-20 10:43, bench)
- HARDWARE: none (released) | - | - | - | -

## WORKER  (updated: 2026-11-20 10:00)
- HARDWARE: WORKER | job-1 | preflight test | since 2026-11-20 10:00 | 12:00

## MIFARE  (updated: 2026-11-20 10:58)
- RELEASED again: nothing.
"""


def sh(*args, cwd=None):
    return subprocess.run(args, cwd=cwd, capture_output=True, text=True)


def reason(text):
    return f"hw_run: refused: {text}\n"


def world(tmp_path, monkeypatch):
    repo = tmp_path / "repo"
    repo.mkdir()
    real_git = shutil.which("git")
    assert real_git
    assert sh("git", "init", "-q", str(repo)).returncode == 0
    sh("git", "-C", str(repo), "config", "user.email", "x@x")
    sh("git", "-C", str(repo), "config", "user.name", "x")
    (repo / "f.txt").write_text("x\n")
    (repo / ".gitignore").write_text("build-hw/\n")
    (repo / "sub").mkdir()
    (repo / "sub" / "f.txt").write_text("y\n")
    sh("git", "-C", str(repo), "add", "f.txt", ".gitignore", "sub/f.txt")
    sh("git", "-C", str(repo), "commit", "-q", "-m", "base")
    head = sh("git", "-C", str(repo), "rev-parse", "HEAD").stdout.strip()

    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    (bin_dir / "git").symlink_to(real_git)
    shutil.copy(DATA / "bin" / "caffeinate", bin_dir / "caffeinate")
    west = bin_dir / "west"
    west.write_text("#!/bin/sh\nexit 0\n")
    lsof = bin_dir / "lsof"
    lsof.write_text(
        '#!/bin/sh\necho "$@" >> "$FAKE_LSOF_ARGS"\n'
        'if [ "$FAKE_LSOF_BUSY" = "1" ]; then\n'
        "  printf 'COMMAND PID USER\\npython3 4242 me\\n'\n  exit 0\nfi\nexit 1\n"
    )
    pmset = bin_dir / "pmset"
    pmset.write_text(
        '#!/bin/sh\necho "Now drawing from '
        "'${FAKE_PMSET_SOURCE:-AC Power}'\"\n"
        'echo "-InternalBattery-0 (id=1) 100%; charged"\nexit 0\n'
    )
    for path in (bin_dir / "caffeinate", west, lsof, pmset):
        path.chmod(0o755)

    board = tmp_path / "BOARD.md"
    board.write_text(BOARD_TEXT)
    res = tmp_path / "res"
    disk = {"free": 90 * 2**30, "calls": []}
    du = namedtuple("du", "total used free")

    def usage(path):
        disk["calls"].append(Path(path))
        return du(100 * 2**30, 10 * 2**30, disk["free"])

    monkeypatch.chdir(repo)
    monkeypatch.setenv("PATH", str(bin_dir))
    monkeypatch.setenv("FAKE_CAFFEINATE_ARGS", str(tmp_path / "caff.args"))
    monkeypatch.setenv("FAKE_LSOF_ARGS", str(tmp_path / "lsof.args"))
    monkeypatch.setattr(hr, "have_module", lambda name: True)
    monkeypatch.setattr(shutil, "disk_usage", usage)
    return SimpleNamespace(
        repo=repo,
        H=head,
        H8=head[:8],
        bin=bin_dir,
        BOARD=board,
        RES=res,
        tmp=tmp_path,
        disk=disk,
        path=monkeypatch,
    )


def argv(
    w,
    child_args=(),
    res=None,
    sha=None,
    board=None,
    port="/dev/ttyFAKE",
    min_free="2",
    extra=(),
):
    target = res if res is not None else w.RES
    cmd = [
        "--child",
        f"{sys.executable} {CHILD} pass",
        "--tick-s",
        "0.2",
        "--board-file",
        str(board if board is not None else w.BOARD),
        "--holder",
        "WORKER",
        "--expect-sha",
        sha if sha is not None else w.H,
        "--min-free-gb",
        min_free,
        "--results",
        str(target),
    ]
    if port is not None:
        cmd += ["--port", port]
    cmd += list(extra)
    if child_args:
        cmd += ["--", *child_args]
    return cmd


def fresh(w):
    shutil.rmtree(w.RES, ignore_errors=True)
    (w.tmp / "lsof.args").unlink(missing_ok=True)


def load(w, n=1):
    return json.loads((w.RES / f"run.{n}.json").read_text())


def test_all_ok_pins_port(tmp_path, monkeypatch, capsys):
    w = world(tmp_path, monkeypatch)
    assert hr.main(argv(w)) == 0
    assert capsys.readouterr().err == ""
    assert (w.tmp / "lsof.args").read_text() == "/dev/ttyFAKE\n"
    assert load(w)["verdict"] == "completed"


def test_port_busy(tmp_path, monkeypatch, capsys):
    w = world(tmp_path, monkeypatch)
    monkeypatch.setenv("FAKE_LSOF_BUSY", "1")
    assert hr.main(argv(w)) == 64
    assert capsys.readouterr().err == reason("serial port busy: /dev/ttyFAKE")


def test_port_default_from_boards_toml(tmp_path, monkeypatch, capsys):
    w = world(tmp_path, monkeypatch)
    toml = w.tmp / "boards.toml"
    toml.write_text(
        '[[board]]\nid = "dk0"\nport = "/dev/ttyTOML"\n'
        '[[board]]\nid = "dk1"\nport = "/dev/ttyOTHER"\n'
    )
    monkeypatch.setattr(hr, "BOARDS_TOML", toml)
    assert hr.default_port(toml) == "/dev/ttyTOML"

    assert hr.main(argv(w, port=None)) == 0
    assert (w.tmp / "lsof.args").read_text() == "/dev/ttyTOML\n"

    empty = w.tmp / "empty.toml"
    empty.write_text("")
    monkeypatch.setattr(hr, "BOARDS_TOML", empty)
    fresh(w)
    assert hr.main(argv(w, port=None)) == 64
    assert capsys.readouterr().err == reason(
        f"no serial port: give --port or a [[board]] port in {empty}"
    )

    fresh(w)
    assert hr.main(argv(w, port="/dev/ttyFAKE")) == 0
    assert (w.tmp / "lsof.args").read_text() == "/dev/ttyFAKE\n"


def test_port_default_follows_the_env_override(tmp_path, monkeypatch):
    toml = tmp_path / "boards.toml"
    toml.write_text('[[board]]\nid = "dk0"\nport = "/dev/tty.usbmodem<serial>"\n')
    monkeypatch.delenv("NFC_DK_PORT_DK0", raising=False)
    assert hr.default_port(toml) == "/dev/tty.usbmodem<serial>"
    monkeypatch.setenv("NFC_DK_PORT_DK0", "/dev/ttyREAL")
    assert hr.default_port(toml) == "/dev/ttyREAL"


def test_on_battery(tmp_path, monkeypatch, capsys):
    w = world(tmp_path, monkeypatch)
    monkeypatch.setenv("FAKE_PMSET_SOURCE", "Battery Power")
    assert hr.main(argv(w)) == 64
    assert capsys.readouterr().err == reason("not on AC power")

    monkeypatch.setenv("FAKE_PMSET_SOURCE", "AC Power")
    fresh(w)
    assert hr.main(argv(w)) == 0


def test_no_caffeinate(tmp_path, monkeypatch, capsys):
    w = world(tmp_path, monkeypatch)
    (w.bin / "caffeinate").unlink()
    assert hr.main(argv(w)) == 64
    assert capsys.readouterr().err == reason("caffeinate not found in PATH")

    shutil.copy(DATA / "bin" / "caffeinate", w.bin / "caffeinate")
    (w.bin / "caffeinate").chmod(0o755)
    (w.bin / "pmset").unlink()
    fresh(w)
    assert hr.main(argv(w)) == 64
    assert capsys.readouterr().err == reason("pmset not found in PATH")


def test_missing_tools_env(tmp_path, monkeypatch, capsys):
    w = world(tmp_path, monkeypatch)
    (w.bin / "west").unlink()
    assert hr.main(argv(w)) == 64
    assert capsys.readouterr().err == reason("west not found in PATH")

    (w.bin / "west").write_text("#!/bin/sh\nexit 0\n")
    (w.bin / "west").chmod(0o755)
    monkeypatch.setattr(hr, "have_module", lambda name: name != "serial")
    fresh(w)
    assert hr.main(argv(w)) == 64
    assert capsys.readouterr().err == reason("pyserial is not importable")

    (w.bin / "west").unlink()
    fresh(w)
    assert hr.main(argv(w)) == 64
    assert capsys.readouterr().err == (
        reason("west not found in PATH") + reason("pyserial is not importable")
    )


def test_conformance_needs_three_radio_build(tmp_path, monkeypatch, capsys):
    w = world(tmp_path, monkeypatch)
    profiles = w.tmp / "profiles.toml"
    profiles.write_text(
        '[profile.p]\n[[profile.p.stage]]\nid = "c"\nmode = "conformance"\nruns = 1\n'
        '[profile.q]\n[[profile.q.stage]]\nid = "r"\nmode = "read"\nruns = 1\n'
    )
    monkeypatch.setattr(hr, "PROFILES_TOML", profiles)
    toml = w.tmp / "boards.toml"
    toml.write_text('[conformance]\ntest_root = "sub"\n')
    monkeypatch.setattr(hr, "BOARDS_TOML", toml)
    missing = "build-hw/three-radio is missing (conformance needs it to restore the shell image)"
    for child_args in (
        ["--conformance"],
        ["--conformance-runs", "3"],
        ["--profile", "p"],
    ):
        fresh(w)
        assert hr.main(argv(w, child_args=child_args)) == 64
        assert capsys.readouterr().err == reason(missing)

    for child_args in (["--profile", "q"], ["--only", "x"]):
        fresh(w)
        assert hr.main(argv(w, child_args=child_args)) == 0

    (w.repo / "build-hw" / "three-radio").mkdir(parents=True)
    for child_args in (
        ["--conformance"],
        ["--conformance-runs", "3"],
        ["--profile", "p"],
    ):
        fresh(w)
        assert hr.main(argv(w, child_args=child_args)) == 0

    monkeypatch.chdir(w.repo / "sub")
    fresh(w)
    assert hr.main(argv(w, child_args=["--conformance"])) == 0


def test_conformance_needs_its_test_root_in_the_repository(tmp_path, monkeypatch, capsys):
    # Fails if a conformance run starts twister on a test root that is not in the tree.
    w = world(tmp_path, monkeypatch)
    (w.repo / "build-hw" / "three-radio").mkdir(parents=True)
    toml = w.tmp / "boards.toml"
    toml.write_text('[conformance]\ntest_root = "tests/conf_dk"\n')
    monkeypatch.setattr(hr, "BOARDS_TOML", toml)
    assert hr.main(argv(w, child_args=["--conformance"])) == 64
    assert capsys.readouterr().err == reason(
        "conformance test root tests/conf_dk is not in the repository "
        f"([conformance].test_root of {toml})"
    )
    assert hr.main(argv(w, child_args=["--only", "x"])) == 0
    (w.repo / "tests" / "conf_dk").mkdir(parents=True)
    fresh(w)
    assert hr.main(argv(w, child_args=["--conformance"])) == 0


def test_low_disk(tmp_path, monkeypatch, capsys):
    w = world(tmp_path, monkeypatch)
    w.disk["free"] = 2**29
    assert hr.main(argv(w)) == 64
    assert capsys.readouterr().err == reason(
        f"only 0.5 GB free in {w.RES}, need 2.0 GB"
    )
    assert w.disk["calls"][-1] == w.tmp

    w.disk["free"] = 2 * 2**30
    fresh(w)
    assert hr.main(argv(w)) == 0

    w.disk["free"] = 2 * 2**30 - 1
    fresh(w)
    assert hr.main(argv(w)) == 64
    assert capsys.readouterr().err == reason(
        f"only 2.0 GB free in {w.RES}, need 2.0 GB"
    )

    w.disk["free"] = 2**29
    fresh(w)
    assert hr.main(argv(w, min_free="0.25")) == 0


def test_several_reasons_all_printed(tmp_path, monkeypatch, capsys):
    w = world(tmp_path, monkeypatch)
    (w.repo / "x.txt").write_text("x")
    w.disk["free"] = 2**29
    disk_reason = f"only 0.5 GB free in {w.RES}, need 2.0 GB"
    assert hr.main(argv(w)) == 64
    assert capsys.readouterr().err == reason("worktree not clean") + reason(disk_reason)
    record = load(w)
    assert record["verdict"] == "refused"
    assert record["child_rc"] is None
    assert record["refused"] == ["worktree not clean", disk_reason]
    assert record["exit"] == 64
    assert record["events"] == []
    assert record["sleep_events"] == []
    assert record["slept_s"] == 0.0
    assert record["invocation"] == 1
    assert record["tick_s"] == 0.2
    assert isinstance(record["end"], float)
    assert record["awake_s"] == record["wall_s"]
    assert record["argv"][-2:] == ["--results", str(w.RES)]
    assert not (w.RES / "child.pid").exists()


def test_no_preflight_skips_all_checks(tmp_path, monkeypatch, capsys):
    w = world(tmp_path, monkeypatch)
    (w.repo / "x.txt").write_text("x")
    w.RES.mkdir()
    (w.RES / "results.json").write_text("{}")
    monkeypatch.setenv("FAKE_PMSET_SOURCE", "Battery Power")
    monkeypatch.setenv("FAKE_LSOF_BUSY", "1")
    w.disk["free"] = 0
    monkeypatch.setattr(hr, "have_module", lambda name: False)
    (w.bin / "west").unlink()
    bad_board = w.tmp / "bad.md"
    bad_board.write_text("# x\n")
    assert (
        hr.main(
            argv(
                w,
                sha="deadbeef00",
                board=bad_board,
                extra=["--no-preflight"],
            )
        )
        == 0
    )
    assert capsys.readouterr().err == ""
    record = load(w)
    assert record["verdict"] == "completed"
    assert "refused" not in record
    assert not (w.tmp / "lsof.args").exists()


def test_expect_sha_empty(tmp_path, monkeypatch, capsys):
    w = world(tmp_path, monkeypatch)
    with pytest.raises(SystemExit) as exit_info:
        hr.main(argv(w, sha=""))
    assert exit_info.value.code == 2
    assert capsys.readouterr().err == "hw_run: --expect-sha needs a commit id\n"
    assert not (w.RES / "run.1.json").exists()


def test_long_reason_not_truncated(tmp_path, monkeypatch, capsys):
    w = world(tmp_path, monkeypatch)
    long_board = w.tmp / ("d" * 120) / ("e" * 120) / "board.md"
    text = f"board file {long_board}: cannot read the file"
    assert len(text) > 200
    assert hr.main(argv(w, board=long_board)) == 64
    assert capsys.readouterr().err == reason(text)
    assert load(w)["refused"] == [text]
