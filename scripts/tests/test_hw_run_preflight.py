# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later
"""hw_run preflight: the frame, the refusal record, results dir, worktree, lock."""

import json
import shutil
import subprocess
import sys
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
    sh("git", "-C", str(repo), "add", "f.txt")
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

    monkeypatch.chdir(repo)
    monkeypatch.setenv("PATH", str(bin_dir))
    monkeypatch.setenv("FAKE_CAFFEINATE_ARGS", str(tmp_path / "caff.args"))
    monkeypatch.setenv("FAKE_LSOF_ARGS", str(tmp_path / "lsof.args"))
    monkeypatch.setattr(hr, "have_module", lambda name: True)

    du = __import__("collections").namedtuple("du", "total used free")
    monkeypatch.setattr(
        shutil, "disk_usage", lambda p: du(100 * 2**30, 10 * 2**30, 90 * 2**30)
    )
    return SimpleNamespace(
        repo=repo,
        H=head,
        H8=head[:8],
        bin=bin_dir,
        BOARD=board,
        RES=res,
        tmp=tmp_path,
        path=monkeypatch,
    )


def argv(w, extra=(), res=None, sha=None, board=None):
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
        "--port",
        "/dev/ttyFAKE",
        "--min-free-gb",
        "2",
        "--results",
        str(target),
    ]
    return cmd + list(extra)


def fresh(w):
    shutil.rmtree(w.RES, ignore_errors=True)


def load(w, n=1):
    return json.loads((w.RES / f"run.{n}.json").read_text())


def test_all_ok_starts(tmp_path, monkeypatch, capsys):
    w = world(tmp_path, monkeypatch)
    assert hr.main(argv(w)) == 0
    assert capsys.readouterr().err == ""
    record = load(w)
    assert record["verdict"] == "completed"
    assert record["exit"] == 0
    assert "refused" not in record
    assert (w.RES / "child.pid").exists()


def test_dir_not_fresh(tmp_path, monkeypatch, capsys):
    w = world(tmp_path, monkeypatch)
    for names, joined in [
        (["results.json"], "results.json"),
        (["campaign.json"], "campaign.json"),
        (["results.json", "campaign.json"], "results.json, campaign.json"),
    ]:
        fresh(w)
        w.RES.mkdir()
        for name in names:
            (w.RES / name).write_text("{}")
        text = f"results dir not fresh: {w.RES} already has {joined}"
        assert hr.main(argv(w)) == 64
        assert capsys.readouterr().err == reason(text)
        record = load(w)
        assert record["verdict"] == "refused"
        assert record["exit"] == 64
        assert record["refused"] == [text]
        assert not (w.RES / "child.pid").exists()
        if "results.json" in names:
            assert (w.RES / "results.json").read_text() == "{}"


def test_resume_needs_campaign(tmp_path, monkeypatch, capsys):
    w = world(tmp_path, monkeypatch)
    fresh(w)
    w.RES.mkdir()
    (w.RES / "results.json").write_text("{}")
    assert hr.main(argv(w, ["--resume"])) == 64
    assert capsys.readouterr().err == reason(f"--resume needs {w.RES}/campaign.json")

    fresh(w)
    w.RES.mkdir()
    (w.RES / "results.json").write_text("{}")
    (w.RES / "campaign.json").write_text("{}")
    assert hr.main(argv(w, ["--resume"])) == 0
    assert load(w)["verdict"] == "completed"

    fresh(w)
    assert hr.main(argv(w, ["--resume"])) == 64
    assert capsys.readouterr().err == reason(f"--resume needs {w.RES}/campaign.json")


def test_dirty_tree(tmp_path, monkeypatch, capsys):
    w = world(tmp_path, monkeypatch)
    (w.repo / "x.txt").write_text("x")
    assert hr.main(argv(w)) == 64
    assert capsys.readouterr().err == reason("worktree not clean")
    assert load(w)["refused"] == ["worktree not clean"]

    (w.repo / "x.txt").unlink()
    (w.repo / "f.txt").write_text("y\n")
    assert hr.main(argv(w)) == 64
    assert capsys.readouterr().err == reason("worktree not clean")


def test_wrong_sha(tmp_path, monkeypatch, capsys):
    w = world(tmp_path, monkeypatch)
    assert hr.main(argv(w, sha="deadbeef00")) == 64
    assert capsys.readouterr().err == reason(f"worktree HEAD {w.H8} is not deadbeef00")

    fresh(w)
    assert hr.main(argv(w, sha=w.H[:7])) == 0

    fresh(w)
    assert hr.main(argv(w, sha=w.H)) == 0


def test_not_a_git_repo(tmp_path, monkeypatch, capsys):
    w = world(tmp_path, monkeypatch)
    plain = tmp_path / "plain"
    plain.mkdir()
    monkeypatch.chdir(plain)
    assert hr.main(argv(w)) == 64
    assert capsys.readouterr().err == reason(f"not a git repository: {plain}")


def test_lock_missing(tmp_path, monkeypatch, capsys):
    w = world(tmp_path, monkeypatch)
    w.BOARD.write_text(
        BOARD_TEXT.replace(
            "- HARDWARE: WORKER | job-1 | preflight test | since 2026-11-20 10:00 | 12:00",
            "- HARDWARE: none (released by WORKER) | job-2 | stress pilot done | since 2026-11-20 04:51 | -",
        )
    )
    missing = (
        f'board file {w.BOARD}: section "## WORKER" has no "- HARDWARE: WORKER |" line'
    )
    assert hr.main(argv(w)) == 64
    assert capsys.readouterr().err == reason(missing)

    w.BOARD.write_text(
        "# BOARD\n## WRITE\n- HARDWARE: none (released) | - | - | - | -\n"
    )
    assert hr.main(argv(w)) == 64
    assert capsys.readouterr().err == reason(missing)


def test_lock_other_holder(tmp_path, monkeypatch, capsys):
    w = world(tmp_path, monkeypatch)
    w.BOARD.write_text(
        BOARD_TEXT.replace(
            "- RELEASED again: nothing.",
            "- HARDWARE: MIFARE | W7 | real cards | since 2026-11-20 10:00 | -",
        )
    )
    assert hr.main(argv(w)) == 64
    assert capsys.readouterr().err == reason(
        f'board file {w.BOARD}: section "## MIFARE" holds the hardware (MIFARE)'
    )

    w.BOARD.write_text(
        BOARD_TEXT.replace(
            "- RELEASED again: nothing.",
            "- HARDWARE: WORKER | W7 | real cards | since 2026-11-20 10:00 | -",
        )
    )
    assert hr.main(argv(w)) == 0

    fresh(w)
    w.BOARD.write_text(
        BOARD_TEXT.replace(
            "- RELEASED again: nothing.",
            "- HARDWARE: none (released) | - | - | - | -",
        )
    )
    assert hr.main(argv(w)) == 0

    fresh(w)
    w.BOARD.write_text(
        BOARD_TEXT + "\n## OTHER\n- HARDWARE: OTHER | X | y | since | -\n"
    )
    assert hr.main(argv(w)) == 64
    assert capsys.readouterr().err == reason(
        f'board file {w.BOARD}: section "## OTHER" holds the hardware (OTHER)'
    )


def test_lock_board_file_unreadable_and_options(tmp_path, monkeypatch, capsys):
    w = world(tmp_path, monkeypatch)
    missing_board = tmp_path / "nope.md"
    assert hr.main(argv(w, board=missing_board)) == 64
    assert capsys.readouterr().err == reason(
        f"board file {missing_board}: cannot read the file"
    )

    cmd = [
        "--child",
        f"{sys.executable} {CHILD} pass",
        "--tick-s",
        "0.2",
        "--board-file",
        str(w.BOARD),
        "--expect-sha",
        w.H,
        "--results",
        str(w.RES),
    ]
    with pytest.raises(SystemExit) as exit_info:
        hr.main(cmd)
    assert exit_info.value.code == 2
    assert (
        "hw_run: --board-file and --holder must be given together"
        in capsys.readouterr().err
    )

    cmd = [
        "--child",
        f"{sys.executable} {CHILD} pass",
        "--tick-s",
        "0.2",
        "--holder",
        "WORKER",
        "--expect-sha",
        w.H,
        "--results",
        str(w.RES),
    ]
    with pytest.raises(SystemExit) as exit_info:
        hr.main(cmd)
    assert exit_info.value.code == 2
    assert (
        "hw_run: --board-file and --holder must be given together"
        in capsys.readouterr().err
    )

    fresh(w)
    cmd = [
        "--child",
        f"{sys.executable} {CHILD} pass",
        "--tick-s",
        "0.2",
        "--expect-sha",
        w.H,
        "--results",
        str(w.RES),
    ]
    assert hr.main(cmd) == 0


def test_multiple_reasons_all_printed(tmp_path, monkeypatch, capsys):
    w = world(tmp_path, monkeypatch)
    w.RES.mkdir()
    (w.RES / "results.json").write_text("{}")
    (w.repo / "x.txt").write_text("x")
    w.BOARD.write_text(
        "# BOARD\n## WORKER\n- HARDWARE: none (released) | - | - | - | -\n"
    )
    first = f"results dir not fresh: {w.RES} already has results.json"
    missing = (
        f'board file {w.BOARD}: section "## WORKER" has no "- HARDWARE: WORKER |" line'
    )
    assert hr.main(argv(w)) == 64
    assert capsys.readouterr().err == (
        reason(first) + reason("worktree not clean") + reason(missing)
    )
    assert load(w)["refused"] == [first, "worktree not clean", missing]


def test_no_preflight_skips_all(tmp_path, monkeypatch, capsys):
    w = world(tmp_path, monkeypatch)
    (w.repo / "x.txt").write_text("x")
    w.RES.mkdir()
    (w.RES / "results.json").write_text("{}")
    bad_board = tmp_path / "bad.md"
    bad_board.write_text("# x\n")
    assert hr.main(argv(w, ["--no-preflight"], sha="deadbeef00", board=bad_board)) == 0
    assert capsys.readouterr().err == ""
    record = load(w)
    assert record["verdict"] == "completed"
    assert "refused" not in record
    assert (w.RES / "child.pid").exists()


def test_refused_record_fields(tmp_path, monkeypatch):
    w = world(tmp_path, monkeypatch)
    w.RES.mkdir()
    (w.RES / "results.json").write_text("{}")
    assert hr.main(argv(w)) == 64
    record = load(w)
    assert record["awake_s"] == record["wall_s"]
    assert record["slept_s"] == 0.0
    assert record["child_rc"] is None
    assert record["events"] == []
    assert record["sleep_events"] == []
    assert isinstance(record["end"], float)
    assert record["argv"] == [
        sys.executable,
        str(CHILD),
        "pass",
        "--results",
        str(w.RES),
    ]
    assert not (w.RES / "report.md").exists()
    assert not (w.RES / "report.json").exists()


def test_no_expect_sha(tmp_path, monkeypatch):
    w = world(tmp_path, monkeypatch)
    cmd = argv(w)
    index = cmd.index("--expect-sha")
    del cmd[index : index + 2]
    assert hr.main(cmd) == 0
    assert load(w)["verdict"] == "completed"


def test_refused_run_file_n(tmp_path, monkeypatch):
    w = world(tmp_path, monkeypatch)
    w.RES.mkdir()
    (w.RES / "results.json").write_text("{}")
    body = '{"verdict": "completed"}'
    (w.RES / "run.1.json").write_text(body)
    (w.RES / "run.3.json").write_text(body)
    assert hr.main(argv(w)) == 64
    record = load(w, 4)
    assert record["verdict"] == "refused"
    assert record["invocation"] == 4
    assert (w.RES / "run.1.json").read_text() == body
    assert (w.RES / "run.3.json").read_text() == body


def test_exception_message_truncated(tmp_path, monkeypatch, capsys):
    long = str(tmp_path / ("a" * 100) / ("b" * 100) / ("c" * 100))
    res = tmp_path / "res"
    code = hr.main(
        [
            "--child",
            long,
            "--no-preflight",
            "--tick-s",
            "0.2",
            "--results",
            str(res),
        ]
    )
    assert code == 69
    record = json.loads((res / "run.1.json").read_text())
    event = record["events"][0]["what"]
    assert len(event) == 200
    assert capsys.readouterr().err == f"hw_run: crashed: {event}\n"
