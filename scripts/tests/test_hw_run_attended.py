# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later
"""hw_run check 9: an attended stage needs --attended."""

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import hw_run as hr  # noqa: E402
from test_hw_run_preflight_host import argv, fresh, load, reason, world  # noqa: E402

PROFILES = (
    '[profile.p]\n[[profile.p.stage]]\nid = "clone"\nmode = "cards-clone"\n'
    '[[profile.p.stage]]\nid = "replay"\nmode = "cards-replay"\n'
    '[profile.q]\n[[profile.q.stage]]\nid = "r"\nmode = "read"\nsamples = "s"\n'
)
STAGE = (
    "stage 'clone' of profile 'p' is attended: pass --attended "
    "(an operator must be at the bench)"
)
MODE = (
    "--mode cards-clone is attended: pass --attended (an operator must be at the bench)"
)


def setup(tmp_path, monkeypatch):
    w = world(tmp_path, monkeypatch)
    profiles = w.tmp / "profiles.toml"
    profiles.write_text(PROFILES)
    monkeypatch.setattr(hr, "PROFILES_TOML", profiles)
    return w


def child_argv(w):
    return json.loads((w.RES / "child.argv.json").read_text())


def test_attended_stage_refused_without_flag(tmp_path, monkeypatch, capsys):
    w = setup(tmp_path, monkeypatch)
    assert hr.main(argv(w, child_args=["--profile", "p"])) == 64
    assert capsys.readouterr().err == reason(STAGE)
    record = load(w)
    assert (record["verdict"], record["exit"], record["refused"]) == (
        "refused",
        64,
        [STAGE],
    )
    assert not (w.RES / "child.pid").exists()
    # --profile=p is the same profile
    fresh(w)
    assert hr.main(argv(w, child_args=["--profile=p"])) == 64
    assert capsys.readouterr().err == reason(STAGE)

    fresh(w)
    assert hr.main(argv(w, child_args=["--profile", "p"], extra=["--attended"])) == 0
    assert capsys.readouterr().err == ""
    assert "--attended" not in child_argv(w)
    assert child_argv(w)[child_argv(w).index("--profile") + 1] == "p"
    assert load(w)["verdict"] == "completed"

    fresh(w)
    assert hr.main(argv(w, child_args=["--profile", "q"])) == 0
    assert capsys.readouterr().err == ""

    for child in (
        ["--mode", "cards-clone", "--cards", "a"],
        ["--mode=cards-clone", "--cards", "a"],
    ):
        fresh(w)
        assert hr.main(argv(w, child_args=child)) == 64
        assert capsys.readouterr().err == reason(MODE)
        assert load(w)["refused"] == [MODE]
    fresh(w)
    cmd = argv(w, child_args=["--mode", "cards-replay", "--cards", "a"])
    assert hr.main(cmd) == 0

    fresh(w)
    cmd = argv(w, child_args=["--profile", "p"], extra=["--no-preflight"])
    assert hr.main(cmd) == 64
    assert capsys.readouterr().err == reason(STAGE)
    assert load(w)["refused"] == [STAGE]
    fresh(w)
    cmd = argv(w, child_args=["--profile", "p"], extra=["--no-preflight", "--attended"])
    assert hr.main(cmd) == 0


def test_attended_joins_the_other_reasons(tmp_path, monkeypatch, capsys):
    w = setup(tmp_path, monkeypatch)
    w.disk["free"] = 2**29
    assert hr.main(argv(w, child_args=["--profile", "p"])) == 64
    assert capsys.readouterr().err == reason(
        f"only 0.5 GB free in {w.RES}, need 2.0 GB"
    ) + reason(STAGE)


def test_attended_resume_ignores_complete_stages(tmp_path, monkeypatch, capsys):
    w = setup(tmp_path, monkeypatch)

    def campaign(clone_status):
        w.RES.mkdir(parents=True, exist_ok=True)
        (w.RES / "campaign.json").write_text(
            json.dumps(
                {
                    "profile": "p",
                    "stages": [
                        {"id": "clone", "status": clone_status, "dir": "clone"},
                        {"id": "replay", "status": "todo", "dir": "replay"},
                    ],
                }
            )
        )

    campaign("complete")
    cmd = argv(w, child_args=["--profile", "p"], extra=["--resume"])
    assert hr.main(cmd) == 0
    assert capsys.readouterr().err == ""

    fresh(w)
    campaign("todo")
    assert hr.main(cmd) == 64
    assert capsys.readouterr().err == reason(STAGE)
    fresh(w)
    campaign("running")
    assert hr.main(cmd) == 64
    capsys.readouterr()
    fresh(w)
    campaign("todo")
    assert (
        hr.main(
            argv(w, child_args=["--profile", "p"], extra=["--resume", "--attended"])
        )
        == 0
    )
