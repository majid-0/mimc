# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later
"""The shipped card profiles: cards, verify."""

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import hw_replay as hr  # noqa: E402
from test_hw_profiles_cards import CLONE_IDS, SEED, replay_ids, world  # noqa: E402

CFG = Path(__file__).resolve().parents[1] / "hw_replay"
PROFILES = hr.load_toml(CFG / "profiles.toml")["profile"]
NAMES = {"smoke", "functional", "stress", "soak", "known-rates"}
NAMES |= {"cards", "verify"}


def test_shipped_card_profiles():
    assert set(PROFILES) == NAMES
    assert len(NAMES) == 7
    for name, profile in PROFILES.items():
        assert (name in ("functional", "cards", "verify")) == (
            profile.get("evidence") is True
        ), name
        assert "evidence" not in profile or profile["evidence"] is True
        assert isinstance(profile["description"], str) and profile["description"]
        assert isinstance(profile["budget_min"], int) and profile["budget_min"] > 0
        assert set(profile) <= {"description", "budget_min", "stage", "evidence"}
    assert PROFILES["cards"]["stage"] == [
        {"id": "clone", "mode": "cards-clone"},
        {"id": "replay", "mode": "cards-replay"},
    ]
    functional = {s["id"]: s for s in PROFILES["functional"]["stage"]}
    assert PROFILES["verify"]["stage"] == [
        functional["reads"],
        functional["writes"],
        {"id": "replay", "mode": "cards-replay"},
    ]
    assert "conformance" not in PROFILES
    assert [PROFILES[n]["budget_min"] for n in ("cards", "verify")] == [60, 75]


def run_dry(e, name, capsys):
    argv = [
        "--profile",
        name,
        "--dry-run",
        "--caps",
        e.capsfile,
        "--config",
        e.cfgp,
        "--fixtures",
        str(e.fx),
        "--cards-dir",
        str(e.cards),
        "--results",
        str(e.tmp / f"plan-{name}"),
    ]
    capsys.readouterr()
    assert hr.main(argv) == 0
    out = capsys.readouterr().out
    camp = json.loads((e.tmp / f"plan-{name}" / "campaign.json").read_text())
    return out, {s["id"]: s["planned"] for s in camp["stages"]}


def test_card_stages_plan_from_a_cards_dir(tmp_path, capsys):
    e = world(tmp_path, cfg_extra=SEED)
    out, planned = run_dry(e, "verify", capsys)
    assert planned["replay"] == replay_ids("a", "b")
    assert len(planned["replay"]) == 16
    assert "stage replay [cards-replay]: 16 planned" in out.splitlines()
    out, planned = run_dry(e, "cards", capsys)
    assert planned == {
        "clone": CLONE_IDS["a"] + CLONE_IDS["b"],
        "replay": replay_ids("a", "b"),
    }
    assert not [x for x in planned["clone"] if "seed" in x]
