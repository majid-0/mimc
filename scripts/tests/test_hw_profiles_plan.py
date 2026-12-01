# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later
"""Profile planning: the planned IDs per stage and campaign.json."""

import hashlib
import json
import os
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import hw_replay as hr  # noqa: E402
import nfchw.cases.write  # noqa: E402
import test_hw_replay as base  # noqa: E402
import test_hw_profiles as tp  # noqa: E402

PE = tp.PE
FILES = tp.FILES


@pytest.fixture(autouse=True)
def _commit(monkeypatch):
    monkeypatch.setattr(hr, "_commit", lambda: "abc1234")


def world(tmp, files=None, extra=""):
    Path(tmp).mkdir(parents=True, exist_ok=True)
    fx, _, d0, shells, cfg = base.three_radio_setup(
        tmp, FILES if files is None else files
    )
    d0.write_protos = {"NTAG/Ultralight"}
    caps = tmp / "caps.json"
    caps.write_text(json.dumps(hr.caps_to_json(hr.discover_all(shells, cfg))))
    cfgp = base.cfg_file(tmp, tp.CONF + extra)
    return fx, caps, cfgp


def prof(tmp, stages, samples=PE):
    Path(tmp).mkdir(parents=True, exist_ok=True)
    lines = [samples.rstrip("\n"), "[profile.p]"]
    for stage in stages:
        lines.append("[[profile.p.stage]]")
        lines += [f"{k} = {json.dumps(v)}" for k, v in stage.items()]
    p = tmp / "profiles.toml"
    p.write_text("\n".join(lines) + "\n")
    return p


def A(tmp, fx, cfgp, caps_arg, p, **kw):
    kw.setdefault("results", str(tmp / "res"))
    caps = kw.pop("caps", caps_arg)
    return base.mkargs(
        tmp,
        fx,
        cfgp,
        dry_run=True,
        caps=str(caps) if caps is not None else None,
        profile="p",
        profiles=str(p),
        **kw,
    )


def out_blocks(out):
    blocks = []
    for line in out.splitlines():
        if line.startswith("stage "):
            blocks.append({"line": line, "ids": []})
        else:
            blocks[-1]["ids"].append(line[2:])
    return blocks


THREE = [
    {
        "id": "r",
        "mode": "read",
        "samples": "s",
        "pair": ["dk0/0:dk0/2", "dk0/1:dk0/0"],
        "generations": 2,
        "pingpong": 3,
    },
    {
        "id": "w",
        "mode": "write",
        "only": ["n.nfc"],
        "pair": ["dk0/1:dk0/0"],
        "write_refusal": True,
    },
    {"id": "c", "mode": "conformance", "runs": 3},
]
R_PLANNED = [
    "read:a.nfc@dk0/0,dk0/2",
    "generation:a.nfc@dk0/0,dk0/2",
    "pingpong:a.nfc@dk0/0,dk0/2",
    "read:a.nfc@dk0/1,dk0/0",
    "generation:a.nfc@dk0/1,dk0/0",
]
W_PLANNED = [
    "write:n.nfc@dk0/1,dk0/0",
    "write-refusal:n.nfc@dk0/1,dk0/0",
]
C_PLANNED = [
    "conformance:st25r_poll_dut@dk0/0,dk0/1",
    "conformance:nfct_dut@dk0/1,dk0/0",
]
THREE_OUT = [
    "stage r [read]: 5 planned",
    *["  " + cid for cid in R_PLANNED],
    "stage w [write]: 2 planned",
    *["  " + cid for cid in W_PLANNED],
    "stage c [conformance]: 2 planned",
    *["  " + cid for cid in C_PLANNED],
]


def test_planned_ids_per_mode(tmp_path, capsys):
    fx, caps, cfgp = world(tmp_path)
    p = prof(tmp_path, THREE)
    assert hr.run(A(tmp_path, fx, cfgp, caps, p)) == 0
    assert capsys.readouterr().out.splitlines() == THREE_OUT


def test_planned_excludes_skip_rows_and_boundaries(tmp_path, capsys):
    fx, caps, cfgp = world(
        tmp_path, extra="[[manual_reader]]\nid='phone'\nreads=['NTAG/Ultralight']\n"
    )
    stages = [
        {"id": "x1", "mode": "read", "only": ["*.nfc"]},
        {
            "id": "x2",
            "mode": "read",
            "only": ["a.nfc"],
            "generations": 1,
            "pingpong": 1,
        },
        {"id": "x3", "mode": "read", "only": ["sig.nfc"]},
        {
            "id": "x4",
            "mode": "read",
            "only": ["a.nfc"],
            "generations": 1,
            "pingpong": 1,
        },
    ]
    p = prof(tmp_path, stages)
    assert hr.run(A(tmp_path, fx, cfgp, caps, p)) == 0
    blocks = {b["line"].split()[1]: b for b in out_blocks(capsys.readouterr().out)}
    a = "a.nfc"
    n = "n.nfc"
    pairs = ["dk0/0,dk0/2", "dk0/1,dk0/0", "dk0/1,dk0/2", "dk0/2,dk0/0"]
    assert blocks["x1"]["line"] == "stage x1 [read]: 8 planned"
    assert blocks["x1"]["ids"] == [f"read:{a}@{x}" for x in pairs] + [
        f"read:{n}@{x}" for x in pairs
    ]
    assert blocks["x2"]["line"] == "stage x2 [read]: 4 planned"
    assert blocks["x2"]["ids"] == [f"read:{a}@{x}" for x in pairs]
    assert blocks["x3"]["line"] == "stage x3 [read]: 0 planned"
    assert blocks["x3"]["ids"] == []
    assert blocks["x4"]["line"] == "stage x4 [read]: 4 planned"
    assert blocks["x4"]["ids"] == [f"read:{a}@{x}" for x in pairs]
    camp = json.loads((tmp_path / "res" / "campaign.json").read_text())
    assert camp["stages"][2]["planned"] == []


def test_planned_case_selector_chain_ids_only(tmp_path, capsys):
    fx, caps, cfgp = world(tmp_path)
    stages = [
        {
            "id": "p1",
            "mode": "read",
            "case": ["pingpong:a.nfc@dk0/0,dk0/2"],
            "pingpong": 3,
        },
        {
            "id": "p2",
            "mode": "read",
            "case": [
                "read:a.nfc@dk0/1,dk0/0",
                "generation:a.nfc@dk0/1,dk0/0",
            ],
            "generations": 2,
        },
        {
            "id": "p3",
            "mode": "read",
            "case": ["read:a.nfc@dk0/0,dk0/2"],
            "pingpong": 3,
        },
    ]
    p = prof(tmp_path, stages)
    assert hr.run(A(tmp_path, fx, cfgp, caps, p)) == 0
    blocks = {b["line"].split()[1]: b for b in out_blocks(capsys.readouterr().out)}
    assert blocks["p1"]["ids"] == ["pingpong:a.nfc@dk0/0,dk0/2"]
    assert blocks["p2"]["ids"] == [
        "read:a.nfc@dk0/1,dk0/0",
        "generation:a.nfc@dk0/1,dk0/0",
    ]
    assert blocks["p3"]["ids"] == ["read:a.nfc@dk0/0,dk0/2"]


def test_planned_unknown_case_is_rc_4(tmp_path, capsys):
    fx, caps, cfgp = world(tmp_path)
    p = prof(
        tmp_path,
        [{"id": "r", "mode": "read", "case": ["read:nosuch.nfc@dk0/0,dk0/2"]}],
    )
    assert hr.run(A(tmp_path, fx, cfgp, caps, p)) == 4
    assert (
        capsys.readouterr().err
        == "no case matches --case read:nosuch.nfc@dk0/0,dk0/2\n"
    )
    assert not (tmp_path / "res" / "campaign.json").exists()


def test_planned_write_refusal_skip_is_not_planned(tmp_path, capsys, monkeypatch):
    stage = {
        "id": "w",
        "mode": "write",
        "only": ["n.nfc"],
        "pair": ["dk0/1:dk0/0"],
        "write_refusal": True,
    }
    monkeypatch.setattr(nfchw.cases.write, "refusal_target", lambda fx, rules: None)
    fx, caps, cfgp = world(tmp_path / "a")
    p = prof(tmp_path / "a", [stage])
    assert hr.run(A(tmp_path / "a", fx, cfgp, caps, p)) == 0
    blocks = out_blocks(capsys.readouterr().out)
    assert blocks[0]["ids"] == ["write:n.nfc@dk0/1,dk0/0"]

    monkeypatch.undo()
    fx, caps, cfgp = world(tmp_path / "b")
    p = prof(tmp_path / "b", [stage])
    assert hr.run(A(tmp_path / "b", fx, cfgp, caps, p)) == 0
    blocks = out_blocks(capsys.readouterr().out)
    assert blocks[0]["ids"] == [
        "write:n.nfc@dk0/1,dk0/0",
        "write-refusal:n.nfc@dk0/1,dk0/0",
    ]


def test_planned_soak_one_loop(tmp_path, capsys):
    fx, caps, cfgp = world(tmp_path)
    stages = [
        {
            "id": "k",
            "mode": "soak",
            "only": ["a.nfc"],
            "pair": ["dk0/1:dk0/0"],
            "minutes": 2,
            "write_case": "write:n.nfc@dk0/1,dk0/0",
        },
        {
            "id": "k2",
            "mode": "soak",
            "only": ["a.nfc"],
            "pair": ["dk0/1:dk0/0"],
            "minutes": 2,
        },
    ]
    p = prof(tmp_path, stages)
    assert hr.run(A(tmp_path, fx, cfgp, caps, p)) == 0
    blocks = {b["line"].split()[1]: b for b in out_blocks(capsys.readouterr().out)}
    assert blocks["k"]["ids"] == [
        "read:a.nfc@dk0/1,dk0/0",
        "write:n.nfc@dk0/1,dk0/0",
    ]
    assert blocks["k2"]["ids"] == ["read:a.nfc@dk0/1,dk0/0"]

    p2 = prof(
        tmp_path / "bad",
        [
            {
                "id": "k",
                "mode": "soak",
                "only": ["a.nfc"],
                "minutes": 2,
                "write_case": "write:nosuch.nfc@dk0/1,dk0/0",
            }
        ],
    )
    fx, caps, cfgp = world(tmp_path / "bad")
    assert hr.run(A(tmp_path / "bad", fx, cfgp, caps, p2)) == 4
    assert (
        capsys.readouterr().err
        == "no case matches --soak-write write:nosuch.nfc@dk0/1,dk0/0\n"
    )
    assert not (tmp_path / "bad" / "res" / "campaign.json").exists()


def test_dry_run_writes_campaign_json(tmp_path):
    fx, caps, cfgp = world(tmp_path)
    p = prof(tmp_path, THREE)
    pbytes = p.read_bytes()
    assert hr.run(A(tmp_path, fx, cfgp, caps, p)) == 0
    res = tmp_path / "res"
    assert os.listdir(res) == ["campaign.json"]
    campaign = json.loads((res / "campaign.json").read_text())
    assert set(campaign) == {"profile", "profiles_sha256", "commit", "stages"}
    assert campaign["profile"] == "p"
    assert campaign["profiles_sha256"] == hashlib.sha256(pbytes).hexdigest()
    assert campaign["commit"] == "abc1234"
    assert campaign["stages"] == [
        {"id": "r", "status": "todo", "planned": R_PLANNED, "dir": "r"},
        {"id": "w", "status": "todo", "planned": W_PLANNED, "dir": "w"},
        {"id": "c", "status": "todo", "planned": C_PLANNED, "dir": "c"},
    ]
    assert all(
        set(st) == {"id", "status", "planned", "dir"} for st in campaign["stages"]
    )


def test_dry_run_without_results_or_caps(tmp_path, capsys):
    fx, caps, cfgp = world(tmp_path / "nores")
    p = prof(tmp_path / "nores", THREE)
    assert hr.run(A(tmp_path / "nores", fx, cfgp, caps, p, results=None)) == 0
    assert capsys.readouterr().out.splitlines() == THREE_OUT
    assert not (tmp_path / "nores" / "campaign.json").exists()

    fx, caps, cfgp = world(tmp_path / "nocaps")
    p = prof(tmp_path / "nocaps", THREE)
    assert hr.run(A(tmp_path / "nocaps", fx, cfgp, caps, p, caps=None)) == 0
    lines = capsys.readouterr().out.splitlines()
    assert lines[0] == (
        "(no --caps: capabilities unknown, run --list or a real run first; "
        "showing configured radios only)"
    )
    blocks = {b["line"].split()[1]: b for b in out_blocks("\n".join(lines[1:]))}
    assert blocks["r"]["line"] == "stage r [read]: 0 planned"
    assert blocks["w"]["line"] == "stage w [write]: 0 planned"
    assert blocks["c"]["line"] == "stage c [conformance]: 2 planned"
