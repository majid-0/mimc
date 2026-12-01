# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later
"""Profile card stages: the modes cards-clone and cards-replay, planning, flags."""

import json
import sys
import tomllib
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import hw_replay as hr  # noqa: E402
import test_hw_replay as base  # noqa: E402
from nfchw.cases import common  # noqa: E402
from test_hw_cards_replay import P4, Env, full  # noqa: E402

PE = "[samples.s]\nfixtures=['a.nfc']\n"
MODE_MSG = (
    "mode must be one of read, write, conformance, soak, cards-clone, "
    "cards-replay (got 'bogus')"
)
SEED = '[[manual_card]]\nid="seed"\nprotocol="NTAG/Ultralight"\n'
CLONE_IDS = {
    "a": ["card-clone:cards/a.nfc@-,dk0/0", "card-clone:cards/a.nfc@-,dk0/2"],
    "b": ["card-clone:cards/b.nfc@-,dk0/0", "card-clone:cards/b.nfc@-,dk0/2"],
}
PAIRS = ["dk0/0,dk0/2", "dk0/1,dk0/0", "dk0/1,dk0/2", "dk0/2,dk0/0"]


@pytest.fixture(autouse=True)
def _stamp(monkeypatch):
    monkeypatch.setattr(hr, "_commit", lambda: "abc1234")
    monkeypatch.setattr(hr, "_today", lambda: "2026-11-21")
    monkeypatch.setattr(common, "_wall_now", lambda: 1.0)


def replay_ids(*labels):
    out = []
    for label in labels:
        for pair in PAIRS:
            out.append(f"card-replay:cards/{label}.nfc@{pair}")
            out.append(f"card-verify:cards/{label}.nfc@{pair}")
    return out


def world(tmp, labels=("a", "b"), cfg_extra=""):
    e = Env(tmp)
    for label in labels:
        text = P4 if label == "a" else P4.replace("01 02 03 04", "05 06 07 08")
        e.card(label, full(text))
    e.cfgp = base.cfg_file(tmp, cfg_extra)
    e.shells["dk0"].verbose = False
    e.capsfile = e.caps()
    return e


def prof(e, stages, head=(), samples=PE):
    lines = [samples.rstrip("\n"), "[profile.p]", *head]
    for stage in stages:
        lines.append("[[profile.p.stage]]")
        lines += [f"{k} = {json.dumps(v)}" for k, v in stage.items()]
    p = e.tmp / "profiles.toml"
    p.write_text("\n".join(lines) + "\n")
    return p


def A(e, p, **kw):
    kw.setdefault("dry_run", True)
    kw.setdefault("caps", e.capsfile if kw["dry_run"] else None)
    opts = dict(
        mode="read",
        cards=[],
        cards_dir=str(e.cards),
        cards_record=False,
        profile="p",
        profiles=str(p),
        results=str(e.tmp / "res"),
    )
    opts.update(kw)
    return base.mkargs(e.tmp, e.fx, e.cfgp, **opts)


def clone(**kw):
    return dict({"id": "clone", "mode": "cards-clone"}, **kw)


def replay(**kw):
    return dict({"id": "replay", "mode": "cards-replay"}, **kw)


def test_card_stage_value_validation(tmp_path, capsys):
    e = world(tmp_path, cfg_extra=SEED)
    bad = [
        ({"id": "x", "mode": "bogus"}, MODE_MSG),
        (clone(cards=[]), "cards must be a non-empty list of strings"),
        (clone(cards="a"), "cards must be a non-empty list of strings"),
        (clone(cards=["Bad"]), "cards 'Bad': label must match [a-z0-9_]{1,32}"),
        (clone(cards=["a", "a"]), "cards 'a' is listed twice"),
        (
            {"id": "x", "mode": "read", "samples": "s", "cards": ["a"]},
            "cards is only valid in a cards-clone or cards-replay stage",
        ),
        (clone(samples="s"), "cards stages take no samples, only or case"),
        (replay(only=["a.nfc"]), "cards stages take no samples, only or case"),
        (clone(case=["x"]), "cards stages take no samples, only or case"),
        (clone(repeat=2), "repeat is not valid in a cards stage"),
        (clone(write_refusal=True), "write_refusal is not valid in a cards stage"),
        (replay(pingpong=3), "pingpong is not valid in a cards stage"),
        (replay(generations=2), "generations is not valid in a cards stage"),
        (clone(runs=1), "runs is not valid in a cards stage"),
        (clone(minutes=5), "minutes is not valid in a cards stage"),
        (clone(write_case="w"), "write_case is not valid in a cards stage"),
        (
            clone(pair=["dk0/0:dk0/2"]),
            "pair is only valid in a cards-replay stage",
        ),
        (
            clone(cards=["zz"]),
            "cards 'zz': protocol unknown (no cards/zz.card.toml, "
            "no [[manual_card]] zz in boards.toml)",
        ),
        (replay(cards=["zz"]), "cards 'zz': cards/zz.nfc not found"),
    ]
    for i, (stage, msg) in enumerate(bad):
        p = prof(e, [stage])
        assert hr.run(A(e, p)) == 2, msg
        cap = capsys.readouterr()
        assert cap.err == f"profile 'p' stage '{stage['id']}': {msg}\n", i
        assert cap.out == ""
    for stage in (
        replay(pair=["dk0/0:dk0/2"]),
        replay(cards=["a"], pair=["dk0/1:dk0/0"]),
        clone(cards=["a", "seed"]),
        clone(),
        replay(),
    ):
        assert hr.run(A(e, prof(e, [stage]))) == 0, stage
        capsys.readouterr()


def test_stage_args_card_modes(tmp_path):
    e = world(tmp_path)
    base_args = base.mkargs(tmp_path, e.fx, e.cfgp, mode="read")
    stage = {"id": "c", "mode": "cards-clone", "cards": ["a", "b"]}
    got = hr.stage_args(base_args, stage, {})
    want = base.mkargs(tmp_path, e.fx, e.cfgp, mode="cards-clone", cards=["a", "b"])
    assert vars(got) == vars(want)
    got.cards.append("zzz")
    assert stage["cards"] == ["a", "b"]

    rstage = {"id": "r", "mode": "cards-replay", "pair": ["dk0/0:dk0/2"]}
    plain = hr.stage_args(base_args, rstage, {})
    assert vars(plain) == dict(
        vars(base_args), mode="cards-replay", pair=["dk0/0:dk0/2"]
    )
    off = hr.stage_args(base_args, rstage, {}, record=False)
    assert vars(off) == vars(plain)
    on = hr.stage_args(base_args, rstage, {}, record=True)
    assert vars(on) == dict(vars(plain), cards_record=True)
    # a clone stage never records, even for an evidence profile
    cl = hr.stage_args(base_args, stage, {}, record=True)
    assert vars(cl) == vars(want)
    # a read stage never records
    rd = hr.stage_args(
        base_args, {"id": "r", "samples": "s"}, {"s": {"fixtures": []}}, record=True
    )
    assert not hasattr(rd, "cards_record")
    assert "id" not in vars(on)


def test_profile_level_keys(tmp_path, capsys):
    cases = [
        (["evidence = true"], 0, ""),
        (["evidence = false"], 0, ""),
        (["evidence = 'yes'"], 2, "profile 'p': evidence must be a boolean"),
        (["evidence = 1"], 2, "profile 'p': evidence must be a boolean"),
        (["colour = 'x'"], 2, "profile 'p': unknown key 'colour'"),
        (["notes = 'x'"], 2, "profile 'p': unknown key 'notes'"),
        (["evidnce = true"], 2, "profile 'p': unknown key 'evidnce'"),
        (["description = 'd'", "budget_min = 3"], 0, ""),
    ]
    for i, (head, rc, err) in enumerate(cases):
        e = world(tmp_path / str(i), labels=())
        p = prof(e, [replay()], head=head)
        assert hr.run(A(e, p)) == rc, head
        cap = capsys.readouterr()
        assert cap.err == (err + "\n" if err else "")
        if rc == 2:
            assert not (e.tmp / "res" / "campaign.json").exists()
            assert "stage " not in cap.out
        else:
            assert cap.out == "stage replay [cards-replay]: 0 planned\n"


def test_planned_card_stages(tmp_path, capsys):
    e = world(tmp_path)
    p = prof(e, [clone(cards=["a"]), replay()])
    assert hr.run(A(e, p)) == 0
    clone_ids = CLONE_IDS["a"]
    rep = replay_ids("a", "b")
    want = [
        "stage clone [cards-clone]: 2 planned",
        *["  " + x for x in clone_ids],
        "stage replay [cards-replay]: 16 planned",
        *["  " + x for x in rep],
    ]
    assert capsys.readouterr().out.splitlines() == want
    camp = json.loads((e.tmp / "res" / "campaign.json").read_text())
    assert [(s["id"], s["planned"], s["status"], s["dir"]) for s in camp["stages"]] == [
        ("clone", clone_ids, "todo", "clone"),
        ("replay", rep, "todo", "replay"),
    ]
    # clone without cards: every label with a card.toml, sorted; never the seeds
    e2 = world(tmp_path / "seed", cfg_extra=SEED)
    assert hr.run(A(e2, prof(e2, [clone()]))) == 0
    got = capsys.readouterr().out.splitlines()
    assert got == [
        "stage clone [cards-clone]: 4 planned",
        *["  " + x for x in CLONE_IDS["a"] + CLONE_IDS["b"]],
    ]
    # an explicit list is planned sorted
    assert hr.run(A(e2, prof(e2, [clone(cards=["b", "a"])]))) == 0
    assert capsys.readouterr().out.splitlines() == got
    # an empty cards dir plans nothing, rc 0
    e3 = world(tmp_path / "empty", labels=())
    assert hr.run(A(e3, prof(e3, [clone(), replay()]))) == 0
    assert capsys.readouterr().out.splitlines() == [
        "stage clone [cards-clone]: 0 planned",
        "stage replay [cards-replay]: 0 planned",
    ]
    camp = json.loads((e3.tmp / "res" / "campaign.json").read_text())
    assert [s["planned"] for s in camp["stages"]] == [[], []]
    # replay of a label that is not there
    assert hr.run(A(e, prof(e, [replay(cards=["zz"])]))) == 2
    assert capsys.readouterr().err == (
        "profile 'p' stage 'replay': cards 'zz': cards/zz.nfc not found\n"
    )


def test_cards_flags_with_profile(tmp_path, capsys):
    e = world(tmp_path)
    p = prof(e, [replay()])
    flags = [
        ({"cards": ["a"]}, "--cards"),
        ({"cards_record": True}, "--cards-record"),
        ({"cards_update": True}, "--cards-update"),
        ({"card_type": "x"}, "--card-type"),
        ({"provenance": "x"}, "--provenance"),
        # complete pull flags, so the pull mode reaches its --profile check
        ({"cards_pull": "a", "from_dir": "x", "pair": ["dk0/1:dk0/0"]}, "--cards-pull"),
        ({"from_dir": "x"}, "--from"),
    ]
    for i, (kw, flag) in enumerate(flags):
        sub = e.tmp / f"r{i}"
        assert hr.run(A(e, p, results=str(sub), **kw)) == 2, flag
        cap = capsys.readouterr()
        # --cards-pull runs its own mode first and names the profile
        want = (
            "--cards-pull cannot be combined with --profile\n"
            if flag == "--cards-pull"
            else f"--profile cannot be combined with {flag}\n"
        )
        assert cap.err == want
        assert cap.out == ""
        assert not sub.exists()
    assert hr.run(A(e, p, cards_dir=str(e.cards))) == 0
    assert capsys.readouterr().out.startswith("stage replay [cards-replay]: 16 planned")


def test_evidence_profile_records_replay_tables(tmp_path):
    for name, head, recorded in (("on", ["evidence = true"], True), ("off", [], False)):
        e = world(tmp_path / name, labels=())
        e.card("lbl", full(P4))
        p = prof(e, [replay(cards=["lbl"], pair=["dk0/1:dk0/0"])], head=head)
        args = A(e, p, dry_run=False, caps=None, verbose=True)
        assert hr.run(args, e.shells) == 0
        meta = tomllib.loads((e.cards / "lbl.card.toml").read_text())
        assert ("replay" in meta) is recorded, name
        if recorded:
            assert len(meta["replay"]) == 1


def test_clone_stage_without_cards_runs_the_labels_with_a_card_toml(
    tmp_path, monkeypatch
):
    e = world(tmp_path, cfg_extra=SEED)
    seen = []

    def fake_clone(cases, shells, rules, cfg, args, stamp):
        del shells, rules, cfg, stamp
        seen.append(([(c.label, c.reader.id) for c in cases], list(args.cards)))
        return []

    monkeypatch.setattr(hr, "run_card_clone", fake_clone)
    p = prof(e, [clone()])
    assert hr.run(A(e, p, dry_run=False, caps=None), e.shells) == 4
    want = [("a", "dk0/0"), ("a", "dk0/2"), ("b", "dk0/0"), ("b", "dk0/2")]
    assert seen == [(want, ["a", "b"])]


def test_empty_card_stages_are_skipped_in_a_run(tmp_path, capsys):
    e = world(tmp_path, labels=())
    p = prof(e, [clone(), replay()])
    assert hr.run(A(e, p, dry_run=False, caps=None), e.shells) == 0
    out = capsys.readouterr().out
    assert "stage clone: no cards, skipped\nstage replay: no cards, skipped\n" in out
    camp = json.loads((e.tmp / "res" / "campaign.json").read_text())
    assert [(s["id"], s["status"]) for s in camp["stages"]] == [
        ("clone", "complete"),
        ("replay", "complete"),
    ]
    assert not (e.tmp / "res" / "clone").exists()
