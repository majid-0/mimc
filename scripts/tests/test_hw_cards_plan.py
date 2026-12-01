# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later
"""Planning an attended card clone: arguments, protocol resolution, planned IDs."""

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import hw_replay as hr  # noqa: E402
import nfchw.cases.cards as cc  # noqa: E402
import test_hw_replay as base  # noqa: E402
from hwtest_helpers import results_meta  # noqa: E402

NTAG = "NTAG/Ultralight"
MANUAL_LBL = f'[[manual_card]]\nid="lbl"\nprotocol="{NTAG}"\n'


@pytest.fixture(autouse=True)
def _commit(monkeypatch):
    monkeypatch.setattr(hr, "_commit", lambda: "abc1234")


def world(tmp, cfg_text=""):
    fx, _, _, shells, _ = base.three_radio_setup(tmp, {})
    caps = tmp / "caps.json"
    caps.write_text(json.dumps(hr.caps_to_json(hr.discover_all(shells, base.CFG))))
    return fx, caps, base.cfg_file(tmp, cfg_text)


def clone_args(tmp, cfg_text="", **kw):
    fx, caps, cfgp = world(tmp, cfg_text)
    opts = dict(
        mode="cards-clone",
        cards=["lbl"],
        cards_dir=str(tmp / "cards"),
        card_type=None,
        provenance=None,
        cards_update=False,
        dry_run=True,
        caps=str(caps),
    )
    opts.update(kw)
    return base.mkargs(tmp, fx, cfgp, **opts)


def tree_of(tmp):
    return sorted(str(p.relative_to(tmp)) for p in tmp.rglob("*"))


def radios_of(tmp):
    return hr.caps_from_json(json.loads((tmp / "caps.json").read_text()))


def write_card_toml(tmp, protocol, label="lbl"):
    d = tmp / "cards"
    d.mkdir(exist_ok=True)
    (d / f"{label}.card.toml").write_text(f'protocol = "{protocol}"\n')


def test_bad_arguments_exit_2(tmp_path, capsys):
    cases = [
        (
            dict(cards=["../x"]),
            "--cards '../x': label must match [a-z0-9_]{1,32}",
        ),
        (dict(cards=[]), "--mode cards-clone needs --cards LABEL"),
        (
            dict(cards=["a", "b"], card_type=NTAG),
            "--card-type needs exactly one --cards",
        ),
        (dict(mode="read"), "--cards needs --mode cards-clone or cards-replay"),
    ]
    for opts, message in cases:
        args = clone_args(tmp_path, **opts)
        before = tree_of(tmp_path)
        capsys.readouterr()
        assert hr.run(args) == 2
        out = capsys.readouterr()
        assert (out.out, out.err) == ("", message + "\n")
        assert tree_of(tmp_path) == before
    args = clone_args(tmp_path, cards=["A" * 33])
    assert hr.run(args) == 2
    assert capsys.readouterr().err == (
        f"--cards '{'A' * 33}': label must match [a-z0-9_]{{1,32}}\n"
    )


def test_dry_run_prints_planned_ids(tmp_path, capsys):
    args = clone_args(tmp_path, card_type=NTAG)
    assert hr.run(args) == 0
    assert capsys.readouterr().out == (
        "cards-clone: 2 planned\n"
        "  card-clone:cards/lbl.nfc@-,dk0/0\n"
        "  card-clone:cards/lbl.nfc@-,dk0/2\n"
    )
    # a protocol no radio reads
    args = clone_args(tmp_path, card_type="ISO15693-3")
    assert hr.run(args) == 0
    assert capsys.readouterr().out == "cards-clone: 0 planned\n"


def test_main_dry_run_command_and_option_defaults(tmp_path, capsys, monkeypatch):
    _, caps, cfgp = world(tmp_path)
    argv = [
        "--config",
        cfgp,
        "--mode",
        "cards-clone",
        "--cards",
        "lbl",
        "--card-type",
        NTAG,
        "--provenance",
        "bench",
        "--cards-update",
        "--dry-run",
        "--caps",
        str(caps),
    ]
    assert hr.main(argv) == 0
    assert capsys.readouterr().out == (
        "cards-clone: 2 planned\n"
        "  card-clone:cards/lbl.nfc@-,dk0/0\n"
        "  card-clone:cards/lbl.nfc@-,dk0/2\n"
    )
    seen = []
    monkeypatch.setattr(hr, "run", lambda ns, shells=None: seen.append(ns) or 0)
    assert hr.main(argv) == 0
    assert hr.main(["--mode", "read"]) == 0
    ns, plain = seen[0], seen[1]
    assert (ns.cards, ns.cards_dir, ns.card_type, ns.provenance, ns.cards_update) == (
        ["lbl"],
        str(hr.REPO / "cards"),
        NTAG,
        "bench",
        True,
    )
    assert (plain.cards, plain.card_type, plain.provenance, plain.cards_update) == (
        [],
        None,
        None,
        False,
    )


def test_dry_run_stamps_commit_and_date(tmp_path, monkeypatch):
    monkeypatch.setattr(hr, "_today", lambda: "2026-01-02")
    args = clone_args(tmp_path, card_type=NTAG)
    assert hr.run(args) == 0
    assert args.stamp == {"commit": "abc1234", "date": "2026-01-02"}


def test_today_is_an_iso_date():
    assert len(hr._today()) == 10 and hr._today()[4] == "-" == hr._today()[7]


def test_run_without_dry_run_runs_the_flow_on_the_fake_world(tmp_path, capsys):
    """The dry-run refusal is gone: the mode reads the card and writes it."""
    _, w, _, shells, _ = base.three_radio_setup(tmp_path, {})
    w.tag = None  # no card: both readers fail, nothing is written
    it = iter(["", ""])
    args = clone_args(
        tmp_path, card_type=NTAG, dry_run=False, caps=None, ask=lambda p: next(it)
    )
    args.say = lambda t: None
    assert hr.run(args, shells) == 1
    assert "--dry-run" not in capsys.readouterr().err
    rows = json.loads((tmp_path / "res" / "results.json").read_text())["results"]
    assert [(r["case_kind"], r["reader"], r["verdict"]) for r in rows] == [
        ("card-clone", "dk0/0", "FAIL-READ"),
        ("card-clone", "dk0/2", "FAIL-READ"),
    ]
    assert not (tmp_path / "cards").exists()
    assert args.stamp == {"commit": "abc1234", "date": hr._today()}


def test_protocol_resolution_order(tmp_path, capsys):
    radios = radios_of(world(tmp_path)[1].parent)
    cards = tmp_path / "cards"
    cfg_manual = {"manual_card": [{"id": "lbl", "protocol": NTAG}]}

    def plan(cfg, card_type):
        return [
            (c.label, c.proto, c.reader.id, c.skip)
            for c in cc.plan_cards_clone(["lbl"], cards, radios, cfg, card_type)
        ]

    # (a) card.toml says Classic, --card-type says NTAG: rc 2
    write_card_toml(tmp_path, "Mifare Classic")
    args = clone_args(tmp_path, card_type=NTAG)
    assert hr.run(args) == 2
    assert capsys.readouterr().err == (
        "--card-type 'NTAG/Ultralight' differs from cards/lbl.card.toml "
        "protocol 'Mifare Classic'\n"
    )
    # card.toml wins over the manual card
    assert plan(cfg_manual, None) == [
        ("lbl", "Mifare Classic", "dk0/0", None),
        ("lbl", "Mifare Classic", "dk0/2", None),
    ]
    (cards / "lbl.card.toml").unlink()
    # (b) no card.toml, no --card-type: the manual_card of boards.toml
    both = [("lbl", NTAG, "dk0/0", None), ("lbl", NTAG, "dk0/2", None)]
    assert plan(cfg_manual, None) == both
    args = clone_args(tmp_path, MANUAL_LBL)
    assert hr.run(args) == 0
    assert capsys.readouterr().out == (
        "cards-clone: 2 planned\n"
        "  card-clone:cards/lbl.nfc@-,dk0/0\n"
        "  card-clone:cards/lbl.nfc@-,dk0/2\n"
    )
    # --card-type beats the manual card
    other = {"manual_card": [{"id": "lbl", "protocol": "ISO15693-3"}]}
    assert plan(other, NTAG) == both
    assert plan({"manual_card": [{"id": "x", "protocol": "ISO15693-3"}]}, None) == [
        ("lbl", None, "dk0/0", None),
        ("lbl", None, "dk0/2", None),
    ]
    # (c) neither: the protocol is learned from the first scan
    assert plan({}, None) == [
        ("lbl", None, "dk0/0", None),
        ("lbl", None, "dk0/2", None),
    ]
    # (d) card.toml NTAG, no --card-type
    write_card_toml(tmp_path, NTAG)
    assert plan({}, None) == both
    # card.toml and --card-type agree
    assert plan({}, NTAG) == both


def test_card_toml_without_protocol_falls_through_and_bad_toml_is_rc_2(
    tmp_path, capsys
):
    cards = tmp_path / "cards"
    cards.mkdir()
    (cards / "lbl.card.toml").write_text('label = "lbl"\n')
    args = clone_args(tmp_path, MANUAL_LBL)
    assert hr.run(args) == 0
    assert capsys.readouterr().out.startswith("cards-clone: 2 planned\n")
    (cards / "lbl.card.toml").write_text("protocol = = =\n")
    assert hr.run(args) == 2
    assert capsys.readouterr().err == "cards/lbl.card.toml: not valid TOML\n"


def test_no_capable_reader_is_a_skip_case(tmp_path):
    radios = radios_of(world(tmp_path)[1].parent)
    cases = cc.plan_cards_clone(["lbl"], tmp_path / "cards", radios, {}, "ISO14443-3B")
    assert [(c.label, c.proto, c.reader, c.skip) for c in cases] == [
        ("lbl", "ISO14443-3B", None, "no board radio can read ISO14443-3B")
    ]
    assert cc.planned_ids(cases) == []


def test_planner_skips_manual_radios_and_the_card_emulator(tmp_path):
    radios = radios_of(world(tmp_path)[1].parent)
    phone = hr.Radio(
        "manual", 0, "phone", True, None, "", {NTAG: (True, False)}, manual=True
    )
    cases = cc.plan_cards_clone(["a", "b"], tmp_path, radios + [phone], {}, NTAG)
    assert cc.planned_ids(cases) == [
        "card-clone:cards/a.nfc@-,dk0/0",
        "card-clone:cards/a.nfc@-,dk0/2",
        "card-clone:cards/b.nfc@-,dk0/0",
        "card-clone:cards/b.nfc@-,dk0/2",
    ]
    cases = cc.plan_cards_clone(["a"], tmp_path, radios + [phone], {}, None)
    assert [c.reader.id for c in cases] == ["dk0/0", "dk0/2"]


def test_card_label_key_only_on_card_rows(tmp_path):
    clone = hr.Result(
        "cards/lbl.nfc",
        NTAG,
        "-",
        "dk0/0",
        "PASS",
        kind="real",
        case_kind="card-clone",
        card_label="lbl",
    )
    read = hr.Result("a.nfc", NTAG, "dk0/1", "dk0/0", "PASS")
    hr.write_reports(tmp_path / "res", [read, clone], results_meta(), base.RULES)
    data = json.loads((tmp_path / "res" / "results.json").read_text())
    rows = {r["case_kind"]: r for r in data["results"]}
    assert rows["card-clone"]["card_label"] == "lbl"
    assert rows["card-clone"]["case_id"] == "card-clone:cards/lbl.nfc@-,dk0/0"
    assert "card_label" not in rows["read"]
    assert [r["case_id"] for r in data["sections"]["real_cards"]] == [
        "card-clone:cards/lbl.nfc@-,dk0/0"
    ]
    assert hr.Result("a", None, "-", "-", "PASS").card_label == ""
