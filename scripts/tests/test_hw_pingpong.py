# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later
"""Tests for the ping-pong chain of scripts/hw_replay.py (`--pingpong N`): the two radios of a
pair swap card and reader roles each hop. Fake `nfc` shell, no hardware."""

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import hw_replay as hr  # noqa: E402
import test_hw_replay as base  # noqa: E402

RULES, HDR, UL11, T4 = base.RULES, base.HDR, base.UL11, base.T4
P4 = UL11 + "Page 4: 01 02 03 04\n"


def pargs(**kw):
    a = dict(read_timeout=0, verbose=False, repeat=1)
    a.update(kw)
    return argparse.Namespace(**a)


def st_pn_case(tmp_path, files, card="dk0/0", reader="dk0/2"):
    tmp_path.mkdir(parents=True, exist_ok=True)
    fx, w, d0, shells, cfg = base.three_radio_setup(tmp_path, files)
    radios = hr.discover(shells["dk0"], "dk0", [])
    cases = [
        c
        for c in hr.plan(
            hr.load_fixtures(fx),
            radios,
            RULES,
            hr.Coupling(cfg),
            cfg,
            pairs=[(card, reader)],
        )
        if not c.skip
    ]
    return cases[0], w, d0, shells, cfg


def test_pingpong_alternates_roles_and_identical_is_pass(tmp_path):
    case, w, d0, shells, cfg = st_pn_case(tmp_path, {"a.nfc": P4})
    r = hr.run_pingpong_case(case, shells, RULES, cfg, pargs(), 4)
    assert r.kind == "pingpong" and r.verdict == "PASS", (r.summary, r.diffs)
    assert r.summary == "4 hops identical"
    emu = [c.split()[3] for c in d0.log if c.startswith("nfc emulate ")]
    rd = [c.split()[3] for c in d0.log if c.startswith("nfc read ")]
    assert emu == ["0", "2", "0", "2"] and rd == ["2", "0", "2", "0"]
    assert d0.files == {} and w.emulating is None


def test_pingpong_starts_on_the_other_radio_when_the_pair_is_swapped(tmp_path):
    case, _w, d0, shells, cfg = st_pn_case(tmp_path, {"a.nfc": P4}, "dk0/2", "dk0/0")
    r = hr.run_pingpong_case(case, shells, RULES, cfg, pargs(), 3)
    assert r.verdict == "PASS", r.summary
    assert [c.split()[3] for c in d0.log if c.startswith("nfc emulate ")] == [
        "2",
        "0",
        "2",
    ]


def test_pingpong_hop_diff_fails_and_a_pingpong_rule_covers_it(tmp_path):
    case, w, _d0, shells, cfg = st_pn_case(tmp_path, {"a.nfc": P4})
    w.readback_hook = (
        lambda t, b, n: t.replace("Page 4: 01 02 03 04", "Page 4: 01 02 03 05")
        if n == 3
        else t
    )
    r = hr.run_pingpong_case(case, shells, RULES, cfg, pargs(), 4)
    assert r.verdict == "FAIL" and "unexplained" in r.summary
    assert any(x.startswith("hop 2->3: Page 4 differs") for x in r.diffs), r.diffs
    rules = hr.Rules(
        {
            **RULES.data,
            "rule": RULES.rules
            + [
                {
                    "id": "pp-test",
                    "side": "pingpong",
                    "protocols": ["NTAG/Ultralight"],
                    "keys": ["Page 4"],
                    "expect": "any",
                    "why": "test",
                }
            ],
        }
    )
    case, w, _d0, shells, cfg = st_pn_case(tmp_path / "b", {"a.nfc": P4})
    w.readback_hook = (
        lambda t, b, n: t.replace("Page 4: 01 02 03 04", "Page 4: 01 02 03 05")
        if n == 3
        else t
    )
    r = hr.run_pingpong_case(case, shells, rules, cfg, pargs(), 4)
    assert r.verdict == "PASS-EXPECTED" and r.rules_used == ["pp-test"], r.diffs


def test_pingpong_last_copy_against_source_uses_the_reader_rules(tmp_path):
    """A difference made on the first read and kept by every hop: hops are identical, the
    last copy differs from the source, and only a reader rule may excuse it."""
    case, w, _d0, shells, cfg = st_pn_case(tmp_path, {"a.nfc": P4})
    w.readback_hook = lambda t, b, n: t.replace(
        "Page 4: 01 02 03 04", "Page 4: 09 09 09 09"
    )
    r = hr.run_pingpong_case(case, shells, RULES, cfg, pargs(), 4)
    assert r.verdict == "FAIL"
    assert [x for x in r.diffs if x.startswith("source->hop 4: Page 4")], r.diffs
    assert not [x for x in r.diffs if x.startswith("hop ")]
    rules = hr.Rules(
        {
            **RULES.data,
            "rule": RULES.rules
            + [
                {
                    "id": "rd-test",
                    "protocols": ["NTAG/Ultralight"],
                    "keys": ["Page 4"],
                    "expect": "any",
                    "why": "test",
                }
            ],
        }
    )
    case, w, _d0, shells, cfg = st_pn_case(tmp_path / "b", {"a.nfc": P4})
    w.readback_hook = lambda t, b, n: t.replace(
        "Page 4: 01 02 03 04", "Page 4: 09 09 09 09"
    )
    r = hr.run_pingpong_case(case, shells, rules, cfg, pargs(), 4)
    assert r.verdict == "PASS-EXPECTED" and r.rules_used == ["rd-test"]


def test_pingpong_read_failure_names_the_hop_and_cleans_up(tmp_path):
    case, w, d0, shells, cfg = st_pn_case(tmp_path, {"a.nfc": P4})
    real = d0.c_read

    def flaky(a):
        if w.reads >= 2:
            w.fail_read = True
        real(a)

    d0.c_read = flaky
    r = hr.run_pingpong_case(case, shells, RULES, cfg, pargs(), 4)
    assert r.verdict == "FAIL-READ" and r.summary.startswith("hop 3 read failed"), (
        r.summary
    )
    assert d0.files == {} and w.emulating is None


def test_card_name_scoped_fsci_rule():
    """`card_names` limits a rule to a card radio; `fsci_fixed` = Y(1) kept, FSCI as given."""
    rules = hr.Rules(
        {
            **RULES.data,
            "rule": [
                {
                    "id": "fx",
                    "protocols": ["ISO14443-4A"],
                    "keys": ["T0"],
                    "expect": "fsci_fixed",
                    "fsci": 8,
                    "base": 16,
                    "card_names": ["nfc-pn7160"],
                    "why": "test",
                }
            ],
        }
    )
    src, dst = {"T0": "75"}, {"T0": "78"}
    ctx = {"keys_added": set(), "card_names": {"nfc-pn7160"}}
    d = rules.explain(hr.diff_maps(src, dst), "reader", "ISO14443-4A", src, dst, ctx)
    assert d[0].rule == "fx"
    d = rules.explain(
        hr.diff_maps(src, dst),
        "reader",
        "ISO14443-4A",
        src,
        dst,
        {"keys_added": set(), "card_names": {"nfc-st25r"}},
    )
    assert d[0].rule is None
    d = rules.explain(
        hr.diff_maps(src, {"T0": "68"}), "reader", "ISO14443-4A", src, {"T0": "68"}, ctx
    )
    assert d[0].rule is None  # Y(1) changed: not the chip's FSCI


def test_rid_random_rule():
    """`rid_random`: a single-size random ID (uid0 08, ISO/IEC 14443-3) the card radio draws
    again; covers only 4-byte UIDs that start with 08 on both sides."""
    rules = hr.Rules(
        {
            **RULES.data,
            "rule": [
                {
                    "id": "rid",
                    "protocols": ["EMV"],
                    "keys": ["UID"],
                    "expect": "rid_random",
                    "card_names": ["nfc-pn7160"],
                    "why": "test",
                }
            ],
        }
    )
    ctx = {"keys_added": set(), "card_names": {"nfc-pn7160"}}

    def rule_of(a, b):
        src, dst = {"UID": a}, {"UID": b}
        return rules.explain(hr.diff_maps(src, dst), "reader", "EMV", src, dst, ctx)[
            0
        ].rule

    assert rule_of("08 B2 C4 D6", "08 0B EE 6A") == "rid"
    assert rule_of("08 B2 C4 D6", "04 0B EE 6A") is None  # not a random ID any more
    assert rule_of("04 B2 C4 D6", "08 0B EE 6A") is None  # the source was a fixed UID
    assert (
        rule_of("08 B2 C4 D6 11 22 33", "08 0B EE 6A 11 22 33") is None
    )  # double size


def test_generation_ctx_names_the_card_radio():
    """A `card_names` rule must be able to apply to a generation chain: the context names the
    card radio (it did not, so gen-pn7160-rid-random never matched on the bench)."""

    class R:
        name = "nfc-pn7160"
        max_frame = 254

    class F:
        pairs = []

    class Res:
        keys_added = []

    assert hr._case_ctx(RULES, F(), Res(), R())["card_names"] == {"nfc-pn7160"}


def test_run_pingpong_option_rows_and_skip_for_a_one_way_pair(tmp_path):
    fx, _w, _d0, shells, _ = base.three_radio_setup(tmp_path, {"a.nfc": P4})
    cfgp = base.cfg_file(tmp_path, "")
    args = base.mkargs(
        tmp_path, fx, cfgp, pair=["dk0/0:dk0/2", "dk0/1:dk0/0"], pingpong=4
    )
    assert hr.run(args, shells) == 0
    data = json.loads((tmp_path / "res" / "results.json").read_text())
    pp = data["sections"]["pingpong"]
    assert [(r["card"], r["reader"], r["verdict"]) for r in pp] == [
        ("dk0/0", "dk0/2", "PASS"),
        ("dk0/1", "dk0/0", "SKIP"),
    ]
    assert "both radios" in pp[1]["summary"]
    assert "## Ping-pong" in (tmp_path / "res" / "report.md").read_text()
