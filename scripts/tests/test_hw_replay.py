# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later
"""Tests for scripts/hw_replay.py against a fake `nfc` shell. No hardware, no serial port."""

import argparse
import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import hw_replay as hr  # noqa: E402
from fake_nfc_shell import FakeBoard, World  # noqa: E402
from hwtest_helpers import (  # noqa: E402,F401
    HDR,
    NFCT,
    RULES,
    ST25R,
    T4,
    TAG,
    UL11,
    cfg_file,
    mkargs,
    results_of,
    two_radio_setup,
)
from hwtest_helpers import three_radio_setup as hh_three_radio_setup  # noqa: E402
from nfchw.diff import fmt_diff  # noqa: E402

REPO = Path(__file__).resolve().parents[2]
FIX = REPO / "mimc" / "tests" / "fixtures"
CFG = {
    "defaults": {
        "put_timeout_s": 2,
        "step_timeout_s": 1,
        "read_timeout_s": 1,
        "read_grace_s": 0.3,
        "put_line_delay_s": 0,
    },
    "board": [{"id": "dk0", "radio": []}],
}
ARGS = argparse.Namespace(read_timeout=0, verbose=False)

EMV = HDR + "Device type: EMV\nUID: 08 B2 C4 D6\nT0: 78\nTA(1): 77\nTC(1): 03\n"
NTAG = (
    HDR + "Device type: NTAG215\nUID: 04 51 5C FA 6F 73 81\nPages total: 135\n"
    "Pages read: 135\nCounter 2: 0\nPage 4: 01 02 03 04\n"
    "Page 131: 00 00 00 04\nPage 132: 80 00 00 00\n"
)  # protected, PWD page not in the file
SIGNAL = "Filetype: Flipper NFC device\nVersion: 1\nPulse: 5\n"


def make(tmp_path, files, boards=None):
    return two_radio_setup(tmp_path, files)


def discover(shells, cfg=CFG):
    return hr.discover(shells["dk0"], "dk0", [])


def run_all(tmp_path, files, **kw):
    fx, w, d0, shells = make(tmp_path, files)
    for k, v in kw.items():
        setattr(w, k, v)
    radios = discover(shells)
    cases = hr.plan(hr.load_fixtures(fx), radios, RULES, hr.Coupling(CFG), CFG)
    res = [hr.run_case(c, shells, RULES, CFG, ARGS) for c in cases if not c.skip]
    return res, d0, w, cases


# ---- shell client


def test_ansi_and_discovery(tmp_path):
    _, _, _, shells = make(tmp_path, {})
    radios = discover(shells)
    assert [(r.id, r.name, r.max_frame) for r in radios] == [
        ("dk0/0", "nfc-st25r", 255),
        ("dk0/1", "nfc-ce", 255),
    ]
    assert radios[0].can("Mifare Classic", "read") and not radios[0].can(
        "Mifare Classic", "emulate"
    )
    assert radios[1].can("EMV", "emulate") and not radios[1].can("EMV", "read")
    assert hr.strip_ansi("\x1b[1;32mhello\x1b[m") == "hello"


def test_expect_timeout_returns_lines(tmp_path):
    _, _, _, shells = make(tmp_path, {})
    with pytest.raises(hr.StepTimeout) as e:
        shells["dk0"].run("nfc ls", r"never matches", None, 0.2)
    assert any("files" in ln for ln in e.value.lines)


def test_put_failure_reported(tmp_path):
    _, _, d0, shells = make(tmp_path, {})
    with pytest.raises(hr.StepFailed):
        shells["dk0"].put("x", "Filetype: x\nBADLINE\n", 1.0)
    assert "x" not in d0.files


# ---- planning


def test_plan_pairs_from_discovered_caps(tmp_path):
    _, _, _, cases = run_all(tmp_path, {"a.nfc": UL11, "sig.nfc": SIGNAL})
    runs = [(c.fixture.rel, c.card.id, c.reader.id) for c in cases if not c.skip]
    # NFCT emulates, ST25R reads; ST25R cannot read itself; NFCT cannot read.
    assert ("a.nfc", "dk0/1", "dk0/0") in runs
    assert ("a.nfc", "dk0/0", "dk0/0") not in runs
    assert ("a.nfc", "dk0/0", "dk0/1") not in runs
    assert [c.skip for c in cases if c.fixture.rel == "sig.nfc"] == [
        "not a card file (no Device type)"
    ]


def test_plan_isolate_pair_only_and_dedupe(tmp_path):
    fx, _, _, shells = make(tmp_path, {"a.nfc": UL11, "b.nfc": UL11})
    radios = discover(shells)
    cfg = {"coupling": {"default": "same-board", "isolate": [["dk0/0", "dk0/1"]]}}
    cases = hr.plan(hr.load_fixtures(fx), radios, RULES, hr.Coupling(cfg), cfg)
    assert all(c.skip for c in cases)
    cases = hr.plan(
        hr.load_fixtures(fx),
        radios,
        RULES,
        hr.Coupling({}),
        {},
        pairs=[("dk0/1", "dk0/0")],
    )
    assert [c.skip for c in cases][1].startswith("same content as a.nfc")
    cases = hr.plan(
        hr.load_fixtures(fx), radios, RULES, hr.Coupling({}), {}, dedupe=False
    )
    assert not any(c.skip for c in cases)


def test_plan_only_glob_and_classic_reader_only(tmp_path):
    fx, _, _, shells = make(
        tmp_path,
        {"c.nfc": HDR + "Device type: Mifare Classic\nUID: 01\n", "a.nfc": UL11},
    )
    cases = hr.plan(
        hr.load_fixtures(fx), discover(shells), RULES, hr.Coupling({}), {}, only=["c*"]
    )
    assert (
        len(cases) == 1 and "no capable coupled pair" in cases[0].skip
    )  # nobody emulates Classic


def test_cross_board_needs_coupling(tmp_path):
    w = World()
    a = FakeBoard(w, "A", [(0, "nfc-ce", NFCT)])
    b = FakeBoard(w, "B", [(0, "nfc-st25r", ST25R)])
    ra = hr.discover(hr.Shell(a, "A", drain_quiet_s=0, poll_s=0), "A", [])
    rb = hr.discover(hr.Shell(b, "B", drain_quiet_s=0, poll_s=0), "B", [])
    fx = tmp_path / "f"
    fx.mkdir()
    (fx / "a.nfc").write_text(UL11)
    fixtures = hr.load_fixtures(fx)
    none = hr.plan(fixtures, ra + rb, RULES, hr.Coupling({}), {})
    assert none[0].skip
    cfg = {"coupling": {"groups": [["A/0", "B/0"]]}}
    ok = hr.plan(fixtures, ra + rb, RULES, hr.Coupling(cfg), cfg)
    assert (ok[0].card.id, ok[0].reader.id) == ("A/0", "B/0")
    # and it runs: one board emulates, the other reads
    w.coupled = lambda x, y: True
    shells = {
        "A": hr.Shell(a, "A", drain_quiet_s=0, poll_s=0, line_delay_s=0),
        "B": hr.Shell(b, "B", drain_quiet_s=0, poll_s=0, line_delay_s=0),
    }
    r = hr.run_case(ok[0], shells, RULES, CFG, ARGS)
    assert r.verdict == "PASS", r
    assert not a.files and not b.files


# ---- running


def test_identical_is_pass_and_device_left_clean(tmp_path):
    res, d0, w, _ = run_all(tmp_path, {"a.nfc": UL11})
    assert [r.verdict for r in res] == ["PASS"]
    assert d0.files == {} and d0.keys == [] and w.emulating is None
    assert set(res[0].timings) >= {"put", "read", "total"}


def test_rule_matched_diff_is_expected(tmp_path):
    res, _, _, _ = run_all(tmp_path, {"e.nfc": EMV})
    r = res[0]
    assert r.verdict == "PASS-EXPECTED", r
    # TA(1) 77->80 (const), T0 78->77 (card radio max frame 255); TC(1) unchanged in the fake
    assert set(r.rules_used) == {"isodep-ta1-106", "isodep-fsci-clamp"}


def test_ntag_pages_read_minus_2_rule(tmp_path):
    res, *_ = run_all(tmp_path, {"n.nfc": NTAG})
    assert res[0].verdict == "PASS-EXPECTED"
    assert res[0].rules_used == ["ul-unauth-pages-read-minus-2"]


def test_uncovered_diff_is_fail_and_value_not_printed(tmp_path):
    res, *_ = run_all(tmp_path, {"n.nfc": NTAG}, corrupt_key="Page 4")
    r = res[0]
    assert r.verdict == "FAIL" and "1 unexplained" in r.summary
    assert any(x.startswith("read-back: Page 4 differs") for x in r.diffs)
    assert "DE AD" not in json.dumps(r.diffs)  # data values stay out of reports


def test_card_side_counter_rule(tmp_path):
    res, _, _, _ = run_all(tmp_path, {"n.nfc": NTAG}, bump_counter=True)
    r = res[0]
    assert (
        r.verdict == "PASS-EXPECTED" and "card-nfc-counter-increments" in r.rules_used
    )


def test_failed_read_and_cleanup(tmp_path):
    res, d0, w, _ = run_all(tmp_path, {"a.nfc": UL11}, fail_read=True)
    assert res[0].verdict == "FAIL-READ" and "Read failed" in res[0].summary
    assert d0.files == {} and w.emulating is None
    assert any(c == "nfc stop" for c in d0.log)


def test_silent_device_times_out_as_error(tmp_path):
    res, d0, _, _ = run_all(tmp_path, {"a.nfc": UL11}, silent_read=True)
    assert res[0].verdict == "ERROR" and res[0].summary == "read timed out"
    assert d0.files == {}


def test_put_error_is_error_verdict(tmp_path):
    res, _, *_ = run_all(tmp_path, {"a.nfc": UL11 + "BADLINE\n"})
    assert res[0].verdict == "ERROR" and res[0].summary.startswith("put failed")


def test_leftover_files_fail_the_case(tmp_path):
    fx, _, d0, shells = make(tmp_path, {"a.nfc": UL11})
    cases = hr.plan(hr.load_fixtures(fx), discover(shells), RULES, hr.Coupling({}), {})
    orig = d0.c_rm
    d0.c_rm = lambda a: d0._p("Remove failed: -5", True)  # rm never works
    r = hr.run_case(cases[0], shells, RULES, CFG, ARGS)
    d0.c_rm = orig
    assert r.verdict == "FAIL" and any("LEFT ON DEVICE" in n for n in r.notes)


# ---- keys, only from the fixture


def keys(rel):
    return RULES.keys_for(hr.parse_nfc((FIX / rel).read_text()))


def test_classic_keys_from_fixture_only():
    k = keys("classic/MfClassic_1K_4b.nfc")
    assert k and all(kind == "classic" and len(h) == 12 for kind, h in k)
    part = keys(
        "classic/MfClassic_1K_partial.nfc"
    )  # key B of sector 1 is '??': skipped
    assert all("?" not in h for _, h in part)


def test_classic_keys_type_matched_case_insensitively():
    """Flipper writes `Mifare Classic type: MINI`; rules.toml names the type `Mini`."""
    for rel in ("classic/MfClassic_Mini_4b.nfc", "flipper_ours/MfClassic_Mini_7b.nfc"):
        k = keys(rel)
        assert k and all(kind == "classic" and len(h) == 12 for kind, h in k), rel


def test_ulc_and_ntag_password_from_fixture():
    assert [k for k, _ in keys("ultralight/Ultralight_C.nfc")] == ["ulc"]
    assert keys("ultralight/Ntag213_locked.nfc") == [("ulpwd", "953F52FF")]
    assert [k for k, _ in keys("ultralight/Ntag215.nfc")] == [
        "ulpwd"
    ]  # counter is PWD protected
    assert keys("ultralight/Ultralight_11.nfc") == []


def test_ntag210_212_password_from_fixture():
    """A 210/212 read without the key stops two pages short (PWD and PACK read as zeros,
    Flipper pages_read -= 2): the file's own PWD is added like NTAG213/215/216."""
    assert keys("flipper_ours/MfUltralight_NTAG210.nfc") == [("ulpwd", "00000000")]
    assert keys("flipper_ours/MfUltralight_NTAG212.nfc") == [("ulpwd", "00000000")]


CLASSIC = (
    HDR
    + "Device type: Mifare Classic\nUID: 04 DE AD BE\nMifare Classic type: Mini\n"
    + "".join(
        f"Block {i}: "
        + (
            ("AA BB CC DD EE FF 7F 07 88 69 11 22 33 44 55 66")
            if i % 4 == 3
            else "00 " * 15 + "00"
        )
        + "\n"
        for i in range(20)
    )
)


def test_keys_added_then_removed_and_never_logged(tmp_path, capsys):
    fx, _, d0, shells = make(tmp_path, {"c.nfc": CLASSIC})
    d0.radios[0] = (0, "nfc-st25r", {**ST25R, "Mifare Classic": (True, True)})
    d0.radios[1] = (1, "nfc-ce", {**NFCT, "Mifare Classic": (True, True)})
    for s in shells.values():
        s.verbose = True
    cases = hr.plan(hr.load_fixtures(fx), discover(shells), RULES, hr.Coupling({}), {})
    cases = [c for c in cases if not c.skip]
    pre = [c for c in d0.log]
    r = hr.run_case(cases[0], shells, RULES, CFG, ARGS)
    adds = [c for c in d0.log if c.startswith("nfc keys add")]
    assert len(adds) == 2 and r.keys_added == {"classic": 2}
    assert d0.keys == []  # removed afterwards
    err = capsys.readouterr().err
    assert (
        "AABBCCDDEEFF" not in err and "112233445566" not in err and "<redacted>" in err
    )
    hr.write_reports(
        tmp_path / "out",
        [r],
        {"started": "t", "commit": "c", "rules_file": "r", "radios": {}},
        RULES,
    )
    blob = (tmp_path / "out" / "report.md").read_text() + (
        tmp_path / "out" / "results.json"
    ).read_text()
    assert "AABBCCDDEEFF" not in blob and "112233445566" not in blob
    del pre


def test_all_repo_fixtures_resolve():
    fixtures = hr.load_fixtures(FIX)
    assert len(fixtures) >= 47  # 49 less the two NFC-A signal captures nothing read
    protos = {RULES.protocol(f.device_type) for f in fixtures if f.device_type}
    assert "NTAG/Ultralight" in protos and "Mifare NTAG215" not in protos
    assert not any(p.startswith(("NTAG2", "Mifare Ultralight")) for p in protos)


# ---- rules and report


def test_fsci_clamp_uses_card_max_frame():
    r = next(x for x in RULES.rules if x["id"] == "isodep-fsci-clamp")
    d = hr.Diff("T0", "78", "77")
    assert RULES._check(r, d, {}, {}, {"card_max_frame": 255})
    assert not RULES._check(
        r, d, {}, {}, {"card_max_frame": 600}
    )  # a big radio keeps FSCI 8
    assert not RULES._check(
        r, hr.Diff("T0", "78", "75"), {}, {}, {"card_max_frame": 255}
    )
    assert not RULES._check(r, d, {}, {}, {})  # unknown max frame


ISODEP = ("ISO14443-4A", "Mifare DESFire", "EMV", "Aliro", "Type 4 Tag")
NFCT_NAMES = ("nfct@d6000", "nfc-ce")
ST25R_NAMES = ("st25r@0", "nfc-st25r")
PN7160_NAMES = ("pn7160@28", "nfc-pn7160")


def covering_rule(card, key, stored, read, proto="Mifare DESFire", side="reader"):
    """The id of the shipped rule that explains one difference with `card` as the card."""
    d = hr.Diff(key, stored, read)
    ctx = {"card_names": {card}, "keys_added": {}}
    RULES.explain([d], side, proto, {}, {}, ctx)
    return d.rule


def test_tb1_fwi_floor_raises_a_low_fwi_and_caps_each_nibble_at_8():
    r = {"id": "t", "expect": "tb1_fwi_floor", "fwi_floor": 8, "base": 16}

    def ok(stored, read):
        return RULES._check(r, hr.Diff("TB(1)", stored, read), {}, {}, {})

    assert ok("70", "80") and ok("41", "81") and ok("00", "80")
    assert ok("E1", "81") and ok("8F", "88") and ok("FF", "88")
    for stored, read in (("81", "80"), ("70", "70"), ("70", "81"), ("E1", "E1"), ("41", "80")):
        assert not ok(stored, read), (stored, read)
    r0 = dict(r, fwi_floor=0)
    assert RULES._check(r0, hr.Diff("TB(1)", "E1", "81"), {}, {}, {})
    assert not RULES._check(r0, hr.Diff("TB(1)", "70", "80"), {}, {}, {})
    assert not RULES._check(r, hr.Diff("TB(1)", None, "80"), {}, {}, {})


def test_tb1_of_an_emulated_isodep_card_on_both_rf_radios_is_the_stored_one_raised():
    # mimc states the stored TB(1), each nibble capped at 8; the stack raises the FWI to 8. A
    # stored FWI of 8 reads as stored, so 81 -> 80 (SFGI lost) is not explained.
    r = next(x for x in RULES.rules if x["id"] == "isodep-tb1-stack-fwi")
    for name in NFCT_NAMES + ST25R_NAMES:
        for proto in ISODEP:
            for stored, read in (("70", "80"), ("41", "81"), ("E1", "81")):
                got = covering_rule(name, "TB(1)", stored, read, proto)
                assert got == "isodep-tb1-stack-fwi", (name, proto, stored)
        for stored, read in (("81", "80"), ("81", "70"), ("81", "40"), ("70", "40")):
            assert covering_rule(name, "TB(1)", stored, read) is None, (stored, read)
        assert covering_rule(name, "TB(1)", "70", "80", "NTAG/Ultralight") is None
    for name in PN7160_NAMES:
        assert not RULES._applies(r, "reader", "EMV", {"card_names": {name}})
        # The PN7160 presents the stated TB(1): no rule for the controller's own any more.
        for stored, read in (("81", "40"), ("70", "40"), ("70", "80")):
            assert covering_rule(name, "TB(1)", stored, read) is None, (stored, read)
    assert RULES._key_match(r, "TB(1)") and not RULES._key_match(r, "TA(1)")


def test_tc1_reads_02_on_every_card_radio():
    for name in NFCT_NAMES + ST25R_NAMES + PN7160_NAMES:
        assert covering_rule(name, "TC(1)", "02", "00") is None
        assert covering_rule(name, "TC(1)", "03", "02") == "isodep-tc1-no-nad"


def test_atqa_of_a_pn7160_card_has_no_rule():
    # Since stack 974fd4a the PN7160 presents the UID-size bits the UID gives.
    for name in PN7160_NAMES + NFCT_NAMES + ST25R_NAMES:
        for proto in ISODEP:
            assert covering_rule(name, "ATQA", "03 44", "03 04", proto) is None
            assert covering_rule(name, "ATQA", "00 44", "00 04", proto) is None


def test_protocol_info_of_a_4b_card_on_the_pn7160():
    key, stored, read = "Protocol info", "80 71 85", "80 81 84"
    for name in PN7160_NAMES:
        got = covering_rule(name, key, stored, read, "ISO14443-4B")
        assert got == "pn7160-listen-4b-protocol-info", name
        # What mimc hands over, the stored bytes' CID bit kept, and another byte 1.
        for other in ("80 71 84", "80 81 85", "00 81 84"):
            assert covering_rule(name, key, stored, other, "ISO14443-4B") is None
        assert covering_rule(name, key, stored, read, "ISO14443-3B") is None
        for side in ("card", "generation", "pingpong"):
            assert covering_rule(name, key, stored, read, "ISO14443-4B", side) is None
    for name in NFCT_NAMES + ST25R_NAMES:
        assert covering_rule(name, key, stored, read, "ISO14443-4B") is None


# The differences a hop of a chain of the ST25R3916B and the PN7160 may still show on a Type 4
# card: a TB(1) whose FWI is below 8 raised, and a TC(1) other than 02 read as 02.
PP_HOPS = [
    ("TB(1)", "40", "80", "pp-rf-listen-tb1-stack-fwi"),
    ("TB(1)", "71", "81", "pp-rf-listen-tb1-stack-fwi"),
    ("TC(1)", "00", "02", "pp-rf-listen-tc1-stack"),
]


def test_pingpong_hops_between_the_st25r_and_the_pn7160():
    ctx = {"card_names": {"nfc-st25r", "nfc-pn7160"}, "keys_added": {}}
    for key, before, after, want in PP_HOPS:
        d = hr.Diff(key, before, after)
        RULES.explain([d], "pingpong", "Type 4 Tag", {}, {}, ctx)
        assert d.rule == want, (key, before, after)
        for proto in ("ISO14443-4A", "Mifare DESFire", "NTAG/Ultralight"):
            got = covering_rule("nfc-pn7160", key, before, after, proto, "pingpong")
            assert got is None, (key, proto)
        got = covering_rule("nfc-pn7160", key, before, after, "Type 4 Tag", "generation")
        assert got is None, key
        for name in NFCT_NAMES + ST25R_NAMES:
            got = covering_rule(name, key, before, after, "Type 4 Tag", "pingpong")
            assert got is None, (key, name)
    # What the fixed stack no longer does: the controller's TB(1), TC(1) and ATQA size bits.
    for key, before, after in (
        ("ATQA", "00 44", "00 04"),
        ("ATQA", "00 04", "00 44"),
        ("TB(1)", "80", "40"),
        ("TB(1)", "81", "80"),
        ("TB(1)", "80", "70"),
        ("TC(1)", "02", "00"),
        ("TC(1)", "02", "01"),
    ):
        got = covering_rule("nfc-pn7160", key, before, after, "Type 4 Tag", "pingpong")
        assert got is None, (key, before, after)


def test_report_prints_these_values_only():
    shown = RULES.data["report"]["show_values"]
    assert shown == [
        "UID", "ATQA", "SAK", "T0", "TA(1)", "TB(1)", "TC(1)", "Pages read",
        "Pages total", "Counter 0", "Counter 1", "Counter 2", "Tearing 0",
        "Tearing 1", "Tearing 2", "Version", "Protocol info",
    ]  # fmt: skip
    d = hr.Diff("Protocol info", "11 22 33", "11 22 34")
    assert fmt_diff(d, RULES.show) == "Protocol info: 11 22 33 -> 11 22 34"
    for key in ("Page 4", "Block 3", "Application data"):
        assert fmt_diff(hr.Diff(key, "11", "22"), RULES.show) == f"{key} differs"


def test_no_rule_cites_the_removed_driver_or_an_older_pin():
    for r in RULES.rules:
        text = r["why"] + " " + r["source"]
        for gone in ("zephyr-pn7160", "pn7160_listen", "pn7160_nci_card_mode"):
            assert gone not in text, (r["id"], gone)
        for gone in ("19311d83", "hist_len only", "the host can set TB(1)"):
            assert gone not in text, (r["id"], gone)
        assert "turns FSCI 8" not in text, r["id"]


def test_reports_written(tmp_path):
    res, *_ = run_all(tmp_path, {"e.nfc": EMV, "a.nfc": UL11})
    out = tmp_path / "out"
    hr.write_reports(
        out,
        res,
        {
            "started": "t",
            "commit": "c",
            "rules_file": "r",
            "radios": {
                "dk0/0": {
                    "name": "x",
                    "max_frame": 255,
                    "protocols": {"EMV": [True, False]},
                }
            },
        },
        RULES,
    )
    md = (out / "report.md").read_text()
    assert "| Fixture | Card | Reader | Verdict |" in md and "PASS-EXPECTED" in md
    data = json.loads((out / "results.json").read_text())
    assert data["counts"] == {"PASS": 1, "PASS-EXPECTED": 1}


def test_dry_run_with_caps_file(tmp_path, capsys):
    fx, _, _, shells = make(tmp_path, {"a.nfc": UL11})
    caps = tmp_path / "caps.json"
    caps.write_text(json.dumps(hr.caps_to_json(discover(shells))))
    cfg = tmp_path / "b.toml"
    cfg.write_text('[[board]]\nid="dk0"\nport="/dev/null"\n')
    rc = hr.main(
        ["--dry-run", "--config", str(cfg), "--caps", str(caps), "--fixtures", str(fx)]
    )
    out = capsys.readouterr().out
    assert rc == 0 and "RUN   a.nfc  dk0/1(nfc-ce) -> dk0/0(nfc-st25r)" in out


def test_run_with_injected_shells_and_exit_code(tmp_path):
    fx, w, _, shells = make(tmp_path, {"a.nfc": UL11, "n.nfc": NTAG})
    cfg = tmp_path / "b.toml"
    cfg.write_text(
        "[defaults]\nput_timeout_s=2\nstep_timeout_s=1\nread_timeout_s=1\n"
        '[[board]]\nid="dk0"\nport="x"\n'
    )
    args = mkargs(tmp_path, fx, str(cfg))
    assert hr.run(args, shells) == 0
    assert (tmp_path / "res" / "report.md").exists()
    assert (tmp_path / "res" / "capabilities.json").exists()
    w.fail_read = True
    assert hr.run(args, shells) == 1


def test_list_prints_caps(tmp_path, capsys):
    fx, _, _, shells = make(tmp_path, {})
    cfg = tmp_path / "b.toml"
    cfg.write_text(
        '[[board]]\nid="dk0"\nport="x"\n[[board.radio]]\nindex=0\nname="wrong"\n'
    )
    args = argparse.Namespace(
        config=str(cfg),
        rules=str(hr.CFG_DIR / "rules.toml"),
        fixtures=str(fx),
        results=None,
        only=[],
        pair=[],
        board=[],
        dry_run=False,
        caps=None,
        list=True,
        read_timeout=0,
        no_dedupe=False,
        verbose=False,
    )
    assert hr.run(args, shells) == 0
    out = capsys.readouterr().out
    assert "dk0/0  nfc-st25r" in out and "NTAG/Ultralight" in out
    assert "WARNING dk0/0" in out


# ---- console noise (the flaky "uart missing in read-back" bug)


def test_escape_split_across_reads_and_prompt_inside_cat(tmp_path):
    fx, _, d0, shells = make(tmp_path, {"a.nfc": UL11})
    d0.chunk = 1  # ESC and "[1;32m" arrive in different reads
    d0.inject_prompt = True  # a prompt lands in the middle of the cat output
    cases = hr.plan(hr.load_fixtures(fx), discover(shells), RULES, hr.Coupling({}), {})
    r = hr.run_case(cases[0], shells, RULES, CFG, ARGS)
    assert r.verdict == "PASS", r


def test_strip_orphan_csi_and_prompt():
    assert hr.strip_ansi("[1;32muart:~$ x") == "uart:~$ x"
    assert hr.strip_ansi("a\x1b") == "a"


def test_repeat_reports_pass_count(tmp_path):
    fx, w, _, shells = make(tmp_path, {"a.nfc": UL11})
    cases = hr.plan(hr.load_fixtures(fx), discover(shells), RULES, hr.Coupling({}), {})
    outs = []
    for i in range(3):
        w.fail_read = i == 1
        outs.append(hr.run_case(cases[0], shells, RULES, CFG, ARGS))
    merged = hr.merge_repeats(outs)
    assert merged.verdict == "FLAKY" and merged.repeats == {"runs": 3, "pass": 2}
    assert hr.merge_repeats(outs[:1]).verdict == "PASS"


# ---- parties: three radios on one board, manual reader, manual card


def three_radio_setup(tmp_path, files):
    return hh_three_radio_setup(tmp_path, files, CFG["defaults"])


def test_three_radios_one_board_all_pairs(tmp_path):
    fx, _, _, shells, cfg = three_radio_setup(tmp_path, {"a.nfc": UL11})
    radios = hr.discover(shells["dk0"], "dk0", [])
    cases = hr.plan(hr.load_fixtures(fx), radios, RULES, hr.Coupling(cfg), cfg)
    pairs = sorted((c.card.id, c.reader.id) for c in cases)
    # every radio that emulates is a card; the ST25R and PN7160 read; no radio reads itself
    assert pairs == [
        ("dk0/0", "dk0/2"),
        ("dk0/1", "dk0/0"),
        ("dk0/1", "dk0/2"),
        ("dk0/2", "dk0/0"),
    ]
    assert all(
        hr.run_case(c, shells, RULES, cfg, ARGS).verdict == "PASS" for c in cases
    )


def test_manual_reader_needs_operator_without_flag(tmp_path):
    fx, _, d0, shells, _ = three_radio_setup(tmp_path, {"t.nfc": T4})
    cfgp = cfg_file(tmp_path, '[[manual_reader]]\nid="phone"\nreads=["Type 4 Tag"]\n')
    assert hr.run(mkargs(tmp_path, fx, cfgp), shells) == 0
    rows = [r for r in results_of(tmp_path) if r["reader"] == "manual/phone"]
    assert rows and all(
        r["verdict"] == "SKIP" and "needs operator" in r["summary"] for r in rows
    )
    assert d0.files == {}  # nothing was emulated


def test_manual_reader_flow_pass_fail_skip_and_description(tmp_path):
    fx, w, d0, shells, _ = three_radio_setup(tmp_path, {"t.nfc": T4})
    cfgp = cfg_file(tmp_path, '[[manual_reader]]\nid="phone"\nreads=["Type 4 Tag"]\n')
    said, answers = [], iter(["p", "reads fine", "f", "wrong URL", "bogus", "s", ""])
    args = mkargs(
        tmp_path,
        fx,
        cfgp,
        manual_reader=["phone"],
        pair=["dk0/0:manual/phone"],
        ask=lambda prompt: next(answers),
        say=said.append,
    )
    assert hr.run(args, shells) == 0
    text = "\n".join(said)
    assert "UID: 04 A1 B2 C3 D4 E5 F6" in text and "ATQA: 00 44   SAK: 20" in text
    assert (
        "NDEF: URI https://example.com" in text and "Product type: Type 4 Tag" in text
    )
    rows = results_of(tmp_path)
    assert rows[0]["verdict"] == "PASS" and "reads fine" in rows[0]["summary"]
    args.pair = ["dk0/1:manual/phone"]
    assert hr.run(args, shells) == 1  # operator says fail -> exit 1
    rows = results_of(tmp_path)
    assert rows[0]["verdict"] == "FAIL" and "wrong URL" in rows[0]["summary"]
    args.pair = ["dk0/2:manual/phone"]
    assert hr.run(args, shells) == 4  # "bogus" re-asks, then skip: nothing executed
    assert results_of(tmp_path)[0]["verdict"] == "SKIP"
    assert "Please answer pass, fail or skip." in said
    assert d0.files == {} and w.emulating is None


def test_manual_reader_eof_is_skip_and_emulate_error(tmp_path):
    fx, _, d0, shells, cfg = three_radio_setup(tmp_path, {"t.nfc": T4})

    def eof(prompt):
        raise EOFError

    phone = hr.Radio(
        "manual", 0, "phone", True, None, "", {"Type 4 Tag": (True, False)}, manual=True
    )
    radios = hr.discover(shells["dk0"], "dk0", []) + [phone]
    case = hr.plan(
        hr.load_fixtures(fx),
        radios,
        RULES,
        hr.Coupling(cfg),
        cfg,
        pairs=[("dk0/1", "manual/phone")],
    )[0]
    args = argparse.Namespace(ask=eof, say=lambda t: None)
    assert hr.run_manual_reader_case(case, shells, RULES, cfg, args).verdict == "SKIP"
    d0.c_emulate = lambda a: d0._p("Emulate failed: -5", True)
    r = hr.run_manual_reader_case(case, shells, RULES, cfg, args)
    assert r.verdict == "ERROR" and r.summary.startswith("emulate failed")


def manual_card_run(tmp_path, tag_mut=None, answers=None, reference=None):
    _, w, d0, shells, cfg = three_radio_setup(tmp_path, {})
    w.tag = TAG
    w.tag_mut = tag_mut or {}
    mc = {"id": "tag215", "protocol": "NTAG/Ultralight", "label": "NTAG215 sticker"}
    if reference:
        mc["reference"] = reference
    radios = hr.discover(shells["dk0"], "dk0", [])
    it = iter(answers or ["", "", ""])
    args = argparse.Namespace(
        ask=lambda p: next(it), say=lambda t: None, read_timeout=0
    )
    return hr.run_manual_card(mc, radios, shells, RULES, cfg, args), d0


def test_manual_card_readers_match(tmp_path):
    rows, d0 = manual_card_run(tmp_path)
    assert [(r.reader, r.verdict) for r in rows] == [
        ("dk0/0", "PASS"),
        ("dk0/2", "PASS"),
    ]
    assert "matches dk0/0" in rows[1].summary
    assert d0.files == {}


def test_manual_card_cross_radio_mismatch_fails_but_counter_rise_is_expected(tmp_path):
    rows, _ = manual_card_run(
        tmp_path, tag_mut={("dk0", 2): ("UID", "04 00 00 00 00 00 00")}
    )
    assert rows[1].verdict == "FAIL" and "1 unexplained" in rows[1].summary
    assert any(x.startswith("vs dk0/0: UID: ") for x in rows[1].diffs)
    rows, _ = manual_card_run(tmp_path, tag_mut={("dk0", 2): ("Counter 2", "3")})
    assert rows[1].verdict == "PASS-EXPECTED" and rows[1].rules_used == [
        "cross-nfc-counter-rises"
    ]
    rows, _ = manual_card_run(tmp_path, tag_mut={("dk0", 2): ("Counter 2", "0")})
    assert rows[1].verdict == "FAIL"  # a counter may not fall


def test_manual_card_reference_and_skip(tmp_path):
    ref = tmp_path / "ref.nfc"
    ref.write_text(TAG)
    rows, _ = manual_card_run(tmp_path, reference=str(ref))
    assert all(
        r.verdict == "PASS" and r.summary.endswith("and reference") for r in rows
    )
    ref.write_text(TAG.replace("Pages total: 135", "Pages total: 45"))
    rows, _ = manual_card_run(tmp_path, reference=str(ref))
    assert rows[0].verdict == "FAIL" and any(
        x.startswith("vs reference") for x in rows[0].diffs
    )
    rows, _ = manual_card_run(tmp_path, answers=["skip", ""])
    assert [r.verdict for r in rows] == ["SKIP", "PASS"]


def test_manual_card_via_main_run(tmp_path):
    fx, w, _, shells, _ = three_radio_setup(tmp_path, {})
    w.tag = TAG
    cfgp = cfg_file(
        tmp_path, '[[manual_card]]\nid="tag215"\nprotocol="NTAG/Ultralight"\n'
    )
    hr.run(mkargs(tmp_path, fx, cfgp), shells)
    rows = results_of(tmp_path)
    assert rows[0]["verdict"] == "SKIP" and "--manual-card tag215" in rows[0]["summary"]
    answers = iter([""] * 4)
    args = mkargs(
        tmp_path,
        fx,
        cfgp,
        manual_card=["tag215"],
        ask=lambda p: next(answers),
        say=lambda t: None,
    )
    assert hr.run(args, shells) == 0
    assert [r["verdict"] for r in results_of(tmp_path)] == ["PASS", "PASS"]


def test_shipped_boards_toml_declares_parties():
    cfg = hr.load_toml(hr.CFG_DIR / "boards.toml")
    readers, _ = hr.manual_parties(cfg)
    assert readers and readers[0].manual and readers[0].can("Type 4 Tag", "read")
    assert not readers[0].can("Type 4 Tag", "emulate")
    assert readers[0].id == "manual/phone"


def test_shipped_boards_toml_has_a_placeholder_port():
    """The shipped file names no real serial port; NFC_DK_PORT_<ID> gives yours."""
    ports = [b["port"] for b in hr.load_toml(hr.CFG_DIR / "boards.toml")["board"]]
    placeholder = [x == "/dev/tty.usbmodem<serial>" for x in ports]
    assert placeholder and all(placeholder)  # the port itself is never printed


def test_port_env_overrides_the_boards_toml_port():
    cfg = {
        "board": [
            {"id": "dk0", "port": "/dev/tty.usbmodem<serial>"},
            {"id": "dk1", "port": "/dev/ttyB"},
        ]
    }
    hr.apply_port_overrides(cfg, {"NFC_DK_PORT_DK0": "/dev/ttyREAL", "OTHER": "x"})
    assert [b["port"] for b in cfg["board"]] == ["/dev/ttyREAL", "/dev/ttyB"]


def test_load_boards_applies_the_port_env(tmp_path, monkeypatch):
    toml = tmp_path / "boards.toml"
    toml.write_text('[[board]]\nid = "dk0"\nport = "/dev/tty.usbmodem<serial>"\n')
    monkeypatch.setenv("NFC_DK_PORT_DK0", "/dev/ttyREAL")
    assert hr.load_boards(toml)["board"][0]["port"] == "/dev/ttyREAL"


def test_run_reads_the_board_file_through_load_boards(tmp_path, monkeypatch):
    seen = []

    def stop(path):
        seen.append(Path(path))
        raise SystemExit(0)

    monkeypatch.setattr(hr, "load_boards", stop)
    with pytest.raises(SystemExit):
        hr.main(["--config", str(tmp_path / "boards.toml")])
    assert seen == [tmp_path / "boards.toml"]


def test_two_boards_and_phone_in_dry_run(tmp_path, capsys):
    caps = {
        "dk0/0": {"name": "nfc-st25r", "protocols": {"Type 4 Tag": [True, True]}},
        "dk0/1": {"name": "nfc-ce", "protocols": {"Type 4 Tag": [False, True]}},
        "dk1/0": {"name": "nfc-pn7160", "protocols": {"Type 4 Tag": [True, True]}},
    }
    (tmp_path / "caps.json").write_text(json.dumps(caps))
    fx = tmp_path / "fix"
    fx.mkdir()
    (fx / "t.nfc").write_text(T4)
    cfgp = tmp_path / "b.toml"
    cfgp.write_text(
        '[[board]]\nid="dk0"\nport="x"\n[[board]]\nid="dk1"\nport="y"\n'
        '[coupling]\ngroups=[["dk0/1","dk1/0"]]\n'
        '[[manual_reader]]\nid="phone"\nreads=["Type 4 Tag"]\n'
        '[[manual_card]]\nid="t"\nprotocol="Type 4 Tag"\n'
    )
    rc = hr.main(
        [
            "--dry-run",
            "--config",
            str(cfgp),
            "--caps",
            str(tmp_path / "caps.json"),
            "--fixtures",
            str(fx),
        ]
    )
    out = capsys.readouterr().out
    assert rc == 0
    assert "dk0/1(nfc-ce) -> dk1/0(nfc-pn7160)" in out  # cross-board via the group
    assert "dk0/0(nfc-st25r) -> dk1/0" not in out  # boards are not coupled by default
    assert "dk0/1(nfc-ce) -> manual/phone(phone)" in out
    assert "MANUAL CARD t [Type 4 Tag]: readers dk0/0, dk1/0" in out


# ---- review round: rule scope, cleanup on any exception, exit codes, redaction

PROT_NO_KEY = (
    HDR + "Device type: NTAG215\nUID: 04 51 5C FA 6F 73 81\nPages total: 135\n"
    "Pages read: 135\nPage 4: 01 02 03 04\n"
    "Page 131: 00 00 00 04\nPage 132: 80 00 00 00\n"
)  # PROT, AUTH0=4, no PWD page
UNPROT = (
    HDR + "Device type: NTAG215\nUID: 04 51 5C FA 6F 73 81\nPages total: 135\n"
    "Pages read: 135\nPage 4: 01 02 03 04\n"
    "Page 131: 00 00 00 FF\nPage 132: 00 00 00 00\nPage 133: 11 22 33 44\n"
    "Page 134: 00 00 00 00\n"
)
UNPROT_NO_PWD = UNPROT.replace("Page 133: 11 22 33 44\n", "")


def one(tmp_path, text, **world_kw):
    res, d0, w, _ = run_all(tmp_path, {"x.nfc": text}, **world_kw)
    return res[0], d0, w


def test_unprotected_ntag_truncated_read_must_fail(tmp_path):
    r, *_ = one(tmp_path, UNPROT, pages_override=10)
    assert r.verdict == "FAIL", r
    r, *_ = one(tmp_path / "b", UNPROT_NO_PWD, pages_override=10)
    assert r.verdict == "FAIL", r


def test_unprotected_ntag_without_pwd_page_losing_2_pages_fails(tmp_path):
    r, *_ = one(tmp_path, UNPROT_NO_PWD, pages_delta=2)
    assert r.verdict == "FAIL", r


def test_plain_ultralight_losing_2_pages_must_fail(tmp_path):
    r, *_ = one(tmp_path, UL11, pages_delta=2)
    assert r.verdict == "FAIL", r


def test_protected_ntag_without_obtainable_key_is_expected(tmp_path):
    r, *_ = one(tmp_path, PROT_NO_KEY)
    assert r.verdict == "PASS-EXPECTED" and r.rules_used == [
        "ul-unauth-pages-read-minus-2"
    ], r


def test_every_ntag21x_with_a_pwd_page_gets_it_from_the_file():
    assert [k for k, _ in keys("ultralight/Ntag216.nfc")] == ["ulpwd"]
    assert RULES.protection(
        hr.parse_nfc((FIX / "ultralight/Ntag213_locked.nfc").read_text())
    )["protected"]
    assert not RULES.protection(hr.parse_nfc(UNPROT))["protected"]


class Boom(hr.Rules):
    exc = RuntimeError("boom")

    def explain(self, *a, **k):
        raise self.exc


CLASSIC_EMU = {"Mifare Classic": (True, True)}


def classic_setup(tmp_path):
    fx, w, d0, shells = make(tmp_path, {"c.nfc": CLASSIC})
    d0.radios[0] = (0, "nfc-st25r", {**ST25R, **CLASSIC_EMU})
    d0.radios[1] = (1, "nfc-ce", {**NFCT, **CLASSIC_EMU})
    cases = [
        c
        for c in hr.plan(
            hr.load_fixtures(fx), discover(shells), RULES, hr.Coupling({}), {}
        )
        if not c.skip
    ]
    return cases[0], shells, d0, w


def test_exception_in_diff_still_cleans_up(tmp_path):
    case, shells, d0, w = classic_setup(tmp_path)
    boom = Boom(RULES.data)
    r = hr.run_case(case, shells, boom, CFG, ARGS)
    assert (
        r.verdict == "ERROR"
        and "internal error" in r.summary
        and "boom" not in r.summary
    )
    assert d0.keys == [] and d0.files == {} and w.emulating is None


def test_keyboard_interrupt_cleans_up_then_propagates(tmp_path):
    case, shells, d0, w = classic_setup(tmp_path)
    boom = Boom(RULES.data)
    boom.exc = KeyboardInterrupt()
    with pytest.raises(KeyboardInterrupt):
        hr.run_case(case, shells, boom, CFG, ARGS)
    assert d0.keys == [] and d0.files == {} and w.emulating is None


def test_serial_error_mid_case_cleans_up_best_effort(tmp_path):
    case, shells, d0, w = classic_setup(tmp_path)

    class Dying(hr.Shell):
        def run(self, cmd, *a, **k):
            if cmd.startswith("nfc read"):
                raise OSError("write timeout")
            return super().run(cmd, *a, **k)

    shells["dk0"].__class__ = Dying
    r = hr.run_case(case, shells, RULES, CFG, ARGS)
    assert r.verdict == "ERROR" and "OSError" in r.summary
    assert d0.keys == [] and d0.files == {} and w.emulating is None


def test_run_loop_cleans_and_reports_on_interrupt(tmp_path):
    fx, w, d0, shells = make(
        tmp_path, {"a.nfc": UL11, "b.nfc": UL11 + "Pages total: 20\n"}
    )
    cfgp = cfg_file(tmp_path, "")
    args = mkargs(tmp_path, fx, cfgp, no_dedupe=True)
    orig = hr.run_case
    calls = []

    def flaky(c, *a, **k):
        calls.append(c)
        if len(calls) == 2:
            raise KeyboardInterrupt
        return orig(c, *a, **k)

    hr.run_case = flaky
    try:
        with pytest.raises(KeyboardInterrupt):
            hr.run(args, shells)
    finally:
        hr.run_case = orig
    assert d0.files == {} and w.emulating is None
    assert (tmp_path / "res" / "report.md").exists()  # partial report written


def test_exit_nonzero_when_nothing_executed(tmp_path):
    fx, _, _, shells = make(tmp_path, {"a.nfc": UL11})
    cfgp = cfg_file(tmp_path, "")
    assert hr.run(mkargs(tmp_path, fx, cfgp, only=["no_such_*"]), shells) == 4
    assert (
        hr.run(mkargs(tmp_path, fx, cfgp, pair=["dk0/0:dk0/1"]), shells) == 4
    )  # not capable
    assert hr.run(mkargs(tmp_path, fx, cfgp), shells) == 0


def test_exit_nonzero_for_missing_or_not_ready_radio(tmp_path, capsys):
    fx, _, d0, shells = make(tmp_path, {"a.nfc": UL11})
    cfgp = cfg_file(
        tmp_path,
        '[[board.radio]]\nindex=0\nname="nfc-st25r"\n'
        '[[board.radio]]\nindex=2\nname="nfc-pn7160"\n',
    )
    assert hr.run(mkargs(tmp_path, fx, cfgp), shells) == 3
    assert "dk0/2" in capsys.readouterr().err
    assert hr.run(mkargs(tmp_path, fx, cfgp, list=True), shells) == 3
    cfgp = cfg_file(
        tmp_path, '[[board.radio]]\nindex=2\nname="nfc-pn7160"\nenabled=false\n'
    )
    assert hr.run(mkargs(tmp_path, fx, cfgp), shells) == 0
    d0.not_ready = {1}
    cfgp = cfg_file(tmp_path, '[[board.radio]]\nindex=1\nname="nfc-ce"\n')
    assert hr.run(mkargs(tmp_path, fx, cfgp), shells) == 3


def test_clean_redacts_hex_runs_and_echo_of_keys_add_is_dropped(tmp_path):
    assert "953F52FF" not in hr._clean(
        "read failed: pwd 953F52FF"
    ) and "<hex>" in hr._clean("x 953F52FF y")
    assert hr._clean("ab12 cd") == "ab12 cd"
    _, _, _, shells = make(tmp_path, {})
    sh = shells["dk0"]
    with pytest.raises(hr.StepTimeout) as e:
        sh.run("nfc keys add ulpwd 953F52FF 04112233", "never", None, 0.2)
    assert not any("953F52FF" in ln for ln in e.value.lines)


def test_manual_card_cleanup_failure_is_error_and_does_not_mask(tmp_path):
    _, w, d0, shells, cfg = three_radio_setup(tmp_path, {})
    w.tag = TAG
    ref = tmp_path / "ref.nfc"
    ref.write_text(
        TAG.replace("Page 4:", "Page 4:") + "Page 131: 00 00 00 04\n"
        "Page 132: 80 00 00 00\nPage 133: 11 22 33 44\n"
    )
    d0.c_keys_orig = d0.c_keys
    d0.c_keys = (
        lambda a: d0._p("Key remove failed: -5", True)
        if a[0] == "rm"
        else d0.c_keys_orig(a)
    )
    mc = {"id": "t", "protocol": "NTAG/Ultralight", "reference": str(ref)}
    radios = hr.discover(shells["dk0"], "dk0", [])
    it = iter([""] * 5)
    rows = hr.run_manual_card(
        mc,
        radios,
        shells,
        RULES,
        cfg,
        argparse.Namespace(ask=lambda p: next(it), say=lambda t: None, read_timeout=0),
    )
    assert all(
        r.verdict == "ERROR" and any("LEFT ON DEVICE" in n for n in r.notes)
        for r in rows
    )


def test_manual_card_unloadable_reference_errors_all_readers(tmp_path):
    _, w, _, shells, cfg = three_radio_setup(tmp_path, {})
    w.tag = TAG
    radios = hr.discover(shells["dk0"], "dk0", [])
    asked = []
    mc = {
        "id": "t",
        "protocol": "NTAG/Ultralight",
        "reference": str(tmp_path / "missing.nfc"),
    }
    rows = hr.run_manual_card(
        mc,
        radios,
        shells,
        RULES,
        cfg,
        argparse.Namespace(
            ask=lambda p: asked.append(p) or "", say=lambda t: None, read_timeout=0
        ),
    )
    assert [r.verdict for r in rows] == ["ERROR", "ERROR"]
    assert (
        all("reference" in r.summary for r in rows) and not asked
    )  # nobody was bothered
    ref = tmp_path / "bad.nfc"
    ref.write_text(HDR + "Device type: NTAG215\nBADLINE\n")
    mc["reference"] = str(ref)
    rows = hr.run_manual_card(
        mc,
        radios,
        shells,
        RULES,
        cfg,
        argparse.Namespace(ask=lambda p: "", say=lambda t: None, read_timeout=0),
    )
    assert [r.verdict for r in rows] == ["ERROR", "ERROR"]


def test_manual_reader_leftover_is_error(tmp_path):
    fx, _, d0, shells, cfg = three_radio_setup(tmp_path, {"t.nfc": T4})
    phone = hr.Radio(
        "manual", 0, "phone", True, None, "", {"Type 4 Tag": (True, False)}, manual=True
    )
    radios = hr.discover(shells["dk0"], "dk0", []) + [phone]
    case = hr.plan(
        hr.load_fixtures(fx),
        radios,
        RULES,
        hr.Coupling(cfg),
        cfg,
        pairs=[("dk0/1", "manual/phone")],
    )[0]
    d0.c_rm = lambda a: d0._p("Remove failed: -5", True)
    r = hr.run_manual_reader_case(
        case,
        shells,
        RULES,
        cfg,
        argparse.Namespace(ask=lambda p: "p", say=lambda t: None),
    )
    assert r.verdict == "ERROR" and any("LEFT ON DEVICE" in n for n in r.notes)


def test_put_fidelity_data_defect_fails_header_normalisation_is_a_note(tmp_path):
    r, *_ = one(tmp_path, NTAG, put_corrupt="Page 4")
    assert r.verdict == "FAIL" and any(x.startswith("put: Page 4") for x in r.diffs)
    r, *_ = one(tmp_path / "b", UL11 + "Version: 2\n", put_version_upgrade=True)
    assert r.verdict.startswith("PASS") and any("put-check" in n for n in r.notes)


def test_put_fail_regex_is_specific(tmp_path):
    _, _, d0, shells = make(tmp_path, {})

    def finish():
        _, _ = d0._paste
        d0._paste = None
        d0._p("Saved hwrsrc (item -EXAMPLE kept)")
        d0._prompt()

    d0._finish_paste = finish
    assert shells["dk0"].put("hwrsrc", "Filetype: x\n", 1.0).startswith("Saved")


def test_serial_transport_sets_write_timeout(monkeypatch):
    seen = {}

    class S:
        def __init__(self, port, baud, **kw):
            seen.update(kw)

    fake = type(sys)("serial")
    fake.Serial = S
    monkeypatch.setitem(sys.modules, "serial", fake)
    hr.SerialTransport("/dev/x", 115200)
    assert seen["write_timeout"] > 0 and seen["timeout"] > 0


def test_put_check_swaps_legacy_atqa_by_version(tmp_path):
    legacy = (
        "Filetype: Flipper NFC device\nVersion: 2\nDevice type: Mifare Ultralight 11\n"
        "UID: 04 01 02 03 04 05 06\nATQA: 44 00\nSAK: 00\nPages read: 20\n"
    )
    r, *_ = one(tmp_path, legacy, put_swap_atqa_v2=True)
    assert r.verdict == "PASS", r  # LSB-first file == MSB-first board copy
    assert not any("put" in x for x in r.diffs)
    # the same bytes under Version 4 are NOT swapped, so a real mismatch still fails
    modern = legacy.replace("Version: 2", "Version: 4")
    r, *_ = one(tmp_path / "m", modern, put_swap_atqa_v2=True)
    assert r.verdict == "PASS"  # fake only swaps v<=2: board keeps 44 00
    r, *_ = one(tmp_path / "n", modern, put_corrupt="ATQA")
    assert r.verdict == "FAIL" and any(x.startswith("put: ATQA") for x in r.diffs)


def test_one_pair_at_a_time_other_radios_idle(tmp_path):
    """The three DK radios (and any second board) share one antenna stack, so a case
    runs with every radio outside its pair idle. A radio left emulating on another board (an
    aborted earlier run) is stopped before the case; within a board `nfc stop` stops all."""
    fx, w, _, shells, cfg = three_radio_setup(tmp_path, {"a.nfc": UL11})
    d1 = FakeBoard(w, "dk1", [(0, "nfc-ce", NFCT)])
    shells["dk1"] = hr.Shell(d1, "dk1", drain_quiet_s=0, poll_s=0, line_delay_s=0)
    d1.files["stale"] = UL11
    d1.write(b"nfc emulate stale 0\n")
    radios = hr.discover(shells["dk0"], "dk0", [])
    cases = [
        c
        for c in hr.plan(hr.load_fixtures(fx), radios, RULES, hr.Coupling(cfg), cfg)
        if not c.skip
    ]
    assert len(cases) == 4
    w.active.add(("dk0", 2))  # a stale session on a radio outside the first pair
    for c in cases:
        assert hr.run_case(c, shells, RULES, cfg, ARGS).verdict == "PASS"
    assert w.others_at_read == [0, 0, 0, 0]
    assert "stale" in d1.files  # idling another board never removes its own cards


def test_a_serial_error_in_discovery_is_a_problem_not_a_traceback(tmp_path, capsys):
    # Fails if an OSError of the port (pyserial's SerialException is one) during discovery
    # escapes the run as a traceback instead of a PROBLEM line and rc 3.
    class Broken:
        closed = False

        def write(self, data):
            raise OSError(5, "device reports readiness to read but returned no data")

        def read(self):
            return b""

        def close(self):
            Broken.closed = True

    fx = tmp_path / "fix"
    fx.mkdir()
    (fx / "a.nfc").write_text(UL11)
    args = mkargs(
        tmp_path,
        fx,
        cfg_file(tmp_path),
        shell_factory=lambda cfg, boards, a: {"dk0": hr.Shell(Broken(), "dk0")},
    )
    assert hr.run(args) == 3
    err = capsys.readouterr().err
    assert "PROBLEM cannot talk to the boards: OSError" in err
    assert "Traceback" not in err
    assert Broken.closed
