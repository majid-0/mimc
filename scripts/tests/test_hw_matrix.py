# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later
"""Tests for the HW-R matrix stages of scripts/hw_replay.py (generations, real cards with
repeats, conformance, writes, the one report) against a fake `nfc` shell. No hardware."""

import argparse
import json
import re
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import hw_replay as hr  # noqa: E402
import test_hw_replay as base  # noqa: E402

RULES, CFG, HDR, UL11, TAG = base.RULES, base.CFG, base.HDR, base.UL11, base.TAG

NTAG_W = (
    HDR + "Device type: NTAG215\nUID: 04 51 5C FA 6F 73 81\nPages total: 135\n"
    "Pages read: 135\nPage 3: E1 10 3E 00\nPage 4: 03 0B D1 01\nPage 5: 12 34 56 78\n"
    "Page 129: AA BB CC DD\nPage 130: 01 00 0F BD\nPage 131: 00 00 00 04\n"
    "Page 132: 00 00 00 00\nPage 133: 00 00 00 00\nPage 134: 00 00 00 00\n"
)


def gargs(**kw):
    a = dict(read_timeout=0, verbose=False, repeat=1)
    a.update(kw)
    return argparse.Namespace(**a)


def first_case(tmp_path, files):
    fx, w, d0, shells = base.make(tmp_path, files)
    cases = [
        c
        for c in hr.plan(
            hr.load_fixtures(fx), base.discover(shells), RULES, hr.Coupling(CFG), CFG
        )
        if not c.skip
    ]
    return cases[0], w, d0, shells


# ---- generations


def test_generations_identical_pass_and_board_left_clean(tmp_path):
    case, w, d0, shells = first_case(tmp_path, {"a.nfc": UL11})
    r = hr.run_generation_case(case, shells, RULES, CFG, gargs(), 3)
    assert r.kind == "generation" and r.verdict == "PASS", r.summary
    assert r.summary == "3 generations identical"
    assert d0.files == {} and d0.keys == [] and w.emulating is None
    # three reads happened, copy k was handed to the card board as the next source
    assert sum(1 for c in d0.log if c.startswith("nfc read ")) == 3
    assert sum(1 for c in d0.log if c.startswith("nfc put ")) == 3  # source + 2 copies


def test_generation_diff_is_a_fail_without_a_generation_rule(tmp_path):
    case, w, d0, shells = first_case(
        tmp_path, {"a.nfc": UL11 + "Page 4: 01 02 03 04\n"}
    )

    def hook(text, board, n):
        return (
            text.replace("Page 4: 01 02 03 04", "Page 4: 01 02 03 05")
            if n == 2
            else text
        )

    w.readback_hook = hook
    r = hr.run_generation_case(case, shells, RULES, CFG, gargs(), 3)
    assert r.verdict == "FAIL" and "unexplained" in r.summary
    assert any(x.startswith("gen 1->2: Page 4 differs") for x in r.diffs)
    assert d0.files == {}


def test_generation_rule_with_side_generation_covers_a_diff(tmp_path):
    rules = hr.Rules(
        {
            **RULES.data,
            "rule": RULES.rules
            + [
                {
                    "id": "gen-test",
                    "side": "generation",
                    "protocols": ["NTAG/Ultralight"],
                    "keys": ["Page 4"],
                    "expect": "any",
                    "why": "test",
                }
            ],
        }
    )
    case, w, _, shells = first_case(tmp_path, {"a.nfc": UL11 + "Page 4: 01 02 03 04\n"})
    w.readback_hook = (
        lambda t, b, n: t.replace("Page 4: 01 02 03 04", "Page 4: 00 00 00 00")
        if n == 2
        else t
    )
    r = hr.run_generation_case(case, shells, rules, CFG, gargs(), 2)
    assert r.verdict == "PASS-EXPECTED" and r.rules_used == ["gen-test"]
    # the shipped generation rules cover neither page data: the same diff would fail
    assert [x["id"] for x in RULES.rules if x.get("side") == "generation"] == [
        "gen-nfc-counter-rises",
        "gen-pn7160-rid-random",
    ]


def test_generation_read_failure_names_the_generation(tmp_path):
    case, w, d0, shells = first_case(tmp_path, {"a.nfc": UL11})
    w.fail_read = True
    r = hr.run_generation_case(case, shells, RULES, CFG, gargs(), 2)
    assert r.verdict == "FAIL-READ" and r.summary.startswith("gen 1 read failed")
    assert d0.files == {}


# ---- real card, several readers, several reads


def real_card_run(
    tmp_path, hook=None, repeat=3, answers=None, protocol="NTAG/Ultralight"
):
    _, w, d0, shells, cfg = base.three_radio_setup(tmp_path, {})
    w.tag = TAG
    w.readback_hook = hook
    mc = {"id": "tag215", "protocol": protocol, "label": "NTAG215 sticker"}
    radios = hr.discover(shells["dk0"], "dk0", [])
    it = iter(answers or [""] * 5)
    args = gargs(ask=lambda p: next(it), say=lambda t: None, repeat=repeat)
    return hr.run_manual_card(mc, radios, shells, RULES, cfg, args), d0


def test_real_card_two_readers_three_repeats_all_match(tmp_path):
    rows, d0 = real_card_run(tmp_path)
    assert [(r.reader, r.verdict, r.kind) for r in rows] == [
        ("dk0/0", "PASS", "real"),
        ("dk0/2", "PASS", "real"),
    ]
    assert all(r.repeats == {"runs": 3, "pass": 3} for r in rows)
    assert sum(1 for c in d0.log if c.startswith("nfc read ")) == 6
    assert d0.files == {}


def test_real_card_one_odd_read_is_flaky_and_counter_rise_across_repeats_is_expected(
    tmp_path,
):
    def odd(text, board, n):
        return (
            text.replace("04 51 5C FA 6F 73 81", "04 00 00 00 00 00 00")
            if n == 5
            else text
        )

    rows, _ = real_card_run(tmp_path, hook=odd)
    assert rows[0].verdict == "PASS"
    assert rows[1].verdict == "FLAKY" and rows[1].repeats == {"runs": 3, "pass": 2}
    assert "UID" in " ".join(rows[1].diffs)

    def rising(text, board, n):
        return text.replace("Counter 2: 1", f"Counter 2: {n}")

    rows, _ = real_card_run(tmp_path, hook=rising)
    assert [r.verdict for r in rows] == ["PASS-EXPECTED", "PASS-EXPECTED"]
    assert "cross-nfc-counter-rises" in rows[1].rules_used

    def falling(text, board, n):
        return text.replace("Counter 2: 1", f"Counter 2: {9 - n}")

    rows, _ = real_card_run(tmp_path, hook=falling)
    assert any(r.verdict in ("FAIL", "FLAKY") for r in rows)  # a counter may not fall


def test_real_card_default_single_read_unchanged(tmp_path):
    rows, _ = real_card_run(tmp_path, repeat=1)
    assert [r.verdict for r in rows] == ["PASS", "PASS"] and not rows[0].repeats
    assert "matches dk0/0" in rows[1].summary


# ---- conformance

SAMPLE_LOG = """\
*** Booting nRF Connect SDK v3.4.1 ***
Running TESTSUITE hal_conformance_dk
===================================================================
START - test_st25r_poll_dut_wired
 PASS - test_st25r_poll_dut_wired in 0.010 seconds
===================================================================
START - test_listen_reply_latency_histogram
HW-3 NFCT reply latency over 10000 READs: count 10000, min 62 us, max 1180 us, late 0, timeouts 0, bad 0, re-selects 0
  <50     us: 0
 PASS - test_listen_reply_latency_histogram in 35.201 seconds
===================================================================
Running TESTSUITE hal_conformance
===================================================================
START - test_raw_wupa_atqa_16_bits_no_crc
 PASS - test_raw_wupa_atqa_16_bits_no_crc in 0.052 seconds
===================================================================
START - test_raw_rf_error_eio_then_normal
 SKIP - test_raw_rf_error_eio_then_normal in 0.001 seconds
===================================================================
START - test_listen_bad_sel_rejected
 SKIP - test_listen_bad_sel_rejected in 0.001 seconds
===================================================================
START - test_raw_four_bit_ack_size_bits_4
    Assertion failed at mimc/tests/common/hal_conformance/src/raw.c:211: bits 5 key 0xAABBCCDD11
 FAIL - test_raw_four_bit_ack_size_bits_4 in 0.040 seconds
===================================================================
START - test_surprise_new_case
 SKIP - test_surprise_new_case in 0.001 seconds

------ TESTSUITE SUMMARY START ------

SUITE PASS - 83.33% [hal_conformance]: pass = 1, fail = 1, skip = 3, total = 5 duration = 0.1 seconds
 - PASS - [hal_conformance.test_raw_wupa_atqa_16_bits_no_crc] duration = 0.052 seconds
 - SKIP - [hal_conformance.test_raw_rf_error_eio_then_normal] duration = 0.001 seconds
 - FAIL - [hal_conformance.test_raw_four_bit_ack_size_bits_4] duration = 0.040 seconds

------ TESTSUITE SUMMARY END ------
"""


def exp_poll():
    return hr.conformance_expected(
        hr.load_toml(hr.CFG_DIR / "conformance.toml"), "st25r_poll_dut"
    )


def test_parse_handler_log_cases_histogram_and_details():
    p = hr.parse_handler_log(SAMPLE_LOG)
    got = {c["name"]: c["status"] for c in p["cases"]}
    assert (
        got["test_st25r_poll_dut_wired"] == "PASS"
        and got["test_surprise_new_case"] == "SKIP"
    )
    assert got["test_raw_four_bit_ack_size_bits_4"] == "FAIL" and len(p["cases"]) == 7
    suites = {c["name"]: c["suite"] for c in p["cases"]}
    assert suites["test_st25r_poll_dut_wired"] == "hal_conformance_dk"
    assert suites["test_raw_wupa_atqa_16_bits_no_crc"] == "hal_conformance"
    assert p["histogram"] == {
        "reads": 10000,
        "count": 10000,
        "min_us": 62,
        "max_us": 1180,
        "late": 0,
        "timeouts": 0,
        "bad": 0,
        "reselects": 0,
    }
    fail = next(c for c in p["cases"] if c["status"] == "FAIL")
    assert (
        "Assertion failed" in fail["detail"][0]
        and "AABBCCDD11" not in fail["detail"][0]
    )


def test_judge_unexpected_skip_and_fail_are_findings():
    j = hr.judge_conformance(
        "st25r_poll_dut",
        "s",
        "dk0/0->dk0/1",
        hr.parse_handler_log(SAMPLE_LOG),
        exp_poll(),
        0,
    )
    assert j["verdict"] == "FAIL"  # one FAIL case
    assert j["counts"]["SKIP-EXPECTED"] == 2 and j["counts"]["UNEXPECTED-SKIP"] == 1
    assert "unexpected SKIP test_surprise_new_case" in j["findings"]
    assert "FAIL test_raw_four_bit_ack_size_bits_4" in j["findings"]
    skip = next(
        c for c in j["cases"] if c["name"] == "test_raw_rf_error_eio_then_normal"
    )
    assert skip["status"] == "SKIP-EXPECTED" and "C22" in skip["why"]
    # without the FAIL the unexpected skip alone gives its own verdict, never PASS
    text = SAMPLE_LOG.replace(
        " FAIL - test_raw_four_bit_ack", " PASS - test_raw_four_bit_ack"
    )
    j = hr.judge_conformance(
        "st25r_poll_dut", "s", "p", hr.parse_handler_log(text), exp_poll(), 0
    )
    assert j["verdict"] == "UNEXPECTED-SKIP"
    text = text.replace(
        " SKIP - test_surprise_new_case", " PASS - test_surprise_new_case"
    )
    j = hr.judge_conformance(
        "st25r_poll_dut", "s", "p", hr.parse_handler_log(text), exp_poll(), 0
    )
    assert j["verdict"] == "PASS" and j["findings"] == []


def test_judge_required_case_histogram_limits_and_empty_log():
    exp = hr.conformance_expected(
        hr.load_toml(hr.CFG_DIR / "conformance.toml"), "nfct_dut"
    )
    j = hr.judge_conformance(
        "nfct_dut", "s", "p", hr.parse_handler_log(SAMPLE_LOG), exp, 0
    )
    assert j["verdict"] == "FAIL" or j["verdict"] == "UNEXPECTED-SKIP"
    late = SAMPLE_LOG.replace("late 0", "late 3").replace("max 1180", "max 2600")
    j = hr.judge_conformance("nfct_dut", "s", "p", hr.parse_handler_log(late), exp, 0)
    assert j["verdict"] == "FAIL"
    assert "histogram late 3 > 0" in j["findings"] and any(
        "max 2600" in f for f in j["findings"]
    )
    j = hr.judge_conformance(
        "x", "s", "p", hr.parse_handler_log("garbage\n"), exp_poll(), 1
    )
    assert j["verdict"] == "ERROR" and "twister rc 1" in j["summary"]
    j = hr.judge_conformance(
        "x", "s", "p", hr.parse_handler_log(SAMPLE_LOG), exp_poll(), 0
    )
    missing = hr.parse_handler_log(
        SAMPLE_LOG.replace("test_st25r_poll_dut_wired", "other")
    )
    j = hr.judge_conformance("x", "s", "p", missing, exp_poll(), 0)
    assert any("required case test_st25r_poll_dut_wired" in f for f in j["findings"])


CONF_CFG = {
    "board": [{"id": "dk0", "port": "/dev/ttyDK"}],
    "conformance": {
        "board": "nrf54lm20dk/nrf54lm20b/cpuapp",
        "serial_board": "dk0",
        "fixture": "nfc_st25r_nfct_loopback",
        "test_root": "t/root",
        "extra_modules": ["/mods/pin"],
        "out": "OUT",
        "suite": [
            {
                "id": "st25r_poll_dut",
                "scenario": "sc.poll",
                "dut": "dk0/0",
                "peer": "dk0/1",
            }
        ],
    },
}


def test_run_conformance_builds_the_twister_command_from_config(tmp_path):
    out = tmp_path / "tw"
    cfg = json.loads(json.dumps(CONF_CFG))
    cfg["conformance"]["out"] = str(out)
    seen = {}

    def fake_run(cmd, env, cwd, timeout):
        seen.update(cmd=cmd, env=env, cwd=cwd)
        d = out / "st25r_poll_dut" / "nrf54lm20dk" / "sc.poll"
        d.mkdir(parents=True)
        (d / "handler.log").write_text(SAMPLE_LOG)
        return 0, "INFO - 1 of 1 executed test configurations passed (100.00%)\n"

    args = argparse.Namespace(conf_run=fake_run, conformance_logs=None)
    res = hr.run_conformance(
        cfg, hr.load_toml(hr.CFG_DIR / "conformance.toml"), args, {"dk0": "/dev/ttyDK"}
    )
    cmd = seen["cmd"]
    assert cmd[:2] == ["west", "twister"] and "--device-testing" in cmd
    assert cmd[cmd.index("--device-serial") + 1] == "/dev/ttyDK"
    assert cmd[cmd.index("--fixture") + 1] == "nfc_st25r_nfct_loopback"
    assert cmd[cmd.index("-s") + 1] == "sc.poll" and "--no-sysbuild" in cmd
    assert cmd[cmd.index("-p") + 1] == "nrf54lm20dk/nrf54lm20b/cpuapp"
    assert cmd[cmd.index("-T") + 1].endswith("t/root")
    assert seen["env"] == {"ZEPHYR_EXTRA_MODULES": "/mods/pin"}
    assert res[0]["twister"].endswith("(100.00%)") and res[0]["pair"] == "dk0/0->dk0/1"
    assert (
        res[0]["verdict"] == "FAIL"
    )  # the sample log has a FAIL and an unexpected SKIP


def conf_run_setup(tmp_path, log_text):
    logs = tmp_path / "logs" / "x" / "sc.poll"
    logs.mkdir(parents=True)
    (logs / "handler.log").write_text(log_text)
    cfgp = tmp_path / "b.toml"
    cfgp.write_text(
        Path(base.cfg_file(tmp_path, "")).read_text()
        + """
[conformance]
serial_board = "dk0"
  [[conformance.suite]]
  id = "st25r_poll_dut"
  scenario = "sc.poll"
  dut = "dk0/0"
  peer = "dk0/1"
"""
    )
    fx, _, _, shells, _ = base.three_radio_setup(tmp_path, {"a.nfc": UL11})
    return fx, shells, str(cfgp), str(tmp_path / "logs")


def test_matrix_conformance_stage_in_report_and_exit_code(tmp_path):
    fx, shells, cfgp, logs = conf_run_setup(tmp_path, SAMPLE_LOG)
    args = base.mkargs(
        tmp_path, fx, cfgp, conformance_logs=logs, generations=1, write=False
    )
    assert hr.run(args, shells) == 1  # FAIL + unexpected SKIP
    data = json.loads((tmp_path / "res" / "results.json").read_text())
    assert set(data["sections"]) == {
        "replay",
        "generations",
        "pingpong",
        "real_cards",
        "conformance",
        "writes",
    }
    c = data["sections"]["conformance"][0]
    assert c["verdict"] == "FAIL" and c["histogram"]["count"] == 10000
    assert data["summary"]["dk0/0 -> dk0/1"]["conformance"]["pass"] == 3
    md = (tmp_path / "res" / "report.md").read_text()
    assert "## Conformance" in md and "unexpected SKIP test_surprise_new_case" in md
    assert "HW-3 latency over 10000 READs" in md and "AABBCCDD11" not in md
    # clean log: exit 0
    good = SAMPLE_LOG.replace(
        " FAIL - test_raw_four_bit_ack", " PASS - test_raw_four_bit_ack"
    ).replace(" SKIP - test_surprise_new_case", " PASS - test_surprise_new_case")
    (tmp_path / "logs" / "x" / "sc.poll" / "handler.log").write_text(good)
    assert hr.run(args, shells) == 0
    # a finding only an unexpected skip: exit 1 again
    (tmp_path / "logs" / "x" / "sc.poll" / "handler.log").write_text(
        good.replace(" PASS - test_surprise_new_case", " SKIP - test_surprise_new_case")
    )
    assert hr.run(args, shells) == 1


def test_conformance_restore_command_and_missing_log(tmp_path):
    out = tmp_path / "tw"
    cfg = json.loads(json.dumps(CONF_CFG))
    cfg["conformance"]["out"] = str(out)
    args = argparse.Namespace(
        conf_run=lambda *a: (1, "flash failed"), conformance_logs=None
    )
    res = hr.run_conformance(cfg, {}, args, {"dk0": "/dev/ttyDK"})
    assert res[0]["verdict"] == "ERROR" and "no handler.log" in res[0]["summary"]
    cfg["conformance"].pop("serial_board")
    res = hr.run_conformance(cfg, {}, args, {})
    assert res[0]["verdict"] == "ERROR" and "no serial port" in res[0]["summary"]


# ---- write cases


def write_run(tmp_path, has_write, corrupt=None, text=NTAG_W, extra=()):
    fx, w, d0, shells = base.make(tmp_path, {"n.nfc": text})
    w.has_write = has_write
    w.write_corrupt = corrupt
    w.write_extra = extra
    case = [
        c
        for c in hr.plan(
            hr.load_fixtures(fx), base.discover(shells), RULES, hr.Coupling(CFG), CFG
        )
        if not c.skip
    ][0]
    cfg = {**CFG, "write": {"timeout_s": 1}}
    return hr.run_write_case(case, shells, RULES, cfg, gargs(), {}), d0, w


def test_write_without_nfc_write_is_skip_needs_nfc_write(tmp_path):
    r, d0, _ = write_run(tmp_path, has_write=False)
    assert r.verdict == "SKIP" and r.summary == "needs nfc write" and r.kind == "write"
    assert not any(c.startswith("nfc write") for c in d0.log) and d0.files == {}


def test_write_success_compares_card_pages_with_fixture(tmp_path):
    r, d0, w = write_run(tmp_path, has_write=True)
    assert r.verdict == "PASS", (r.summary, r.diffs)
    assert "user pages 4..129 written" in r.notes
    cmds = [c for c in d0.log if c.startswith("nfc write")]
    assert cmds == ["nfc write hwrdst 0 1"]
    # the card the radio emulated started blank
    assert d0.files == {} and w.emulating is None


def test_write_that_misses_a_page_fails(tmp_path):
    r, d0, _ = write_run(tmp_path, has_write=True, corrupt=5)
    assert r.verdict == "FAIL" and "1 data pages differ" in r.summary
    assert any("Page 5 differs" in x for x in r.diffs)
    assert d0.files == {}


def test_write_card_type_without_blank_derivation_skips(tmp_path):
    r, _, _ = write_run(tmp_path, has_write=True, text=UL11)
    assert r.verdict == "SKIP" and "blank" in r.summary


def test_matrix_write_stage_via_run(tmp_path):
    fx, w, _, shells, _ = base.three_radio_setup(tmp_path, {"n.nfc": NTAG_W})
    w.has_write = True
    cfgp = base.cfg_file(tmp_path, '[write]\nfixtures=["n.nfc"]\n')
    args = base.mkargs(tmp_path, fx, cfgp, write=True, generations=1)
    assert hr.run(args, shells) == 0
    rows = base.results_of(tmp_path)
    kinds = {r["kind"] for r in rows}
    assert kinds == {"replay", "write"} and all(
        r["verdict"].startswith("PASS") for r in rows
    )
    w.has_write = False
    assert hr.run(args, shells) == 0
    assert [
        r["summary"] for r in base.results_of(tmp_path) if r["kind"] == "write"
    ] == ["needs nfc write"] * 4


# ---- one report, one command


def test_matrix_run_all_sections_summary_table_and_generation_fail_exit(tmp_path):
    fx, w, d0, shells, _ = base.three_radio_setup(tmp_path, {"n.nfc": NTAG_W})
    w.has_write = True
    w.tag = TAG
    cfgp = base.cfg_file(
        tmp_path,
        '[write]\nfixtures=["n.nfc"]\n'
        '[[manual_card]]\nid="t"\nprotocol="NTAG/Ultralight"\n',
    )
    ans = iter([""] * 20)
    args = base.mkargs(
        tmp_path,
        fx,
        cfgp,
        write=True,
        generations=2,
        manual_card=["t"],
        repeat=2,
        ask=lambda p: next(ans),
        say=lambda t: None,
    )
    # the second read of any card differs in a data page: only the generation stage sees it
    w.readback_hook = (
        lambda t, b, n: t.replace("Page 5: 12 34 56 78", "Page 5: 12 34 56 79")
        if (n % 2 == 0 and b == "dk0")
        else t
    )
    assert hr.run(args, shells) == 1
    md = (tmp_path / "res" / "report.md").read_text()
    for h in (
        "## Summary per party pair",
        "## Replay",
        "## Generations",
        "## Real cards",
        "## Writes",
    ):
        assert h in md, h
    data = json.loads((tmp_path / "res" / "results.json").read_text())
    s = data["summary"]["dk0/1 -> dk0/0"]
    assert s["replay"]["total"] == 1 and s["write"]["pass"] == 1
    assert s["generation"]["pass"] + s["generation"]["total"] >= 1
    assert data["sections"]["generations"] and data["sections"]["real_cards"]
    assert data["sections"]["writes"] and "PASS" in data["counts"]
    assert d0.files == {} and d0.keys == [] and w.emulating is None


def test_matrix_flag_sets_everything_and_shipped_config_is_complete(
    monkeypatch, tmp_path
):
    cfg = hr.load_toml(hr.CFG_DIR / "boards.toml")
    cards = {m["id"]: m for m in cfg["manual_card"]}
    assert cards["ntag213"]["uid"] == "<uid>"
    assert cards["st25tn01k"]["uid"] == "<uid>"
    assert {
        cards[k]["protocol"] for k in ("iso15693_a", "iso15693_b", "iso15693_c")
    } == {"ISO15693-3"}
    assert cards["desfire_ev2"]["uid"] == "<uid>"
    assert cfg["write"]["fixtures"]
    # no conformance suite is configured: their test root is not in the tree
    assert "conformance" not in cfg
    seen = {}
    monkeypatch.setattr(hr, "run", lambda a, shells=None: seen.update(vars(a)) or 0)
    assert hr.main(["--matrix", "--results", str(tmp_path / "r")]) == 0
    assert seen["matrix"] and seen["generations"] == 1  # run() expands --matrix itself
    monkeypatch.undo()
    fx, _, _, shells, _ = base.three_radio_setup(tmp_path, {})
    cfgp = base.cfg_file(tmp_path, "")
    a = base.mkargs(
        tmp_path,
        fx,
        cfgp,
        matrix=True,
        generations=1,
        write=False,
        conformance=False,
        conformance_logs=None,
    )
    hr.run(a, shells)
    assert a.generations == 3 and a.write and a.conformance and a.manual_card == ["all"]


def test_handover_text_drops_echo_and_prompt_lines():
    raw = (
        "Filetype: Flipper NFC device\nVersion: 4\nuart:~$ nfc rm hwrend\nnfc rm hwrend\n"
        "Device type: NTAG215\nPage 4: 01 02 03 04\n"
    )
    out = hr.handover_text(raw)
    assert "nfc" not in out.replace("Flipper NFC", "") and "uart" not in out
    assert out.splitlines() == [
        "Filetype: Flipper NFC device",
        "Version: 4",
        "Device type: NTAG215",
        "Page 4: 01 02 03 04",
    ]


def test_fake_shell_aborts_a_put_on_an_nfc_line_like_the_real_one(tmp_path):
    _, _, d0, shells = base.make(tmp_path, {})
    with pytest.raises(hr.StepFailed):
        shells["dk0"].put("x", "Filetype: x\nnfc rm hwrend\nVersion: 4\n", 1.0)
    assert "x" not in d0.files


# ---- review fixes

NTAG215_FILE = (
    Path(__file__).resolve().parents[2]
    / "mimc"
    / "tests"
    / "fixtures"
    / "flipper_ours"
    / "Ntag215.nfc"
)


def test_generations_real_ntag215_counter_rise_is_covered_fall_is_not(tmp_path):
    text = NTAG215_FILE.read_text()
    fx, w, _, shells = base.make(tmp_path, {"n.nfc": text})
    case = [
        c
        for c in hr.plan(
            hr.load_fixtures(fx), base.discover(shells), RULES, hr.Coupling(CFG), CFG
        )
        if not c.skip
    ][0]
    w.readback_hook = lambda t, b, n: re.sub(r"Counter 2: .*", f"Counter 2: {n}", t)
    r = hr.run_generation_case(case, shells, RULES, CFG, gargs(), 3)
    assert r.verdict == "PASS-EXPECTED", (r.summary, r.diffs)
    assert r.rules_used == ["gen-nfc-counter-rises"]
    w.readback_hook = lambda t, b, n: re.sub(r"Counter 2: .*", f"Counter 2: {9 - n}", t)
    assert (
        hr.run_generation_case(case, shells, RULES, CFG, gargs(), 3).verdict == "FAIL"
    )
    base_n = w.reads
    w.readback_hook = (
        lambda t, b, n: t.replace("Page 4:", "Page 4: 00 00 00 00 #", 1)
        if n == base_n + 2
        else t
    )
    assert (
        hr.run_generation_case(case, shells, RULES, CFG, gargs(), 2).verdict == "FAIL"
    )


def test_write_touching_a_lock_page_fails_even_if_it_matches_the_fixture(tmp_path):
    r, d0, _ = write_run(tmp_path, has_write=True, extra=(3,))
    assert r.verdict == "FAIL" and "outside user pages" in r.summary
    assert d0.files == {}


def test_write_blank_has_sentinels_outside_the_user_area(tmp_path):
    fx, _, _, _ = base.make(tmp_path, {"n.nfc": NTAG_W})
    f = hr.load_fixtures(fx)[0]
    text, (first, last) = hr.blank_target(f, RULES)
    m = hr.as_map(hr.parse_nfc(text))
    non_user = {
        k: v
        for k, v in m.items()
        if k.startswith("Page ")
        and not first <= int(k.split()[1]) <= last
        and int(k.split()[1]) > 1
    }
    assert len(set(non_user.values())) == len(non_user)  # all distinct
    assert all(
        m[f"Page {n}"] == "00 00 00 00"
        for n in range(first, last + 1)
        if f"Page {n}" in m
    )
    assert non_user["Page 3"] != "E1 10 3E 00"


def test_conformance_restore_runs_in_finally_and_missing_restore_is_reported(tmp_path):
    fx, shells, cfgp, _ = conf_run_setup(tmp_path, SAMPLE_LOG)
    calls = []

    def boom(cmd, env, cwd, timeout):
        calls.append(cmd)
        if cmd[0] == "west":
            raise RuntimeError("twister died")
        return 0, ""

    Path(cfgp).write_text(
        Path(cfgp)
        .read_text()
        .replace(
            'serial_board = "dk0"\n',
            'serial_board = "dk0"\nboard = "b"\nfixture = "f"\ntest_root = "t"\n'
            'restore = ["flash-shell"]\n',
        )
    )
    args = base.mkargs(
        tmp_path,
        fx,
        cfgp,
        conformance=True,
        generations=1,
        write=False,
        conformance_logs=None,
        conf_run=boom,
    )
    with pytest.raises(RuntimeError):
        hr.run(args, shells)
    assert ["flash-shell"] in calls
    # no restore configured: a conformance ERROR row says so (and the run exits 1)
    Path(cfgp).write_text(
        Path(cfgp).read_text().replace('restore = ["flash-shell"]\n', "")
    )
    assert hr.restore_warning(hr.load_toml(Path(cfgp)))
    args2 = base.mkargs(
        tmp_path,
        fx,
        cfgp,
        conformance=True,
        generations=1,
        write=False,
        conformance_logs=None,
        conf_run=lambda *a: (0, ""),
    )
    assert hr.run(args2, shells) == 1
    rows = json.loads((tmp_path / "res" / "results.json").read_text())["sections"][
        "conformance"
    ]
    assert any(r["id"] == "restore" and r["verdict"] == "ERROR" for r in rows)


def test_find_handler_logs_exact_scenario_and_ignores_stale(tmp_path):
    import os

    a = tmp_path / "x" / "sc.poll"
    b = tmp_path / "x" / "sc.poll_extra"
    a.mkdir(parents=True)
    b.mkdir(parents=True)
    (a / "handler.log").write_text("a")
    (b / "handler.log").write_text("b")
    got = hr.find_handler_logs(tmp_path, "sc.poll")
    assert [p.parent.name for p in got] == ["sc.poll"]
    old = os.path.getmtime(a / "handler.log") - 100
    os.utime(a / "handler.log", (old, old))
    assert hr.find_handler_logs(tmp_path, "sc.poll", since=old + 50) == []


def test_clean_masks_spaced_hex_runs():
    assert "AA BB CC" not in hr._clean("page AA BB CC DD bad") and "<hex>" in hr._clean(
        "page AA BB CC DD bad"
    )
    assert hr._clean("Read failed: -116 (ETIMEDOUT)") == "Read failed: -116 (ETIMEDOUT)"
