# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later
"""Case IDs on every hw_replay result row, and the v1 fallback. Fake shell, no hardware."""

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import hw_replay as hr  # noqa: E402
from hwtest_helpers import (  # noqa: E402
    RULES,
    T4,
    TAG,
    cfg_file,
    mkargs,
    results_of,
    three_radio_setup,
)

# v1 conformance rows as an early bench run saved them (cases trimmed for the test)
V1_CONF = [
    {
        "id": "st25r_poll_dut",
        "scenario": "s",
        "pair": "dk0/0->dk0/1",
        "verdict": "PASS",
        "summary": "20 pass",
        "counts": {},
        "cases": [],
        "histogram": None,
        "findings": [],
        "twister": "",
        "log": "",
        "twister_rc": 0,
    },
    {
        "id": "nfct_dut",
        "scenario": "s",
        "pair": "dk0/1->dk0/0",
        "verdict": "PASS",
        "summary": "19 pass",
        "counts": {},
        "cases": [],
        "histogram": None,
        "findings": [],
        "twister": "",
        "log": "",
        "twister_rc": 0,
    },
    {
        "id": "restore",
        "scenario": "-",
        "pair": "-",
        "verdict": "ERROR",
        "summary": "restore unset",
        "counts": {},
        "cases": [],
        "histogram": None,
        "findings": ["restore unset"],
        "twister": "",
        "log": "",
        "twister_rc": None,
    },
]


def write_v1_conf(tmp_path, conf=V1_CONF):
    out = tmp_path / "confres"
    out.mkdir(exist_ok=True)
    hr.write_reports(
        out,
        [],
        {"started": "x", "commit": "c", "rules_file": "r", "radios": {}},
        RULES,
        conformance=conf,
    )
    data = json.loads((out / "results.json").read_text())
    return data["sections"]["conformance"]


# ---- the seven ticket tests


def test_case_id_read_row(tmp_path):
    fx, _, _, shells, _ = three_radio_setup(tmp_path, {"t.nfc": T4})
    args = mkargs(tmp_path, fx, cfg_file(tmp_path, ""), pair=["dk0/1:dk0/0"])
    assert hr.run(args, shells) == 0
    row = results_of(tmp_path)[0]
    assert row["case_kind"] == "read"
    assert row["case_id"] == "read:t.nfc@dk0/1,dk0/0"


def test_case_id_write_and_refusal(tmp_path):
    fx, _, d0, shells, _ = three_radio_setup(tmp_path, {"n.nfc": TAG})
    d0.write_protos = {"NTAG/Ultralight"}
    args = mkargs(
        tmp_path,
        fx,
        cfg_file(tmp_path, ""),
        pair=["dk0/1:dk0/0"],
        mode="write",
        write_refusal=True,
    )
    hr.run(args, shells)
    rows = results_of(tmp_path)
    ids = {r["case_id"] for r in rows if r["kind"] == "write"}
    assert "write:n.nfc@dk0/1,dk0/0" in ids
    assert "write-refusal:n.nfc@dk0/1,dk0/0" in ids
    assert all(r["kind"] == "write" for r in rows if r["case_id"].startswith("write"))


def test_case_id_chain_rows(tmp_path):
    fx, _, _, shells, _ = three_radio_setup(tmp_path, {"t.nfc": T4})
    args = mkargs(
        tmp_path, fx, cfg_file(tmp_path, ""), pair=["dk0/1:dk0/0"], generations=2
    )
    hr.run(args, shells)
    gens = [r for r in results_of(tmp_path) if r["case_kind"] == "generation"]
    assert gens and all(
        r["case_id"].startswith("generation:t.nfc@dk0/1,dk0/0") for r in gens
    )
    args = mkargs(
        tmp_path,
        fx,
        cfg_file(tmp_path, ""),
        pair=["dk0/1:dk0/0"],
        pingpong=2,
        results=str(tmp_path / "res2"),
    )
    hr.run(args, shells)
    pp = [
        r
        for r in json.loads((tmp_path / "res2" / "results.json").read_text())["results"]
        if r["case_kind"] == "pingpong"
    ]
    assert pp and all(r["case_id"].startswith("pingpong:t.nfc@dk0/1,dk0/0") for r in pp)


def test_case_id_skip_row():
    row = {
        "kind": "replay",
        "fixture": "x.nfc",
        "card": "",
        "reader": "",
        "verdict": "SKIP",
    }
    assert hr.case_id(row) == "read:x.nfc@-"


def test_case_id_conformance_rows(tmp_path):
    rows = write_v1_conf(tmp_path)
    got = {r["id"]: r["case_id"] for r in rows}
    assert got == {
        "st25r_poll_dut": "conformance:st25r_poll_dut@dk0/0,dk0/1",
        "nfct_dut": "conformance:nfct_dut@dk0/1,dk0/0",
        "restore": "conformance:restore@-",
    }
    assert all(r["case_kind"] == "conformance" for r in rows)


def test_case_id_conformance_unknown_pair():
    row = {"id": "some_suite", "pair": "?->?", "verdict": "SKIP", "summary": ""}
    assert hr.case_id(row) == "conformance:some_suite@-"


def test_case_id_v1_row_fallback():
    row = {
        "kind": "write",
        "fixture": "n.nfc",
        "card": "dk0/1",
        "reader": "dk0/0",
        "notes": ["x", "refusal case: another UID"],
    }
    assert hr.case_id(row) == "write-refusal:n.nfc@dk0/1,dk0/0"


def test_parse_case_id_roundtrip():
    ids = [
        "read:t.nfc@dk0/0,dk0/2",
        "write:n.nfc@dk0/1,dk0/0",
        "write-refusal:n.nfc@dk0/1,dk0/0",
        "generation:t.nfc@dk0/1,dk0/0",
        "pingpong:t.nfc@dk0/1,dk0/0",
        "real:t.nfc@manual/phone,dk0/0",
        "conformance:restore@-",
        "conformance:nfct_dut@dk0/1,dk0/0",
        "soak-reset:dk0@-",
    ]
    for s in ids:
        parsed = hr.parse_case_id(s)
        assert hr.case_id(parsed) == s
        assert s.split(":", 1)[0] == parsed[0]


def test_case_id_card_clone():
    clone = {
        "case_kind": "card-clone",
        "fixture": "cards/a.nfc",
        "card": "-",
        "reader": "dk0/0",
    }
    assert hr.case_id(clone) == "card-clone:cards/a.nfc@-,dk0/0"
    assert hr.parse_case_id(hr.case_id(clone)) == (
        "card-clone",
        "cards/a.nfc",
        "-",
        "dk0/0",
    )
    assert hr.case_id({"case_kind": "read", "fixture": "x.nfc", "card": "-"}) == (
        "read:x.nfc@-"
    )
    assert (
        hr.case_id(
            {"case_kind": "read", "fixture": "x.nfc", "card": "-", "reader": "dk0/0"}
        )
        == "read:x.nfc@-"
    )
    assert hr.case_id({**clone, "reader": "-"}) == "card-clone:cards/a.nfc@-"
