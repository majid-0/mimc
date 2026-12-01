# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later
"""A chain ID with `--case` runs the ping-pong or generation chain alone."""

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import hw_replay as hr  # noqa: E402
from hwtest_helpers import T4, cfg_file, fake_setup, mkargs  # noqa: E402

ALL = {
    p: (True, True)
    for p in ("NTAG/Ultralight", "ISO14443-4A", "Type 4 Tag", "Mifare DESFire")
}
ST25R = {**ALL, "Mifare DESFire": (True, True)}
PN = {**ALL}


def setup(tmp_path, files):
    return fake_setup(
        tmp_path,
        files,
        [
            (0, "nfc-st25r", ST25R),
            (1, "nfc-ce", {p: (False, True) for p in ALL}),
            (2, "nfc-pn7160", PN),
        ],
    )


def rows(path):
    return json.loads(path.read_text())["results"]


def test_pingpong_case_runs_only_the_chain(tmp_path):
    assert hr.chain_case_kind("pingpong:A.nfc@dk0/0,dk0/2") == "pingpong"
    fx, _, _, shells = setup(
        tmp_path,
        {
            "A.nfc": T4,
            "B.nfc": T4.replace("04 A1 B2 C3 D4 E5 F6", "04 0A 0B 0C 0D 0E 0F"),
            "C.nfc": T4.replace("04 A1 B2 C3 D4 E5 F6", "04 11 12 13 14 15 16"),
        },
    )
    args = mkargs(
        tmp_path,
        fx,
        cfg_file(tmp_path),
        case=["pingpong:A.nfc@dk0/0,dk0/2"],
        pingpong=4,
    )
    rc = hr.run(args, shells)
    assert rc == 0
    got = [r["case_id"] for r in rows(tmp_path / "res" / "results.json")]
    assert got == ["pingpong:A.nfc@dk0/0,dk0/2"]


def test_generation_case_runs_only_the_chain(tmp_path):
    assert hr.chain_case_kind("generation:A.nfc@dk0/0,dk0/2") == "generation"
    fx, _, _, shells = setup(tmp_path, {"A.nfc": T4})
    args = mkargs(
        tmp_path,
        fx,
        cfg_file(tmp_path),
        case=["generation:A.nfc@dk0/0,dk0/2"],
        generations=3,
    )
    rc = hr.run(args, shells)
    assert rc == 0
    got = [r["case_id"] for r in rows(tmp_path / "res" / "results.json")]
    assert got == ["generation:A.nfc@dk0/0,dk0/2"]


def test_chain_case_without_its_flag_is_an_error(tmp_path, capsys):
    fx, _, _, shells = setup(tmp_path, {"A.nfc": T4})
    args = mkargs(tmp_path, fx, cfg_file(tmp_path), case=["pingpong:A.nfc@dk0/0,dk0/2"])
    assert hr.run(args, shells) == 2
    assert (
        capsys.readouterr().err
        == "--case pingpong:A.nfc@dk0/0,dk0/2 needs --pingpong N (N >= 2)\n"
    )


def test_generation_case_without_its_flag_is_an_error(tmp_path, capsys):
    fx, _, _, shells = setup(tmp_path, {"A.nfc": T4})
    args = mkargs(
        tmp_path, fx, cfg_file(tmp_path), case=["generation:A.nfc@dk0/0,dk0/2"]
    )
    assert hr.run(args, shells) == 2
    assert (
        capsys.readouterr().err
        == "--case generation:A.nfc@dk0/0,dk0/2 needs --generations N (N >= 2)\n"
    )


def test_chain_case_repeat(tmp_path):
    assert hr.chain_case_kind("pingpong:A.nfc@dk0/0,dk0/2") == "pingpong"
    fx, _, _, shells = setup(tmp_path, {"A.nfc": T4})
    args = mkargs(
        tmp_path,
        fx,
        cfg_file(tmp_path),
        case=["pingpong:A.nfc@dk0/0,dk0/2"],
        pingpong=4,
        repeat=2,
    )
    rc = hr.run(args, shells)
    assert rc == 0
    row = rows(tmp_path / "res" / "results.json")[0]
    assert row["case_kind"] == "pingpong"
    assert row["repeats"]["runs"] == 2


def test_old_chain_flags_unchanged(tmp_path):
    assert hr.chain_case_kind("read:A.nfc@dk0/0,dk0/2") is None
    fx, _, _, shells = setup(
        tmp_path,
        {
            "A.nfc": T4,
            "B.nfc": T4.replace("04 A1 B2 C3 D4 E5 F6", "04 0A 0B 0C 0D 0E 0F"),
        },
    )
    args = mkargs(
        tmp_path,
        fx,
        cfg_file(tmp_path),
        only=["A.nfc", "B.nfc"],
        pair=["dk0/0:dk0/2"],
        pingpong=4,
    )
    rc = hr.run(args, shells)
    assert rc == 0
    got = [r["case_id"] for r in rows(tmp_path / "res" / "results.json")]
    assert got == [
        "read:A.nfc@dk0/0,dk0/2",
        "pingpong:A.nfc@dk0/0,dk0/2",
        "read:B.nfc@dk0/0,dk0/2",
        "pingpong:B.nfc@dk0/0,dk0/2",
    ]


def test_read_case_with_chain_flag_runs_only_read(tmp_path):
    assert hr.chain_case_kind("read:A.nfc@dk0/0,dk0/2") is None
    fx, _, _, shells = setup(tmp_path, {"A.nfc": T4})
    args = mkargs(
        tmp_path,
        fx,
        cfg_file(tmp_path),
        case=["read:A.nfc@dk0/0,dk0/2"],
        pair=["dk0/0:dk0/2"],
        pingpong=4,
    )
    assert hr.run(args, shells) == 0
    assert [r["case_id"] for r in rows(tmp_path / "res" / "results.json")] == [
        "read:A.nfc@dk0/0,dk0/2"
    ]


def test_read_and_chain_ids_run_both(tmp_path):
    assert hr.chain_case_kind("pingpong:A.nfc@dk0/0,dk0/2") == "pingpong"
    fx, _, _, shells = setup(tmp_path, {"A.nfc": T4})
    args = mkargs(
        tmp_path,
        fx,
        cfg_file(tmp_path),
        case=["read:A.nfc@dk0/0,dk0/2", "pingpong:A.nfc@dk0/0,dk0/2"],
        pair=["dk0/0:dk0/2"],
        pingpong=4,
    )
    assert hr.run(args, shells) == 0
    assert [r["case_id"] for r in rows(tmp_path / "res" / "results.json")] == [
        "read:A.nfc@dk0/0,dk0/2",
        "pingpong:A.nfc@dk0/0,dk0/2",
    ]


def test_one_way_chain_pair_is_skip(tmp_path):
    assert hr.chain_case_kind("pingpong:A.nfc@dk0/1,dk0/0") == "pingpong"
    fx, _, _, shells = setup(tmp_path, {"A.nfc": T4})
    args = mkargs(
        tmp_path,
        fx,
        cfg_file(tmp_path),
        case=["pingpong:A.nfc@dk0/1,dk0/0"],
        pair=["dk0/1:dk0/0"],
        pingpong=4,
    )
    assert hr.run(args, shells) == 4
    got = rows(tmp_path / "res" / "results.json")
    assert [(r["case_id"], r["verdict"], r["summary"]) for r in got] == [
        (
            "pingpong:A.nfc@dk0/1,dk0/0",
            "SKIP",
            "ping-pong needs both radios to read and emulate Type 4 Tag",
        )
    ]


def test_chain_flag_one_is_an_error(tmp_path, capsys):
    fx, _, _, shells = setup(tmp_path, {"A.nfc": T4})
    for flag, cid, msg in (
        (
            "pingpong",
            "pingpong:A.nfc@dk0/0,dk0/2",
            "--case pingpong:A.nfc@dk0/0,dk0/2 needs --pingpong N (N >= 2)\n",
        ),
        (
            "generations",
            "generation:A.nfc@dk0/0,dk0/2",
            "--case generation:A.nfc@dk0/0,dk0/2 needs --generations N (N >= 2)\n",
        ),
    ):
        n = 1
        args = mkargs(tmp_path, fx, cfg_file(tmp_path), case=[cid], **{flag: n})
        assert hr.run(args, shells) == 2
        assert capsys.readouterr().err == msg
