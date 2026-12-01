# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later
"""Fixture selection: case-insensitive --only in one helper, and exact --case IDs."""

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import hw_replay as hr  # noqa: E402
from hwtest_helpers import TAG, UL11, cfg_file, mkargs, two_radio_setup  # noqa: E402

REPO = Path(__file__).resolve().parents[2]
FIX = REPO / "mimc" / "tests" / "fixtures"
ST25R = {"NTAG/Ultralight": (True, False)}
NFCT = {"NTAG/Ultralight": (False, True)}


def setup(tmp_path, files):
    fx, w, d0, shells = two_radio_setup(tmp_path, files, ST25R, NFCT)
    d0.write_protos = {"NTAG/Ultralight"}
    return fx, w, d0, shells


def ids_of(tmp_path, name="res"):
    p = tmp_path / name / "results.json"
    return {r["case_id"] for r in json.loads(p.read_text())["results"]}


def test_only_is_case_insensitive_read_and_write(tmp_path):
    fx, _, _, shells = setup(tmp_path, {"Ntag215.nfc": TAG})
    assert (
        hr.run(
            mkargs(tmp_path, fx, cfg_file(tmp_path), name="up", only=["NTAG215.NFC"]),
            shells,
        )
        == 0
    )
    assert (
        hr.run(
            mkargs(tmp_path, fx, cfg_file(tmp_path), name="ex", only=["Ntag215.nfc"]),
            shells,
        )
        == 0
    )
    assert ids_of(tmp_path, "up") == {"read:Ntag215.nfc@dk0/1,dk0/0"}
    assert ids_of(tmp_path, "ex") == {"read:Ntag215.nfc@dk0/1,dk0/0"}
    # write mode: the upper-cased glob selects the same write cases (rc 0 or 1)
    rc = hr.run(
        mkargs(
            tmp_path,
            fx,
            cfg_file(tmp_path),
            name="wup",
            only=["NTAG215.NFC"],
            mode="write",
        ),
        shells,
    )
    assert rc == 1
    rc = hr.run(
        mkargs(
            tmp_path,
            fx,
            cfg_file(tmp_path),
            name="wex",
            only=["Ntag215.nfc"],
            mode="write",
        ),
        shells,
    )
    assert rc == 1
    assert ids_of(tmp_path, "wup") == {"write:Ntag215.nfc@dk0/1,dk0/0"}
    assert ids_of(tmp_path, "wex") == {"write:Ntag215.nfc@dk0/1,dk0/0"}


def test_no_two_repo_fixtures_differ_only_by_case(tmp_path):
    fx, _, _, _ = setup(tmp_path, {"A.nfc": UL11})
    assert hr._selected(hr.load_fixtures(fx)[0], ["a.NFC"]) is True
    seen = {}
    for p in FIX.rglob("*"):
        if p.is_file():
            rel = str(p.relative_to(FIX)).lower()
            assert rel not in seen, (rel, p, seen[rel])
            seen[rel] = p


def test_case_selects_exact_read_case(tmp_path):
    fx, _, _, shells = setup(
        tmp_path,
        {
            "Ntag215.nfc": TAG,
            "Tag2.nfc": TAG.replace("04 51 5C FA 6F 73 81", "04 5A 5B 5C 5D 5E 5F"),
        },
    )
    assert (
        hr.run(
            mkargs(
                tmp_path,
                fx,
                cfg_file(tmp_path),
                case=["read:Ntag215.nfc@dk0/1,dk0/0"],
            ),
            shells,
        )
        == 0
    )
    assert ids_of(tmp_path) == {"read:Ntag215.nfc@dk0/1,dk0/0"}


def test_case_selects_write_case(tmp_path):
    fx, _, _, shells = setup(tmp_path, {"Ntag215.nfc": TAG})
    rc = hr.run(
        mkargs(
            tmp_path,
            fx,
            cfg_file(tmp_path),
            case=["write:Ntag215.nfc@dk0/1,dk0/0"],
            mode="write",
            write_refusal=True,
        ),
        shells,
    )
    assert rc == 1
    assert ids_of(tmp_path) == {"write:Ntag215.nfc@dk0/1,dk0/0"}


def test_case_selects_refusal_only(tmp_path):
    fx, _, _, shells = setup(tmp_path, {"Ntag215.nfc": TAG})
    rc = hr.run(
        mkargs(
            tmp_path,
            fx,
            cfg_file(tmp_path),
            case=["write-refusal:Ntag215.nfc@dk0/1,dk0/0"],
            mode="write",
            write_refusal=True,
        ),
        shells,
    )
    assert rc == 1
    assert ids_of(tmp_path) == {"write-refusal:Ntag215.nfc@dk0/1,dk0/0"}


def test_case_unknown_id_is_reported(tmp_path, capsys):
    fx, _, _, shells = setup(tmp_path, {"Ntag215.nfc": TAG})
    assert (
        hr.run(
            mkargs(
                tmp_path, fx, cfg_file(tmp_path), case=["read:nope.nfc@dk0/1,dk0/0"]
            ),
            shells,
        )
        == 4
    )
    assert (
        capsys.readouterr().err == "no case matches --case read:nope.nfc@dk0/1,dk0/0\n"
    )
    assert not (tmp_path / "res" / "results.json").exists()


def test_refusal_id_without_flag_is_unknown(tmp_path, capsys):
    fx, _, _, shells = setup(tmp_path, {"Ntag215.nfc": TAG})
    assert (
        hr.run(
            mkargs(
                tmp_path,
                fx,
                cfg_file(tmp_path),
                case=["write-refusal:Ntag215.nfc@dk0/1,dk0/0"],
                mode="write",
            ),
            shells,
        )
        == 4
    )
    assert "no case matches --case" in capsys.readouterr().err


def test_case_and_only_together_is_an_error(tmp_path):
    fx, _, _, shells = setup(tmp_path, {"Ntag215.nfc": TAG})
    args = mkargs(
        tmp_path,
        fx,
        cfg_file(tmp_path),
        case=["read:Ntag215.nfc@dk0/1,dk0/0"],
        only=["Ntag215.nfc"],
    )
    assert hr.run(args, shells) == 2


def legacy_cfg(tmp_path):
    p = tmp_path / "legacy.toml"
    p.write_text(
        "[defaults]\nput_timeout_s=2\nstep_timeout_s=1\nread_timeout_s=1\n"
        'read_grace_s=0.3\n[[board]]\nid="dk0"\nport="x"\n'
        '[write]\nfixtures=["Ntag215.nfc"]\n'
    )
    return str(p)


def test_only_case_insensitive_legacy_write_stage(tmp_path):
    fx, _, _, shells = setup(tmp_path, {"Ntag215.nfc": TAG})
    assert (
        hr.run(
            mkargs(
                tmp_path,
                fx,
                legacy_cfg(tmp_path),
                name="lup",
                only=["NTAG215.NFC"],
                write=True,
            ),
            shells,
        )
        == 0
    )
    assert (
        hr.run(
            mkargs(
                tmp_path,
                fx,
                legacy_cfg(tmp_path),
                name="lex",
                only=["Ntag215.nfc"],
                write=True,
            ),
            shells,
        )
        == 0
    )
    assert ids_of(tmp_path, "lup") == {
        "read:Ntag215.nfc@dk0/1,dk0/0",
        "write:Ntag215.nfc@dk0/1,dk0/0",
    }
    assert ids_of(tmp_path, "lex") == {
        "read:Ntag215.nfc@dk0/1,dk0/0",
        "write:Ntag215.nfc@dk0/1,dk0/0",
    }


def test_case_with_legacy_write_is_error(tmp_path, capsys):
    fx, _, _, shells = setup(tmp_path, {"Ntag215.nfc": TAG})
    assert (
        hr.run(
            mkargs(
                tmp_path,
                fx,
                legacy_cfg(tmp_path),
                case=["write:Ntag215.nfc@dk0/1,dk0/0"],
                write=True,
            ),
            shells,
        )
        == 2
    )
    assert (
        capsys.readouterr().err
        == "--case does not apply to --write; use --mode write\n"
    )


def test_two_case_ids_select_both(tmp_path):
    fx, _, _, shells = setup(
        tmp_path,
        {
            "A.nfc": UL11,
            "B.nfc": UL11.replace("04 01 02 03 04 05 06", "04 0A 0B 0C 0D 0E 0F"),
            "C.nfc": UL11.replace("04 01 02 03 04 05 06", "04 11 12 13 14 15 16"),
        },
    )
    assert (
        hr.run(
            mkargs(
                tmp_path,
                fx,
                cfg_file(tmp_path),
                case=["read:A.nfc@dk0/1,dk0/0", "read:B.nfc@dk0/1,dk0/0"],
            ),
            shells,
        )
        == 0
    )
    assert ids_of(tmp_path) == {
        "read:A.nfc@dk0/1,dk0/0",
        "read:B.nfc@dk0/1,dk0/0",
    }


def test_one_valid_one_unknown_case_id_exits_4(tmp_path, capsys):
    fx, _, _, shells = setup(tmp_path, {"A.nfc": UL11})
    assert (
        hr.run(
            mkargs(
                tmp_path,
                fx,
                cfg_file(tmp_path),
                case=["read:A.nfc@dk0/1,dk0/0", "read:nope.nfc@dk0/1,dk0/0"],
            ),
            shells,
        )
        == 4
    )
    assert (
        capsys.readouterr().err == "no case matches --case read:nope.nfc@dk0/1,dk0/0\n"
    )


def test_case_id_removed_by_dedupe_is_unknown(tmp_path):
    fx, _, _, shells = setup(tmp_path, {"A.nfc": UL11, "B.nfc": UL11})
    assert (
        hr.run(
            mkargs(tmp_path, fx, cfg_file(tmp_path), case=["read:B.nfc@dk0/1,dk0/0"]),
            shells,
        )
        == 4
    )


def test_generation_case_id_selects_only_chain(tmp_path):
    fx, _, _, shells = setup(tmp_path, {"A.nfc": UL11})
    rc = hr.run(
        mkargs(
            tmp_path,
            fx,
            cfg_file(tmp_path),
            case=["generation:A.nfc@dk0/1,dk0/0"],
            generations=2,
        ),
        shells,
    )
    assert rc in (0, 1)
    assert ids_of(tmp_path) == {"generation:A.nfc@dk0/1,dk0/0"}
