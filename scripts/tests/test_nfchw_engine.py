# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later
"""Case IDs, the .nfc diff and the rules live in scripts/nfchw."""

import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import hw_replay as hr  # noqa: E402

REPO = Path(__file__).resolve().parents[2]
FIX = REPO / "mimc" / "tests" / "fixtures"

ENGINE = {
    "ids": [
        "REFUSAL_NOTE",
        "_pair_parts",
        "_case_kind_of",
        "case_id",
        "chain_case_kind",
        "parse_case_id",
    ],
    "diff": [
        "parse_nfc",
        "as_map",
        "norm",
        "Diff",
        "diff_maps",
        "base_key",
        "fmt_diff",
    ],
    "rules": ["PASSING", "BAD", "FSX", "fsxi_for", "Rules", "load_toml"],
}


def _mod(name):
    return __import__(f"nfchw.{name}", fromlist=["x"])


def test_engine_names_reexported_identically():
    for mod, names in ENGINE.items():
        m = _mod(mod)
        assert sorted(m.__all__) == sorted(names), mod
        for n in names:
            assert getattr(hr, n) is getattr(m, n), n
    assert hr.Rules is _mod("rules").Rules


def test_ids_diff_rules_import_nothing_serial():
    p = subprocess.run(
        [
            sys.executable,
            "-I",
            "-c",
            "import sys;sys.path.insert(0,'scripts');"
            "import nfchw.ids,nfchw.diff,nfchw.rules;"
            "print(sorted(m for m in sys.modules if m.split('.')[0] in ('serial','hw_replay')))",
        ],
        cwd=REPO,
        capture_output=True,
        text=True,
    )
    assert p.stdout == "[]\n", p.stderr


def test_case_id_grammar_roundtrip():
    ids = _mod("ids")
    row = {"case_kind": "read", "fixture": "a.nfc", "card": "dk0/1", "reader": "dk0/0"}
    assert ids.case_id(row) == "read:a.nfc@dk0/1,dk0/0"
    assert ids.parse_case_id("read:a.nfc@dk0/1,dk0/0") == (
        "read",
        "a.nfc",
        "dk0/1",
        "dk0/0",
    )
    assert ids.case_id(("read", "a.nfc", "dk0/1", "dk0/0")) == "read:a.nfc@dk0/1,dk0/0"
    assert ids.case_id({**row, "case_kind": "pingpong"}) == "pingpong:a.nfc@dk0/1,dk0/0"
    assert ids.parse_case_id("conformance:restore@-") == (
        "conformance",
        "restore",
        "-",
        "-",
    )
    assert ids.chain_case_kind("generation:t.nfc@dk0/1,dk0/0") == "generation"
    assert ids.chain_case_kind("pingpong:t.nfc@dk0/1,dk0/0") == "pingpong"
    assert ids.chain_case_kind("read:t.nfc@dk0/1,dk0/0") is None


def test_rules_shipped_file_loads_through_new_home():
    rules = _mod("rules")
    R = rules.Rules(rules.load_toml(hr.CFG_DIR / "rules.toml"))

    def keys(rel):
        return R.keys_for(hr.parse_nfc((FIX / rel).read_text()))

    assert keys("classic/MfClassic_1K_4b.nfc") == [("classic", "FFFFFFFFFFFF")]
    assert keys("ultralight/Ntag213_locked.nfc") == [("ulpwd", "953F52FF")]
    assert keys("ultralight/Ultralight_C.nfc") == [("ulc", "0" * 32)]
    assert hasattr(rules.Rules, "known_tag")
    assert rules.fsxi_for(64) == 5


def test_diff_maps_unchanged():
    diff = _mod("diff")
    got = diff.diff_maps({"Page 4": "01 02"}, {"Page 4": "01 03"})
    assert got == [diff.Diff("Page 4", "01 02", "01 03")]
    assert diff.fmt_diff(got[0], set()) == "Page 4 differs"
    assert diff.fmt_diff(got[0], {"Page 4"}) == "Page 4: 01 02 -> 01 03"
