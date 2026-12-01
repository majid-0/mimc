# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later
"""FeliCa read-back rules of scripts/hw_replay.py: the first FeliCa reader on the
bench (the PN7160 reading the ST25R's listen F) showed two library-wide differences that are not
the card's: the listener widens short MRT bytes of the PMm it presents, and the reader never asks
for key versions. No hardware."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import hw_replay as hr  # noqa: E402
import test_hw_replay as base  # noqa: E402


def rule_of(key, a, b):
    rules = base.RULES
    src, dst = {key: a}, {key: b}
    ctx = {"keys_added": set(), "card_names": {"nfc-st25r"}}
    return rules.explain(hr.diff_maps(src, dst), "reader", "FeliCa", src, dst, ctx)[
        0
    ].rule


def test_pmm_mrt_widened():
    # bench 2026-11-17: Felica_standard.nfc emulated by the ST25R, read by the PN7160
    assert (
        rule_of(
            "Manufacture parameter",
            "05 01 00 10 00 00 4B 4B",
            "05 01 48 48 48 48 4B 4B",
        )
        == "felica-listen-mrt-widened"
    )
    # Lite-S (Felica_lite_v4.nfc, bench 2026-11-17): byte 7 (the last MRT byte) widened too
    assert (
        rule_of(
            "Manufacture parameter",
            "00 F1 00 00 00 01 43 00",
            "00 F1 48 48 48 48 43 48",
        )
        == "felica-listen-mrt-widened"
    )
    # IC code (bytes 0, 1) changed, or a byte changed to something other than 48
    assert (
        rule_of(
            "Manufacture parameter",
            "05 01 00 10 00 00 4B 4B",
            "06 01 48 48 48 48 4B 4B",
        )
        is None
    )
    assert (
        rule_of(
            "Manufacture parameter",
            "05 01 00 10 00 00 4B 4B",
            "05 01 48 48 48 48 4B 4C",
        )
        is None
    )
    # a byte widened to something other than 48
    assert (
        rule_of(
            "Manufacture parameter",
            "05 01 00 10 00 00 4B 4B",
            "05 01 48 47 48 48 4B 4B",
        )
        is None
    )


def test_key_version_unknown():
    assert (
        rule_of("System 00", "0003 | Key version 0000 |", "0003 | Key version FFFF |")
        == "felica-key-version-not-read"
    )
    assert (
        rule_of(
            "Service 000",
            "| Code 090F | Attrib. 0F | Public  | Random | Read Only  | Key version 0000 |",
            "| Code 090F | Attrib. 0F | Public  | Random | Read Only  | Key version FFFF |",
        )
        == "felica-key-version-not-read"
    )
    # anything else in the line changed
    assert (
        rule_of("System 00", "0003 | Key version 0000 |", "0004 | Key version FFFF |")
        is None
    )
