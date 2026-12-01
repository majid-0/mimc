# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later
"""Field allowlist for the Classic model and listener structs.

Padding can hide a new 32-bit field without moving any offset, so the size asserts of
mimc/tests/nfcs_classic cannot catch a stored nonce. This test parses the headers and fails on
any field name not listed here. The listener's `nt` is the live tag nonce of the
authentication in progress (replaced at every authentication); it is allowed by name.
Adding a field means adding it here, in review.
"""

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PUB = ROOT / "mimc/include/mimc/protocols/mf_classic.h"
DIR = ROOT / "mimc/src/protocols/mf_classic"

ALLOWED = {
    ("mf_classic_data", PUB): {
        "iso14443_3a",
        "type",
        "blocks_total",
        "block",
        "block_read",
        "key_a_found",
        "key_b_found",
    },
    ("mf_classic_listener", DIR / "mf_classic_listener.h"): {
        "iso",
        "card",
        "state",
        "auth_block",
        "pending_block",
        "auth_key_type",
        "nt",
        "value_reg",
        "value_valid",
        "dirty",
        "c",
        "tx",
        "tx_data",
        "tx_par",
        "key_known",
        "pending_cmd",
    },
}


def strip_comments(text):
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
    return re.sub(r"//[^\n]*", "", text)


def fields(text, name):
    """Field names of `struct <name> { ... };` in header text."""
    m = re.search(r"struct\s+" + name + r"\s*\{(.*?)\n\};", strip_comments(text), re.S)
    assert m, f"struct {name} not found"
    names = []
    for decl in m.group(1).split(";"):
        decl = decl.strip()
        if not decl:
            continue
        fp = re.search(r"\(\s*\*\s*(\w+)\s*\)", decl)  # const uint8_t (*keys)[6]
        if fp:
            names.append(fp.group(1))
            continue
        parts = decl.split(",")
        first = re.sub(r"\[.*?\]", "", parts[0]).split()
        names.append(re.sub(r"[*\s]", "", first[-1]))
        for extra in parts[1:]:
            names.append(re.sub(r"\[.*?\]|[*\s]", "", extra))
    return names


def test_struct_fields_are_allowlisted():
    for (name, path), allowed in ALLOWED.items():
        got = set(fields(path.read_text(), name))
        assert got == allowed, (
            f"struct {name}: unexpected {got - allowed}, missing {allowed - got}"
        )


def test_added_field_in_model_is_caught():
    text = PUB.read_text().replace(
        "\tuint64_t key_b_found;", "\tuint64_t key_b_found;\n\tuint32_t nt;", 1
    )
    got = set(fields(text, "mf_classic_data"))
    assert got - ALLOWED[("mf_classic_data", PUB)] == {"nt"}


def test_added_field_in_listener_is_caught():
    path = DIR / "mf_classic_listener.h"
    text = path.read_text().replace(
        "\tuint8_t pending_cmd;", "\tuint8_t pending_cmd;\n\tuint32_t nr;", 1
    )
    got = set(fields(text, "mf_classic_listener"))
    assert got - ALLOWED[("mf_classic_listener", path)] == {"nr"}
