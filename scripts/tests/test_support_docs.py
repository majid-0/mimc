# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later
"""SUPPORT.md and the README block rendered from the support matrix (SM1), and the check that
no current document calls an unsupported feature supported (SM2)."""

import re
import shutil
import sys
import tomllib
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "scripts"))

import hw_report  # noqa: E402
from nfchw.support import (  # noqa: E402
    cell,
    claim_hits,
    render_readme_block,
    render_support_md,
    replace_readme_block,
)

DATA = REPO / "scripts" / "tests" / "data" / "hw_support"
NTAG = "NTAG/Ultralight"
REAL_FILE = "2026-11-22-cards-1111111.json"
MOCK_FILE = "mock-2026-11-21-abcdef0.json"
KNOWN = "known K-F1: write:flipper_ours/Ntag215.nfc@dk0/0,dk0/2"
MISSING = "has no support-matrix block"


def feat(radio, protocol, op, level, note="", cases=("c",)):
    kind = level if level != "none" else None
    ev = (
        [
            {
                "file": MOCK_FILE if kind == "mock" else REAL_FILE,
                "kind": kind,
                "result": "pass",
                "cases": list(cases),
            }
        ]
        if kind
        else []
    )
    return {
        "id": f"{radio}:{protocol}:{op}", "radio": radio, "protocol": protocol,
        "operation": op, "level": level, "supported": level in ("real-card", "radio-to-radio"),
        "commit": "", "date": "", "note": note, "evidence": ev,
    }  # fmt: skip


def matrix():
    """10 features: two radios, three protocols, the three services."""
    st, ce = "nfc-st25r", "nfc-ce"
    suites = ("mimc/tests/mf_ultralight", "mimc/tests/pair_ultralight")
    return [
        feat(st, NTAG, "read", "real-card"),
        feat(st, NTAG, "emulate", "radio-to-radio"),
        feat(st, NTAG, "write", "mock", KNOWN, suites),
        feat(st, "Type 4 Tag", "read", "none"),
        feat(st, "Mifare Classic", "read", "none"),
        feat(ce, NTAG, "emulate", "radio-to-radio"),
        feat(st, "-", "clone", "real-card"),
        feat(st, "-", "replay", "none"),
        feat(st, "-", "verify", "mock", "", ("mimc/tests/l3", "mimc/tests/svc")),
        feat(ce, "-", "replay", "radio-to-radio"),
    ]


def readme_matrix():
    st, ce, pn = "nfc-st25r", "nfc-ce", "nfc-pn7160"
    return [
        feat(st, NTAG, "read", "real-card"),
        feat(st, NTAG, "emulate", "real-card"),
        feat(st, NTAG, "write", "radio-to-radio"),
        feat(ce, NTAG, "emulate", "radio-to-radio"),
        feat(pn, NTAG, "read", "mock"),
        feat(st, "-", "clone", "real-card"),
        feat(pn, "-", "clone", "none"),
    ]


def test_cell_words():
    got = [
        cell("real-card", ""),
        cell("radio-to-radio", ""),
        cell("mock", ""),
        cell("none", ""),
        cell("mock", "known K-F1: write:flipper_ours/Ntag215.nfc@dk0/0,dk0/2"),
        cell("none", "known K-4B: read:iso14443_4b/x.nfc@dk0/2,dk0/0"),
        cell("mock", "regressed in 2026-11-28-verify-bbbbbbb.json: read:x.nfc@dk0/0,dk0/2"),
    ]  # fmt: skip
    assert got == [
        "supported (real card)",
        "supported (radio to radio)",
        "not supported (mock only)",
        "not supported",
        "not supported (mock only; known K-F1)",
        "not supported (known K-4B)",
        "not supported (mock only; regressed)",
    ]
    assert cell("none", "failed in x.json: read:x") == "not supported (failed)"
    assert cell("real-card", "") == "supported (real card)"


def test_cell_config_suffix():
    cfg, key = "three-radio DK image only", "three_radio_lm20"
    assert cell("mock", "", key) == f"not supported (mock only) ({cfg})"
    assert cell("none", "", key) == f"not supported ({cfg})"
    assert cell("real-card", "", key) == f"supported (real card) ({cfg})"
    assert cell("mock", "", "") == "not supported (mock only)"


def test_config_with_known_note_keeps_suffix():
    row = feat(
        "nfc-pn7160", "ISO14443-4B", "emulate", "mock", "known K-4B: read:x@dk0/2,dk0/0"
    )
    row["config"] = "three_radio_lm20"
    assert cell(row["level"], row["note"], row["config"]) == (
        "not supported (mock only; known K-4B) (three-radio DK image only)"
    )
    text = render_support_md([row])
    want = "| ISO14443-4B | not supported | not supported (mock only; known K-4B) (three-radio DK image only) | not supported |"
    assert want in text.splitlines()
    assert "- nfc-pn7160:ISO14443-4B:emulate: known K-4B: read:x@dk0/2,dk0/0" in text


def test_support_md_exact():
    want = (DATA / "SUPPORT.expected.md").read_text()
    assert render_support_md(matrix()) == want


def test_support_md_other_radios_and_empty():
    rows = [
        feat("zz-radio", "Zed", "read", "none"),
        feat("nfc-pn7160", NTAG, "read", "none"),
    ]
    text = render_support_md(rows)
    heads = [ln for ln in text.splitlines() if ln.startswith("## ")]
    assert heads == [
        "## nfc-pn7160 (PN7160)",
        "## zz-radio (zz-radio)",
        "## Services",
        "## Regressions and known failures",
        "## Evidence",
    ]
    assert "- none" not in text and "\nnone\n" in text
    assert "Mock suites: 0 passed (commit none)." in text
    assert "Evidence files: 0, newest none." in text
    assert "| Zed | not supported | not supported | not supported |" in text
    assert "zz-radio is listen-only" not in text.split("## Services")[0]
    assert "nfc-pn7160 is listen-only" not in text


def test_service_rows_only_in_services_table():
    text = render_support_md(matrix())
    protocol_part, services = text.split("## Services")
    assert not [ln for ln in protocol_part.splitlines() if ln.startswith("| - |")]
    services = services.split("## Regressions")[0]
    rows = [ln for ln in services.splitlines() if ln.startswith("| nfc-st25r |")]
    assert rows == ["| nfc-st25r | supported (real card) | not supported | not supported (mock only) |"]  # fmt: skip


def test_readme_block():
    block = render_readme_block(readme_matrix())
    assert block.splitlines()[0] == "| Protocol | nfc-st25r | nfc-ce | nfc-pn7160 |"
    assert "| NTAG/Ultralight | R E W | E | - |" in block.splitlines()
    assert not [ln for ln in block.splitlines() if ln.startswith("| - |")]
    assert block.rstrip().endswith(
        "[docs/hardware/SUPPORT.md](docs/hardware/SUPPORT.md)."
    )
    old = "before\n<!-- support-matrix -->\nstale\n<!-- /support-matrix -->\nafter\n"
    new = replace_readme_block(old, block)
    assert new.startswith("before\n<!-- support-matrix -->\n")
    assert new.endswith("<!-- /support-matrix -->\nafter\n")
    assert "stale" not in new
    assert replace_readme_block(new, block) == new
    assert replace_readme_block("no markers\n", block) is None
    swapped = "<!-- /support-matrix -->\nx\n<!-- support-matrix -->\n"
    assert replace_readme_block(swapped, block) is None
    twice = old + "<!-- support-matrix -->\n"
    assert replace_readme_block(twice, block) is None


def test_readme_block_cli(tmp_path, capsys):
    readme = tmp_path / "README.md"
    readme.write_text("# t\nno markers\n")
    args = ["--support", "--render", "--readme", str(readme)]
    args += ["--support-md", str(tmp_path / "S.md")]
    args += ["-o", str(tmp_path / "m.toml")]
    args += ["--features", str(DATA / "features.toml")]
    args += ["--evidence-dir", str(tmp_path / "ev"), "--cards-dir", str(tmp_path / "c")]
    assert hw_report.main(args) == 2
    assert capsys.readouterr().err == f"hw_report: {readme} {MISSING}\n"
    assert readme.read_text() == "# t\nno markers\n"
    readme.write_text(
        "top\n<!-- support-matrix -->\nold\n<!-- /support-matrix -->\nend\n"
    )
    assert hw_report.main(args) == 0
    first = readme.read_text()
    assert first.startswith("top\n<!-- support-matrix -->\n")
    assert first.endswith("<!-- /support-matrix -->\nend\n") and "old" not in first
    assert (tmp_path / "S.md").read_text().startswith("# Hardware support\n")
    assert hw_report.main(args) == 0
    assert readme.read_text() == first
    assert not list(tmp_path.glob("*.tmp"))


def test_readme_markers_in_repo():
    text = (REPO / "README.md").read_text()
    assert text.count("<!-- support-matrix -->") == 1
    assert text.count("<!-- /support-matrix -->") == 1
    assert text.index("<!-- support-matrix -->") < text.index(
        "<!-- /support-matrix -->"
    )
    assert text.index("<!-- nfc-info:pn7160 -->") < text.index(
        "<!-- support-matrix -->"
    )
    assert "## What is verified" in text


def test_sm1_files_equal_fresh_render(tmp_path):
    docs = REPO / "docs" / "hardware"
    out = {
        "support-matrix.toml": (tmp_path / "support-matrix.toml", docs / "support-matrix.toml"),
        "SUPPORT.md": (tmp_path / "SUPPORT.md", docs / "SUPPORT.md"),
        "README.md": (tmp_path / "README.md", REPO / "README.md"),
    }  # fmt: skip
    shutil.copy(docs / "support-matrix.toml", out["support-matrix.toml"][0])
    shutil.copy(REPO / "README.md", out["README.md"][0])
    rc = hw_report.main(
        ["--support", "--render", "-o", str(out["support-matrix.toml"][0]),
         "--support-md", str(out["SUPPORT.md"][0]), "--readme", str(out["README.md"][0])]
    )  # fmt: skip
    assert rc == 0
    for name, (fresh, committed) in out.items():
        assert fresh.read_text() == committed.read_text(), f"{name} is stale: re-run hw_report.py --support --render"  # fmt: skip


def sm2_features():
    return [
        {"id": "nfc-pn7160:Mifare Classic:write", "radio": "nfc-pn7160",
         "protocol": "Mifare Classic", "supported": False},
        {"id": "nfc-st25r:NTAG/Ultralight:read", "radio": "nfc-st25r",
         "protocol": "NTAG/Ultralight", "supported": True},
    ]  # fmt: skip


def test_sm2_claim_hits():
    line1 = "nfc-pn7160 Mifare Classic write is supported"
    lines = [
        line1,
        "nfc-pn7160 Mifare Classic write is not supported",
        "Mifare Classic write verified on nfc-pn7160",
        "Mifare Classic is supported",
        "```",
        line1,
        "```",
        "nfc-st25r NTAG/Ultralight read is supported",
    ]
    fid = "nfc-pn7160:Mifare Classic:write"
    assert claim_hits(lines, sm2_features()) == [(1, fid), (3, fid)]
    assert claim_hits(lines, []) == []
    for denial in ("unsupported", "unverified", "not verified", "Not Supported"):
        assert (
            claim_hits([f"nfc-pn7160 Mifare Classic is {denial}"], sm2_features()) == []
        )
    assert (
        claim_hits(["nfc-pn7160 Mifare Classic-X is supported"], sm2_features()) == []
    )


SM2_GLOBS = ("README.md", "docs/**/*.md", "apps/**/*.md", "mimc/**/*.md")
SM2_SKIP = ("docs/hardware/SUPPORT.md", "docs/refactor/", "docs/specs/")


def sm2_scan(root: Path, features: list[dict]) -> list[str]:
    out = []
    for pattern in SM2_GLOBS:
        for path in sorted(root.glob(pattern)):
            rel = path.relative_to(root).as_posix()
            if rel.startswith(SM2_SKIP) or not path.is_file():
                continue
            lines = path.read_text(errors="replace").splitlines()
            if any("> **History.**" in ln for ln in lines[:5]):
                continue
            for no, fid in claim_hits(lines, features):
                level = next(f["level"] for f in features if f["id"] == fid)
                out.append(f"{rel}:{no}: {fid} is {level} in the support matrix")
    return out


def committed_features():
    text = (REPO / "docs" / "hardware" / "support-matrix.toml").read_text()
    return tomllib.loads(text)["feature"]


def test_sm2_no_unsupported_claims(tmp_path):
    features = committed_features()
    assert len(features) >= 60
    assert sm2_scan(REPO, features) == []
    shutil.copy(REPO / "README.md", tmp_path / "README.md")
    shutil.copy(REPO / "docs" / "hardware" / "SUPPORT.md", tmp_path / "SUPPORT.md")
    with (tmp_path / "README.md").open("a") as f:
        f.write("\nnfc-pn7160 ISO14443-3A read is supported\n")
    hits = sm2_scan(tmp_path, features)
    assert len(hits) == 1
    assert re.fullmatch(
        r"README\.md:\d+: nfc-pn7160:ISO14443-3A:read is none in the support matrix",
        hits[0],
    )
    (tmp_path / "docs" / "hardware").mkdir(parents=True)
    shutil.copy(tmp_path / "README.md", tmp_path / "docs" / "hardware" / "SUPPORT.md")
    assert len(sm2_scan(tmp_path, features)) == 1


def test_howto_support_section():
    text = (REPO / "docs" / "hardware" / "HOWTO.md").read_text()
    assert text.count("\n### Support matrix\n") == 1
    section = text.split("\n### Support matrix\n")[1].split("\n## ")[0]
    assert "python3 scripts/hw_report.py --support --render" in section
    assert "cards/README.md" not in section and "docs/CARD_PRIVACY.md" not in section


@pytest.mark.parametrize(
    "flag", ["--profile verify", "--profile cards", "--attended", "--cards"]
)
def test_howto_support_section_no_card_flags(flag):
    text = (REPO / "docs" / "hardware" / "HOWTO.md").read_text()
    section = text.split("\n### Support matrix\n")[1].split("\n## ")[0]
    assert flag not in section
