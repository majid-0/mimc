# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later
"""Tests for scripts/check_licence.py (the GPL-readiness gate, rules L1..L8).

`tree()` writes a minimal PASSING tree; each test plants ONE defect and expects exactly its
line(s) and exit 1. The SPDX tag is assembled from two halves so that no licence scanner
reads the planted ids of this file as its own.
"""

import shutil
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import check_licence  # noqa: E402

REPO = Path(__file__).resolve().parents[2]
SCRIPT = REPO / "scripts" / "check_licence.py"
GPL_TEXT = REPO / "scripts" / "tests" / "data" / "check_licence" / "LICENSE"
TAG = "SPDX-License-" + "Identifier:"
OURS = "Copyright 2026 Majid Ahmed"
MOD = "Modified by Majid Ahmed, 2026"
FZ_SHA = "a8a24de3ff394f77d599ea8ba9c073398670c880"
PM3_SHA = "0bf02faa49649e51e07896e42943beaf0a38e334"
BLA = "Copyright (C) 2008-2014 bla <blapost@gmail.com>"
SENTINEL = f"no copyright line in upstream (lib/nfc/nfc_device.c@{FZ_SHA})"
OLD_GATE = "it may not be made public"
PROV = "docs/PROVENANCE.md"
REPORT = "docs/THIRD_PARTY_LICENCES.md"
FIX_README = "mimc/tests/fixtures/README.md"

OWN_C = f"/*\n * {OURS}\n * {TAG} GPL-3.0-or-later\n */\nint own;\n"
PORTED_C = (
    "/*\n * Derived from Flipper Zero firmware, lib/nfc/nfc_device.c.\n"
    f" * {MOD}: ported to Zephyr.\n * {OURS}\n * {TAG} GPL-3.0-only\n */\nint ported;\n"
)
CRYPTO_C = (
    f"/*\n * {BLA}\n * {MOD}: rewritten for Zephyr.\n * {OURS}\n"
    f" * {TAG} GPL-3.0-only\n */\nint c1;\n"
)

UPSTREAMS = [
    [
        "Flipper Zero firmware",
        "GPL-3.0-only",
        "https://github.com/flipperdevices/flipperzero-firmware",
        FZ_SHA,
        "s",
    ],
    [
        "Proxmark3",
        "GPL-3.0-or-later",
        "https://github.com/RfidResearchGroup/proxmark3",
        PM3_SHA,
        "s",
    ],
    [
        "Chameleon Ultra",
        "GPL-3.0-only",
        "https://github.com/RfidResearchGroup/ChameleonUltra",
        "6009a5fb",
        "s",
    ],
    [
        "crapto1",
        "GPL-3.0-or-later",
        "https://github.com/RfidResearchGroup/proxmark3",
        PM3_SHA,
        "s",
    ],
]
FILES = [
    ["mimc/src/own.c", "independent", "-", "-", "-", "-"],
    [
        "mimc/src/ported.c",
        "derived",
        "Flipper Zero firmware",
        "lib/nfc/nfc_device.c",
        "GPL-3.0-only",
        SENTINEL,
    ],
    [
        "mimc/src/util/mimc_crypto1.c",
        "derived",
        "Flipper Zero firmware; crapto1",
        "lib/nfc/helpers/crypto1.c; common/crapto1/crypto1.c",
        "GPL-3.0-only; GPL-3.0-or-later",
        f"no copyright line in upstream (lib/nfc/helpers/crypto1.c@{FZ_SHA})<br>{BLA}",
    ],
    ["license_config.yml", "independent", "-", "-", "-", "-"],
]


def table(head, rows):
    out = ["| " + " | ".join(head) + " |", "|" + "---|" * len(head)]
    out += ["| " + " | ".join(r) + " |" for r in rows]
    return "\n".join(out) + "\n"


def prov(files=None, upstreams=None, not_covered=()):
    """docs/PROVENANCE.md with the four tables the checker reads."""
    return (
        "# Provenance\n\n## Upstreams\n\n"
        + table(
            ["project", "licence id", "URL", "commit", "deciding sentence"],
            upstreams or UPSTREAMS,
        )
        + "\n## Modules\n\n"
        + table(
            ["module", "verdict", "sources", "audit"],
            [["mimc/src", "derived", "flipper", "copy audit"]],
        )
        + "\n## Files\n\n"
        + table(
            [
                "path",
                "verdict",
                "upstream project",
                "upstream path",
                "upstream licence id",
                "upstream copyright line(s)",
            ],
            FILES if files is None else files,
        )
        + "\n## Not covered\n\n"
        + table(["path prefix", "reason"], [list(r) for r in not_covered])
    )


def credits(skip=None):
    out = "# Credits\n"
    for name in check_licence.CREDIT_PROJECTS:
        if name != skip:
            out += f"\n## {name}\n\n- Licence: GPL-3.0\n- URL: https://example.org\n- Used: x\n"
    return out


def report(rows=None):
    rows = rows or [
        ["mimc (this tree)", "this commit", "GPL-3.0-or-later", "bench", "yes"],
        [
            "zephyr-nfc-stack",
            "the west.yml pin",
            "Apache-2.0 (45)",
            "bench",
            "yes: Apache-2.0 is compatible with GPL version 3",
        ],
    ]
    return "# Linked licences\n\nWhat a firmware image links.\n\n" + table(
        ["component", "pin", "id", "image", "compatible"], rows
    )

BASE = {
    "LICENSE": None,  # filled with the GPL text by tree()
    "README.md": "# x\n\n## Licence\n\n" + check_licence.README_SENTENCE + ".\n",
    "CREDITS.md": credits(),
    "license_config.yml": (
        f"# {OURS}\n# {TAG} GPL-3.0-or-later\nlicense:\n  main: gpl-3.0-or-later\n"
        f'  additional:\n    - gpl-3.0-only\ncopyright:\n  line: "{OURS}"\n'
    ),
    ".reuse/dep5": (
        "Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/\n\n"
        "Files: *.md\nCopyright: 2026 Majid Ahmed\nLicense: GPL-3.0-or-later\n\n"
        "Files: mimc/tests/fixtures/*.nfc\nCopyright: Flipper Devices Inc.\nLicense: GPL-3.0-only\n"
    ),
    PROV: prov(),
    REPORT: report(),
    "mimc/src/own.c": OWN_C,
    "mimc/src/ported.c": PORTED_C,
    "mimc/src/util/mimc_crypto1.c": CRYPTO_C,
    FIX_README: "# Fixtures\n\n## Credits\n\nCopied from Flipper Zero firmware.\n",
    "mimc/tests/fixtures/a.nfc": "Filetype: Flipper NFC device\n",
}


def tree(tmp, files=None):
    """Write the passing tree plus `files` (path -> text, or None to leave the file out)."""
    content = dict(BASE, LICENSE=GPL_TEXT.read_text())
    content.update(files or {})
    for rel, text in content.items():
        if text is not None:
            p = tmp / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text)
    return tmp


def run(tmp, capsys, files=None, extra=()):
    tree(tmp, files)
    rc = check_licence.main(["--root", str(tmp), *extra])
    return rc, capsys.readouterr().out.splitlines()


def test_passing_tree_exit_0(tmp_path, capsys):
    assert run(tmp_path, capsys) == (0, [])


def test_script_entry_passing_and_failing(tmp_path):
    tree(tmp_path)
    r = subprocess.run(
        [sys.executable, str(SCRIPT), "--root", str(tmp_path)],
        capture_output=True,
        text=True,
    )
    assert (r.returncode, r.stdout) == (0, "")
    (tmp_path / "LICENSE").unlink()
    r = subprocess.run(
        [sys.executable, str(SCRIPT), "--root", str(tmp_path)],
        capture_output=True,
        text=True,
    )
    assert (r.returncode, r.stdout) == (1, "LICENSE:1: L1 LICENSE missing\n")


MBED = "Copyright The Mbed TLS Contributors"
DES_ROW = [
    "mimc/src/util/mimc_des.c",
    "derived",
    "Mbed TLS",
    "library/des.c",
    "Apache-2.0",
    MBED,
]
DES_C = (
    f"/*\n * Derived from Mbed TLS, library/des.c:\n * {MBED}\n * {MOD}: DES only.\n"
    f" * {OURS}\n * {TAG} Apache-2.0 AND GPL-3.0-or-later\n */\nint des;\n"
)


def test_apache_derived_file_carries_both_ids(tmp_path, capsys):
    """A file derived from an Apache-2.0 upstream keeps that id next to ours."""
    files = {PROV: prov(FILES + [DES_ROW]), "mimc/src/util/mimc_des.c": DES_C}
    assert run(tmp_path, capsys, files) == (0, [])


@pytest.mark.parametrize("spdx", ["GPL-3.0-or-later", "Apache-2.0"])
def test_apache_derived_file_with_one_id_only(tmp_path, capsys, spdx):
    text = DES_C.replace("Apache-2.0 AND GPL-3.0-or-later", spdx)
    files = {PROV: prov(FILES + [DES_ROW]), "mimc/src/util/mimc_des.c": text}
    assert run(tmp_path, capsys, files) == (
        1,
        [f"mimc/src/util/mimc_des.c:6: L2 id '{spdx}' not allowed here"],
    )


# --- L1 -----------------------------------------------------------------------------------


def test_l1_license_missing(tmp_path, capsys):
    assert run(tmp_path, capsys, {"LICENSE": None}) == (
        1,
        ["LICENSE:1: L1 LICENSE missing"],
    )


def test_l1_license_text_changed(tmp_path, capsys):
    text = GPL_TEXT.read_text().replace("Preamble", "Preambel", 1)
    assert run(tmp_path, capsys, {"LICENSE": text}) == (
        1,
        ["LICENSE:1: L1 LICENSE is not the unmodified GPL-3.0 text"],
    )


def test_l1_readme_sentence_missing(tmp_path, capsys):
    readme = BASE["README.md"].replace("GPL-3.0-only upstreams", "other upstreams")
    assert run(tmp_path, capsys, {"README.md": readme}) == (
        1,
        ["README.md:1: L1 README has no licence sentence in a '## Licence' section"],
    )


def test_l1_readme_sentence_outside_the_licence_section(tmp_path, capsys):
    readme = "# x\n\n" + check_licence.README_SENTENCE + "\n\n## Licence\n\nGPL.\n"
    assert run(tmp_path, capsys, {"README.md": readme}) == (
        1,
        ["README.md:1: L1 README has no licence sentence in a '## Licence' section"],
    )


# --- L2 -----------------------------------------------------------------------------------


def test_l2_no_spdx(tmp_path, capsys):
    assert run(tmp_path, capsys, {"mimc/src/own.c": f"/* {OURS} */\nint own;\n"}) == (
        1,
        ["mimc/src/own.c:1: L2 no SPDX line"],
    )


def test_l2_two_spdx_lines(tmp_path, capsys):
    text = OWN_C.replace(" */", f" * {TAG} GPL-3.0-or-later\n */")
    assert run(tmp_path, capsys, {"mimc/src/own.c": text}) == (
        1,
        ["mimc/src/own.c:4: L2 two SPDX lines"],
    )


def test_l2_apache_left(tmp_path, capsys):
    text = OWN_C.replace("GPL-3.0-or-later", "Apache-2.0")
    assert run(tmp_path, capsys, {"mimc/src/own.c": text}) == (
        1,
        ["mimc/src/own.c:3: L2 id 'Apache-2.0' not allowed here"],
    )


def test_l2_only_on_an_own_file(tmp_path, capsys):
    text = OWN_C.replace("GPL-3.0-or-later", "GPL-3.0-only")
    assert run(tmp_path, capsys, {"mimc/src/own.c": text}) == (
        1,
        ["mimc/src/own.c:3: L2 id 'GPL-3.0-only' not allowed here"],
    )


def test_l2_or_later_on_a_file_derived_from_an_only_upstream(tmp_path, capsys):
    text = PORTED_C.replace("GPL-3.0-only", "GPL-3.0-or-later")
    assert run(tmp_path, capsys, {"mimc/src/ported.c": text}) == (
        1,
        ["mimc/src/ported.c:5: L2 id 'GPL-3.0-or-later' not allowed here"],
    )


def test_l2_derived_from_an_or_later_upstream_is_or_later(tmp_path, capsys):
    rows = [list(r) for r in FILES]
    rows[1] = [
        "mimc/src/ported.c",
        "derived",
        "Proxmark3",
        "common/x.c",
        "GPL-3.0-or-later",
        BLA,
    ]
    text = PORTED_C.replace(
        "Derived from Flipper Zero firmware, lib/nfc/nfc_device.c.", BLA
    )
    assert run(tmp_path, capsys, {PROV: prov(rows), "mimc/src/ported.c": text}) == (
        1,
        ["mimc/src/ported.c:5: L2 id 'GPL-3.0-only' not allowed here"],
    )


def third_party(tmp_path, capsys, lic):
    rows = [list(r) for r in FILES] + [
        [
            "mimc/src/vendor.c",
            "third-party",
            "Vendor",
            "v.c",
            lic,
            "Copyright (c) Vendor",
        ]
    ]
    text = f"/*\n * Copyright (c) Vendor\n * {TAG} {lic}\n */\nint v;\n"
    return run(tmp_path, capsys, {PROV: prov(rows), "mimc/src/vendor.c": text})


def test_l2_third_party_id_compatible_passes(tmp_path, capsys):
    assert third_party(tmp_path, capsys, "BSD-3-Clause") == (0, [])


def test_l2_third_party_id_not_compatible(tmp_path, capsys):
    assert third_party(tmp_path, capsys, "LicenseRef-Nordic-5-Clause") == (
        1,
        ["mimc/src/vendor.c:3: L2 id 'LicenseRef-Nordic-5-Clause' not allowed here"],
    )


def test_l2_spdx_after_line_10(tmp_path, capsys):
    text = f"/* {OURS} */\n" + "\n" * 9 + f"/* {TAG} GPL-3.0-or-later */\nint own;\n"
    assert run(tmp_path, capsys, {"mimc/src/own.c": text}) == (
        1,
        ["mimc/src/own.c:1: L2 no SPDX line"],
    )


def test_l2_data_file_not_covered(tmp_path, capsys):
    assert run(tmp_path, capsys, {"cards2/b.nfc": "x\n"}) == (
        1,
        ["cards2/b.nfc:1: L2 data file not covered by dep5 or a sidecar"],
    )


def test_l2_sidecar_covers_a_data_file(tmp_path, capsys):
    sidecar = f"{OURS}\n{TAG} GPL-3.0-or-later\n"
    assert run(
        tmp_path, capsys, {"cards2/b.nfc": "x\n", "cards2/b.nfc.license": sidecar}
    ) == (0, [])


def test_l2_dep5_stanza_without_copyright_does_not_cover(tmp_path, capsys):
    dep5 = BASE[".reuse/dep5"].replace("Copyright: Flipper Devices Inc.\n", "")
    assert run(tmp_path, capsys, {".reuse/dep5": dep5}) == (
        1,
        ["mimc/tests/fixtures/a.nfc:1: L2 data file not covered by dep5 or a sidecar"],
    )


def test_l2_dep5_id_not_allowed(tmp_path, capsys):
    dep5 = BASE[".reuse/dep5"].replace("License: GPL-3.0-only", "License: Proprietary")
    assert run(tmp_path, capsys, {".reuse/dep5": dep5}) == (
        1,
        [".reuse/dep5:9: L2 id 'Proprietary' not allowed here"],
    )


def test_l2_data_file_with_a_foreign_spdx_line(tmp_path, capsys):
    readme = f"<!-- {TAG} Apache-2.0 -->\n" + BASE["README.md"]
    assert run(tmp_path, capsys, {"README.md": readme}) == (
        1,
        ["README.md:1: L2 id 'Apache-2.0' not allowed here"],
    )


def test_l2_data_file_with_a_gpl_spdx_line_passes(tmp_path, capsys):
    readme = f"<!-- {TAG} GPL-3.0-or-later -->\n" + BASE["README.md"]
    assert run(tmp_path, capsys, {"README.md": readme}) == (0, [])


def test_l2_config_and_build_files_need_a_line(tmp_path, capsys):
    files = {
        "a/CMakeLists.txt": "project(x)\n",
        "a/Kconfig.x": "config X\n",
        "a/prj.conf": "CONFIG_X=y\n",
    }
    rc, out = run(tmp_path, capsys, files)
    assert rc == 1
    assert [x for x in out if " L2 " in x] == [
        "a/CMakeLists.txt:1: L2 no SPDX line",
        "a/Kconfig.x:1: L2 no SPDX line",
        "a/prj.conf:1: L2 no SPDX line",
    ]


def test_l2_test_data_is_data_not_source(tmp_path, capsys):
    assert run(tmp_path, capsys, {"scripts/tests/data/x/prj.conf": "CONFIG_X=y\n"}) == (
        1,
        [
            "scripts/tests/data/x/prj.conf:1: L2 data file not covered by dep5 or a sidecar"
        ],
    )


def test_not_covered_prefix_is_skipped_and_listed(tmp_path, capsys):
    files = {
        "cards/x.toml": "a = 1\n",
        "cards/x.nfc": "x\n",
        PROV: prov(not_covered=[("cards/", "dropped")]),
    }
    assert run(tmp_path, capsys, files) == (0, [])
    rc, out = run(tmp_path, capsys, files, extra=["--list"])
    assert rc == 0
    assert "cards/x.toml not-covered" in out
    assert "mimc/src/own.c GPL-3.0-or-later" in out
    assert "mimc/src/ported.c GPL-3.0-only" in out
    assert "mimc/tests/fixtures/a.nfc dep5:GPL-3.0-only" in out
    assert "LICENSE licence-text" in out


# --- L3 -----------------------------------------------------------------------------------


def test_l3_upstream_copyright_missing(tmp_path, capsys):
    text = CRYPTO_C.replace(f" * {BLA}\n", "")
    assert run(tmp_path, capsys, {"mimc/src/util/mimc_crypto1.c": text}) == (
        1,
        ["mimc/src/util/mimc_crypto1.c:1: L3 upstream copyright line missing"],
    )


def test_l3_upstream_copyright_altered(tmp_path, capsys):
    text = CRYPTO_C.replace("2008-2014 bla", "2008-2014 blah")
    rc, out = run(tmp_path, capsys, {"mimc/src/util/mimc_crypto1.c": text})
    assert rc == 1
    assert "mimc/src/util/mimc_crypto1.c:1: L3 upstream copyright line missing" in out


def test_l3_no_modification_notice(tmp_path, capsys):
    text = PORTED_C.replace(MOD, "Changed by Majid Ahmed, 2026")
    assert run(tmp_path, capsys, {"mimc/src/ported.c": text}) == (
        1,
        ["mimc/src/ported.c:1: L3 no modification notice"],
    )


@pytest.mark.parametrize("col", [4, 5])
def test_l3_incomplete_row(tmp_path, capsys, col):
    rows = [list(r) for r in FILES]
    rows[1][col] = "-"
    rc, out = run(tmp_path, capsys, {PROV: prov(rows)})
    assert rc == 1
    assert f"{PROV}:23: L3 incomplete row" in out


def test_l3_file_not_in_table(tmp_path, capsys):
    assert run(tmp_path, capsys, {"mimc/src/new.c": OWN_C}) == (
        1,
        ["mimc/src/new.c:1: L3 file not in the provenance table"],
    )


def test_l3_row_for_missing_file(tmp_path, capsys):
    rows = [list(r) for r in FILES] + [
        ["mimc/src/gone.c", "independent", "-", "-", "-", "-"]
    ]
    assert run(tmp_path, capsys, {PROV: prov(rows)}) == (
        1,
        [f"{PROV}:26: L3 row for a missing file"],
    )


def test_l3_unknown_verdict(tmp_path, capsys):
    rows = [list(r) for r in FILES]
    rows[0][1] = "clean"
    assert run(tmp_path, capsys, {PROV: prov(rows)}) == (
        1,
        [f"{PROV}:22: L3 verdict 'clean' unknown"],
    )


def test_l3_provenance_missing(tmp_path, capsys):
    rc, out = run(tmp_path, capsys, {PROV: None})
    assert rc == 1
    assert f"{PROV}:1: L3 provenance table missing" in out
    assert "mimc/src/own.c:1: L3 file not in the provenance table" in out


# --- L4 -----------------------------------------------------------------------------------


def test_l4_crapto1_row_missing(tmp_path, capsys):
    rows = [list(r) for r in FILES]
    rows[2] = [
        "mimc/src/util/mimc_crypto1.c",
        "derived",
        "Flipper Zero firmware",
        "x.c",
        "GPL-3.0-only",
        BLA,
    ]
    assert run(tmp_path, capsys, {PROV: prov(rows)}) == (
        1,
        [f"{PROV}:1: L4 crapto1 row missing"],
    )


def test_l4_crapto1_upstream_missing(tmp_path, capsys):
    assert run(tmp_path, capsys, {PROV: prov(upstreams=UPSTREAMS[:3])}) == (
        1,
        [f"{PROV}:1: L4 crapto1 row missing"],
    )


def test_l4_crapto1_incompatible_licence(tmp_path, capsys):
    ups = [list(r) for r in UPSTREAMS]
    ups[3][1] = "LicenseRef-Proprietary"
    assert run(tmp_path, capsys, {PROV: prov(upstreams=ups)}) == (
        1,
        [
            f"{PROV}:10: L4 crapto1 licence 'LicenseRef-Proprietary' is not GPL-3.0-compatible"
        ],
    )


@pytest.mark.parametrize("col", [2, 3])
def test_l4_crapto1_needs_url_and_commit(tmp_path, capsys, col):
    ups = [list(r) for r in UPSTREAMS]
    ups[3][col] = "-"
    assert run(tmp_path, capsys, {PROV: prov(upstreams=ups)}) == (
        1,
        [f"{PROV}:10: L4 crapto1 row has no URL or commit"],
    )


# --- L5 -----------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "name", ["Flipper Zero", "Proxmark3", "Chameleon Ultra", "crapto1"]
)
def test_l5_each_project_required(tmp_path, capsys, name):
    assert run(tmp_path, capsys, {"CREDITS.md": credits(skip=name)}) == (
        1,
        [f"CREDITS.md:1: L5 {name} missing from CREDITS"],
    )


@pytest.mark.parametrize("field", ["Licence", "URL", "Used"])
def test_l5_each_field_required(tmp_path, capsys, field):
    text = credits().replace(f"- {field}:", "- Other:", 1)
    assert run(tmp_path, capsys, {"CREDITS.md": text}) == (
        1,
        [f"CREDITS.md:3: L5 Flipper Zero has no '{field}:' line in CREDITS"],
    )


def test_l5_fixtures_readme_credit(tmp_path, capsys):
    assert run(
        tmp_path, capsys, {FIX_README: "# Fixtures\n\nFlipper Zero files.\n"}
    ) == (
        1,
        [f"{FIX_README}:1: L5 fixtures README has no credit"],
    )


# --- L6 -----------------------------------------------------------------------------------


def test_l6_config_rejects_gpl_only(tmp_path, capsys):
    text = BASE["license_config.yml"].replace("    - gpl-3.0-only\n", "")
    assert run(tmp_path, capsys, {"license_config.yml": text}) == (
        1,
        ["license_config.yml:1: L6 license_config.yml does not allow 'GPL-3.0-only'"],
    )


def test_l6_config_without_the_copyright_line(tmp_path, capsys):
    text = BASE["license_config.yml"].replace(f'  line: "{OURS}"\n', "  check: true\n")
    assert run(tmp_path, capsys, {"license_config.yml": text}) == (
        1,
        [
            "license_config.yml:1: L6 license_config.yml does not name the copyright line"
        ],
    )


# --- L7 -----------------------------------------------------------------------------------


def test_l7_holderless_copyright(tmp_path, capsys):
    text = OWN_C.replace(OURS, "Copyright (c) 2026")
    assert run(tmp_path, capsys, {"mimc/src/own.c": text}) == (
        1,
        ["mimc/src/own.c:2: L7 copyright line 'Copyright (c) 2026'"],
    )


def test_l7_other_holder_on_own_file(tmp_path, capsys):
    text = OWN_C.replace(OURS, "Copyright 2026 Someone Else")
    assert run(tmp_path, capsys, {"mimc/src/own.c": text}) == (
        1,
        ["mimc/src/own.c:2: L7 copyright line 'Copyright 2026 Someone Else'"],
    )


def test_l7_upstream_line_is_not_judged(tmp_path, capsys):
    # The passing tree's mimc_crypto1.c holds the upstream line of its row next to ours.
    assert BLA in CRYPTO_C
    assert run(tmp_path, capsys) == (0, [])


def test_l7_upstream_line_of_another_row_is_judged(tmp_path, capsys):
    text = OWN_C.replace(f" * {OURS}\n", f" * {OURS}\n * {BLA}\n")
    assert run(tmp_path, capsys, {"mimc/src/own.c": text}) == (
        1,
        [f"mimc/src/own.c:3: L7 copyright line '{BLA}'"],
    )


def test_l7_no_copyright_line(tmp_path, capsys):
    text = f"/* {TAG} GPL-3.0-or-later */\nint own;\n"
    assert run(tmp_path, capsys, {"mimc/src/own.c": text}) == (
        1,
        ["mimc/src/own.c:1: L7 no copyright line"],
    )


# --- L8 -----------------------------------------------------------------------------------


def test_l8_stack_row_missing(tmp_path, capsys):
    rows = [["mimc (this tree)", "p", "GPL-3.0-or-later", "b", "yes"]]
    assert run(tmp_path, capsys, {REPORT: report(rows)}) == (
        1,
        [f"{REPORT}:1: L8 no row for zephyr-nfc-stack"],
    )


def test_l8_stack_row_names_its_licence(tmp_path, capsys):
    text = report().replace("Apache-2.0", "MIT")
    assert run(tmp_path, capsys, {REPORT: text}) == (
        1,
        [f"{REPORT}:8: L8 zephyr-nfc-stack row lacks 'Apache-2.0'"],
    )


def test_l8_stack_row_may_describe_the_module(tmp_path, capsys):
    text = report().replace(
        "| zephyr-nfc-stack |", "| `zephyr-nfc-stack` (the radio drivers) |"
    )
    assert run(tmp_path, capsys, {REPORT: text}) == (0, [])


def test_l8_old_gate_sentence_refused(tmp_path, capsys):
    text = report().replace(
        "What a firmware image links.",
        "PUBLIC GATE: this tree may be pushed to a private repository; "
        + OLD_GATE
        + ".",
    )
    assert run(tmp_path, capsys, {REPORT: text}) == (
        1,
        [f"{REPORT}:3: L8 says the tree may not be made public"],
    )


def test_l8_home_path_refused(tmp_path, capsys):
    text = report() + "\nAudit: `~/audit/REPORT.md`.\n"
    assert run(tmp_path, capsys, {REPORT: text}) == (
        1,
        [f"{REPORT}:10: L8 names a path in a home directory"],
    )


def test_l8_report_missing(tmp_path, capsys):
    assert run(tmp_path, capsys, {REPORT: None}) == (
        1,
        [f"{REPORT}:1: L8 report missing"],
    )


# --- the real tree, git, usage ------------------------------------------------------------


def rules_of(lines):
    return {x.split(": ", 1)[1].split(" ", 1)[0] for x in lines}


def test_real_tree_is_clean(capsys):
    """The repository passes every rule: exit 0, no line."""
    assert check_licence.main(["--root", str(REPO)]) == 0
    assert capsys.readouterr().out == ""


def test_provenance_counts_match_the_audit():
    """The module table holds the copy audit's 110 modules with the audit's verdict counts."""
    prov = (REPO / PROV).read_text()
    mods = [
        c
        for _, c in check_licence.rows(check_licence.sections(prov)["Modules"])
        if len(c) == 4
    ]
    assert len(mods) == len({c[0] for c in mods}) == 110
    assert {c[3] for c in mods} == {"copy audit"}
    count = {
        v: sum(c[1] == v for c in mods)
        for v in ("copied", "derived", "names-only", "independent")
    }
    assert count == {"copied": 10, "derived": 5, "names-only": 20, "independent": 75}
    names = {c[0] for c in mods}
    assert {
        "mimc/src/util",
        "mimc/src/protocols/mf_ultralight",
        "mimc/tests/fixtures/flipper_ours",
    } <= names
    files = check_licence.Provenance(prov).files
    kinds = {
        v: sum(c[1] == v for _, c in files.values()) for v in ("copied", "derived")
    }
    # The audit's 6 and 24, plus the MIFARE Plus port onto zephyr-nfc-stack: the card rules
    # moved out of mf_plus_poller.c (copied) and the reader on the stack (derived).
    assert kinds == {"copied": 7, "derived": 25}
    # Every copied or derived module of the audit that holds source files has such a file.
    for mod, verdict in ((c[0], c[1]) for c in mods):
        inside = [c[1] for f, (_, c) in files.items() if f.startswith(mod + "/")]
        if verdict in ("copied", "derived") and "/fixtures/" not in mod:
            assert {"copied", "derived"} & set(inside), mod


def test_works_without_git(tmp_path, capsys):
    """Same lines with and without a git work tree around the files."""
    files = {
        "mimc/src/own.c": OWN_C.replace("GPL-3.0-or-later", "Apache-2.0"),
        "x/b.nfc": "x\n",
    }
    want = (
        1,
        [
            "mimc/src/own.c:3: L2 id 'Apache-2.0' not allowed here",
            "x/b.nfc:1: L2 data file not covered by dep5 or a sidecar",
        ],
    )
    plain = tmp_path / "plain"
    plain.mkdir()
    assert run(plain, capsys, files) == want
    repo = tmp_path / "repo"
    repo.mkdir()
    tree(repo, files)
    git = [
        "git",
        "-C",
        str(repo),
        "-c",
        "user.name=t",
        "-c",
        "user.email=t@example.com",
    ]
    subprocess.run([*git, "init", "-q"], check=True)
    subprocess.run([*git, "add", "-A"], check=True)
    (repo / "junk.c").write_text(
        "int junk;\n"
    )  # untracked: with git, only tracked files count
    assert check_licence.main(["--root", str(repo)]) == 1
    assert capsys.readouterr().out.splitlines() == want[1]
    shutil.rmtree(repo / ".git")
    (repo / "junk.c").unlink()
    assert check_licence.main(["--root", str(repo)]) == 1
    assert capsys.readouterr().out.splitlines() == want[1]


@pytest.mark.parametrize("argv", [["--root", "/no/such/dir"], ["--bogus"], ["extra"]])
def test_bad_usage_exit_2(argv, capsys):
    try:
        rc = check_licence.main(argv)
    except SystemExit as e:
        rc = e.code
    assert rc == 2
    assert capsys.readouterr().out == ""


def test_provenance_option(tmp_path, capsys):
    files = {PROV: None, "docs/P2.md": prov()}
    assert run(tmp_path, capsys, files, extra=["--provenance", "docs/P2.md"]) == (0, [])


def test_never_rewrites_a_file(tmp_path, capsys):
    tree(tmp_path, {"mimc/src/own.c": "int own;\n"})
    before = {p: p.read_bytes() for p in tmp_path.rglob("*") if p.is_file()}
    assert check_licence.main(["--root", str(tmp_path)]) == 1
    capsys.readouterr()
    assert {p: p.read_bytes() for p in tmp_path.rglob("*") if p.is_file()} == before
