# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later
"""The shell output contract (apps/nfc_shell/README.md, "Shell output contract").

scripts/hw_replay.py reads these lines and nothing else of the board. Each format string of the
README section must occur in the shell source, and the parser must read a sample of each. Set
NFC_SHELL_SOURCE to check another copy of the shell source (the mutation check uses a scratch
copy, never the real file).
"""

import os
import re
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import fake_nfc_shell  # noqa: E402
import hw_replay as hr  # noqa: E402

REPO = Path(__file__).resolve().parents[2]
README = REPO / "apps" / "nfc_shell" / "README.md"
HW_REPLAY = REPO / "scripts" / "hw_replay.py"
SECTION = "## Shell output contract"

# One sample line per format string, filled with real values.
SAMPLES = {
    "%d  %s  ready  poll:%s  listen:%s%s": "1  nfc-st25r  ready  poll:A,B,F,V  listen:A,F+SET_UID",
    "%d  %s  not-ready": "2  nfc-pn7160  not-ready",
    "max frame: %u": "max frame: 255",
    "%s  read:%s  emulate:%s  write:%s%s": "NTAG/Ultralight  read:yes  emulate:yes  write:yes",
    "Wrote %s to %s UID %s: pages %u..%u, verified": (
        "Wrote hwrsrc to NTAG215 UID 04 51 5C FA 6F 73 81: pages 4..129, verified"
    ),
    "Wrote %s to %s UID %s: NDEF %u B, verified": (
        "Wrote hwrsrc to Type 4 Tag UID 04 A1 B2 C3 D4 E5 F6: NDEF 19 B, verified"
    ),
    "Wrote %s to %s UID %s: %u blocks written, verified": (
        "Wrote hwrsrc to Mifare Classic 1K UID 04 DE AD BE: 45 blocks written, verified"
    ),
    "Skipped blocks: %u": (
        "Skipped blocks: 2 (no write access with the saved keys, or unknown in the file)"
    ),
    "Cannot write %s: the file is a partial read (NDEF %u/%u B)": (
        "Cannot write hwrsrc: the file is a partial read (NDEF 100/300 B)"
    ),
    "Write refused: %s": ("Write refused: the card is NTAG213, the file is NTAG215"),
    "Write failed part way: %s": (
        "Write failed part way: -116 (ETIMEDOUT): pages 5..57 written, page 58 not "
        "confirmed (may be torn), page 4 cleared; run nfc write hwrsrc again"
    ),
    "Write failed: %s": ("Write failed: read-back differs at page 77 (-5 EIO)"),
    "Write aborted: %s": "Write aborted: pages 4..20 written",
    "Cannot write %s: the file is a partial read (pages %u/%u)": (
        "Cannot write hwrsrc: the file is a partial read (pages 40/135)"
    ),
    "Write not supported for %s": "Write not supported for Mifare Ultralight C",
    "Saved %s: %s UID %s": "Saved dst: NTAG215 UID 04112233445566",
    "No card found (%u s)": "No card found (10 s)",
    "Keys file bad line %u": "Keys file bad line 3",
    "Emulating %s (%s)": "Emulating src (NTAG215)",
    "Already emulating %s; nfc stop first": "Already emulating src; nfc stop first",
    "mimc %s %s": "mimc 0.1.0 3f9a1c2b7d40",
    "Verified %s: equal": "Verified src: equal",
    # the shell prints the prefix, the scan line and the closing parenthesis separately
    "Verified %s: different (": (
        "Verified src: different (ISO14443-3A / NTAG/Ultralight UID 04 11 22 33 44 55 66)"
    ),
    "[%u] ": "[1] ISO14443-3B PUPI 3A 41 27 10",
    "(%u more not listed)": "(2 more not listed)",
    "Selected ": "Selected [0] ISO14443-3A / NTAG/Ultralight UID 04 51 5C FA 6F 73 81",
    "No card [%u]: run nfc scan first": "No card [5]: run nfc scan first",
    "Bad index %s": "Bad index abc",
    "Stopped": "Stopped",
    "Paste the .nfc text": 'Paste the .nfc text, end with a line "END"',
    "Saved %s (%s": "Saved src (NTAG215, 135 pages)",
    "Bad line %u: -%s": "Bad line 7: -EINVAL",
    "Put %s aborted": "Put src aborted",
    "Removed %s": "Removed dst",
    "Key added": "Key added",
    "%s failed: %d (%s)": "Read failed: -5 (EIO)",
    "%s is being emulated; nfc stop first": "src is being emulated; nfc stop first",
}


def shell_source() -> str:
    path = os.environ.get("NFC_SHELL_SOURCE")
    p = Path(path) if path else REPO / "apps" / "nfc_shell" / "src" / "shell_nfc.c"
    return p.read_text()


def contract_formats() -> list[str]:
    text = README.read_text()
    assert SECTION in text, "README has no 'Shell output contract' section"
    body = text.split(SECTION, 1)[1].split("\n## ", 1)[0]
    out = []
    for row in body.splitlines():
        cells = [c.strip() for c in row.strip().strip("|").split("|")]
        if row.startswith("|") and len(cells) >= 2 and cells[1].startswith("`"):
            out.append(re.match(r"^`(.*)`$", cells[1]).group(1))
    return out


def test_shell_contract_formats_in_source():
    fmts = contract_formats()
    assert len(fmts) == len(SAMPLES)
    src = shell_source()
    missing = [f for f in fmts if f not in src]
    assert not missing, (
        f"format strings of the contract missing in the shell source: {missing}"
    )


def test_contract_has_a_sample_per_format():
    assert set(contract_formats()) == set(SAMPLES)


def test_hw_replay_parses_contract_samples():
    radios = hr.parse_radios(
        [
            SAMPLES["%d  %s  ready  poll:%s  listen:%s%s"],
            SAMPLES["%d  %s  not-ready"],
        ]
    )
    assert [(r.index, r.name, r.ready) for r in radios] == [
        (1, "nfc-st25r", True),
        (2, "nfc-pn7160", False),
    ]
    radio = hr.Radio("", 1, "nfc-st25r", True, None, "")
    hr.parse_info(
        [
            SAMPLES["max frame: %u"],
            SAMPLES["%s  read:%s  emulate:%s  write:%s%s"],
            "ISO14443-4A  read:yes  emulate:no  write:no",
            "Mifare Classic  read:yes  emulate:no",  # a row without the column still parses
        ],
        radio,
    )
    assert radio.max_frame == 255
    assert radio.protocols == {
        "NTAG/Ultralight": (True, True),
        "ISO14443-4A": (True, False),
        "Mifare Classic": (True, False),
    }
    assert radio.write_protocols == {"NTAG/Ultralight"}


FILETYPE_LINE = "Filetype: Flipper NFC device"

# (hw_replay constant, a sample line of the contract it must match)
RESULT_MATCHERS = [
    ("SAVED_DST_RE", "Saved hwrdst: NTAG215 UID 04112233445566"),
    ("SAVED_DST_RE", "Saved hwrdst (NTAG215, 135 pages)"),
    ("WROTE_RE", SAMPLES["Wrote %s to %s UID %s: pages %u..%u, verified"]),
    ("WROTE_RE", SAMPLES["Wrote %s to %s UID %s: NDEF %u B, verified"]),
    ("WROTE_RE", SAMPLES["Wrote %s to %s UID %s: %u blocks written, verified"]),
    (
        "WRITE_REFUSED_RE",
        SAMPLES["Cannot write %s: the file is a partial read (NDEF %u/%u B)"],
    ),
    ("WRITE_REFUSED_RE", SAMPLES["Write refused: %s"]),
    (
        "WRITE_REFUSED_RE",
        SAMPLES["Cannot write %s: the file is a partial read (pages %u/%u)"],
    ),
    ("WRITE_REFUSED_RE", SAMPLES["Write not supported for %s"]),
    ("WRITE_FAIL_RE", SAMPLES["Write failed part way: %s"]),
    ("WRITE_FAIL_RE", SAMPLES["Write failed: %s"]),
    ("WRITE_ABORT_RE", SAMPLES["Write aborted: %s"]),
    ("EMULATING_RE", SAMPLES["Emulating %s (%s)"].replace("src", "hwrsrc")),
    ("EMULATE_FAIL_RE", SAMPLES["Already emulating %s; nfc stop first"]),
    ("STOPPED_RE", SAMPLES["Stopped"]),
    ("REMOVED_RE", SAMPLES["Removed %s"]),
    ("REMOVE_DONE_RE", SAMPLES["Removed %s"]),
    ("CLEANUP_DONE_RE", SAMPLES["Stopped"]),
    ("KEY_ADDED_RE", SAMPLES["Key added"]),
    ("PASTE_PROMPT_RE", SAMPLES["Paste the .nfc text"]),
    ("PUT_FAIL_RE", SAMPLES["Bad line %u: -%s"]),
    ("PUT_FAIL_RE", SAMPLES["Put %s aborted"]),
    ("PUT_FAIL_RE", SAMPLES["%s is being emulated; nfc stop first"]),
    ("PUT_REFUSED_RE", SAMPLES["%s is being emulated; nfc stop first"]),
    ("READ_FAIL_RE", SAMPLES["No card found (%u s)"]),
    ("READ_FAIL_RE", SAMPLES["Keys file bad line %u"]),
    ("READ_FAIL_RE", SAMPLES["%s failed: %d (%s)"]),
    ("READ_FAIL_RE", SAMPLES["%s is being emulated; nfc stop first"]),
    ("READ_FAIL_MANUAL_RE", SAMPLES["No card found (%u s)"]),
    ("REMOVE_FAIL_RE", "Remove failed: -2 (ENOENT)"),
    ("CAT_FAIL_RE", "Cat failed: -2 (ENOENT)"),
    ("FILETYPE_RE", FILETYPE_LINE),
    ("VERSION_RE", SAMPLES["mimc %s %s"]),
    ("VERIFIED_EQUAL_RE", SAMPLES["Verified %s: equal"]),
    ("VERIFIED_DIFF_RE", SAMPLES["Verified %s: different ("]),
]


@pytest.mark.parametrize("const,sample", RESULT_MATCHERS)
def test_hw_replay_result_matchers(const, sample):
    assert getattr(hr, const).search(sample), (
        f"hw_replay.{const} does not match {sample!r}"
    )


def test_parser_reads_scan_list_and_select_lines():
    from nfchw import commands as cm

    reply = [
        "[0] ISO14443-3A / NTAG/Ultralight UID 04 51 5C FA 6F 73 81",
        "[1] ISO14443-3B PUPI 3A 41 27 10",
        "[2] FeliCa IDm 29 9F FA 53 AB 75 87 6E",
    ]
    cards = cm.parse_scan(reply)
    assert [(c.index, c.protocol, c.label, c.uid) for c in cards] == [
        (0, "ISO14443-3A / NTAG/Ultralight", "UID", "04 51 5C FA 6F 73 81"),
        (1, "ISO14443-3B", "PUPI", "3A 41 27 10"),
        (2, "FeliCa", "IDm", "29 9F FA 53 AB 75 87 6E"),
    ]
    assert cm.parse_scan([SAMPLES["No card found (%u s)"]]) == []
    assert cm.parse_scan([SAMPLES["(%u more not listed)"]]) == []
    assert cm.parse_scan([SAMPLES["[%u] "]])[0].index == 1
    assert cm.SELECTED_RE.match(SAMPLES["Selected "]).group(1) == "0"
    assert cm.SELECT_FAIL_RE.match(SAMPLES["No card [%u]: run nfc scan first"])
    assert cm.SELECT_FAIL_RE.match(SAMPLES["Bad index %s"])
    assert not cm.SELECT_FAIL_RE.match(SAMPLES["Selected "])
    assert cm.cmd_scan(0, 10) == "nfc scan 0 10"
    assert cm.cmd_select(2) == "nfc select 2"


def test_hw_replay_put_saved_matches_put_success():
    assert hr.put_saved_re("src").search(SAMPLES["Saved %s (%s"])
    assert not hr.put_saved_re("other").search(SAMPLES["Saved %s (%s"])


def test_version_re_rejects_missing_id():
    assert not hr.VERSION_RE.search("mimc 0.1.0")


def test_verified_regexes_distinguish():
    eq = SAMPLES["Verified %s: equal"]
    diff = SAMPLES["Verified %s: different ("]
    assert hr.VERIFIED_EQUAL_RE.search(eq)
    assert not hr.VERIFIED_EQUAL_RE.search(diff)
    assert hr.VERIFIED_DIFF_RE.search(diff)
    assert not hr.VERIFIED_DIFF_RE.search(eq)
    assert hr.VERIFIED_EQUAL_RE.search(eq).group(1) == "src"
    assert hr.VERIFIED_DIFF_RE.search(diff).group(1) == "src"
    assert hr.VERIFIED_DIFF_RE.search(diff).group(2) == (
        "ISO14443-3A / NTAG/Ultralight UID 04 11 22 33 44 55 66"
    )
    assert hr.VERSION_RE.search(SAMPLES["mimc %s %s"]).groups() == (
        "0.1.0",
        "3f9a1c2b7d40",
    )


# ---- the fake shell knows clone, replay, verify and version

_ANSI = re.compile(r"\x1b\[[0-9;]*m")
NTAG_CARD = (
    "Filetype: Flipper NFC device\nVersion: 4\nDevice type: NTAG215\n"
    "UID: 04 51 5C FA 6F 73 81\nPages total: 135\nPage 4: 01 02 03 04\nPage 5: 05 06 07 08"
)


def _fake():
    world = fake_nfc_shell.World()
    board = fake_nfc_shell.FakeBoard(
        world,
        "b0",
        [(0, "nfc-a", {"NTAG/Ultralight": (True, True)}), (1, "nfc-b", {})],
    )
    return board


def _cmd(board, line):
    """Type one command; the reply lines (no echo, no prompt, no colour)."""
    board.out = b""
    board.write((line + "\n").encode())
    text = _ANSI.sub("", board.read().decode())
    lines = text.split("\r\n")
    assert lines[0] == "uart:~$ " + line
    assert lines[-1] == "uart:~$ "
    return lines[1:-1]


def test_fake_shell_clone_and_replay_aliases():
    b = _fake()
    b.files["s"] = NTAG_CARD
    assert _cmd(b, "nfc replay s 1") == ["Emulating s (fake)"]
    assert _cmd(b, "nfc clone d 0 10") == ["Saved d: fake UID 04 AA"]
    assert "d" in b.files


def test_fake_shell_verify_equal_and_different():
    b = _fake()
    b.files["s"] = NTAG_CARD
    assert _cmd(b, "nfc replay s 1") == ["Emulating s (fake)"]
    assert _cmd(b, "nfc read r 0 10") == ["Saved r: fake UID 04 AA"]
    assert _cmd(b, "nfc verify r 0 10") == ["Verified r: equal"]
    assert sorted(b.files) == ["r", "s"]
    b.files["r"] = b.files["r"].replace("Page 5: 05 06 07 08", "Page 5: 05 06 07 FF")
    assert _cmd(b, "nfc verify r 0 10") == [
        "Verified r: different (ISO14443-3A / fake UID 04 AA)"
    ]
    assert _cmd(b, "nfc stop") == ["Stopped"]
    assert _cmd(b, "nfc verify r 0 10") == ["No card found (10 s)"]
    assert _cmd(b, "nfc verify nosuch 0 10") == ["Load failed: -2 (ENOENT)"]


def test_fake_shell_version():
    b = _fake()
    lines = _cmd(b, "nfc version")
    assert lines == ["mimc 0.1.0 fake"]
    assert hr.VERSION_RE.search(lines[0])


def test_shell_version_files_equal():
    app = REPO / "apps" / "nfc_shell"
    want = (
        b"VERSION_MAJOR = 0\nVERSION_MINOR = 1\nPATCHLEVEL = 1\nVERSION_TWEAK = 0\n"
        b"EXTRAVERSION =\n"
    )
    assert (app / "VERSION").read_bytes() == want
    assert (app / "tests" / "VERSION").read_bytes() == want
