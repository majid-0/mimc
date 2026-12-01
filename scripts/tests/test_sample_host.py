# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later
"""samples/host_python/read_tag.py on the fake shell: no hardware, no serial port."""
# pylint: disable=missing-function-docstring,wrong-import-position

import ast
import re
import sys
from pathlib import Path

import pytest

SCRIPTS = Path(__file__).resolve().parents[1]
SAMPLE = SCRIPTS.parent / "samples" / "host_python"
sys.path.insert(0, str(SCRIPTS))
sys.path.insert(0, str(SAMPLE))

import fake_nfc_shell  # noqa: E402
import read_tag  # noqa: E402
import test_shell_contract as contract  # noqa: E402
from nfchw import commands as C  # noqa: E402

# NTAG215, NDEF message = one Text record "hello" (language en)
TAG = (
    "Filetype: Flipper NFC device\nVersion: 4\nDevice type: NTAG215\n"
    "UID: 04 51 5C FA 6F 73 81\nPages total: 135\n"
    "Page 3: E1 10 3E 00\nPage 4: 03 0C D1 01\nPage 5: 08 54 02 65\n"
    "Page 6: 6E 68 65 6C\nPage 7: 6C 6F FE 00"
)
T4 = (
    "Filetype: Flipper NFC device\nVersion: 4\nDevice type: Type 4 Tag\n"
    "UID: 04 A1 B2 C3 D4 E5 F6\nNDEF Data Size: 12\n"
    "NDEF Data: D1 01 08 54 02 65 6E 68 65 6C 6C 6F"
)
VERSION = "mimc 0.1.0 fake"


def board(tag=TAG):
    world = fake_nfc_shell.World()
    world.tag = tag
    return fake_nfc_shell.FakeBoard(world, "b0", [(0, "nfc-a", {}), (1, "nfc-b", {})])


def fail_line(b, text):
    b.out += f"{fake_nfc_shell.R}{text}{fake_nfc_shell.Z}\r\n".encode()


def test_reads_and_prints(capsys):
    b = board()
    assert read_tag.main(["--port", "x"], b) == 0
    assert capsys.readouterr().out == (
        f"{VERSION}\nType: NTAG215\nUID: 04 51 5C FA 6F 73 81\nNDEF text: hello\n"
    )
    assert not b.files
    assert b.log == [
        "nfc version",
        "nfc read hostpy 0 10",
        "nfc cat -r hostpy",
        "nfc rm hostpy",
    ]


def test_reads_type4_dump_on_radio_1(capsys):
    b = board(T4)
    assert read_tag.main(["--port", "x", "--radio", "1", "--timeout", "3"], b) == 0
    assert capsys.readouterr().out == (
        f"{VERSION}\nType: Type 4 Tag\nUID: 04 A1 B2 C3 D4 E5 F6\nNDEF text: hello\n"
    )
    assert b.log[1] == "nfc read hostpy 1 3"


def test_no_tag_exit_1(capsys):
    b = board(None)
    assert read_tag.main(["--port", "x", "--timeout", "1"], b) == 1
    cap = capsys.readouterr()
    assert (cap.out, cap.err) == (f"{VERSION}\n", "No tag found\n")
    assert not b.files
    assert b.log[-1] == "nfc rm hostpy"


def test_cleanup_on_failure(capsys):
    b = board()
    b.c_cat = lambda a: fail_line(b, "Cat failed: -2 (ENOENT)")
    assert read_tag.main(["--port", "x"], b) == 1
    assert capsys.readouterr().err == "Cat failed: -2 (ENOENT)\n"
    assert b.log[-2:] == ["nfc cat -r hostpy", "nfc rm hostpy"]
    assert not b.files


def test_tag_without_ndef_prints_no_text(capsys):
    empty = TAG.replace("03 0C D1 01", "03 00 FE 00")
    assert read_tag.main(["--port", "x"], board(empty)) == 0
    assert capsys.readouterr().out == (
        f"{VERSION}\nType: NTAG215\nUID: 04 51 5C FA 6F 73 81\n"
    )


def test_list_radios(capsys):
    assert read_tag.main(["--port", "x", "--list"], board()) == 0
    out = capsys.readouterr().out.splitlines()
    assert out[0] == VERSION
    assert out[1:] == [
        "idx  name  ready  caps",
        "0  nfc-a  ready  poll:A[RAW|FRAME] B[RAW]  listen:A[RAW]",
        "1  nfc-b  ready  poll:A[RAW|FRAME] B[RAW]  listen:A[RAW]",
    ]


def test_emulate_loads_runs_and_cleans_up(tmp_path, capsys):
    f = tmp_path / "card.nfc"
    f.write_text(T4 + "\n")
    b = board()
    args = ["--port", "x", "--emulate", str(f), "--radio", "1", "--duration", "0"]
    assert read_tag.main(args, b) == 0
    assert capsys.readouterr().out == (f"{VERSION}\nEmulating {f} on radio 1 for 0 s\n")
    assert b.log == [
        "nfc version",
        "nfc put hostpy",
        "nfc emulate hostpy 1",
        "nfc stop",
        "nfc rm hostpy",
    ]
    assert not b.files


def test_emulate_failure_still_stops_and_removes(tmp_path, capsys):
    f = tmp_path / "card.nfc"
    f.write_text(T4 + "\n")
    b = board()
    b.c_emulate = lambda a: fail_line(b, "Emulate failed: -19 (ENODEV)")
    assert read_tag.main(["--port", "x", "--emulate", str(f)], b) == 1
    assert capsys.readouterr().err == "Emulate failed: -19 (ENODEV)\n"
    assert b.log[-2:] == ["nfc stop", "nfc rm hostpy"]
    assert not b.files


def test_sample_commands_match_the_contract():
    name = "hwrsrc"
    fmt = {"name": name, "radio": 2, "secs": 7}
    assert read_tag.CMD_RADIOS == C.cmd_radios()
    assert read_tag.CMD_READ.format(**fmt) == C.cmd_read(name, 2, 7)
    assert read_tag.CMD_CAT.format(**fmt) == C.cmd_cat(name)
    assert read_tag.CMD_RM.format(**fmt) == C.cmd_rm(name)
    assert read_tag.CMD_PUT.format(**fmt) == C.cmd_put(name)
    assert read_tag.CMD_EMULATE.format(**fmt) == C.cmd_emulate(name, 2)
    assert read_tag.CMD_STOP == C.cmd_stop()
    assert read_tag.CMD_VERSION == "nfc version"
    assert read_tag.READ_FAIL_RE == C.READ_FAIL_RE.pattern
    assert read_tag.CAT_FAIL_RE == C.CAT_FAIL_RE.pattern
    assert read_tag.PASTE_PROMPT_RE == C.PASTE_PROMPT_RE.pattern
    assert read_tag.PUT_FAIL_RE == C.PUT_FAIL_RE.pattern
    assert read_tag.EMULATE_FAIL_RE == C.EMULATE_FAIL_RE.pattern
    s = contract.SAMPLES
    saved = re.compile(read_tag.SAVED_RE.format(name="src"))
    assert saved.search(s["Saved %s (%s"])  # nfc put
    assert saved.search(s["Saved %s: %s UID %s"].replace("dst", "src"))  # nfc read
    assert not saved.search("Saved srcx: NTAG215")
    assert re.search(read_tag.PASTE_PROMPT_RE, s["Paste the .nfc text"])
    assert re.search(
        read_tag.EMULATING_RE.format(name="hwrsrc"), "Emulating hwrsrc (fake)"
    )
    assert re.search(read_tag.READ_FAIL_RE, "No card found (10 s)")
    assert re.search(read_tag.CAT_FAIL_RE, "Cat failed: -2 (ENOENT)")


def test_sample_imports_only_stdlib_and_serial():
    tree = ast.parse((SAMPLE / "read_tag.py").read_text())
    mods = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            mods |= {a.name.split(".")[0] for a in node.names}
        elif isinstance(node, ast.ImportFrom):
            mods.add((node.module or "").split(".")[0])
    assert mods == {"argparse", "re", "sys", "time", "serial"}


def test_bad_port_exit_2(capsys):
    assert read_tag.main(["--port", "/nonexistent"]) == 2
    cap = capsys.readouterr()
    assert cap.out == ""
    lines = cap.err.splitlines()
    assert len(lines) == 1 and lines[0].startswith(
        "read_tag: cannot open /nonexistent: "
    )


def test_usage_error_exit_2():
    with pytest.raises(SystemExit) as e:
        read_tag.main([])
    assert e.value.code == 2


T4_HEAD = T4.split("NDEF Data Size", maxsplit=1)[0]
FIXTURE = SCRIPTS.parent / "mimc" / "tests" / "fixtures" / "type4" / "Type4_1200.nfc"


def test_reads_1200_byte_message_over_many_lines(capsys):
    text = FIXTURE.read_text()
    assert text.count("NDEF Data:") == 75
    data = bytes.fromhex(" ".join(re.findall(r"(?m)^NDEF Data: (.*)$", text)))
    want = data[10:].decode()  # 6 B header, type "T", then status 02 and "en"
    assert len(data) == 1200 and len(want) == 1190
    assert read_tag.main(["--port", "x"], board(text)) == 0
    assert capsys.readouterr().out == (
        f"{VERSION}\nType: Type 4 Tag\nUID: 04 A1 B2 C3 D4 E5 F6\nNDEF text: {want}\n"
    )


BAD = {
    "size_mismatch": T4_HEAD
    + "NDEF Data Size: 13\nNDEF Data: D1 01 08 54 02 65 6E 68 65 6C 6C 6F",
    "truncated_record": T4_HEAD
    + "NDEF Data Size: 11\nNDEF Data: D1 01 20 54 02 65 6E 68 65 6C 6C",
    "non_hex": T4_HEAD
    + "NDEF Data Size: 12\nNDEF Data: D1 01 08 54 02 65 6E 68 65 6C 6C 6G",
    "trailing_bytes": T4_HEAD
    + "NDEF Data Size: 13\nNDEF Data: D1 01 08 54 02 65 6E 68 65 6C 6C 6F FF",
    "type2_tlv_past_pages": TAG.replace("03 0C D1 01", "03 FF D1 01"),
}


@pytest.mark.parametrize("name", sorted(BAD))
def test_bad_ndef_fails_closed(name, capsys):
    b = board(BAD[name])
    assert read_tag.main(["--port", "x"], b) == 1
    cap = capsys.readouterr()
    assert (cap.out, cap.err) == (f"{VERSION}\n", "Bad NDEF message\n")
    assert b.log[-1] == "nfc rm hostpy"
    assert not b.files
