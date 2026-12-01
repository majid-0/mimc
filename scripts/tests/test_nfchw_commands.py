# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later
"""Every `nfc ...` command string the host sends is built in nfchw/commands.py."""

import ast
import io
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import nfchw.commands as C  # noqa: E402
from nfchw.transport import Shell  # noqa: E402

SCRIPTS = Path(__file__).resolve().parents[1]
VERBS = (
    r"^nfc (radios|info|scan|read|clone|write|admin|emulate|replay|verify|stop|ls|cat"
    r"|rm|put|ndef|tap|keys|version|help)\b"
)

# (builder name, args, the literal as it was sent at abe8f259): one row per distinct command
TABLE = [
    ("cmd_radios", (), "nfc radios"),
    ("cmd_info", (2,), "nfc info 2"),
    ("cmd_cat", ("hwrdst",), "nfc cat -r hwrdst"),
    ("cmd_keys_ls", (), "nfc keys ls"),
    ("cmd_keys_rm", (3,), "nfc keys rm 3"),
    ("cmd_keys_add", ("classic", "A0A1A2A3A4A5"), "nfc keys add classic A0A1A2A3A4A5"),
    (
        "cmd_keys_add",
        ("ulpwd", "11223344", "04515CFA6F7381"),
        "nfc keys add ulpwd 11223344 04515CFA6F7381",
    ),
    ("cmd_keys_add", ("ulpwd", "11223344", ""), "nfc keys add ulpwd 11223344"),
    ("cmd_emulate", ("hwrsrc", 1), "nfc emulate hwrsrc 1"),
    ("cmd_read", ("hwrdst", 0, 12.7), "nfc read hwrdst 0 12"),
    ("cmd_write", ("hwrdst", 2, 9.9), "nfc write hwrdst 2 9"),
    ("cmd_stop", (), "nfc stop"),
    ("cmd_rm", ("hwrtgt",), "nfc rm hwrtgt"),
    ("cmd_ls", (), "nfc ls"),
    ("cmd_help", (), "nfc help"),
    ("cmd_put", ("hwrsrc",), "nfc put hwrsrc"),
]


def test_every_builder_returns_the_old_string():
    assert len(TABLE) == 16
    assert len({n for n, _, _ in TABLE}) == 14  # distinct commands at the base
    for name, args, old in TABLE:
        assert getattr(C, name)(*args) == old, name
    assert C.SENTINEL_CMD == "nfc rm hwrend"


def _strings(tree):
    docs = set()
    for n in ast.walk(tree):
        if isinstance(
            n, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)
        ):
            b = n.body
            if (
                b
                and isinstance(b[0], ast.Expr)
                and isinstance(b[0].value, ast.Constant)
            ):
                docs.add(id(b[0].value))
    for n in ast.walk(tree):
        if isinstance(n, ast.Constant) and isinstance(n.value, str):
            if id(n) not in docs:
                yield n.lineno, n.value
        elif isinstance(n, ast.JoinedStr) and n.values:
            first = n.values[0]
            if isinstance(first, ast.Constant) and isinstance(first.value, str):
                yield n.lineno, first.value


def test_no_inline_command_literal_left():
    files = [SCRIPTS / "hw_replay.py", SCRIPTS / "hw_run.py", SCRIPTS / "hw_report.py"]
    files += sorted((SCRIPTS / "nfchw").glob("*.py"))
    files += sorted((SCRIPTS / "nfchw" / "cases").glob("*.py"))
    files = [f for f in files if f.name != "commands.py" or f.parent.name == "cases"]
    assert any(f.name == "transport.py" for f in files)
    assert any(f.name == "write.py" for f in files)
    bad = []
    for f in files:
        for ln, s in _strings(ast.parse(f.read_text())):
            if re.match(VERBS, s):
                bad.append(f"{f.name}:{ln}: {s!r}")
    assert bad == []


def test_builders_take_values_not_formats():
    cmd = C.cmd_keys_add("classic", "A0A1A2A3A4A5")
    assert C.KEYS_ADD_PREFIX == "nfc keys add"
    assert cmd.startswith(C.KEYS_ADD_PREFIX + " classic ")
    assert cmd == "nfc keys add classic A0A1A2A3A4A5"
    sh = Shell.__new__(Shell)
    sh.verbose = True
    sh.name = "dk0"
    old, sys.stderr = sys.stderr, io.StringIO()
    try:
        sh._log(cmd)
        sh._log(C.cmd_keys_add("ulpwd", "11223344", "04515CFA6F7381"))
        err = sys.stderr.getvalue()
    finally:
        sys.stderr = old
    assert (
        err
        == (
            "[dk0] > nfc keys add classic <redacted> <uid>\n"  # unchanged: any 5th word logs <uid>
            "[dk0] > nfc keys add ulpwd <redacted> <uid>\n"
        )
    )


def test_commands_imports_nothing_of_nfchw():
    tree = ast.parse((SCRIPTS / "nfchw" / "commands.py").read_text())
    mods = []
    for n in ast.walk(tree):
        if isinstance(n, ast.Import):
            mods += [a.name for a in n.names]
        elif isinstance(n, ast.ImportFrom):
            mods.append(n.module or "")
    assert sorted(mods) == ["re"]
