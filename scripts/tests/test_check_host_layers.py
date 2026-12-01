# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later
"""Tests for scripts/check_host_layers.py (HL1 import rules, HL2 command strings)."""

import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "check_host_layers.py"
REAL_SCRIPTS = SCRIPT.parent


def tree(tmp, files):
    """Write `files` (path under scripts/ -> text) and return the scratch scripts dir."""
    root = tmp / "scripts"
    (root / "nfchw").mkdir(parents=True)
    for rel, text in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    return root


def run(root):
    return subprocess.run(
        [sys.executable, str(SCRIPT), "--root", str(root)],
        capture_output=True,
        text=True,
        check=False,
    )


def test_clean_tree_exit_0(tmp_path):
    root = tree(
        tmp_path,
        {
            "nfchw/transport.py": "import serial\n",
            "nfchw/commands.py": 'X = "nfc stop"\n',
            "nfchw/ids.py": "import re\n",
            "nfchw/cases/read.py": "from nfchw.transport import Shell\n",
        },
    )
    res = run(root)
    assert (res.returncode, res.stdout, res.stderr) == (0, "", "")


def test_hl1_transport_imports_ids(tmp_path):
    root = tree(tmp_path, {"nfchw/transport.py": "from nfchw.ids import case_id\n"})
    res = run(root)
    assert res.returncode == 1
    assert res.stdout == (
        "scripts/nfchw/transport.py:1: HL1 nfchw.transport must not import nfchw.ids\n"
    )


def test_hl1_relative_and_function_level_imports(tmp_path):
    root = tree(tmp_path, {"nfchw/ids.py": "def f():\n    from . import transport\n"})
    res = run(root)
    assert res.returncode == 1
    assert res.stdout == (
        "scripts/nfchw/ids.py:2: HL1 nfchw.ids must not import nfchw.transport\n"
    )


def test_hl1_report_and_run(tmp_path):
    root = tree(
        tmp_path,
        {
            "hw_report.py": "import hw_replay\nimport serial\n",
            "hw_run.py": "from nfchw.cases import read\n",
        },
    )
    res = run(root)
    assert res.returncode == 1
    assert res.stdout.splitlines() == [
        "scripts/hw_report.py:1: HL1 hw_report must not import hw_replay",
        "scripts/hw_report.py:2: HL1 hw_report must not import serial",
        "scripts/hw_run.py:1: HL1 hw_run must not import nfchw.cases.read",
    ]


def test_hl1_cases_may_not_import_each_other_or_hw_replay(tmp_path):
    root = tree(
        tmp_path,
        {
            "nfchw/cases/write.py": (
                "import nfchw.cases.read\n"
                "from nfchw.cases import common\n"
                "import hw_replay\n"
            )
        },
    )
    res = run(root)
    assert res.returncode == 1
    assert res.stdout.splitlines() == [
        "scripts/nfchw/cases/write.py:1: HL1 nfchw.cases.write must not import "
        "nfchw.cases.read",
        "scripts/nfchw/cases/write.py:3: HL1 nfchw.cases.write must not import hw_replay",
    ]


def test_hl2_command_outside_commands(tmp_path):
    root = tree(
        tmp_path,
        {
            "nfchw/cases/read.py": (
                '"""nfc read ..."""\n'
                'sh.run("nfc read hwrdst")\n'
                'sh.run(f"nfc keys add {k}")\n'
                'msg = "nfc is great"\n'
            )
        },
    )
    res = run(root)
    assert res.returncode == 1
    msg = "shell command string outside nfchw/commands.py"
    assert res.stdout.splitlines() == [
        f"scripts/nfchw/cases/read.py:2: HL2 {msg}",
        f"scripts/nfchw/cases/read.py:3: HL2 {msg}",
    ]


def test_bad_root_exit_2(tmp_path):
    res = run(tmp_path / "nonexistent")
    assert res.returncode == 2
    assert res.stdout == ""
    assert "not a directory" in res.stderr


def test_real_tree_is_clean():
    res = run(REAL_SCRIPTS)
    assert (res.returncode, res.stdout) == (0, "")


def test_host_layers_allow_cards_import(tmp_path):
    root = tree(
        tmp_path,
        {
            "nfchw/cases/cards.py": "from nfchw.cards import LABEL\n",
            "nfchw/cases/read.py": "import nfchw.cards\n",
        },
    )
    res = run(root)
    assert (res.returncode, res.stdout, res.stderr) == (0, "", "")
    root = tree(
        tmp_path / "bad",
        {"nfchw/cases/cards.py": "from nfchw.cards import LABEL\nimport hw_replay\n"},
    )
    res = run(root)
    assert res.returncode == 1
    assert res.stdout == (
        "scripts/nfchw/cases/cards.py:2: HL1 nfchw.cases.cards must not import hw_replay\n"
    )
