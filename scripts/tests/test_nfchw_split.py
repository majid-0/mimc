# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later
"""The transport and the output-contract constants live in scripts/nfchw."""

import ast
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import hw_replay as hr  # noqa: E402
from test_hw_schema import UL11, cfg_file, mkargs, results_json, setup  # noqa: E402

REPO = Path(__file__).resolve().parents[2]
PKG = REPO / "scripts" / "nfchw"
HW_REPLAY = REPO / "scripts" / "hw_replay.py"


def _modules():
    import nfchw.commands as commands
    import nfchw.transport as transport

    return transport, commands


def test_names_reexported_identically():
    transport, commands = _modules()
    for module in (transport, commands):
        for n in module.__all__:
            assert getattr(hr, n) is getattr(module, n), n
    assert len(commands.__all__) >= 28


def test_no_moved_definition_left_in_hw_replay():
    transport, commands = _modules()
    moved = set(transport.__all__) | set(commands.__all__)
    defined = set()
    for node in ast.parse(HW_REPLAY.read_text()).body:
        if isinstance(node, (ast.FunctionDef, ast.ClassDef)):
            defined.add(node.name)
        elif isinstance(node, ast.Assign):
            for t in node.targets:
                defined.update(n.id for n in ast.walk(t) if isinstance(n, ast.Name))
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            defined.add(node.target.id)
    assert moved and sorted(moved & defined) == []


def test_transport_imports_no_serial_at_import():
    p = subprocess.run(
        [
            sys.executable,
            "-I",
            "-c",
            "import sys;sys.path.insert(0,'scripts');"
            "import nfchw.transport,nfchw.commands;print('serial' in sys.modules)",
        ],
        cwd=REPO,
        capture_output=True,
        text=True,
    )
    assert p.stdout == "False\n", p.stderr


def test_serial_transport_uses_patched_module(monkeypatch):
    seen = []

    class S:
        def __init__(self, port, baud, **kw):
            seen.append((port, baud, kw))

    fake = type(sys)("serial")
    fake.Serial = S
    monkeypatch.setitem(sys.modules, "serial", fake)
    hr.SerialTransport("/dev/x", 115200)
    assert seen == [("/dev/x", 115200, {"timeout": 0.05, "write_timeout": 2.0})]


def test_open_shells_patch_still_effective(tmp_path, monkeypatch):
    fx, _, _, shells = setup(tmp_path, {"a.nfc": UL11})
    used = []

    def fake_open(*a, **k):
        used.append(a)
        return shells

    monkeypatch.setattr(hr, "open_shells", fake_open)
    assert hr.run(mkargs(tmp_path, fx, cfg_file(tmp_path))) == 0
    assert len(used) == 1
    assert results_json(tmp_path)["results"]


def test_contract_regexes_are_the_moved_objects():
    _, commands = _modules()
    assert hr.WROTE_RE is commands.WROTE_RE
    assert hr.KEY_ECHO_RE is commands.KEY_ECHO_RE
    assert hr.SAVED_DST_RE is commands.SAVED_DST_RE
    assert hr.SENTINEL_CMD == "nfc rm hwrend"
    assert hr.WROTE_RE.pattern == (
        r"^Wrote hwrsrc to .+: (?:pages \d+\.\.\d+|NDEF \d+ B|\d+ blocks written), verified"
    )


def test_package_has_no_hw_replay_import():
    files = sorted(p.name for p in PKG.glob("*.py"))
    assert "transport.py" in files and "commands.py" in files
    for name in files:
        for node in ast.walk(ast.parse((PKG / name).read_text())):
            mods = []
            if isinstance(node, ast.Import):
                mods = [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom):
                mods = [node.module or ""]
            for m in mods:
                assert m.split(".")[0] not in ("hw_replay", "hw_run", "hw_report"), (
                    name,
                    m,
                )
