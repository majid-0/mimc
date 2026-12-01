# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later
"""Tests for mimc/tests/fixtures/fixtures.cmake (nfc_fixture())."""

import shutil
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
HELPER = REPO / "mimc" / "tests" / "fixtures" / "fixtures.cmake"

pytestmark = pytest.mark.skipif(
    shutil.which("cmake") is None, reason="cmake not installed"
)


def run_cmake(tmp_path, body):
    script = tmp_path / "t.cmake"
    script.write_text(f"include({HELPER})\n{body}\n")
    return subprocess.run(["cmake", "-P", str(script)], capture_output=True, text=True)


def test_fixture_helper_missing_file_fails(tmp_path):
    res = run_cmake(tmp_path, "nfc_fixture(X type4/does_not_exist.nfc)")
    assert res.returncode != 0
    assert "fixture missing: type4/does_not_exist.nfc" in res.stderr


def test_fixture_helper_returns_absolute_paths_in_order(tmp_path):
    res = run_cmake(
        tmp_path,
        "nfc_fixture(X type4/Type4_uri.nfc ultralight/Ntag215.nfc)\n"
        'foreach(p IN LISTS X)\n  message(STATUS "got=${p}")\nendforeach()',
    )
    assert res.returncode == 0, res.stderr
    root = HELPER.parent
    lines = [
        ln for ln in res.stderr.splitlines() + res.stdout.splitlines() if "got=" in ln
    ]
    got = [ln.split("got=", 1)[1] for ln in lines]
    assert got == [
        str(root / "type4/Type4_uri.nfc"),
        str(root / "ultralight/Ntag215.nfc"),
    ]
