# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later
"""Tests for scripts/check_api_docs.sh: an undocumented public function fails the gate."""

import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
SCRIPT = REPO / "scripts" / "check_api_docs.sh"

DOCUMENTED = """\
#ifndef DEMO_H
#define DEMO_H
/** @file demo.h
 * @brief Demo header.
 */
/**
 * @brief Add one.
 * @param x the value
 * @return x plus one
 */
int demo_add_one(int x);
#endif
"""

UNDOCUMENTED = DOCUMENTED + "int demo_no_doc(int y);\n"

needs_doxygen = pytest.mark.skipif(
    shutil.which("doxygen") is None, reason="doxygen not installed"
)


def run_gate(tmp_path, header_text, path=None):
    """Run the gate on a temp tree holding demo.h and a Doxyfile copy pointed at it."""
    tree = tmp_path / "tree"
    tree.mkdir()
    (tree / "demo.h").write_text(header_text)
    text = (REPO / "mimc" / "Doxyfile").read_text()
    text = re.sub(r"^INPUT\s*=.*?(?=^\S)", f"INPUT = {tree}\n", text, flags=re.M | re.S)
    text = re.sub(
        r"^STRIP_FROM_PATH\s*=.*$", f"STRIP_FROM_PATH = {tree}", text, flags=re.M
    )
    doxyfile = tmp_path / "Doxyfile"
    doxyfile.write_text(text)
    env = dict(os.environ)
    if path is not None:
        env["PATH"] = path
    return subprocess.run(
        ["/bin/bash", str(SCRIPT), str(doxyfile)],
        capture_output=True,
        text=True,
        env=env,
        cwd=REPO,
    )


@needs_doxygen
def test_check_api_docs_clean(tmp_path):
    r = run_gate(tmp_path, DOCUMENTED)
    assert r.returncode == 0, r.stdout + r.stderr
    assert r.stdout == "check_api_docs: ok\n"


@needs_doxygen
def test_check_api_docs_undocumented(tmp_path):
    r = run_gate(tmp_path, UNDOCUMENTED)
    assert r.returncode == 1
    assert "demo_no_doc" in r.stdout
    assert "demo_add_one" not in r.stdout
    assert r.stdout.rstrip().endswith("check_api_docs: FAIL")


def test_check_api_docs_no_doxygen(tmp_path):
    r = run_gate(tmp_path, DOCUMENTED, path=str(tmp_path / "empty"))
    assert r.returncode == 2
    assert "doxygen not found" in r.stderr
    assert "install" in r.stderr
