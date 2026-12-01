# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later
"""hw_report loads nfchw.ids and nfchw.rules only: no hw_replay, no pyserial."""

import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "scripts"))

import hw_replay  # noqa: E402
import hw_report  # noqa: E402
import nfchw.ids  # noqa: E402
import nfchw.rules  # noqa: E402


def test_report_does_not_import_pyserial_or_hw_replay():
    code = (
        "import sys;sys.path.insert(0,'scripts');import hw_report;"
        "print('hw_replay' in sys.modules,'serial' in sys.modules,"
        "'nfchw.transport' in sys.modules)"
    )
    out = subprocess.run(
        [sys.executable, "-I", "-c", code],
        cwd=REPO,
        capture_output=True,
        text=True,
        check=True,
    )
    assert out.stdout == "False False False\n"


def test_report_case_id_is_the_engine_function():
    assert hw_report.case_id is nfchw.ids.case_id
    assert hw_report.parse_case_id is nfchw.ids.parse_case_id
    assert hw_report.Rules is nfchw.rules.Rules
    assert hw_report.CFG_DIR == hw_replay.CFG_DIR
