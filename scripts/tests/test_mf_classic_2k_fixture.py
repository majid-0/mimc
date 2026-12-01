# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later
"""The 2K generator emits a 128-block Flipper-format file with SAK 19."""

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts/nfc/mf_classic_generate_nfc.py"


def test_2k_4b_fixture(tmp_path):
    result = subprocess.run(
        [sys.executable, str(SCRIPT), "--variant", "2K_4b", "--out-dir", str(tmp_path)],
        check=True,
        capture_output=True,
        text=True,
    )
    assert "Wrote" in result.stdout
    text = (tmp_path / "MfClassic_2K_4b.nfc").read_text(encoding="utf-8")
    assert "Mifare Classic type: 2K" in text
    assert "SAK: 19" in text
    assert "Block 127:" in text
    assert "Block 128:" not in text
    assert text.count("Block ") == 128
