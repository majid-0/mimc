# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later

"""The README card table is the DK's: the protocol Kconfig lines of the shell test's prj.conf
equal those of the DK image (apps/nfc_shell prj.conf plus the DK board conf)."""

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SHELL = ROOT / "apps" / "nfc_shell"
DK_CONF = SHELL / "boards" / "nrf54lm20dk_nrf54lm20b_cpuapp.conf"


def protocol_symbols():
    """CONFIG_MIMC_<protocol> symbols: the bool symbols of mimc/src/protocols/*/Kconfig."""
    out = {}
    for kc in sorted((ROOT / "mimc" / "src" / "protocols").glob("*/Kconfig")):
        text = kc.read_text()
        m = re.search(r"^config (MIMC_\w+)\n(.*?)(?:\n\n|\Z)", text, re.S | re.M)
        assert m, kc
        out["CONFIG_" + m.group(1)] = "\n\tdefault y" in "\n" + m.group(2)
    return out


def protocol_lines(conf_files, symbols):
    """Effective value of every protocol symbol: Kconfig default, then the conf lines."""
    val = dict(symbols)
    for conf in conf_files:
        for line in conf.read_text().splitlines():
            m = re.match(r"(CONFIG_MIMC_\w+)=(\w+)\s*(?:#.*)?$", line.strip())
            if m and m.group(1) in val:
                val[m.group(1)] = m.group(2) == "y"
    return val


def test_shell_test_builds_dk_protocols():
    symbols = protocol_symbols()
    assert len(symbols) >= 13, symbols
    test = protocol_lines([SHELL / "tests" / "prj.conf"], symbols)
    dk = protocol_lines([SHELL / "prj.conf", DK_CONF], symbols)
    assert test == dk, {k: (test[k], dk[k]) for k in test if test[k] != dk[k]}


def test_readme_has_card_blocks():
    text = (ROOT / "README.md").read_text()
    for radio in ("st25r", "nfct", "pn7160"):
        assert re.search(rf"<!-- nfc-info:{radio} -->\n```\n[^`]+```", text), radio
