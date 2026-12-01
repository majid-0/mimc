# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later
"""Tests for rule R18 of scripts/check_nfc_layers.py: mimc uses only nfc-stack's public API,
in every .c and .h file of the library, the apps and the samples."""

import subprocess
import sys
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "check_nfc_layers.py"


def run_checker(root, *extra):
    return subprocess.run(
        [sys.executable, str(SCRIPT), "--root", str(root), *extra],
        capture_output=True,
        text=True,
        check=False,
    )


def write(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    return path


def module_dir(root, rel):
    """A src/ directory with the API.md and DEFAULTS.md that R2 wants."""
    d = root / "src" / rel
    write(d / "API.md", "# API\n")
    write(d / "DEFAULTS.md", "# Defaults\n")
    return d


def tree(tmp_path):
    root = tmp_path / "mimc"
    module_dir(root, "util")
    return root


# ---- R18: from nfc-stack only the top-level public headers, nothing of the chip drivers ----

FORBIDDEN = [
    "<nfc_stack/drivers/st25r3916.h>",
    "<nfc_stack/drivers/pn7160.h>",
    "<nfc_stack/drivers/nfct.h>",
    "<nfc_stack/compat.h>",
    "<nfc_stack/sub/stack_priv.h>",
    '"subsys/rw/rw_session.h"',
    "<drivers/nfc/st25r3916/st25r3916_regs.h>",
    '"../../modules/zephyr-nfc-stack/subsys/ce/ce_t4t.h"',
    "<nfc/pn7160.h>",
    "<nfc/pn7160_listen.h>",
    "<zephyr/drivers/nfc/st25r3916_ll.h>",
    "<nrfx_nfct.h>",
    "<nrf_nfct.h>",
]


@pytest.mark.parametrize("inc", FORBIDDEN)
def test_r18_forbidden_include_in_library(tmp_path, inc):
    root = tree(tmp_path)
    write(root / "src" / "util" / "x.c", f"#include {inc}\nint x;\n")
    res = run_checker(root)
    assert res.returncode == 1
    assert f"x.c:1: R18 includes '{inc[1:-1]}'" in res.stdout, res.stdout


@pytest.mark.parametrize("inc", FORBIDDEN)
def test_r18_forbidden_include_in_sample_and_app(tmp_path, inc):
    root = tree(tmp_path)
    write(tmp_path / "samples" / "s" / "src" / "main.c", f"#include {inc}\n")
    write(tmp_path / "apps" / "a" / "tests" / "src" / "helper.c", f"#include {inc}\n")
    res = run_checker(root)
    assert res.returncode == 1
    assert f"main.c:1: R18 includes '{inc[1:-1]}'" in res.stdout, res.stdout
    assert f"helper.c:1: R18 includes '{inc[1:-1]}'" in res.stdout, res.stdout


def test_r18_chip_driver_header_message(tmp_path):
    root = tree(tmp_path)
    write(root / "src" / "util" / "x.c", "#include <nfc/pn7160.h>\nint x;\n")
    res = run_checker(root)
    assert res.returncode == 1
    assert "x.c:1: R18 includes 'nfc/pn7160.h': a chip driver header" in res.stdout, res.stdout


@pytest.mark.parametrize(
    "hdr",
    ["stack.h", "rw.h", "xfer.h", "ce.h", "rf.h", "ndef.h", "ndef_wkt.h", "errors.h", "types.h"],
)
def test_r18_public_headers_allowed(tmp_path, hdr):
    root = tree(tmp_path)
    write(root / "src" / "util" / "x.c", f"#include <nfc_stack/{hdr}>\n")
    write(tmp_path / "samples" / "s" / "src" / "main.c", f"#include <nfc_stack/{hdr}>\n")
    res = run_checker(root)
    assert res.returncode == 0, res.stdout
    assert res.stdout == ""


def test_r18_test_support_header_in_tests_only(tmp_path):
    root = tree(tmp_path)
    inc = "#include <nfc_stack/test/card_model.h>\n"
    write(root / "tests" / "common" / "c" / "card.c", inc)
    write(tmp_path / "samples" / "s" / "tests" / "src" / "t.c", inc)
    res = run_checker(root)
    assert res.returncode == 0, res.stdout
    write(root / "src" / "util" / "x.c", inc)
    write(tmp_path / "samples" / "s" / "src" / "main.c", inc)
    res = run_checker(root)
    assert res.returncode == 1
    assert "x.c:1: R18 includes 'nfc_stack/test/card_model.h'" in res.stdout, res.stdout
    assert "main.c:1: R18 includes 'nfc_stack/test/card_model.h'" in res.stdout, res.stdout


def test_r18_comment_mentioning_a_driver_header_is_not_an_include(tmp_path):
    root = tree(tmp_path)
    write(root / "src" / "util" / "x.c", "/* not <nfc/pn7160.h> */\nint x;\n")
    assert run_checker(root).stdout == ""


def test_r18_clean_tree_passes(tmp_path):
    root = tree(tmp_path)
    write(root / "src" / "util" / "x.c", "#include <nfc_stack/stack.h>\nint x;\n")
    res = run_checker(root)
    assert res.returncode == 0, res.stdout
    assert res.stdout == ""
