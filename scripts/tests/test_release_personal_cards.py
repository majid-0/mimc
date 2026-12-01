# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later
"""The personal cards are dropped from the release: no pair, no card evidence, no real UID.

No card label, UID or serial number is written here: the removed card files and the values are
read from the history (the commit that removed them), and an assertion names only the file that
holds one, never the value.
"""

import json
import re
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "scripts" / "tests"))
sys.path.insert(0, str(REPO / "scripts"))

import check_release_tree  # noqa: E402
import test_support_docs  # noqa: E402


def git(*args, check=True):
    return subprocess.run(
        ["git", "-C", str(REPO), *args], capture_output=True, text=True, check=check
    ).stdout


def test_no_personal_card_left():
    r = subprocess.run(
        [sys.executable, str(REPO / "scripts" / "check_cards.py"), "--public-release"],
        cwd=REPO,
        capture_output=True,
        text=True,
        check=False,
    )
    assert (r.returncode, r.stdout) == (0, "")
    assert sorted(p.name for p in (REPO / "cards").iterdir() if p.is_file()) in (
        ["README.md"],
        ["README.md", "keys.local.toml"],
    )
    if (REPO / ".git").exists():
        assert git("ls-files", "cards").split() == ["cards/README.md"]


def test_no_evidence_case_is_a_card_kind():
    """No evidence record holds a card case (`card-*` kind) or a case id under cards/."""
    hits = []
    for p in sorted((REPO / "docs" / "hardware" / "evidence").glob("*.json")):
        for cid, case in json.loads(p.read_text()).get("cases", {}).items():
            if case.get("case_kind", "").startswith("card-") or "cards/" in cid:
                hits.append(f"{p.name}: {cid}")
    assert hits == []


def test_matrix_and_docs_are_fresh(tmp_path):
    """SM1: the matrix, SUPPORT.md and the README block equal a fresh render without the cards."""
    test_support_docs.test_sm1_files_equal_fresh_render(tmp_path)


def _removal():
    """(commit before the removal, removed card dumps), or None when there is no history."""
    if not (REPO / ".git").exists():
        return None
    c = git("log", "--diff-filter=D", "--format=%H", "-1", "--", "cards/*.nfc").strip()
    if not c:
        return None
    dumps = git(
        "show", "--diff-filter=D", "--name-only", "--format=", c, "--", "cards/*.nfc"
    ).split()
    return f"{c}^", dumps


def _secrets(base, dumps):
    uids, serials = set(), set()
    for dump in dumps:
        text = git("show", f"{base}:{dump}", check=False)
        uids |= {m.strip() for m in re.findall(r"^UID:\s*(.+)$", text, re.M)}
    boards = git("show", f"{base}:scripts/hw_replay/boards.toml")
    uids |= set(re.findall(r'^uid = "([^"<]+)"', boards, re.M))
    serials |= set(re.findall(r"usbmodem([0-9A-Za-z]{6,})", boards))
    uids = {u for u in uids if len(u.split()) >= 4}
    return uids, serials


def test_no_real_uid_or_serial():
    removal = _removal()
    if removal is None:
        pytest.skip("no history: the exported tree has no base commit")
    assert len(removal[1]) >= 1
    uids, serials = _secrets(*removal)
    assert len(uids) >= 6 and len(serials) >= 1
    pats = [
        re.compile(r"(?i)" + r"[ :]?".join(map(re.escape, u.split()))) for u in uids
    ]
    pats += [re.compile(re.escape(s)) for s in serials]
    holders = []
    # The files the release ships (scripts/release/manifest.toml): the workflow files of the
    # repository never ship.
    manifest = check_release_tree.load_manifest(check_release_tree.DEFAULT_MANIFEST)
    for rel in git("ls-files").split():
        if rel.split("/", 1)[0] not in manifest["ship"] or check_release_tree.excluded_by(
            rel, manifest
        ):
            continue
        try:
            text = (REPO / rel).read_text(errors="ignore")
        except OSError:
            continue
        if any(p.search(text) for p in pats):
            holders.append(rel)
    assert holders == []
