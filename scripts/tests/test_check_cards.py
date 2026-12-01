# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later
"""Tests for scripts/check_cards.py (rules CD1..CD5, `--public-release`, `--write`).

Every card, key and hash in this file is fake: the shipped 1K fixture with its transport key,
or a made-up pattern.
"""

import hashlib
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from nfchw.cards import strip  # noqa: E402
from nfchw.rules import Rules, load_toml  # noqa: E402

REPO = Path(__file__).resolve().parents[2]
SCRIPT = REPO / "scripts" / "check_cards.py"
R = Rules(load_toml(REPO / "scripts" / "hw_replay" / "rules.toml"))
FX = REPO / "mimc" / "tests" / "fixtures" / "classic" / "MfClassic_1K_4b.nfc"
DUMP = strip(FX.read_text(), R)[0]
BEGIN = "<!-- cards:begin -->"
END = "<!-- cards:end -->"
GITIGNORE = "cards/keys.local.toml\n"


def toml_for(label, sha, sens="personal"):
    return f"""schema = 1
label = "{label}"
type = "Mifare Classic 1K"
protocol = "Mifare Classic"
provenance = "fake tag, cloned 2026-11-21 on dk0"
sensitivity = "{sens}"
sha256 = "{sha}"
keys = "stripped"
commit = "0123456789abcdef"
date = "2026-11-21"

[[read]]
radio = "nfc-st25r"
result = "PASS"
case_id = "card-clone:cards/{label}.nfc@-,dk0/0"
agrees_with = ["nfc-pn7160"]

[[replay]]
card_radio = "nfc-ce"
reader_radio = "nfc-st25r"
result = "PASS"
rules = []
device_verify = "equal"
card_changed = false
case_id = "card-replay:cards/{label}.nfc@dk0/1,dk0/0"
date = "2026-11-21"
commit = "0123456789abcdef"
"""


def pair(label, sens="personal", dump=DUMP):
    """{path: text} of one valid card pair."""
    sha = hashlib.sha256(dump.encode()).hexdigest()
    return {
        f"cards/{label}.nfc": dump,
        f"cards/{label}.card.toml": toml_for(label, sha, sens),
    }


def release(labels, extra=""):
    body = "".join(f"- cards/{x}.nfc\n" for x in labels)
    return f"# Card privacy: no real card in the tree\n\n{extra}{BEGIN}\n{body}{END}\n"


def repo(tmp, files, git=True, ignore=True):
    if git:
        subprocess.run(["git", "init", "-q", str(tmp)], check=True)
    if ignore:
        files = {".gitignore": GITIGNORE, **files}
    for rel, text in files.items():
        p = tmp / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
    return tmp


def valid(tmp, labels=("office_badge",)):
    files = {"docs/CARD_PRIVACY.md": release(labels)}
    for x in labels:
        files.update(pair(x))
    return repo(tmp, files)


def run(root, *args):
    return subprocess.run(
        [sys.executable, str(SCRIPT), "--root", str(root), *args],
        capture_output=True,
        text=True,
        check=False,
    )


def lineno(text, prefix, nth=1):
    hits = [i for i, ln in enumerate(text.splitlines(), 1) if ln.startswith(prefix)]
    return hits[nth - 1]


def test_absent_and_empty_cards_exit_0(tmp_path):
    for n, files in enumerate(({}, None, {"cards/README.md": "# x\n"})):
        root = tmp_path / str(n)
        root.mkdir()
        if files is None:
            (root / "cards").mkdir()
        else:
            repo(root, files, git=False, ignore=False)
        res = run(root)
        assert (res.returncode, res.stdout, res.stderr) == (0, "", ""), n


def test_valid_pair_exit_0(tmp_path):
    res = run(valid(tmp_path))
    assert (res.returncode, res.stdout, res.stderr) == (0, "", "")


def test_cd1_stray_and_unpaired_files(tmp_path):
    root = valid(tmp_path)
    (root / "cards" / "notes.txt").write_text("x\n")
    (root / "cards" / "lonely.nfc").write_text(DUMP)
    (root / "cards" / "orphan.card.toml").write_text(
        toml_for("orphan", hashlib.sha256(DUMP.encode()).hexdigest(), "public")
    )
    res = run(root)
    assert res.returncode == 1
    assert res.stdout.splitlines() == [
        "cards/lonely.nfc:1: CD1 no lonely.card.toml",
        "cards/notes.txt:1: CD1 unexpected file",
        "cards/orphan.card.toml:1: CD1 no orphan.nfc",
    ]


def cd1_cases():
    base = toml_for("office_badge", hashlib.sha256(DUMP.encode()).hexdigest())

    def sub(old, new, text=base):
        assert old in text, old
        return text.replace(old, new, 1)

    def drop(prefix, nth=1, text=base):
        lines = text.splitlines(keepends=True)
        hits = [i for i, ln in enumerate(lines) if ln.startswith(prefix)]
        del lines[hits[nth - 1]]
        return "".join(lines)

    skip = sub('result = "PASS"', 'result = "SKIP"')
    return [
        (
            "office-badge",
            sub('label = "office_badge"', 'label = "Office-Badge"'),
            lineno(base, "label ="),
            "bad value for 'label'",
        ),
        (
            "office_badge",
            sub('"personal"', '"secret"'),
            lineno(base, "sensitivity ="),
            "bad value for 'sensitivity'",
        ),
        ("office_badge", drop("sha256 ="), 1, "missing key 'sha256'"),
        (
            "office_badge",
            sub('date = "2026-11-21"', 'date = "21.11.2026"'),
            lineno(base, "date ="),
            "bad value for 'date'",
        ),
        ("office_badge", drop("card_changed"), 1, "missing key 'card_changed'"),
        (
            "office_badge",
            sub('result = "PASS"', 'result = "PASS-EXPECTED"'),
            lineno(base, "result ="),
            "bad value for 'result'",
        ),
        ("office_badge", skip, 1, "missing key 'reason'"),
        (
            "office_badge",
            sub('result = "PASS"', 'result = "PASS"\nreason = "why"'),
            lineno(base, "result =") + 1,
            "bad value for 'reason'",
        ),
        ("office_badge", drop("case_id", 2), 1, "missing key 'case_id'"),
        (
            "office_badge",
            sub('date = "2026-11-21"', 'date = "2026-11-21"\ncolour = "red"'),
            lineno(base, "date =") + 1,
            "unknown key 'colour'",
        ),
        (
            "office_badge",
            sub("[[read]]", "[[read]]\nextra = 1"),
            lineno(base, "[[read]]") + 1,
            "unknown key 'extra'",
        ),
        (
            "other",
            base,
            lineno(base, "label ="),
            "label 'office_badge' does not match file name",
        ),
        (
            "office_badge",
            sub("schema = 1", "schema = 2"),
            1,
            "bad value for 'schema'",
        ),
        (
            "office_badge",
            sub("card_changed = false", 'card_changed = "no"'),
            lineno(base, "card_changed ="),
            "bad value for 'card_changed'",
        ),
        (
            "office_badge",
            sub('keys = "stripped"', 'keys = "full"'),
            lineno(base, "keys ="),
            "bad value for 'keys'",
        ),
        (
            "office_badge",
            sub(
                'sha256 = "' + hashlib.sha256(DUMP.encode()).hexdigest(), 'sha256 = "AB'
            ),
            lineno(base, "sha256 ="),
            "bad value for 'sha256'",
        ),
        (
            "office_badge",
            sub('agrees_with = ["nfc-pn7160"]', "agrees_with = [1]"),
            lineno(base, "agrees_with ="),
            "bad value for 'agrees_with'",
        ),
        ("office_badge", "schema = [\n", 1, "not valid TOML"),
    ]


def test_cd1_schema_errors(tmp_path):
    cases = cd1_cases()
    assert len(cases) == 18
    for n, (stem, text, line, msg) in enumerate(cases):
        root = tmp_path / str(n)
        root.mkdir()
        files = {
            f"cards/{stem}.nfc": DUMP,
            f"cards/{stem}.card.toml": text,
            "docs/CARD_PRIVACY.md": release([stem]),
        }
        res = run(repo(root, files))
        assert res.returncode == 1, (n, res.stdout)
        assert res.stdout.splitlines() == [
            f"cards/{stem}.card.toml:{line}: CD1 {msg}"
        ], n


def test_cd2_key_bytes_in_committed_dump(tmp_path):
    rows = DUMP.splitlines()
    n3 = lineno(DUMP, "Block 3:")
    rows[n3 - 1] = "Block 3: A0 A1 A2 A3 A4 A5 FF 07 80 69 ?? ?? ?? ?? ?? ??"
    dump = "\n".join(rows) + "\n"
    root = repo(
        tmp_path,
        {
            **pair("office_badge", dump=dump),
            "docs/CARD_PRIVACY.md": release(["office_badge"]),
        },
    )
    res = run(root)
    assert res.returncode == 1
    assert res.stdout.splitlines() == [
        f"cards/office_badge.nfc:{n3}: CD2 key bytes present in cards/office_badge.nfc"
        " (Block 3)"
    ]
    for out in (res.stdout, res.stderr):
        assert "A0A1" not in out and "A0 A1" not in out


def test_cd2_unreadable_dump_is_not_stripped(tmp_path):
    root = repo(
        tmp_path,
        {
            **pair("office_badge", dump="Filetype: nothing\n"),
            "docs/CARD_PRIVACY.md": release(["office_badge"]),
        },
    )
    res = run(root)
    assert res.returncode == 1
    assert res.stdout.splitlines() == [
        "cards/office_badge.nfc:1: CD2 cards/office_badge.nfc is not a stripped dump"
    ]


def test_cd3_sha256_mismatch(tmp_path):
    root = valid(tmp_path)
    nfc = root / "cards" / "office_badge.nfc"
    nfc.write_text(DUMP.replace("Block 1: 00", "Block 1: 01", 1))
    res = run(root)
    toml = (root / "cards" / "office_badge.card.toml").read_text()
    assert res.returncode == 1
    assert res.stdout.splitlines() == [
        f"cards/office_badge.card.toml:{lineno(toml, 'sha256 =')}: "
        "CD3 sha256 mismatch for office_badge"
    ]


def test_cd4_key_file_ignored_and_untracked(tmp_path):
    files = {**pair("office_badge"), "docs/CARD_PRIVACY.md": release(["office_badge"])}
    a = tmp_path / "a"
    ra = run(repo(a, files, ignore=False))
    assert ra.returncode == 1
    assert ra.stdout.splitlines() == [
        "cards/keys.local.toml:1: CD4 cards/keys.local.toml is not ignored"
    ]
    b = repo(tmp_path / "b", {**files, "cards/keys.local.toml": "# fake\n"})
    subprocess.run(
        ["git", "-C", str(b), "add", "-f", "cards/keys.local.toml"], check=True
    )
    rb = run(b)
    assert rb.returncode == 1
    assert rb.stdout.splitlines() == [
        "cards/keys.local.toml:1: CD4 cards/keys.local.toml is tracked"
    ]
    c = tmp_path / "c"
    rc = run(repo(c, files, git=False))
    assert rc.returncode == 1
    assert rc.stdout.splitlines() == [f"cards:1: CD4 {c} is not a git work tree"]


def test_cd5_personal_list(tmp_path):
    cards = {**pair("office_badge"), **pair("lobby_tag", "public")}
    toml = cards["cards/office_badge.card.toml"]
    sens = lineno(toml, "sensitivity =")

    def case(name, md):
        root = tmp_path / name
        root.mkdir()
        files = dict(cards)
        if md is not None:
            files["docs/CARD_PRIVACY.md"] = md
        return run(repo(root, files))

    both = release(["lobby_tag", "office_badge"])
    res = case("a", both)
    assert res.returncode == 1
    assert res.stdout.splitlines() == [
        f"docs/CARD_PRIVACY.md:{lineno(both, '- cards/lobby_tag')}: CD5 docs/CARD_PRIVACY.md "
        "lists cards/lobby_tag.nfc which is not a personal card"
    ]
    res = case("b", release([]))
    assert res.returncode == 1
    assert res.stdout.splitlines() == [
        f"cards/office_badge.card.toml:{sens}: CD5 personal card office_badge is not "
        "listed in docs/CARD_PRIVACY.md"
    ]
    res = case("c", None)
    assert res.returncode == 1
    assert res.stdout.splitlines() == [
        f"cards/office_badge.card.toml:{sens}: CD5 docs/CARD_PRIVACY.md is missing but "
        "office_badge is personal"
    ]
    res = case("d", "# Card privacy: no real card in the tree\n")
    assert res.returncode == 1
    assert res.stdout.splitlines() == [
        "docs/CARD_PRIVACY.md:1: CD5 docs/CARD_PRIVACY.md has no cards:begin / cards:end block"
    ]
    root = tmp_path / "e"
    root.mkdir()
    res = run(repo(root, pair("lobby_tag", "public")))
    assert (res.returncode, res.stdout) == (0, "")


def test_public_release_prints_list(tmp_path):
    files = {
        **pair("b_card"),
        **pair("c_card", "public"),
        **pair("a_card"),
    }
    files["cards/a_card.nfc"] = DUMP.replace("Block 1: 00", "Block 1: 01", 1)
    res = run(repo(tmp_path, files), "--public-release")
    assert (res.returncode, res.stdout, res.stderr) == (
        0,
        "cards/a_card.nfc\ncards/b_card.nfc\n",
        "",
    )
    empty = tmp_path / "empty"
    empty.mkdir()
    res = run(empty, "--public-release")
    assert (res.returncode, res.stdout, res.stderr) == (0, "", "")


def test_bad_root_exit_2(tmp_path):
    res = run("/nonexistent/check_cards_root")
    assert res.returncode == 2
    assert res.stdout == ""
    assert "/nonexistent/check_cards_root" in res.stderr
    assert "Traceback" not in res.stderr


# ---------------------------------------------------------------- part 2: --write


def test_write_fills_block_only(tmp_path):
    files = {}
    for x, sens in (("c", "personal"), ("a", "personal"), ("b", "public")):
        files.update(pair(x, sens))
    before = "# T\n\ntext before\r\n\n"
    after = "\ntext after, no newline"
    md = f"{before}{BEGIN}\nstale\n{END}{after}"
    root = repo(tmp_path, {**files, "docs/CARD_PRIVACY.md": md})
    res = run(root, "--public-release", "--write")
    assert (res.returncode, res.stdout, res.stderr) == (0, "", "")
    want = f"{before}{BEGIN}\n- cards/a.nfc\n- cards/c.nfc\n{END}{after}"
    assert (root / "docs/CARD_PRIVACY.md").read_bytes() == want.encode()
    res = run(root, "--public-release", "--write")
    assert res.returncode == 0
    assert (root / "docs/CARD_PRIVACY.md").read_bytes() == want.encode()
    res = run(root)
    assert (res.returncode, res.stdout) == (0, "")


def test_write_without_personal_cards_says_none(tmp_path):
    root = repo(
        tmp_path,
        {**pair("lobby_tag", "public"), "docs/CARD_PRIVACY.md": release(["lobby_tag"])},
    )
    res = run(root, "--public-release", "--write")
    assert res.returncode == 0
    assert (root / "docs/CARD_PRIVACY.md").read_text() == release([]).replace(
        f"{BEGIN}\n", f"{BEGIN}\nnone\n"
    )
    res = run(root)
    assert (res.returncode, res.stdout) == (0, "")


def test_write_errors(tmp_path):
    a = valid(tmp_path / "a")
    res = run(a, "--write")
    assert (res.returncode, res.stdout) == (2, "")
    assert res.stderr == "check_cards: --write needs --public-release\n"
    b = repo(tmp_path / "b", {"docs/CARD_PRIVACY.md": "# nothing\n"})
    res = run(b, "--public-release", "--write")
    assert (res.returncode, res.stdout) == (2, "")
    assert res.stderr == "check_cards: docs/CARD_PRIVACY.md has no cards block\n"
    assert (b / "docs/CARD_PRIVACY.md").read_text() == "# nothing\n"
    c = repo(tmp_path / "c", {})
    res = run(c, "--public-release", "--write")
    assert (res.returncode, res.stdout) == (2, "")
    assert res.stderr == "check_cards: docs/CARD_PRIVACY.md has no cards block\n"
    assert not (c / "docs/CARD_PRIVACY.md").exists()


def test_cd5_fails_for_unlisted_personal_card(tmp_path):
    root = repo(
        tmp_path,
        {
            **pair("a"),
            **pair("b", "public"),
            **pair("c"),
            "docs/CARD_PRIVACY.md": release(["a", "c"]),
        },
    )
    assert run(root).returncode == 0
    for rel, text in pair("d").items():
        (root / rel).write_text(text)
    res = run(root)
    assert res.returncode == 1
    assert res.stdout.splitlines() == [
        f"cards/d.card.toml:{lineno(pair('d')['cards/d.card.toml'], 'sensitivity =')}: "
        "CD5 personal card d is not listed in docs/CARD_PRIVACY.md"
    ]
    assert run(root, "--public-release", "--write").returncode == 0
    res = run(root)
    assert (res.returncode, res.stdout) == (0, "")


def test_public_release_md_content():
    md = (REPO / "docs/CARD_PRIVACY.md").read_text()
    lines = md.splitlines()
    assert lines.count("# Card privacy: no real card in the tree") == 1
    for n, word in enumerate(
        (
            "personal",
            "anonymised",
            "history",
            "boards.toml",
            "check_cards.py --public-release",
        ),
        1,
    ):
        hits = [ln for ln in lines if ln.startswith(f"{n}. ")]
        assert len(hits) == 1 and word in hits[0], n
    assert md.count(BEGIN) == 1 and md.count(END) == 1
    assert md.index(BEGIN) < md.index(END)
    committed = subprocess.run(
        ["git", "ls-files", "cards/*.nfc"],
        cwd=REPO,
        capture_output=True,
        text=True,
        check=True,
    ).stdout.split()
    want = "".join(f"- {c}\n" for c in sorted(committed)) or "none\n"
    assert md[md.index(BEGIN) + len(BEGIN) : md.index(END)] == "\n" + want
    assert "## Personal cards (generated)" in lines
    res = subprocess.run(
        [sys.executable, str(REPO / "scripts" / "check_stale.py")],
        cwd=REPO,
        capture_output=True,
        text=True,
        check=False,
    )
    assert res.returncode == 0, res.stdout


def git_in_repo(*args):
    return subprocess.run(
        ["git", "-C", str(REPO), *args], capture_output=True, text=True, check=False
    )


def test_cards_readme_and_gitignore():
    readme = (REPO / "cards" / "README.md").read_text()
    assert len(readme.splitlines()) == 20
    for word in ("keys.local.toml", "git-ignored", "never committed"):
        assert word in readme, word
    res = git_in_repo("check-ignore", "-v", "cards/keys.local.toml")
    assert res.returncode == 0
    assert "/cards/keys.local.toml" in res.stdout
    assert git_in_repo("check-ignore", "cards/x.nfc").returncode == 1
    assert git_in_repo("check-ignore", "cards/.keys.local.toml.tmp").returncode == 0
    gi = (REPO / ".gitignore").read_text().splitlines()
    assert gi.count("/cards/keys.local.toml") == 1
    assert gi.count("/cards/.keys.local.toml.tmp") == 1
    res = subprocess.run(
        [sys.executable, str(SCRIPT)],
        cwd=REPO,
        capture_output=True,
        text=True,
        check=False,
    )
    assert (res.returncode, res.stdout) == (0, "")


def test_check_cards_classic_keys(tmp_path):
    """`classic_keys`: optional, Classic only, sectors ascending and on the card."""

    def one(n, value, card_type="Mifare Classic 1K"):
        root = tmp_path / str(n)
        root.mkdir()
        sha = hashlib.sha256(DUMP.encode()).hexdigest()
        text = toml_for("c1", sha).replace(
            'type = "Mifare Classic 1K"', f'type = "{card_type}"'
        )
        if value is not None:
            text = text.replace(
                'keys = "stripped"\n', f'keys = "stripped"\nclassic_keys = "{value}"\n'
            )
        files = {
            "cards/c1.nfc": DUMP,
            "cards/c1.card.toml": text,
            "docs/CARD_PRIVACY.md": release(["c1"]),
        }
        res = run(repo(root, files))
        line = lineno(text, "classic_keys") if value is not None else 0
        return res.returncode, res.stdout.splitlines(), line

    for n, ok in enumerate(("0:AB,1:A,15:B", "", "0:A", "3:AB,10:B,15:AB")):
        assert one(f"ok{n}", ok)[:2] == (0, []), ok
    assert one("none", None)[:2] == (0, [])
    for n, bad in enumerate(("0:C", "1:A,0:B", "16:A", "0:AB,", "1:A,1:B", "x")):
        rc, out, line = one(f"bad{n}", bad)
        assert (rc, out) == (
            1,
            [f"cards/c1.card.toml:{line}: CD1 bad value for 'classic_keys'"],
        ), bad
    rc, out, line = one("ntag", "0:AB", card_type="NTAG215")
    assert (rc, out) == (
        1,
        [f"cards/c1.card.toml:{line}: CD1 unknown key 'classic_keys'"],
    )
