# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later
"""--cards-pull: a changed device copy reaches cards/ only here, and fails closed."""

import hashlib
import os
import re
import sys
import tomllib
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import hw_replay as hr  # noqa: E402
import test_hw_cards_replay as rep  # noqa: E402
import test_hw_replay as base  # noqa: E402
import test_hw_replay_write as wr  # noqa: E402
from hwtest_helpers import run_check_cards  # noqa: E402
from nfchw import cards  # noqa: E402
from nfchw.cases import cards as cc  # noqa: E402

full, RULES, Env = rep.full, rep.RULES, rep.Env
PAIR = "dk0/1:dk0/0"
NAME = "lbl@dk0_1,dk0_0.nfc"
NEEDS = "--cards-pull needs --from DIR and --pair CARD:READER"
SHA = re.compile(r"\b[0-9a-f]{64}\b")


@pytest.fixture(autouse=True)
def _no_board(monkeypatch):
    """A pull never opens a board: opening one is a test failure."""

    def boom(*a, **k):
        raise AssertionError("a board was opened")

    monkeypatch.setattr(hr, "_open_shells_for", boom)
    monkeypatch.setattr(hr, "_commit", lambda: "abc1234")
    monkeypatch.setattr(hr, "_today", lambda: "2026-11-21")


def put_base(e: Env, copy: Path, sha: str | None = None) -> None:
    """The sidecar of a kept copy: the sha256 of the dump the replay put."""
    sha = sha or hashlib.sha256((e.cards / "lbl.nfc").read_bytes()).hexdigest()
    copy.with_name(copy.name + ".base").write_text(sha + "\n")


def replayed(tmp: Path, bump: bool = True) -> Env:
    """A replay run that kept (bump) or did not keep a changed copy, with [[replay]] tables."""
    e = Env(tmp)
    e.card("lbl", full(base.TAG))
    e.w.bump_counter = bump
    assert e.run(pair=[PAIR], cards_record=True) == 0
    if bump:
        put_base(e, copy_of(e))
    return e


def pull(e: Env, **kw) -> int:
    opts = dict(
        cards=[], cards_pull="lbl", from_dir=str(e.res), pair=[PAIR], mode="read"
    )
    opts.update(kw)
    return hr.run(e.args(**opts), None)


def copy_of(e: Env) -> Path:
    return e.res / "cards-changed" / NAME


def release(e: Env) -> None:
    (e.root / "docs").mkdir(exist_ok=True)
    (e.root / "docs/CARD_PRIVACY.md").write_text(
        "# Card privacy: no real card in the tree\n\n<!-- cards:begin -->\n"
        "- cards/lbl.nfc\n<!-- cards:end -->\n"
    )


def check_cards(e: Env) -> int:
    return run_check_cards(e.root, cwd=hr.REPO).returncode


def test_pull_rewrites_dump(tmp_path, capsys):
    e = replayed(tmp_path)
    release(e)
    assert check_cards(e) == 0
    assert "[[replay]]" in (e.cards / "lbl.card.toml").read_text()
    old_meta = e.meta()
    old_read = old_meta["read"]
    capsys.readouterr()
    assert pull(e) == 0
    cap = capsys.readouterr()
    assert cap.out == "cards-pull lbl dk0/1,dk0/0: 1 keys changed\n  Counter 2\n"
    assert cap.err == ""
    new = (e.cards / "lbl.nfc").read_bytes()
    assert new == full(base.TAG).replace("Counter 2: 1", "Counter 2: 2").encode()
    meta = e.meta()
    assert meta["sha256"] == hashlib.sha256(new).hexdigest()
    assert "replay" not in meta
    assert meta["read"] == old_read
    assert (meta["commit"], meta["date"], meta["keys"]) == (
        old_meta["commit"],
        old_meta["date"],
        old_meta["keys"],
    )
    assert "[[replay]]" not in (e.cards / "lbl.card.toml").read_text()
    assert check_cards(e) == 0
    assert not e.keys.exists()
    assert sorted(p.name for p in e.cards.iterdir()) == ["lbl.card.toml", "lbl.nfc"]


def test_pull_errors_and_no_board(tmp_path, capsys):
    e = replayed(tmp_path)
    # a path outside cards/ that a traversing label would reach
    (e.root / "lbl.nfc").write_text("x")
    (e.root / "lbl.card.toml").write_text("x")
    before, log = e.snapshot(), len(e.d0.log)
    cases = [
        (dict(from_dir=None), NEEDS),
        (dict(pair=[]), NEEDS),
        (dict(pair=[PAIR, "dk0/2:dk0/0"]), NEEDS),
        (dict(pair=["dk0/1"]), NEEDS),
        (dict(pair=["dk0/1:x,y"]), NEEDS),
        (dict(cards=["lbl"]), "--cards-pull takes no --cards"),
        (dict(cards_pull="nope"), "cards/nope.nfc not found"),
        (dict(cards_pull="../cards/lbl"), "cards/../cards/lbl.nfc not found"),
        (dict(cards_pull="Lbl"), "cards/Lbl.nfc not found"),
        (
            dict(from_dir=str(tmp_path / "gone")),
            f"--from {tmp_path / 'gone'}: not a directory",
        ),
    ]
    for kw, err in cases:
        capsys.readouterr()
        assert pull(e, **kw) == 2, kw
        cap = capsys.readouterr()
        assert (cap.out, cap.err) == ("", err + "\n"), kw
    assert e.snapshot() == before
    assert len(e.d0.log) == log
    # --dry-run, --mode and --results change nothing
    capsys.readouterr()
    assert pull(e, dry_run=True, results=None) == 0
    assert capsys.readouterr().out.startswith("cards-pull lbl")


def test_pull_without_changed_copy(tmp_path, capsys):
    e = replayed(tmp_path, bump=False)
    assert not (e.res / "cards-changed").exists()
    before = e.snapshot()
    capsys.readouterr()
    assert pull(e) == 0
    cap = capsys.readouterr()
    assert (cap.out, cap.err) == (
        "nothing to pull: lbl dk0/1,dk0/0 has no changed copy\n",
        "",
    )
    assert e.snapshot() == before


def test_pull_refuses_changed_keys(tmp_path, capsys):
    e = replayed(tmp_path)
    before = e.snapshot()
    marker = copy_of(e).with_name(NAME + ".keys-changed")
    marker.write_bytes(b"")
    capsys.readouterr()
    assert pull(e) == 2
    cap = capsys.readouterr()
    assert (cap.out, cap.err) == ("", "refused: key bytes changed\n")
    assert e.snapshot() == before
    # a marker with no copy refuses too
    saved = copy_of(e).read_bytes()
    copy_of(e).unlink()
    assert pull(e) == 2
    assert capsys.readouterr().err == "refused: key bytes changed\n"
    marker.unlink()
    copy_of(e).write_bytes(saved)
    # an unstripped Classic trailer in the copy
    copy_of(e).write_text(wr.classic_text())
    assert pull(e) == 2
    assert capsys.readouterr().err == "refused: the changed copy holds key bytes\n"
    assert e.snapshot() == before
    for k in rep.CLASSIC_KEYS:
        for f in rep.forms(k):
            assert f not in capsys.readouterr().out


def test_pull_several_stage_dirs(tmp_path, capsys):
    e = replayed(tmp_path)
    (e.res / "replay").mkdir()
    (e.res / "replay" / "cards-changed").mkdir()
    (e.res / "other" / "cards-changed").mkdir(parents=True)
    text = copy_of(e).read_bytes()
    copy_of(e).unlink()
    copy_of(e).with_name(NAME + ".base").unlink()
    (e.res / "cards-changed").rmdir()
    for s in ("replay", "other"):
        (e.res / s / "cards-changed" / NAME).write_bytes(text)
        put_base(e, e.res / s / "cards-changed" / NAME)
    before = e.snapshot()
    capsys.readouterr()
    assert pull(e) == 2
    assert capsys.readouterr().err == (
        f"several changed copies of lbl dk0/1,dk0/0 under {e.res}\n"
    )
    assert e.snapshot() == before
    (e.res / "other" / "cards-changed" / NAME).unlink()
    assert pull(e) == 0
    assert (e.cards / "lbl.nfc").read_bytes().endswith(
        b"Counter 2: 2\nPage 4: 03 0B D1 01\n"
    ) or (b"Counter 2: 2" in (e.cards / "lbl.nfc").read_bytes())


def test_pull_never_prints_values_or_touches_keys(tmp_path, capsys):
    e = Env(tmp_path)
    public, secrets = cards.strip(wr.classic_text(), RULES)
    e.card("lbl", public, keys="stripped")
    cards.save_keys(e.keys, "lbl", secrets)
    kbytes, kmode = e.keys.read_bytes(), e.keys.stat().st_mode
    row = re.search(r"(?m)^Block 5: .*$", public).group(0)
    changed = public.replace(row, "Block 5: " + " ".join(["7E"] * 16))
    d = e.res / "cards-changed"
    d.mkdir(parents=True)
    (d / "lbl@dk0_2,dk0_0.nfc").write_text(changed)
    put_base(e, d / "lbl@dk0_2,dk0_0.nfc")
    capsys.readouterr()
    assert pull(e, pair=["dk0/2:dk0/0"]) == 0
    cap = capsys.readouterr()
    assert cap.out == "cards-pull lbl dk0/2,dk0/0: 1 keys changed\n  Block 5\n"
    assert not re.search(r"[0-9A-Fa-f]{2} [0-9A-Fa-f]{2}", cap.out + cap.err)
    assert (e.keys.read_bytes(), e.keys.stat().st_mode) == (kbytes, kmode)
    assert (e.cards / "lbl.nfc").read_text() == changed.rstrip("\n") + "\n"
    assert e.meta()["keys"] == "stripped"


def test_pull_main_entry(tmp_path, capsys):
    e = replayed(tmp_path)
    capsys.readouterr()
    rc = hr.main(
        [
            "--config", e.cfgp,
            "--rules", str(hr.CFG_DIR / "rules.toml"),
            "--cards-dir", str(e.cards),
            "--cards-pull", "lbl",
            "--from", str(e.res),
            "--pair", PAIR,
        ]
    )  # fmt: skip
    assert rc == 0
    assert capsys.readouterr().out == (
        "cards-pull lbl dk0/1,dk0/0: 1 keys changed\n  Counter 2\n"
    )
    assert b"Counter 2: 2" in (e.cards / "lbl.nfc").read_bytes()


def _uid(t):
    return t.replace("UID: 04 51 5C FA 6F 73 81", "UID: 04 51 5C FA 6F 73 82")


REFUSALS = {
    "other_uid": (_uid, "refused: the changed copy is of another card"),
    "same_as_dump": (
        lambda t: t.replace("Counter 2: 2", "Counter 2: 1"),
        "refused: the changed copy equals the dump",
    ),
    "non_ascii": (lambda t: t + "é\n", "refused: the changed copy is not plain text"),
    "carriage_return": (
        lambda t: t.replace("\n", "\r\n"),
        "refused: the changed copy is not plain text",
    ),
    "unknown_line": (
        lambda t: t + "Secret: A1B2C3D4E5F6\n",
        "refused: the changed copy holds key bytes",
    ),
    "binary": (lambda t: "\x00\x01", "refused: the changed copy is not plain text"),
    "empty": (lambda t: "", "refused: the changed copy holds key bytes"),
}


@pytest.mark.parametrize("how", sorted(REFUSALS))
def test_pull_refuses_tampered_copy(tmp_path, capsys, how):
    e = replayed(tmp_path)
    fn, err = REFUSALS[how]
    text = copy_of(e).read_text()
    copy_of(e).write_bytes(fn(text).encode("utf-8"))
    before = e.snapshot()
    capsys.readouterr()
    assert pull(e) == 2
    cap = capsys.readouterr()
    assert (cap.out, cap.err) == ("", err + "\n")
    assert e.snapshot() == before


def test_pull_refuses_copy_that_is_not_a_file(tmp_path, capsys):
    e = replayed(tmp_path)
    real = tmp_path / "elsewhere.nfc"
    real.write_bytes(copy_of(e).read_bytes())
    copy_of(e).unlink()
    os.symlink(real, copy_of(e))
    before = e.snapshot()
    capsys.readouterr()
    assert pull(e) == 2
    assert (
        capsys.readouterr().err == "refused: the changed copy is not a regular file\n"
    )
    assert e.snapshot() == before


def test_pull_refuses_bad_repo_files(tmp_path, capsys):
    e = replayed(tmp_path)
    toml_p, nfc_p = e.cards / "lbl.card.toml", e.cards / "lbl.nfc"
    good_toml, good_nfc = toml_p.read_bytes(), nfc_p.read_bytes()
    bad = {
        "sha": (
            nfc_p,
            good_nfc + b"# edited\n",
            "refused: cards/lbl.nfc does not match its sha256",
        ),
        "toml": (
            toml_p,
            b"not = [valid",
            "refused: cards/lbl.card.toml cannot be rewritten",
        ),
        "extra_key": (
            toml_p,
            good_toml + b"\n[other]\nx = 1\n",
            "refused: cards/lbl.card.toml cannot be rewritten",
        ),
        "extra_root": (
            toml_p,
            b'extra = "x"\n' + good_toml,
            "refused: cards/lbl.card.toml cannot be rewritten",
        ),
    }
    for name, (p, data, err) in bad.items():
        p.write_bytes(data)
        before = e.snapshot()
        capsys.readouterr()
        assert pull(e) == 2, name
        assert capsys.readouterr().err == err + "\n", name
        assert e.snapshot() == before, name
        p.write_bytes(good_toml if p == toml_p else good_nfc)
    # the dump a symlink
    real = tmp_path / "real.nfc"
    real.write_bytes(good_nfc)
    nfc_p.unlink()
    os.symlink(real, nfc_p)
    capsys.readouterr()
    assert pull(e) == 2
    assert capsys.readouterr().err == "refused: cards/lbl.nfc is not a regular file\n"
    assert real.read_bytes() == good_nfc


@pytest.mark.parametrize("nth", [1, 2])
def test_pull_failed_write_rolls_back(tmp_path, capsys, monkeypatch, nth):
    e = replayed(tmp_path)
    before = e.snapshot()
    calls = []
    real = os.replace

    def flaky(a, b, *x, **k):
        calls.append(b)
        if len(calls) == nth:
            raise OSError(28, "injected")
        return real(a, b, *x, **k)

    monkeypatch.setattr(cc.os, "replace", flaky)
    capsys.readouterr()
    rc = pull(e)
    cap = capsys.readouterr()
    monkeypatch.undo()
    assert rc == 1
    assert (cap.out, cap.err) == ("", "cards-pull failed: cards/lbl left unchanged\n")
    assert e.snapshot() == before


def test_pull_restore_failure_is_reported(tmp_path, capsys, monkeypatch):
    e = replayed(tmp_path)
    real = os.replace
    n = []

    def flaky(a, b, *x, **k):
        n.append(b)
        if len(n) >= 2:
            raise OSError(5, "injected")
        return real(a, b, *x, **k)

    monkeypatch.setattr(cc.os, "replace", flaky)
    capsys.readouterr()
    assert pull(e) == 1
    assert capsys.readouterr().err == (
        "cards-pull failed: cards/lbl.nfc may be damaged, restore it from git\n"
    )
    monkeypatch.undo()
    assert tomllib.loads((e.cards / "lbl.card.toml").read_text())["label"] == "lbl"


def _emv_env(tmp: Path, copy_extra: str) -> Env:
    e = Env(tmp)
    e.card("lbl", base.EMV)
    (e.res / "cards-changed").mkdir(parents=True)
    copy_of(e).write_text(base.EMV + copy_extra)
    put_base(e, copy_of(e))
    return e


def test_pull_refuses_unmasked_personal_digits(tmp_path, capsys):
    e = _emv_env(
        tmp_path / "a",
        "Application AID: A0 00 00 00 03 10 10\nPAN: 4000 1234 5678 9010\n",
    )
    before = e.snapshot()
    capsys.readouterr()
    assert pull(e) == 2
    cap = capsys.readouterr()
    assert (cap.out, cap.err) == (
        "",
        "refused: the changed copy holds personal digits\n",
    )
    assert e.snapshot() == before
    # the same type with only masked lines is pulled
    e = _emv_env(tmp_path / "b", "Application AID: A0 00 00 00 03 10 10\n")
    assert pull(e) == 0
    assert capsys.readouterr().out == (
        "cards-pull lbl dk0/1,dk0/0: 1 keys changed\n  Application AID\n"
    )


def test_pull_refuses_leftover_temp_file_and_keeps_modes(tmp_path, capsys):
    e = replayed(tmp_path)
    tmp = e.cards / ".lbl.nfc.tmp"
    (tmp_path / "victim").write_text("keep")
    os.symlink(tmp_path / "victim", tmp)
    before = e.snapshot()
    capsys.readouterr()
    assert pull(e) == 2
    assert capsys.readouterr().err == (
        "refused: a previous write did not finish: .lbl.nfc.tmp\n"
    )
    assert e.snapshot() == before
    assert (tmp_path / "victim").read_text() == "keep"
    tmp.unlink()
    for n in ("lbl.nfc", "lbl.card.toml"):
        os.chmod(e.cards / n, 0o640)
    assert pull(e) == 0
    for n in ("lbl.nfc", "lbl.card.toml"):
        assert os.stat(e.cards / n).st_mode & 0o777 == 0o640


def test_pull_names_sorted_and_duplicates_once(tmp_path, capsys):
    e = replayed(tmp_path)
    text = copy_of(e).read_text()
    text = text.replace("Counter 2: 2\n", "Counter 2: 2\nCounter 2: 3\n")
    text = text.replace("Page 4: 03 0B D1 01", "Page 4: 03 0B D1 02")
    copy_of(e).write_text(text + "\n\n")
    capsys.readouterr()
    assert pull(e) == 0
    assert capsys.readouterr().out == (
        "cards-pull lbl dk0/1,dk0/0: 2 keys changed\n  Counter 2\n  Page 4\n"
    )
    assert (e.cards / "lbl.nfc").read_bytes() == text.encode()  # one trailing newline


def test_pull_wrong_write_and_interrupt_roll_back(tmp_path, capsys, monkeypatch):
    e = replayed(tmp_path)
    before = e.snapshot()
    real = cc._atomic
    n = []

    def short(path, text):  # the second write lands truncated
        n.append(path)
        real(path, text[:-3] if len(n) == 2 else text)

    monkeypatch.setattr(cc, "_atomic", short)
    capsys.readouterr()
    assert pull(e) == 1
    assert capsys.readouterr().err == "cards-pull failed: cards/lbl left unchanged\n"
    assert e.snapshot() == before
    monkeypatch.undo()
    calls = []
    real_replace = os.replace

    def interrupt(a, b, *x, **k):
        calls.append(b)
        if len(calls) == 2:
            raise KeyboardInterrupt
        return real_replace(a, b, *x, **k)

    monkeypatch.setattr(cc.os, "replace", interrupt)
    with pytest.raises(KeyboardInterrupt):
        pull(e)
    monkeypatch.undo()
    assert e.snapshot() == before
    assert sorted(p.name for p in e.cards.iterdir()) == ["lbl.card.toml", "lbl.nfc"]


def test_pull_refuses_oversized_copy(tmp_path, capsys):
    e = replayed(tmp_path)
    copy_of(e).write_text(copy_of(e).read_text() + "# " + "x" * (1 << 20) + "\n")
    before = e.snapshot()
    capsys.readouterr()
    assert pull(e) == 2
    assert capsys.readouterr().err == "refused: the changed copy is too large\n"
    assert e.snapshot() == before


def test_pull_output_guard_refuses_a_key_like_name(tmp_path, capsys, monkeypatch):
    """Defence in depth: a changed line named like key bytes is never printed or pulled."""
    monkeypatch.setattr(cards, "is_stripped", lambda text, rules=None: True)
    for name in ("A1B2C3D4E5F6", "A1 B2 C3 D4 E5 F6", "Key_A"):
        e = replayed(tmp_path / name.replace(" ", "_").replace("_", "x"))
        copy_of(e).write_text(copy_of(e).read_text() + f"{name}: 00\n")
        before = e.snapshot()
        capsys.readouterr()
        assert pull(e) == 2
        cap = capsys.readouterr()
        assert (cap.out, cap.err) == ("", "refused: the changed copy holds key bytes\n")
        assert e.snapshot() == before


def test_pull_prints_real_header_names(tmp_path, capsys):
    e = _emv_env(tmp_path, "T1...Tk: 00\nATS: 05\n")
    capsys.readouterr()
    assert pull(e) == 0
    assert capsys.readouterr().out == (
        "cards-pull lbl dk0/1,dk0/0: 2 keys changed\n  ATS\n  T1...Tk\n"
    )


def test_pull_requires_the_base_of_the_current_dump(tmp_path, capsys):
    e = replayed(tmp_path)
    # a second copy made from the same dump, for the other pair
    d = e.res / "cards-changed"
    b_name = "lbl@dk0_2,dk0_0.nfc"
    (d / b_name).write_text(
        copy_of(e).read_text().replace("Page 4: 03 0B D1 01", "Page 4: 03 0B D1 09")
    )
    put_base(e, d / b_name)
    assert pull(e) == 0
    after_a = e.snapshot()
    capsys.readouterr()
    assert pull(e, pair=["dk0/2:dk0/0"]) == 2
    cap = capsys.readouterr()
    assert (cap.out, cap.err) == (
        "",
        "cards/lbl.nfc changed since this copy was made: replay again\n",
    )
    assert e.snapshot() == after_a


def test_pull_refuses_a_missing_or_malformed_base(tmp_path, capsys):
    e = replayed(tmp_path)
    base_p = copy_of(e).with_name(NAME + ".base")
    good = base_p.read_bytes()
    sha = good.decode().strip()
    other = tmp_path / "other"
    other.write_bytes(good)
    shapes = {
        "missing": None,
        "empty": b"",
        "upper": sha.upper().encode() + b"\n",
        "short": sha[:63].encode() + b"\n",
        "long": sha.encode() + b"0\n",
        "two_lines": good + good,
        "spaces": b" " + good,
        "binary": b"\xff" * 65,
        "symlink": "link",
    }
    before = e.snapshot()
    for how, data in shapes.items():
        base_p.unlink(missing_ok=True)
        if data == "link":
            os.symlink(other, base_p)
        elif data is not None:
            base_p.write_bytes(data)
        capsys.readouterr()
        assert pull(e) == 2, how
        cap = capsys.readouterr()
        assert (cap.out, cap.err) == ("", f"{NAME}: no base recorded\n"), how
        assert e.snapshot() == before, how
    base_p.unlink(missing_ok=True)
    base_p.write_bytes(good)
    assert pull(e) == 0


def _card_toml_variants(text: str) -> dict:
    root = text.split("\n[[")[0]
    return {
        "schema": text.replace("schema = 1", "schema = 2"),
        "label": text.replace('label = "lbl"', 'label = "other"'),
        "type": text.replace('type = "NTAG215"', 'type = "NTAG216"'),
        "keys": text.replace('keys = "none"', "keys = 5"),
        "sensitivity": text.replace('sensitivity = "personal"', 'sensitivity = "x"'),
        "date": text.replace('date = "2026-11-21"', 'date = "2026-13-45"'),
        "read_list_of_int": root + "\nread = [1]\n",
        "replay_int": root + "\nreplay = 5\n",
        "read_bad_row": root + "\n[[read]]\nradio = 1\n",
    }


def test_pull_judges_the_card_file_values(tmp_path, capsys):
    e = replayed(tmp_path)
    p = e.cards / "lbl.card.toml"
    good = p.read_text()
    assert "schema = 2" not in good
    for how, text in _card_toml_variants(good).items():
        assert text != good, how
        p.write_text(text)
        before = e.snapshot()
        capsys.readouterr()
        assert pull(e) == 2, how
        cap = capsys.readouterr()
        assert (cap.out, cap.err) == (
            "",
            "refused: cards/lbl.card.toml cannot be rewritten\n",
        ), how
        assert e.snapshot() == before, how


def test_pull_refuses_a_committed_dump_with_key_bytes(tmp_path, capsys):
    e = Env(tmp_path)
    e.card("lbl", wr.classic_text(), keys="stripped")  # the committed dump holds keys
    public, _ = cards.strip(wr.classic_text(), RULES)
    d = e.res / "cards-changed"
    d.mkdir(parents=True)
    row = re.search(r"(?m)^Block 5: .*$", public).group(0)
    (d / "lbl@dk0_2,dk0_0.nfc").write_text(
        public.replace(row, "Block 5: " + " ".join(["7E"] * 16))
    )
    put_base(e, d / "lbl@dk0_2,dk0_0.nfc")
    before = e.snapshot()
    capsys.readouterr()
    assert pull(e, pair=["dk0/2:dk0/0"]) == 2
    cap = capsys.readouterr()
    assert (cap.out, cap.err) == ("", "refused: cards/lbl.nfc holds key bytes\n")
    assert e.snapshot() == before


COMBINED = [
    ("profile", "NAME", "--profile"),
    ("profiles", "p.toml", "--profiles"),
    ("resume", True, "--resume"),
    ("soak_minutes", 1.0, "--soak-minutes"),
    ("soak_write", "write:x", "--soak-write"),
    ("conformance", True, "--conformance"),
    ("conformance_runs", 2, "--conformance-runs"),
    ("conformance_only", True, "--conformance-only"),
    ("conformance_logs", "d", "--conformance-logs"),
    ("matrix", True, "--matrix"),
    ("write", True, "--write"),
    ("write_refusal", True, "--write-refusal"),
    ("pingpong", 3, "--pingpong"),
    ("generations", 3, "--generations"),
    ("repeat", 2, "--repeat"),
    ("mode", "write", "--mode"),
    ("mode", "cards-replay", "--mode"),
    ("only", ["a"], "--only"),
    ("case", ["a"], "--case"),
    ("board", ["dk0"], "--board"),
    ("caps", "c.json", "--caps"),
    ("list", True, "--list"),
    ("manual_reader", ["x"], "--manual-reader"),
    ("manual_card", ["x"], "--manual-card"),
    ("card_type", "t", "--card-type"),
    ("provenance", "p", "--provenance"),
    ("cards_record", True, "--cards-record"),
    ("cards_update", True, "--cards-update"),
    ("no_dedupe", True, "--no-dedupe"),
    ("read_timeout", 5, "--read-timeout"),
]


@pytest.mark.parametrize("attr,value,flag", COMBINED)
def test_pull_cannot_be_combined(tmp_path, capsys, attr, value, flag):
    e = replayed(tmp_path)
    before = e.snapshot()
    capsys.readouterr()
    assert pull(e, **{attr: value}) == 2
    cap = capsys.readouterr()
    assert (cap.out, cap.err) == ("", f"--cards-pull cannot be combined with {flag}\n")
    assert e.snapshot() == before


def test_pull_keeps_classic_keys(tmp_path, capsys):
    from nfchw.cases.cards import render_card_meta

    e = rep.Env(tmp_path)
    public = cards.strip(wr.classic_text(), RULES)[0]
    e.card("lbl", public, keys="stripped")
    toml_p = e.cards / "lbl.card.toml"
    meta = tomllib.loads(toml_p.read_text())
    meta["classic_keys"] = "0:AB,1:A,4:B"
    toml_p.write_text(render_card_meta(meta))
    line = 'classic_keys = "0:AB,1:A,4:B"\n'
    assert line in toml_p.read_text()
    copy = copy_of(e)
    copy.parent.mkdir(parents=True, exist_ok=True)
    copy.write_text(public.replace("Block 1: 10 11 12", "Block 1: 10 11 13"))
    put_base(e, copy)
    capsys.readouterr()
    assert pull(e) == 0, capsys.readouterr().err
    text = toml_p.read_text()
    assert line in text
    assert tomllib.loads(text)["classic_keys"] == "0:AB,1:A,4:B"
    assert b"Block 1: 10 11 13" in (e.cards / "lbl.nfc").read_bytes()
