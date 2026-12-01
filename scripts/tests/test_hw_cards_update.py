# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later
"""The update policy of the card clone: a label that already has a dump is refreshed, refused
or, with --cards-update, replaced. Fake shell only; every key is a made-up value."""

import hashlib
import re
import sys
import tomllib
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import hw_replay as hr  # noqa: E402
import test_hw_replay as base  # noqa: E402
import test_hw_replay_write as wr  # noqa: E402
from nfchw import cards  # noqa: E402
from nfchw.cases import cards as cc  # noqa: E402
from nfchw.cases import common  # noqa: E402
from test_hw_cards_clone import DESFIRE, NTAG, P4, PROMPT, Env, forms, full  # noqa: E402

RULES = base.RULES
CHANGED = P4.replace("Page 4: 01 02 03 04", "Page 4: 0A 0B 0C 0D")
OLD_KEY, NEW_KEY = "A1 B2 C3 D4 E5 F6", "A1 B2 C3 D4 E5 F7"
CLASSIC = {"card_type": "Mifare Classic"}
REPLAY = """
[[replay]]
card_radio = "nfc-ce"
reader_radio = "nfc-st25r"
result = "PASS"
rules = []
device_verify = "equal"
card_changed = false
case_id = "card-replay:cards/lbl.nfc@dk0/1,dk0/0"
date = "2026-11-21"
commit = "abc1234"
"""
BAD = "unexpected"


@pytest.fixture(autouse=True)
def _stamp(monkeypatch):
    monkeypatch.setattr(hr, "_commit", lambda: "abc1234")
    monkeypatch.setattr(hr, "_today", lambda: "2026-11-21")
    monkeypatch.setattr(common, "_wall_now", lambda: 1.0)


def later(monkeypatch, commit="def5678", today="2026-12-01"):
    monkeypatch.setattr(hr, "_commit", lambda: commit)
    monkeypatch.setattr(hr, "_today", lambda: today)


def with_replay(e) -> list:
    p = e.cards / "lbl.card.toml"
    p.write_text(p.read_text() + REPLAY)
    return tomllib.loads(REPLAY)["replay"]


def classic_tag(key=OLD_KEY):
    return wr.classic_text().replace(OLD_KEY, key)


def cloned(tmp_path, tag=P4, **kw):
    """An Env whose label `lbl` holds a dump written by a first, successful clone."""
    e = Env(tmp_path)
    e.w.tag = full(tag) if tag.startswith(base.HDR) and "Classic" not in tag else tag
    assert e.run(["", ""], **kw) == 0
    return e


def refused(e, msg, *, rc=1, **kw):
    """One run that must end in `msg` on every row and change no file."""
    keep, n = e.snapshot(), len(e.prompts)
    assert e.run(["", ""], **kw) == rc
    assert e.rows() == [("dk0/0", "ERROR", msg), ("dk0/2", "ERROR", msg)]
    assert e.snapshot() == keep and e.d0.files == {}
    return n


def test_same_sha_refreshes_reads_only(tmp_path, monkeypatch):
    e = cloned(tmp_path)
    replay = with_replay(e)
    before, meta, n = e.snapshot(), e.meta(), len(e.prompts)
    later(monkeypatch)
    assert e.run(["", "skip"], provenance=None) == 0
    assert e.prompts[n:] == [PROMPT, PROMPT]  # no provenance question
    after = e.meta()
    assert (e.cards / "lbl.nfc").read_bytes() == before["lbl.nfc"]
    for k in "schema label type protocol provenance sensitivity sha256 keys commit date".split():
        assert after[k] == meta[k]
    assert (after["commit"], after["date"]) == ("abc1234", "2026-11-21")
    assert after["replay"] == replay
    assert after["read"] == [
        dict(
            radio="nfc-st25r",
            result="PASS",
            case_id="card-clone:cards/lbl.nfc@-,dk0/0",
            agrees_with=[],
        ),
        dict(
            radio="nfc-pn7160",
            result="SKIP",
            reason="operator skipped this reader",
            case_id="card-clone:cards/lbl.nfc@-,dk0/2",
            agrees_with=[],
        ),
    ]
    assert e.snapshot().keys() == before.keys() and e.d0.files == {}
    assert e.run(["", ""], provenance=None) == 0  # once more: still one table each
    assert [r["radio"] for r in e.meta()["read"]] == ["nfc-st25r", "nfc-pn7160"]
    assert e.meta()["replay"] == replay


def test_differs_from_committed_is_fail_without_update(tmp_path):
    e = cloned(tmp_path)
    keep = e.snapshot()
    e.w.tag = full(CHANGED)
    assert e.run(["", ""]) == 1
    msg = "differs from the committed dump"
    assert e.rows() == [("dk0/0", "FAIL", msg), ("dk0/2", "FAIL", msg)]
    assert e.snapshot() == keep and e.d0.files == {}


def test_update_rewrites_dump_sha_and_drops_replay(tmp_path, monkeypatch):
    e = cloned(tmp_path)
    with_replay(e)
    old = e.meta()
    later(monkeypatch)
    e.w.tag = full(CHANGED)
    n = len(e.prompts)
    assert e.run(["", ""], provenance=None, cards_update=True) == 0
    assert e.prompts[n:] == [PROMPT, PROMPT]
    nfc = e.cards / "lbl.nfc"
    assert nfc.read_text() == full(CHANGED)
    m = e.meta()
    assert m["sha256"] == hashlib.sha256(nfc.read_bytes()).hexdigest() != old["sha256"]
    assert (m["commit"], m["date"]) == ("def5678", "2026-12-01")
    for k in "schema label type protocol provenance sensitivity keys".split():
        assert m[k] == old[k]
    assert "replay" not in m
    assert [(r["radio"], r["result"], r["agrees_with"]) for r in m["read"]] == [
        ("nfc-st25r", "PASS", ["nfc-pn7160"]),
        ("nfc-pn7160", "PASS", ["nfc-st25r"]),
    ]
    assert e.files() == ["lbl.card.toml", "lbl.nfc"]
    # --provenance replaces the text only when the text changed
    e.w.tag = full(P4)
    assert e.run(["", ""], provenance="moved", cards_update=True) == 0
    assert e.meta()["provenance"] == "moved"
    assert e.run(["", ""], provenance="again", cards_update=True) == 0
    assert e.meta()["provenance"] == "moved"  # same dump: provenance stays


def test_update_with_the_same_dump_is_the_same_dump_case(tmp_path, monkeypatch):
    e = cloned(tmp_path)
    replay = with_replay(e)
    keep = e.snapshot()
    later(monkeypatch)
    assert e.run(["", ""], provenance=None, cards_update=True) == 0
    assert e.snapshot()["lbl.nfc"] == keep["lbl.nfc"]
    m = e.meta()
    assert (m["commit"], m["date"], m["replay"]) == ("abc1234", "2026-11-21", replay)


def test_update_replaces_the_key_file_entry(tmp_path, monkeypatch, capsys):
    e = Env(tmp_path)
    cards.save_keys(e.keys, "lbl", {"keys_file": [DESFIRE]})
    e.w.tag = classic_tag()
    assert e.run(["", ""], **CLASSIC) == 0
    replay = with_replay(e)
    stored = cards.load_keys(e.keys)["lbl"]
    assert stored["keys_file"] == [DESFIRE] and len(stored["classic"]) == 5
    capsys.readouterr()
    e.w.tag = classic_tag(NEW_KEY)
    assert cards.strip(e.w.tag, RULES)[0] == cards.strip(classic_tag(), RULES)[0]
    keep = e.snapshot()
    assert e.run(["", ""], **CLASSIC) == 1
    msg = "keys differ from keys.local.toml"
    assert e.rows() == [("dk0/0", "FAIL", msg), ("dk0/2", "FAIL", msg)]
    assert e.snapshot() == keep
    out = e.outputs(capsys.readouterr())
    for secret in forms("A1B2C3D4E5F6") + forms("A1B2C3D4E5F7"):
        assert secret not in out
    later(monkeypatch)
    sha, nfc = e.meta()["sha256"], (e.cards / "lbl.nfc").read_bytes()
    assert e.run(["", ""], cards_update=True, provenance=None, **CLASSIC) == 0
    now = cards.load_keys(e.keys)["lbl"]
    assert now["keys_file"] == [DESFIRE]
    assert set(now["classic"]) == set(stored["classic"])
    for pair in now["classic"].values():
        assert pair.startswith("A1B2C3D4E5F7:") and "E5F6" not in pair
    assert (e.cards / "lbl.nfc").read_bytes() == nfc and e.meta()["sha256"] == sha
    m = e.meta()
    assert m["replay"] == replay and (m["commit"], m["date"]) == (
        "abc1234",
        "2026-11-21",
    )
    assert [r["result"] for r in m["read"]] == ["PASS", "PASS"]
    out = e.outputs(capsys.readouterr())
    for secret in forms("A1B2C3D4E5F6") + forms("A1B2C3D4E5F7"):
        assert secret not in out


def test_sha_mismatch_is_error_even_with_update(tmp_path):
    e = cloned(tmp_path)
    p = e.cards / "lbl.nfc"
    p.write_text(p.read_text().replace("Page 4: 01", "Page 4: 02"))
    for update in (False, True):
        n = refused(e, "cards/lbl.nfc does not match its sha256", cards_update=update)
        assert e.prompts[n:] == []  # refused before any prompt


def _toml(e, edit):
    p = e.cards / "lbl.card.toml"
    p.write_text(edit(p.read_text()))


def _drop(name):
    return lambda t: re.sub(rf"(?m)^{name} = .*\n", "", t)


def _orphan(e):
    (e.cards / "lbl.nfc").unlink()


def _link(e):
    p = e.cards / "lbl.nfc"
    data = p.read_bytes()
    p.unlink()
    (e.cards / "other").write_bytes(data)
    p.symlink_to("other")


def _toml_link(e):
    p = e.cards / "lbl.card.toml"
    (e.cards / "other").write_bytes(p.read_bytes())
    p.unlink()
    p.symlink_to("other")


def _no_toml(e):
    (e.cards / "lbl.card.toml").unlink()


def _big_dump(e):
    p = e.cards / "lbl.nfc"
    with open(p, "ab") as f:
        f.truncate((8 << 20) + 1)


def _big_toml(e):
    _toml(e, lambda t: t + "# " + "x" * (1 << 20) + "\n")


def _not_text(e):
    p = e.cards / "lbl.nfc"
    p.write_bytes(p.read_bytes() + b"\xff\n")
    sha = hashlib.sha256(p.read_bytes()).hexdigest()
    _toml(e, lambda t: re.sub(r'sha256 = ".*"', f'sha256 = "{sha}"', t))


COMMITTED = {
    "dump-too-big": (_big_dump, "cards/lbl.nfc is larger than 8 MiB"),
    "toml-too-big": (_big_toml, "cards/lbl.card.toml is not valid"),
    "dump-not-text": (_not_text, "cards/lbl.nfc is not valid text"),
    "toml-symlink": (_toml_link, "cards/lbl.card.toml is not valid"),
    "orphan-toml": (_orphan, "cards/lbl.card.toml exists without cards/lbl.nfc"),
    "symlink": (_link, "cards/lbl.nfc is not a regular file"),
    "no-toml": (_no_toml, "cards/lbl.card.toml is missing"),
    "unknown-key": (
        lambda e: _toml(e, lambda t: "extra = 1\n" + t),
        "cards/lbl.card.toml is not valid",
    ),
    "no-sha": (
        lambda e: _toml(e, _drop("sha256")),
        "cards/lbl.card.toml is not valid",
    ),
    "other-label": (
        lambda e: _toml(e, lambda t: t.replace('label = "lbl"', 'label = "xyz"')),
        "cards/lbl.card.toml is not valid",
    ),
    "schema-2": (
        lambda e: _toml(e, lambda t: t.replace("schema = 1", "schema = 2")),
        "cards/lbl.card.toml is not valid",
    ),
    "schema-true": (
        lambda e: _toml(e, lambda t: t.replace("schema = 1", "schema = true")),
        "cards/lbl.card.toml is not valid",
    ),
    "schema-float": (
        lambda e: _toml(e, lambda t: t.replace("schema = 1", "schema = 1.0")),
        "cards/lbl.card.toml is not valid",
    ),
    "int-provenance": (
        lambda e: _toml(e, lambda t: re.sub(r'provenance = ".*"', "provenance = 7", t)),
        "cards/lbl.card.toml is not valid",
    ),
    "replay-float": (
        lambda e: _toml(e, lambda t: t + "\n[[replay]]\nrate = 1.5\n"),
        "cards/lbl.card.toml has a replay table that cannot be rewritten",
    ),
    "bad-sha": (
        lambda e: _toml(e, lambda t: re.sub(r'sha256 = ".*"', 'sha256 = "xyz"', t)),
        "cards/lbl.card.toml is not valid",
    ),
    "read-not-tables": (
        lambda e: _toml(e, lambda t: t[: t.index("[[read]]")] + "read = [1]\n"),
        "cards/lbl.card.toml is not valid",
    ),
    "replay-odd-key": (
        lambda e: _toml(e, lambda t: t + '\n[[replay]]\n"a b" = 1\n'),
        "cards/lbl.card.toml has a replay table that cannot be rewritten",
    ),
    "replay-not-tables": (
        lambda e: _toml(
            e, lambda t: t.replace("[[read]]", "replay = [1]\n\n[[read]]", 1)
        ),
        "cards/lbl.card.toml is not valid",
    ),
}


@pytest.mark.parametrize("case", sorted(COMMITTED))
@pytest.mark.parametrize("update", [False, True])
def test_unexpected_committed_state_refuses_before_any_read(tmp_path, case, update):
    e = cloned(tmp_path)
    edit, msg = COMMITTED[case]
    edit(e)
    n = refused(e, msg, cards_update=update)
    assert e.prompts[n:] == [] and e.keys.exists() is False


def test_card_toml_that_is_not_toml_is_refused_by_the_planner(tmp_path, capsys):
    e = cloned(tmp_path)
    _toml(e, lambda t: t + "\n= [\n")
    keep = e.snapshot()
    capsys.readouterr()
    for update in (False, True):
        assert e.run(["", ""], cards_update=update) == 2
        assert "cards/lbl.card.toml: not valid TOML" in capsys.readouterr().err
        assert e.snapshot() == keep and e.d0.files == {}


def test_reclone_of_keyed_ntag_read_as_zeros_is_same(tmp_path, monkeypatch):
    e = Env(tmp_path)
    pwd0 = full(wr.ul_text("NTAG215", pwd="00000000"))
    e.w.tag = pwd0
    cards.save_keys(e.keys, "lbl", {"ulpwd": "11223344", "keys_file": [DESFIRE]})
    assert e.run(["", ""]) == 0
    assert cards.strip(pwd0, RULES)[1] == {}
    e.keys.write_text(
        e.keys.read_text() + "# the operator's note\n"
    )  # a rewrite drops it
    keys, dump = e.keys.read_bytes(), (e.cards / "lbl.nfc").read_bytes()
    later(monkeypatch)
    for update in (False, True):
        assert e.run(["", ""], provenance=None, cards_update=update) == 0
        assert e.rows() == [
            ("dk0/0", "PASS", "baseline read"),
            ("dk0/2", "PASS", "matches dk0/0"),
        ]
        assert e.keys.read_bytes() == keys
        assert (e.cards / "lbl.nfc").read_bytes() == dump
        assert cards.load_keys(e.keys)["lbl"]["ulpwd"] == "11223344"
        assert e.meta()["commit"] == "abc1234"
    # a read that did authenticate (its PWD is in the dump) and agrees with the entry
    e.w.tag = full(wr.ul_text("NTAG215", pwd="11223344"))
    assert e.run(["", ""], provenance=None) == 0
    assert e.keys.read_bytes() == keys and (e.cards / "lbl.nfc").read_bytes() == dump


def test_update_keeps_a_stored_password_the_read_did_not_produce(tmp_path, monkeypatch):
    e = Env(tmp_path)
    zero = wr.ul_text("NTAG215", pwd="00000000")
    e.w.tag = full(zero)
    cards.save_keys(e.keys, "lbl", {"ulpwd": "11223344", "keys_file": [DESFIRE]})
    assert e.run(["", ""]) == 0
    # a stored UL-C key cannot sit in an NTAG dump: it does not fit
    cards.save_keys(e.keys, "lbl", {"ulc": "00112233445566778899AABBCCDDEEFF"})
    e.w.tag = full(zero.replace("Counter 2: 0", "Counter 2: 5"))
    later(monkeypatch)
    assert e.run(["", ""], provenance=None, cards_update=True) == 0
    assert "Counter 2: 5" in (e.cards / "lbl.nfc").read_text()
    assert cards.load_keys(e.keys)["lbl"] == {
        "ulpwd": "11223344",
        "keys_file": [DESFIRE],
    }


def test_produced_key_that_differs_or_is_not_stored_is_a_difference(tmp_path, capsys):
    e = Env(tmp_path)
    plain = full(wr.ul_text("NTAG215", pwd="00000000"))
    e.w.tag = plain
    assert e.run(["", ""]) == 0
    assert not e.keys.exists()
    capsys.readouterr()
    e.w.tag = full(wr.ul_text("NTAG215", pwd="55667788"))
    assert cards.strip(e.w.tag, RULES)[0] == cards.strip(plain, RULES)[0]
    msg = "keys differ from keys.local.toml"
    for stored in (None, "11223344"):  # not stored at all, then stored but different
        if stored:
            cards.save_keys(e.keys, "lbl", {"ulpwd": stored})
        keep = e.snapshot()
        assert e.run(["", ""]) == 1
        assert e.rows() == [("dk0/0", "FAIL", msg), ("dk0/2", "FAIL", msg)]
        assert e.snapshot() == keep
        out = e.outputs(capsys.readouterr())
        for secret in ("55667788", "55 66 77 88", "11223344", "11 22 33 44"):
            assert secret not in out
    assert e.run(["", ""], cards_update=True, provenance=None) == 0
    assert cards.load_keys(e.keys)["lbl"] == {"ulpwd": "55667788"}
    assert e.meta()["keys"] == "stripped"  # was "none" before the password was read


def test_classic_halves_are_compared_half_by_half(tmp_path, monkeypatch):
    e = Env(tmp_path)
    e.w.tag = classic_tag()
    assert e.run(["", ""], **CLASSIC) == 0
    # a read that produced key A only (key B not read) agrees with the stored pairs
    only_a = classic_tag().replace("69 0A 1B 2C 3D 4E 5F", "69 ?? ?? ?? ?? ?? ??")
    produced = cards.strip(only_a, RULES)[1]["classic"]
    assert set(produced.values()) == {"A1B2C3D4E5F6:"}
    e.w.tag = only_a
    keys = e.keys.read_bytes()
    later(monkeypatch)
    assert e.run(["", ""], provenance=None, **CLASSIC) == 0
    assert e.keys.read_bytes() == keys
    e.w.tag = only_a.replace(OLD_KEY, NEW_KEY)  # the half it produced differs
    keep = e.snapshot()
    assert e.run(["", ""], provenance=None, **CLASSIC) == 1
    assert e.rows()[0][2] == "keys differ from keys.local.toml"
    assert e.snapshot() == keep


def test_classic_block_that_is_not_stored_is_a_difference(tmp_path):
    e = Env(tmp_path)
    e.w.tag = classic_tag()
    assert e.run(["", ""], **CLASSIC) == 0
    stored = cards.load_keys(e.keys)["lbl"]["classic"]
    cards.save_keys(e.keys, "lbl", {"classic": {"3": stored["3"]}}, replace=True)
    keep = e.snapshot()
    assert e.run(["", ""], provenance=None, **CLASSIC) == 1
    assert e.rows()[0][2] == "keys differ from keys.local.toml"
    assert e.snapshot() == keep


def test_update_to_another_card_type_refreshes_the_type(tmp_path, monkeypatch):
    e = Env(tmp_path)
    e.w.tag = full(wr.ul_text("NTAG215", pwd="00000000"))
    assert e.run(["", ""]) == 0
    assert e.meta()["type"] == "NTAG215"
    e.w.tag = full(wr.ul_text("NTAG213", pwd="00000000"))
    later(monkeypatch)
    assert e.run(["", ""], provenance=None, cards_update=True) == 0
    assert (e.meta()["type"], e.meta()["protocol"]) == ("NTAG213", NTAG)


@pytest.mark.parametrize("row7", ["absent", "unread"])
def test_update_drops_stored_keys_that_no_longer_fit(tmp_path, monkeypatch, row7):
    e = Env(tmp_path)
    e.w.tag = classic_tag()
    assert e.run(["", ""], **CLASSIC) == 0
    stored = cards.load_keys(e.keys)["lbl"]["classic"]
    mine = {"3": stored["3"], "7": stored["7"], "40": stored["3"]}  # 40: no such block
    cards.save_keys(e.keys, "lbl", {"classic": mine}, replace=True)
    tag = classic_tag().replace("Block 1: 10", "Block 1: 99")
    if row7 == "absent":  # the row of block 7 is not in the dump at all
        tag = re.sub(r"(?m)^Block 7: .*\n", "", tag)
    else:  # the row is there, read as unknown
        tag = re.sub(r"(?m)^Block 7: .*$", "Block 7: " + " ".join(["??"] * 16), tag)
    if (
        row7 == "absent"
    ):  # strip refuses it: the update refuses and writes nothing
        e.w.tag = tag
        keep = e.snapshot()
        assert e.run(["", ""], provenance=None, cards_update=True, **CLASSIC) == 1
        assert {r[2] for r in e.rows()} == {"lbl: missing line 'Block 7'"}
        assert e.snapshot() == keep
        return
    produced = cards.strip(tag, RULES)[1]["classic"]
    e.w.tag = tag
    later(monkeypatch)
    assert "7" not in produced and "3" in produced
    assert e.run(["", ""], provenance=None, cards_update=True, **CLASSIC) == 0
    public = (e.cards / "lbl.nfc").read_text()
    assert "Block 1: 99" in public and e.meta()["commit"] == "def5678"
    entry = cards.load_keys(e.keys)["lbl"]
    want = {k: v for k, v in produced.items() if k != "7"} | (
        {"7": stored["7"]} if row7 == "unread" else {}
    )
    assert entry == {"classic": want} and "40" not in entry["classic"]
    assert entry["classic"]["3"] == produced["3"]
    cards.join(public, entry, RULES)  # nothing left that join would refuse


def test_first_clone_with_update_replaces_an_existing_entry(tmp_path):
    e = Env(tmp_path)
    e.w.tag = classic_tag()
    cards.save_keys(
        e.keys,
        "lbl",
        {
            "classic": {"40": "010203040506:", "3": "FFFFFFFFFFFF:"},
            "keys_file": [DESFIRE],
        },
    )
    assert e.run(["", ""], cards_update=True, **CLASSIC) == 0
    entry = cards.load_keys(e.keys)["lbl"]
    assert entry["keys_file"] == [DESFIRE]
    assert set(entry["classic"]) == {"3", "7", "11", "15", "19"}
    assert entry["classic"]["3"] == "A1B2C3D4E5F6:0A1B2C3D4E5F"
    e = Env(tmp_path / "plain")  # without the flag a first clone still merges
    e.w.tag = classic_tag()
    cards.save_keys(e.keys, "lbl", {"classic": {"40": "010203040506:"}})
    assert e.run(["", ""], **CLASSIC) == 0
    assert "40" in cards.load_keys(e.keys)["lbl"]["classic"]


def test_skipped_reader_row_is_not_failed(tmp_path):
    e = cloned(tmp_path)
    e.w.tag = full(CHANGED)
    assert e.run(["skip", ""]) == 1
    assert e.rows() == [
        ("dk0/0", "SKIP", "operator skipped this reader"),
        ("dk0/2", "FAIL", "differs from the committed dump"),
    ]


def test_readers_that_disagree_write_nothing_over_a_dump(tmp_path):
    e = cloned(tmp_path)
    keep = e.snapshot()
    e.w.tag = full(CHANGED)
    e.w.tag_mut = {("dk0", 2): ("Page 4", "0E 0F 10 11")}
    assert e.run(["", ""], cards_update=True) == 1
    assert [r[1] for r in e.rows()] == ["PASS", "FAIL"]
    assert e.snapshot() == keep


def test_failed_read_over_a_dump_touches_nothing(tmp_path):
    e = cloned(tmp_path)
    keep = e.snapshot()
    e.w.silent_read = True
    assert e.run(["", ""], cards_update=True) == 1
    assert {r[2] for r in e.rows()} == {"read timed out"}
    assert e.snapshot() == keep


def test_provenance_that_would_not_read_back_refuses_the_update(tmp_path):
    e = cloned(tmp_path)
    keep = e.snapshot()
    e.w.tag = full(CHANGED)
    assert e.run(["", ""], provenance="bad\ud800note", cards_update=True) == 1
    msg = "not written: the card.toml would not read back as written"
    assert {r[2] for r in e.rows()} == {msg}
    assert e.snapshot() == keep


def test_provenance_flag_that_is_skip_refuses_the_update(tmp_path):
    e = cloned(tmp_path)
    keep = e.snapshot()
    e.w.tag = full(CHANGED)
    assert e.run(["", ""], provenance="skip", cards_update=True) == 1
    assert {r[2] for r in e.rows()} == {"not written: no provenance given"}
    assert e.snapshot() == keep


def test_key_file_changed_during_the_run_refuses(tmp_path):
    e = Env(tmp_path)
    e.w.tag = classic_tag()
    assert e.run(["", ""], **CLASSIC) == 0
    e.w.tag = classic_tag(NEW_KEY)
    keep, other = e.snapshot(), {"n": 0}
    answers = iter(["", ""])

    def ask(_p):
        other["n"] += 1
        if other["n"] == 2:  # between the two readers, another process edits the file
            cards.save_keys(e.keys, "lbl", {"ulc": "00112233445566778899AABBCCDDEEFF"})
        return next(answers)

    rc = hr.run(
        base.mkargs(
            e.tmp,
            e.fx,
            e.cfgp,
            mode="cards-clone",
            cards=["lbl"],
            cards_dir=str(e.cards),
            card_type="Mifare Classic",
            provenance=None,
            cards_update=True,
            verbose=True,
            ask=ask,
            say=lambda t: None,
        ),
        e.shells,
    )
    assert rc == 1
    msg = "not written: keys.local.toml changed during the run"
    assert {r[2] for r in e.rows()} == {msg}
    after = e.snapshot()
    assert (
        after["lbl.nfc"] == keep["lbl.nfc"]
        and after["lbl.card.toml"] == keep["lbl.card.toml"]
    )
    assert "ulc" in cards.load_keys(e.keys)["lbl"]  # the other process's edit stays


def test_card_files_changed_during_the_run_refuse(tmp_path):
    e = cloned(tmp_path)
    e.w.tag = full(P4)
    state = {"n": 0}
    answers = iter(["", ""])

    def ask(_p):
        state["n"] += 1
        if state["n"] == 2:  # another tool records a replay between the two readers
            with_replay(e)
        return next(answers)

    args = base.mkargs(
        e.tmp, e.fx, e.cfgp, mode="cards-clone", cards=["lbl"], cards_dir=str(e.cards),
        card_type=NTAG, provenance=None, cards_update=False, verbose=True, ask=ask,
        say=lambda t: None,
    )  # fmt: skip
    keep = (e.cards / "lbl.card.toml").read_bytes()
    assert hr.run(args, e.shells) == 1
    msg = "not written: cards/lbl changed during the run"
    assert {r[2] for r in e.rows()} == {msg}
    assert (e.cards / "lbl.card.toml").read_bytes() == keep + REPLAY.encode()


def test_write_failure_rolls_back_every_file(tmp_path, monkeypatch):
    e = Env(tmp_path)
    e.w.tag = classic_tag()
    assert e.run(["", ""], **CLASSIC) == 0
    with_replay(e)
    keep = e.snapshot()
    e.w.tag = classic_tag(NEW_KEY).replace("Block 1: 10", "Block 1: 99")
    real = cc._atomic

    def boom(path, text):
        if Path(path).name == "lbl.card.toml":
            raise OSError("disk full")
        return real(path, text)

    monkeypatch.setattr(cc, "_atomic", boom)
    assert e.run(["", ""], provenance=None, cards_update=True, **CLASSIC) == 1
    assert {r[2] for r in e.rows()} == {"not written: disk full"}
    assert e.snapshot() == keep  # keys, dump and card.toml are as before
    assert [r["notes"] for r in base.results_of(e.tmp)] == [[], []]  # rollback complete


def test_rollback_removes_a_key_file_the_update_created(tmp_path, monkeypatch):
    e = Env(tmp_path)
    e.w.tag = full(wr.ul_text("NTAG215", pwd="00000000"))
    assert e.run(["", ""]) == 0 and not e.keys.exists()
    keep = e.snapshot()
    e.w.tag = full(wr.ul_text("NTAG215", pwd="55667788"))
    real = cc._atomic

    def boom(path, text):
        if Path(path).name == "lbl.card.toml":
            raise OSError("disk full")
        return real(path, text)

    monkeypatch.setattr(cc, "_atomic", boom)
    assert e.run(["", ""], provenance=None, cards_update=True) == 1
    assert {r[2] for r in e.rows()} == {"not written: disk full"}
    assert e.snapshot() == keep and not e.keys.exists()


def test_unexpected_error_in_the_policy_writes_nothing(tmp_path, monkeypatch, capsys):
    e = cloned(tmp_path)
    keep = e.snapshot()
    e.w.tag = full(CHANGED)

    def boom(*a, **k):
        raise RuntimeError("A1B2C3D4E5F6")

    monkeypatch.setattr(cc, "_atomic", boom)
    assert e.run(["", ""], cards_update=True) == 1
    assert {r[2] for r in e.rows()} == {"not written: unexpected RuntimeError"}
    assert e.snapshot() == keep
    assert "A1B2C3D4E5F6" not in e.outputs(capsys.readouterr())


def test_a_fit_check_that_cannot_decide_refuses(tmp_path, monkeypatch):
    e = Env(tmp_path)
    e.w.tag = classic_tag()
    assert e.run(["", ""], **CLASSIC) == 0
    cards.save_keys(e.keys, "lbl", {"classic": {"40": "010203040506:"}})
    keep = e.snapshot()
    e.w.tag = classic_tag(NEW_KEY)
    real = cards.join

    def odd(public, secrets, rules):
        if secrets.get("classic", {}).get("40"):
            raise ValueError("device type not supported for stripping")
        return real(public, secrets, rules)

    monkeypatch.setattr(cards, "join", odd)
    assert e.run(["", ""], provenance=None, cards_update=True, **CLASSIC) == 1
    msg = "not written: cannot tell whether a stored key fits cards/lbl.nfc"
    assert {r[2] for r in e.rows()} == {msg}
    assert e.snapshot() == keep


def test_key_file_not_ignored_by_git_refuses_the_update(tmp_path):
    e = Env(tmp_path)
    e.w.tag = classic_tag()
    assert e.run(["", ""], **CLASSIC) == 0
    keep = e.snapshot()
    (e.root / ".gitignore").write_text("cards/keys.local.toml\n")
    e.w.tag = classic_tag(NEW_KEY)
    assert e.run(["", ""], provenance=None, cards_update=True, **CLASSIC) == 1
    tmpkeys = str(e.cards / ".keys.local.toml.tmp")
    assert {r[2] for r in e.rows()} == {
        f"not written: temporary file {tmpkeys} is not ignored by git"
    }
    assert e.snapshot() == keep


def test_real_entry_main_with_cards_update(tmp_path, monkeypatch):
    e = cloned(tmp_path)
    with_replay(e)
    e.w.tag = full(CHANGED)
    monkeypatch.setattr(hr, "_open_shells_for", lambda args, cfg: e.shells)
    it = iter(["", ""])
    monkeypatch.setattr("builtins.input", lambda p="": next(it))
    argv = ["--config", e.cfgp, "--mode", "cards-clone", "--cards", "lbl"]
    argv += ["--cards-dir", str(e.cards), "--card-type", NTAG]
    argv += ["--results", str(tmp_path / "res")]
    keep = e.snapshot()
    assert hr.main(argv) == 1  # without --cards-update: refused
    assert e.snapshot() == keep
    it = iter(["", ""])
    assert hr.main(argv + ["--cards-update"]) == 0
    assert (e.cards / "lbl.nfc").read_text() == full(CHANGED)
    assert "replay" not in e.meta()


def test_first_clone_with_a_differing_stored_key_is_fail_without_the_flag(
    tmp_path, capsys
):
    msg = "keys differ from keys.local.toml"
    e = Env(tmp_path / "ntag")
    e.w.tag = full(wr.ul_text("NTAG215", pwd="55667788"))
    cards.save_keys(e.keys, "lbl", {"ulpwd": "11223344"})
    keep = e.snapshot()
    assert e.run(["", ""]) == 1
    assert e.rows() == [("dk0/0", "FAIL", msg), ("dk0/2", "FAIL", msg)]
    assert e.snapshot() == keep and e.prompts == [PROMPT, PROMPT]  # no provenance asked
    out = e.outputs(capsys.readouterr())
    assert not any(k in out for k in ("55667788", "55 66 77 88", "11223344"))
    assert e.run(["", ""], cards_update=True) == 0  # with the flag: replaced
    assert cards.load_keys(e.keys)["lbl"] == {"ulpwd": "55667788"}
    e = Env(tmp_path / "classic")  # one stored half differs
    e.w.tag = classic_tag()
    cards.save_keys(e.keys, "lbl", {"classic": {"3": "010203040506:"}})
    keep = e.snapshot()
    assert e.run(["", ""], **CLASSIC) == 1
    assert {r[2] for r in e.rows()} == {msg} and e.snapshot() == keep


def test_first_clone_adds_a_produced_field_and_keeps_the_stored_ones(tmp_path):
    e = Env(tmp_path)
    e.w.tag = classic_tag()
    produced = cards.strip(e.w.tag, RULES)[1]["classic"]
    cards.save_keys(
        e.keys, "lbl", {"classic": {"3": produced["3"]}, "keys_file": [DESFIRE]}
    )
    assert e.run(["", ""], **CLASSIC) == 0
    entry = cards.load_keys(e.keys)["lbl"]
    assert entry["classic"] == produced and entry["keys_file"] == [DESFIRE]
    e = Env(
        tmp_path / "half"
    )  # a stored key A with the key B not stored yet: B is added
    e.w.tag = classic_tag()
    cards.save_keys(
        e.keys, "lbl", {"classic": {"3": produced["3"].split(":")[0] + ":"}}
    )
    assert e.run(["", ""], **CLASSIC) == 0
    assert cards.load_keys(e.keys)["lbl"]["classic"]["3"] == produced["3"]


@pytest.mark.parametrize("fail", ["dump", "toml"])
@pytest.mark.parametrize("update", [False, True])
@pytest.mark.parametrize("had_keys", [False, True])
def test_first_clone_write_failure_rolls_back(
    tmp_path, monkeypatch, fail, update, had_keys
):
    e = Env(tmp_path)
    e.w.tag = classic_tag()
    if had_keys:
        cards.save_keys(
            e.keys, "lbl", {"classic": {"40": "010203040506:"}, "keys_file": [DESFIRE]}
        )
    keep = e.snapshot()
    real = cc._atomic
    name = "lbl.nfc" if fail == "dump" else "lbl.card.toml"

    def boom(path, text):
        if Path(path).name == name:
            raise OSError("disk full")
        return real(path, text)

    monkeypatch.setattr(cc, "_atomic", boom)
    assert e.run(["", ""], cards_update=update, **CLASSIC) == 1
    assert {r[2] for r in e.rows()} == {"not written: disk full"}
    assert e.snapshot() == keep  # key file as before (or absent), no dump, no card.toml
    assert [r["notes"] for r in base.results_of(e.tmp)] == [[], []]


def test_first_clone_key_write_failure_leaves_nothing(tmp_path, monkeypatch):
    e = Env(tmp_path)
    e.w.tag = classic_tag()
    cards.save_keys(e.keys, "lbl", {"classic": {"40": "010203040506:"}})
    keep = e.snapshot()

    def boom(*a, **k):
        raise RuntimeError("A1B2C3D4E5F6")

    monkeypatch.setattr(cc, "_atomic", boom)
    assert e.run(["", ""], **CLASSIC) == 1
    assert {r[2] for r in e.rows()} == {"not written: unexpected RuntimeError"}
    assert e.snapshot() == keep


def test_different_text_and_different_keys_together(tmp_path, monkeypatch, capsys):
    e = Env(tmp_path)
    e.w.tag = classic_tag()
    assert e.run(["", ""], **CLASSIC) == 0
    with_replay(e)
    keep = e.snapshot()
    e.w.tag = classic_tag(NEW_KEY).replace("Block 1: 10", "Block 1: 99")
    capsys.readouterr()
    assert e.run(["", ""], provenance=None, **CLASSIC) == 1
    msg = "differs from the committed dump"
    assert e.rows() == [("dk0/0", "FAIL", msg), ("dk0/2", "FAIL", msg)]
    assert e.snapshot() == keep
    out = e.outputs(capsys.readouterr())
    assert not any(k in out for k in forms("A1B2C3D4E5F7"))
    later(monkeypatch)
    assert e.run(["", ""], provenance=None, cards_update=True, **CLASSIC) == 0
    assert "Block 1: 99" in (e.cards / "lbl.nfc").read_text()
    assert "replay" not in e.meta() and e.meta()["commit"] == "def5678"
    for pair in cards.load_keys(e.keys)["lbl"]["classic"].values():
        assert pair.startswith("A1B2C3D4E5F7:")


def test_update_rewrites_classic_keys(tmp_path, monkeypatch):
    from test_hw_cards_clone import NO_B, classic_1k_text

    e = cloned(tmp_path, classic_1k_text(), **CLASSIC)
    both = ",".join(f"{s}:AB" for s in range(16))
    assert e.meta()["classic_keys"] == both
    e.w.tag = classic_1k_text({3: NO_B})  # this read knows only key A of sector 3
    later(monkeypatch)
    # without the flag: the same dump and no differing key, a refresh that leaves
    # the record as it is
    assert e.run(["", ""], provenance=None, **CLASSIC) == 0
    assert e.meta()["classic_keys"] == both
    assert e.run(["", ""], provenance=None, cards_update=True, **CLASSIC) == 0
    only_a = ",".join(f"{s}:A" if s == 3 else f"{s}:AB" for s in range(16))
    assert e.meta()["classic_keys"] == only_a
    # a read whose key A of sector 3 differs, without the flag: FAIL, the card file unchanged
    keep = e.snapshot()
    e.w.tag = classic_1k_text({3: NO_B.replace("A1 B2", "A1 B3")})
    assert e.run(["", ""], provenance=None, **CLASSIC) == 1
    assert e.rows()[0][2] == "keys differ from keys.local.toml"
    assert e.snapshot() == keep
