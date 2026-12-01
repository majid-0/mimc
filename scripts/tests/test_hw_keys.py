# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later
"""A case adds a card's keys to a board and removes exactly the rows it added.

Every key value here is an obviously fake test value. The entries are hand-built dicts in the
shape of one `load_keys` entry (classic, ulc, ulpwd, pack, keys_file, unsupported); nothing is
imported from nfchw.cards.
"""

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import hw_replay as hr  # noqa: E402
import nfchw.cases.common as cc  # noqa: E402
import test_hw_replay as base  # noqa: E402
import test_hw_replay_write as wr  # noqa: E402
from fake_nfc_shell import FakeBoard  # noqa: E402
from nfchw.commands import (  # noqa: E402
    KEY_ADDED_RE,
    KEY_FAIL_RE,
    KEYS_ADD_PREFIX,
    cmd_keys_add,
    cmd_keys_ls,
)

DESF = "00112233445566778899AABBCCDDEEFF app=000001 key=0 type=aes"
ULC = "000102030405060708090A0B0C0D0E0F"
UID = "04A1B2C3"


def board(tmp_path, keys=()):
    _, _, d0, shells = base.make(tmp_path, {})
    d0.keys = list(keys)
    return d0, shells["dk0"]


def rm_log(d0):
    return [c for c in d0.log if c.startswith("nfc keys rm")]


# ---- the snapshot


def test_snapshot_matches_every_kind(tmp_path):
    d0, sh = board(
        tmp_path,
        [
            "classic AABBCCDDEEFF",
            "desfire " + DESF,
            "ulpwd 11223344 04A1B2C3D4E5F6",
            "ulc " + ULC,
            "mfp 00",
            "ulaes 00",
        ],
    )
    rows = cc.keys_snapshot(sh)
    assert len(rows) == 6
    assert all(r.split()[0] == str(i) for i, r in enumerate(rows))
    assert [r.split()[1] for r in rows] == [
        "classic",
        "desfire",
        "ulpwd",
        "ulc",
        "mfp",
        "ulaes",
    ]
    d0.keys = []
    assert cc.keys_snapshot(sh) == []


# ---- removal of exactly the added rows


def test_remove_added_keys_only_those_rows(tmp_path):
    first = ["desfire " + DESF, "classic AABBCCDDEEFF " + UID]
    d0, sh = board(tmp_path, first)
    before = cc.keys_snapshot(sh)
    for kind, rest, uid in (
        ("classic", "A1B2C3D4E5F6", UID),
        ("ulpwd", "11223344", None),
        ("desfire", DESF, None),
    ):
        sh.run(cmd_keys_add(kind, rest, uid), KEY_ADDED_RE, KEY_FAIL_RE, 1)
    assert len(d0.keys) == 5
    assert cc.remove_added_keys(sh, before) is True
    assert d0.keys == first
    assert rm_log(d0) == ["nfc keys rm 4", "nfc keys rm 3", "nfc keys rm 2"]


def test_remove_added_keys_nothing_added_and_rm_failure(tmp_path, monkeypatch):
    first = ["desfire " + DESF, "classic AABBCCDDEEFF " + UID]
    d0, sh = board(tmp_path, first)
    before = cc.keys_snapshot(sh)
    assert cc.remove_added_keys(sh, before) is True
    assert rm_log(d0) == [] and d0.keys == first

    orig = FakeBoard.c_keys

    def refuse_rm(self, a):
        if a[0] == "rm":
            self._p("Key remove failed: -2 (ENOENT)", True)
        else:
            orig(self, a)

    monkeypatch.setattr(FakeBoard, "c_keys", refuse_rm)
    sh.run(cmd_keys_add("ulpwd", "11223344", UID), KEY_ADDED_RE, KEY_FAIL_RE, 1)
    assert cc.remove_added_keys(sh, before) is False
    assert rm_log(d0) == ["nfc keys rm 2"]

    # (c) a keys rm that is never answered: False, no exception, no retry
    monkeypatch.undo()
    d1, sh1 = board(tmp_path / "t", first)
    before = cc.keys_snapshot(sh1)
    sh1.run(cmd_keys_add("ulpwd", "11223344", UID), KEY_ADDED_RE, KEY_FAIL_RE, 1)
    orig_run, rms = hr.Shell.run, []

    def rm_times_out(self, cmd, *a, **kw):
        if cmd.startswith("nfc keys rm"):
            rms.append(cmd)
            raise hr.StepTimeout("keys rm", [])
        return orig_run(self, cmd, *a, **kw)

    monkeypatch.setattr(hr.Shell, "run", rm_times_out)
    assert cc.remove_added_keys(sh1, before) is False
    assert rms == ["nfc keys rm 2"] and len(d1.keys) == 3


# ---- provisioning


def test_provision_keys_adds_and_returns_before(tmp_path):
    d0, sh = board(tmp_path, ["classic AABBCCDDEEFF"])
    keys = [("classic", "A1B2C3D4E5F6"), ("ulpwd", "11223344"), ("desfire", DESF)]
    before = cc.provision_keys(sh, keys, UID, 1)
    assert before == ["0  classic ************"]
    assert [c for c in d0.log if c.startswith(KEYS_ADD_PREFIX)] == [
        "nfc keys add classic A1B2C3D4E5F6 04A1B2C3",
        "nfc keys add ulpwd 11223344 04A1B2C3",
        "nfc keys add desfire " + DESF,
    ]
    d1, sh1 = board(tmp_path / "n")
    assert cc.provision_keys(sh1, keys, None, 1) == []
    assert [c for c in d1.log if c.startswith(KEYS_ADD_PREFIX)] == [
        "nfc keys add classic A1B2C3D4E5F6",
        "nfc keys add ulpwd 11223344",
        "nfc keys add desfire " + DESF,
    ]


@pytest.mark.parametrize("exc", ["StepFailed", "StepTimeout"])
def test_provision_keys_rolls_back_on_failure(tmp_path, monkeypatch, exc):
    first = ["desfire " + DESF]
    d0, sh = board(tmp_path, first)
    orig = hr.Shell.run
    adds = []
    err = {
        "StepFailed": hr.StepFailed("keys add", "Key add failed: -12 (ENOMEM)"),
        "StepTimeout": hr.StepTimeout("keys add", []),
    }[exc]

    def fail_second_add(self, cmd, *a, **kw):
        if cmd.startswith(KEYS_ADD_PREFIX):
            adds.append(cmd)
            if len(adds) == 2:
                raise err
        return orig(self, cmd, *a, **kw)

    monkeypatch.setattr(hr.Shell, "run", fail_second_add)
    keys = [("classic", "A1B2C3D4E5F6"), ("ulpwd", "11223344"), ("ulc", ULC)]
    with pytest.raises(type(err)) as e:
        cc.provision_keys(sh, keys, UID, 1)
    assert e.value is err
    assert len(adds) == 2
    assert d0.keys == first


@pytest.mark.parametrize("how", ["rm refused", "snapshot times out"])
def test_provision_keys_rollback_failure_keeps_original_error(
    tmp_path, monkeypatch, capsys, how
):
    d0, sh = board(tmp_path, ["desfire " + DESF])
    orig_run, orig_bracket = hr.Shell.run, hr.Shell.bracket
    err = hr.StepFailed("keys add", "Key add failed: -12 (ENOMEM)")
    state = {"failed": False}

    def fail_second_add(self, cmd, *a, **kw):
        if cmd.startswith(KEYS_ADD_PREFIX) and "ulpwd" in cmd:
            state["failed"] = True
            raise err
        if cmd.startswith("nfc keys rm"):
            raise hr.StepFailed("keys rm", "Key remove failed: -5 (EIO)")
        return orig_run(self, cmd, *a, **kw)

    def ls_dead_after_failure(self, cmd, *a, **kw):
        if state["failed"]:
            raise hr.StepTimeout(cmd, ["0  desfire ********************************"])
        return orig_bracket(self, cmd, *a, **kw)

    monkeypatch.setattr(hr.Shell, "run", fail_second_add)
    if how == "snapshot times out":
        monkeypatch.setattr(hr.Shell, "bracket", ls_dead_after_failure)
    keys = [("classic", "A1B2C3D4E5F6"), ("ulpwd", "11223344"), ("ulc", ULC)]
    with pytest.raises(hr.StepFailed) as e:
        cc.provision_keys(sh, keys, UID, 1, label="card_a")
    assert e.value is err
    assert str(e.value) == "keys add: Key add failed: -12 (ENOMEM)"
    if how == "snapshot times out":
        assert isinstance(e.value.__cause__, hr.StepTimeout)
    out = capsys.readouterr()
    assert out.out == ""
    assert out.err == (
        "keys may remain on dk0 (classic,ulpwd for card_a): "
        "remove with nfc keys rm <index>\n"
    )
    texts = [out.err, str(e.value), e.value.line, repr(e.value.__cause__)]
    for key in ("A1B2C3D4E5F6", "11223344", ULC):
        pieces = {key[i : i + 4] for i in range(len(key) - 3)}
        assert [p for p in pieces for t in texts if p in t] == []
    # the classic row the failed rollback could not remove is still there
    assert [k.split()[0] for k in d0.keys] == ["desfire", "classic"]
    # without a label: board and kinds only
    d1, sh1 = board(tmp_path / "n")
    state["failed"] = False
    with pytest.raises(hr.StepFailed):
        cc.provision_keys(sh1, keys, None, 1)
    assert capsys.readouterr().err == (
        "keys may remain on dk0 (classic,ulpwd): remove with nfc keys rm <index>\n"
    )
    assert [k.split()[0] for k in d1.keys] == ["classic"]


# ---- the key list of one entry


def test_reader_keys_classic_dedup_order_and_unread_halves():
    pair = "A1B2C3D4E5F6:0A1B2C3D4E5F"
    entry = {"classic": {b: pair for b in ("3", "7", "11", "15", "19")}}
    assert cc.reader_keys(entry) == [
        ("classic", "A1B2C3D4E5F6"),
        ("classic", "0A1B2C3D4E5F"),
    ]
    entry = {"classic": {"3": ":0A1B2C3D4E5F", "7": "000000000000:", "11": "??:??"}}
    assert cc.reader_keys(entry) == [
        ("classic", "0A1B2C3D4E5F"),
        ("classic", "000000000000"),
    ]
    # numeric block order, not string order; a None half is skipped like an empty one
    entry = {"classic": {"11": "0A1B2C3D4E5F:", "3": ["A1B2C3D4E5F6", None]}}
    assert cc.reader_keys(entry) == [
        ("classic", "A1B2C3D4E5F6"),
        ("classic", "0A1B2C3D4E5F"),
    ]


LAST = {
    "keys_file": ["desfire " + DESF],
    "unsupported": ["mfp 0011", "ulaes 0022"],
}


def test_reader_keys_other_kinds_through_the_key_file():
    assert cc.reader_keys({"ulpwd": "11223344", "pack": "AABB"}) == [
        ("ulpwd", "11223344")
    ]
    assert cc.reader_keys({"ulc": ULC}) == [("ulc", ULC)]
    assert cc.reader_keys({}) == []
    assert cc.reader_keys(LAST) == [("desfire", DESF)]


def test_unaddable_kinds():
    assert cc.unaddable_kinds(LAST) == ["mfp", "ulaes"]
    assert cc.unaddable_kinds({"keys_file": ["mfp 00"]}) == ["mfp"]
    assert cc.unaddable_kinds({"keys_file": ["desfire " + DESF]}) == []
    assert cc.unaddable_kinds({}) == []
    # sorted and distinct
    dup = {"unsupported": ["ulaes 01", "mfp 02", "ulaes 03"], "keys_file": ["mfp 04"]}
    assert cc.unaddable_kinds(dup) == ["mfp", "ulaes"]


# ---- the read case keeps rows it did not add


def classic_read(tmp_path, keys):
    fx, _, d0, shells = base.make(tmp_path, {"c.nfc": wr.classic_text()})
    d0.radios[0] = (0, "nfc-st25r", {**base.ST25R, "Mifare Classic": (True, True)})
    d0.radios[1] = (1, "nfc-ce", {**base.NFCT, "Mifare Classic": (True, True)})
    d0.keys = list(keys)
    cases = hr.plan(
        hr.load_fixtures(fx), base.discover(shells), base.RULES, hr.Coupling({}), {}
    )
    cases = [c for c in cases if not c.skip]
    r = hr.run_case(cases[0], shells, base.RULES, base.CFG, base.ARGS)
    return r, d0


def test_read_case_keeps_unrelated_keys(tmp_path):
    clean, d_clean = classic_read(tmp_path / "a", [])
    assert clean.keys_added == {"classic": 2} and d_clean.keys == []
    unrelated = ["desfire " + DESF, "classic AABBCCDDEEFF 04DEADBE"]
    r, d0 = classic_read(tmp_path / "b", unrelated)
    assert (r.verdict, r.summary) == (clean.verdict, clean.summary)
    assert not any("LEFT ON DEVICE" in n for n in r.notes)
    assert d0.keys == unrelated


# ---- no key byte reaches any output


class Scripted:
    """A transport that answers each written line with the next scripted reply."""

    def __init__(self, replies):
        self.replies = list(replies)
        self.out = b""

    def write(self, data):
        if self.replies:
            self.out += self.replies.pop(0).encode()

    def read(self):
        d, self.out = self.out, b""
        return d


def scripted_shell(replies):
    return hr.Shell(Scripted(replies), "dk0", verbose=True, drain_quiet_s=0, poll_s=0)


FORMS = [
    ("classic", "A1B2C3D4E5F6", "", UID),
    ("classic", "A1B2C3D4E5F6", "", None),
    ("ulc", ULC, "", "04A1B2C3D4E5F6"),
    ("ulpwd", "11223344", "", "04A1B2C3D4E5F6"),
    ("ulpwd", "11223344", "", None),
    ("desfire", DESF.split()[0], " " + DESF.split(" ", 1)[1], None),
]
IDS = ["classic-uid", "classic", "ulc-uid", "ulpwd-uid", "ulpwd", "desfire"]


def split_echo(cmd, key):
    """The echo of cmd as two lines, split inside the key; both pieces >= 4 characters."""
    at = cmd.index(key) + len(key) // 2
    return f"uart:~$ {cmd[:at]}\r\n{cmd[at:]}\r\n"


@pytest.mark.parametrize("kind,key,extra,uid", FORMS, ids=IDS)
def test_keys_add_never_reaches_any_output(kind, key, extra, uid, capsys):
    cmd = cmd_keys_add(kind, key + extra, uid)
    # Shell._log prints one <uid> for any word after the kind, the key included
    # (test_nfchw_commands.py:110 pins it), so every form ends in <uid>. The ticket's
    # "only when anything follows the key" was a spec defect.
    tail = " <uid>"
    want_err = f"[dk0] > nfc keys add {kind} <redacted>{tail}\n"
    pieces = {key[i : i + 4] for i in range(len(key) - 3)}
    fail_line = "Key add failed: -12 (ENOMEM)"

    def clean(*texts):
        leaked = [p for p in pieces for t in texts if p in t]
        assert leaked == [], "key bytes leaked"

    # (a) the whole echo, then the reply
    sh = scripted_shell([f"uart:~$ {cmd}\r\nKey added\r\n"])
    line, seen = sh.run(cmd, KEY_ADDED_RE, KEY_FAIL_RE, 0.2)
    out = capsys.readouterr()
    assert (line, seen) == ("Key added", ["Key added"])
    assert out.err == want_err
    clean(out.out, out.err, line, *seen)

    # (b) a split echo, then a failure
    sh = scripted_shell([split_echo(cmd, key) + fail_line + "\r\n"])
    with pytest.raises(hr.StepFailed) as e:
        sh.run(cmd, KEY_ADDED_RE, KEY_FAIL_RE, 0.2)
    out = capsys.readouterr()
    assert e.value.line == fail_line
    assert out.err == want_err
    clean(out.out, out.err, str(e.value), e.value.line)

    # (c) a split echo and no reply
    sh = scripted_shell([split_echo(cmd, key)])
    with pytest.raises(hr.StepTimeout) as t:
        sh.run(cmd, KEY_ADDED_RE, KEY_FAIL_RE, 0.2)
    out = capsys.readouterr()
    assert t.value.lines == []
    assert out.err == want_err
    clean(out.out, out.err, str(t.value), *t.value.lines)


def test_split_echo_rule_ends_with_the_next_command():
    add = cmd_keys_add("classic", "A1B2C3D4E5F6", UID)
    ls_rows = ["0  classic ************ 04A1B2C3", "1 keys"]
    sh = scripted_shell(
        [
            # while the exchange is open, a piece of the add of any length is echo
            split_echo(add, "A1B2C3D4E5F6") + "add\r\nKey added\r\n",
            "".join(ln + "\r\n" for ln in ls_rows),
            # a reply line that is a substring of the earlier keys add (the bare UID)
            UID + "\r\n0 keys\r\n",
        ]
    )
    assert sh.run(add, KEY_ADDED_RE, KEY_FAIL_RE, 0.2) == ("Key added", ["Key added"])
    assert sh.run(cmd_keys_ls(), r"^\d+ keys$", None, 0.2)[1] == ls_rows
    assert sh.run(cmd_keys_ls(), r"^\d+ keys$", None, 0.2)[1] == [UID, "0 keys"]


# ---- review K1-K4


def pieces_of(key):
    return {key[i : i + 4].upper() for i in range(len(key) - 3)}


def leaked(key, *texts):
    return [p for p in pieces_of(key) for t in texts if p in t.upper()]


@pytest.mark.parametrize("kind,key,extra,uid", FORMS, ids=IDS)
def test_reply_repeating_the_key_is_redacted(kind, key, extra, uid, capsys):
    cmd = cmd_keys_add(kind, key + extra, uid)
    echo = f"uart:~$ {cmd}\r\n"
    # a reply that repeats the key: no timeout line, no failure line, no output holds it
    sh = scripted_shell(
        [echo + f"Bad key hex {key}\r\nbad argument: {key.lower()}\r\n"]
    )
    with pytest.raises(hr.StepTimeout) as t:
        sh.run(cmd, KEY_ADDED_RE, KEY_FAIL_RE, 0.2)
    assert t.value.lines == ["Bad key hex <redacted>", "bad argument: <redacted>"]
    sh = scripted_shell([echo + f"Unknown key {key}\r\n"])
    with pytest.raises(hr.StepFailed) as e:
        sh.run(cmd, KEY_ADDED_RE, KEY_FAIL_RE, 0.2)
    assert e.value.line == "Unknown key <redacted>"
    out = capsys.readouterr()
    assert leaked(key, out.out, out.err, str(t.value), *t.value.lines) == []
    assert leaked(key, str(e.value), e.value.line) == []


def test_split_echo_short_tail_three_pieces_and_no_key_left_on_the_shell():
    key = "A1B2C3D4E5F6"
    cmd = cmd_keys_add("classic", key)
    tail3 = f"uart:~$ {cmd[:-3]}\r\n{cmd[-3:]}\r\n"
    i = cmd.index(key)
    three = f"uart:~$ {cmd[: i + 3]}\r\n{cmd[i + 3 : i + 8]}\r\n{cmd[i + 8 :]}\r\n"
    for echo in (tail3, three):
        sh = scripted_shell([echo])
        with pytest.raises(hr.StepTimeout) as t:
            sh.run(cmd, KEY_ADDED_RE, KEY_FAIL_RE, 0.2)
        assert t.value.lines == []
        assert leaked(key, repr(vars(sh))) == []
        sh = scripted_shell([echo + "Key added\r\n"])
        assert sh.run(cmd, KEY_ADDED_RE, KEY_FAIL_RE, 0.2) == (
            "Key added",
            ["Key added"],
        )
        assert leaked(key, repr(vars(sh))) == []


def test_kind_word_that_is_a_key_is_refused_and_never_logged(tmp_path, capsys):
    entry = {"keys_file": ["A1B2C3D4E5F6 00112233"]}
    keys = cc.reader_keys(entry)
    d0, sh = board(tmp_path)
    sh.verbose = True
    n = len(d0.log)
    with pytest.raises(ValueError) as e:
        cc.provision_keys(sh, keys, UID, 1, label="card_a")
    assert str(e.value) == "key kind not addable over the shell"
    assert d0.log[n:] == []
    out = capsys.readouterr()
    for key in ("A1B2C3D4E5F6", "00112233"):
        assert leaked(key, out.out, out.err, str(e.value)) == []
    sh = scripted_shell([])
    sh._log("nfc keys add A1B2C3D4E5F6 00112233 04A1B2C3")
    sh._log("nfc keys add mfp 00112233")
    assert capsys.readouterr().err == (
        "[dk0] > nfc keys add <kind> <redacted> <uid>\n"
        "[dk0] > nfc keys add <kind> <redacted> <uid>\n"
    )


def test_rollback_warning_label_only_when_it_is_a_card_label(
    tmp_path, monkeypatch, capsys
):
    orig_run = hr.Shell.run

    def fail_add(self, cmd, *a, **kw):
        if cmd.startswith(KEYS_ADD_PREFIX) and "ulpwd" in cmd:
            raise hr.StepFailed("keys add", "Key add failed: -12 (ENOMEM)")
        if cmd.startswith("nfc keys rm"):
            raise hr.StepFailed("keys rm", "Key remove failed: -5 (EIO)")
        return orig_run(self, cmd, *a, **kw)

    monkeypatch.setattr(hr.Shell, "run", fail_add)
    keys = [("classic", "A1B2C3D4E5F6"), ("ulpwd", "11223344")]
    for i, (label, shown) in enumerate(
        [
            ("card_a", "card_a"),
            ("Card A1B2C3D4E5F6", "<label>"),
            ("x" * 33, "<label>"),
            ("", "<label>"),
        ]
    ):
        _, sh = board(tmp_path / str(i))
        with pytest.raises(hr.StepFailed):
            cc.provision_keys(sh, keys, UID, 1, label=label)
        assert capsys.readouterr().err == (
            f"keys may remain on dk0 (classic,ulpwd for {shown}): "
            "remove with nfc keys rm <index>\n"
        )


def test_reader_keys_skips_a_blank_classic_half():
    entry = {"classic": {"3": "  :0A1B2C3D4E5F", "7": " A1B2C3D4E5F6 : "}}
    assert cc.reader_keys(entry) == [
        ("classic", "0A1B2C3D4E5F"),
        ("classic", "A1B2C3D4E5F6"),
    ]


# ---- review round 2: K5, K6


def test_reply_sharing_key_characters_still_matches():
    key = "A1ADDEDB52F6"  # holds ADDED, a run of the reply `Key added`
    cmd = cmd_keys_add("classic", key, UID)
    echo = f"uart:~$ {cmd}\r\n"
    sh = scripted_shell([echo + "Key added\r\n"])
    line, seen = sh.run(cmd, KEY_ADDED_RE, KEY_FAIL_RE, 0.2)
    assert (line, seen) == ("Key <redacted>", ["Key <redacted>"])
    assert leaked(key, line, *seen) == []
    sh = scripted_shell([echo + f"Key add failed: -22 (EINVAL) {key}\r\n"])
    with pytest.raises(hr.StepFailed) as e:
        sh.run(cmd, KEY_ADDED_RE, KEY_FAIL_RE, 0.2)
    assert e.value.line == "Key add failed: -22 (EINVAL) <redacted>"
    assert leaked(key, str(e.value), e.value.line) == []


def test_unaddable_kinds_never_returns_an_unknown_word():
    bad = {
        "keys_file": ["A1B2C3D4E5F6 00112233"],
        "unsupported": ["00112233445566778899AABBCCDDEEFF x"],
    }
    assert cc.unaddable_kinds(bad) == ["<kind>"]
    bad["unsupported"].append("mfp 00")
    assert cc.unaddable_kinds(bad) == ["<kind>", "mfp"]
