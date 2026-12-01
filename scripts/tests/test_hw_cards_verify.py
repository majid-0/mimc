# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later
"""The card-verify row after each card replay: equal, then different, against the fake."""

import json
import re
import sys
import tomllib
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import hw_report  # noqa: E402
import hw_replay as hr  # noqa: E402
import test_hw_cards_replay as cr  # noqa: E402
import test_hw_replay_write as wr  # noqa: E402
from fake_nfc_shell import FakeBoard  # noqa: E402
from nfchw import cards  # noqa: E402
from nfchw.cases import cards as cc  # noqa: E402
from nfchw.cases import write  # noqa: E402
from nfchw.cases.common import Fixture  # noqa: E402
from nfchw.diff import parse_nfc  # noqa: E402

RULES, P4, full, Env, rid = cr.RULES, cr.P4, cr.full, cr.Env, cr.rid
_stamp = cr._stamp  # the autouse fixture: commit and date pinned
DESFIRE_DUMP = (
    cr.base.HDR + "Device type: Mifare DESFire\nUID: 04 11 22 33 44 55 66\n"
    "ATQA: 03 44\nSAK: 20\nT0: 75\nTA(1): 80\n"
)
T4_TA0 = wr.T4_TEXT.replace("TA(1): 80", "TA(1): 00")
# a valid but different Page 4 (corrupt_key's `DE AD` row is refused by the strip: ERROR)
PAGE4_OFF = lambda text, who, n: text.replace(  # noqa: E731
    "Page 4: 01 02 03 04", "Page 4: 01 02 03 05"
)


def vid(label, c, r):
    return f"card-verify:cards/{label}.nfc@{c},{r}"


def verify_cmds(log: list[str]) -> list[str]:
    """The verify row's commands from its first put to before its final cleanup."""
    a = log.index("nfc put hwref")
    seg = [c for c in log[a:] if c not in ("nfc keys ls", "nfc rm hwrend")]
    return seg[: seg.index("nfc rm hwrtgt") - 3]


def one_diff(a: str, b: str) -> list[tuple[str, str]]:
    return [(x, y) for x, y in zip(a.splitlines(), b.splitlines()) if x != y]


def keyed(e: Env) -> str:
    public, secrets = cards.strip(wr.classic_text(), RULES)
    e.card("lbl", public, keys="stripped")
    cards.save_keys(e.keys, "lbl", secrets)
    return "dk0/2:dk0/0"


def test_verify_row_owns_both_checks(tmp_path, monkeypatch):
    e = Env(tmp_path)
    e.card("lbl", full(P4))
    puts, orig = [], hr.Shell.put

    def put(self, name, text, timeout):
        puts.append((name, text.rstrip("\n")))
        return orig(self, name, text, timeout)

    monkeypatch.setattr(hr.Shell, "put", put)
    assert e.run(pair=["dk0/1:dk0/0"]) == 0
    rows = e.rows(None)
    assert [r["case_id"] for r in rows] == [
        rid("lbl", "dk0/1", "dk0/0"),
        vid("lbl", "dk0/1", "dk0/0"),
    ]
    v = rows[1]
    assert (v["verdict"], v["summary"], v["device_verify"], v["kind"]) == (
        "PASS",
        "equal for the card, different for a one-byte change",
        "different",
        "replay",
    )
    assert (v["card_label"], "card_changed" in v, v["notes"]) == ("lbl", False, [])
    assert verify_cmds(e.d0.log) == [
        "nfc put hwref",
        "nfc put hwrsrc",
        "nfc replay hwrsrc 1",
        "nfc verify hwref 0 1",
        "nfc stop",
        "nfc rm hwrsrc",
        "nfc put hwrsrc",
        "nfc replay hwrsrc 1",
        "nfc read hwrdst 0 1",
        "nfc verify hwref 0 1",
        "nfc stop",
    ]
    ref = full(P4).rstrip("\n")
    changed = ref.replace("Page 15: 00 00 00 00", "Page 15: 01 00 00 00")
    assert puts == [
        ("hwrsrc", ref),
        ("hwref", ref),
        ("hwrsrc", ref),
        ("hwrsrc", changed),
    ]
    assert (e.d0.files, e.d0.keys) == ({}, [])


def test_verify_wrong_answers_fail(tmp_path, monkeypatch):
    e = Env(tmp_path)
    e.card("lbl", full(P4))
    want = [
        ("different", "FAIL", "device verify said different for an unchanged card"),
        ("equal", "FAIL", "device verify said equal for a changed copy"),
    ]
    for force, verdict, summary in want:
        e.w.verify_force = force
        assert e.run(pair=["dk0/1:dk0/0"]) == 1
        (rep, v) = e.rows(None)
        assert rep["verdict"] == "PASS"
        assert (v["verdict"], v["summary"]) == (verdict, summary)
        assert (e.d0.files, e.d0.keys) == ({}, [])
    e.w.verify_force = None
    monkeypatch.delattr(FakeBoard, "c_verify")
    assert e.run(pair=["dk0/1:dk0/0"]) == 1
    (rep, v) = e.rows(None)
    assert (v["verdict"], v["summary"], v["device_verify"]) == (
        "ERROR",
        "verify failed: unknown",
        "n/a",
    )
    monkeypatch.setattr(FakeBoard, "c_verify", lambda self, a: None, raising=False)
    assert e.run(pair=["dk0/1:dk0/0"]) == 1
    assert [(r["verdict"], r["summary"]) for r in e.rows(None)][1] == (
        "ERROR",
        "verify failed: no answer",
    )


def test_verify_skips(tmp_path):
    cases = [
        ("a", T4_TA0, "dk0/1:dk0/0", {}, "not byte-faithful"),
        ("b", full(P4), "dk0/1:dk0/0", {"corrupt_key": "Page 4"}, "not byte-faithful"),
        (
            "b2",
            full(P4),
            "dk0/1:dk0/0",
            {"readback_hook": PAGE4_OFF},
            "not byte-faithful",
        ),
        (
            "c",
            DESFIRE_DUMP,
            "dk0/1:dk0/0",
            {},
            "no one-byte change defined for Mifare DESFire",
        ),
        ("d", None, "dk0/2:dk0/0", {}, "keys not available"),
    ]
    reps = []
    for name, text, pair, world, summary in cases:
        e = Env(tmp_path / name)
        if text is None:
            e.card("lbl", cards.strip(wr.classic_text(), RULES)[0], keys="stripped")
        else:
            e.card("lbl", text)
        for k, val in world.items():
            setattr(e.w, k, val)
        rc = e.run(pair=[pair])
        rep, v = e.rows(None)
        reps.append((rc, rep["verdict"], rep["rules_used"]))
        assert (v["case_kind"], v["verdict"], v["summary"]) == (
            "card-verify",
            "SKIP",
            summary,
        )
        assert "nfc put hwref" not in e.d0.log
        assert RULES.is_expected_skip(v["summary"])
    assert reps == [
        (0, "PASS-EXPECTED", ["isodep-ta1-106"]),
        (1, "ERROR", []),
        (1, "FAIL", []),
        (0, "PASS", []),
        (4, "SKIP", []),
    ]


def test_one_byte_change_rule():
    ntag = wr.ul_text("NTAG215")
    got = cc.one_byte_change(ntag, RULES)
    assert one_diff(ntag, got) == [("Page 129: A5 00 81 83", "Page 129: A4 00 81 83")]
    assert got.count("\n") == ntag.count("\n")
    cl = wr.classic_text()
    got = cc.one_byte_change(cl, RULES)
    old = "Block 18: " + " ".join(f"{(18 * 16 + k) & 0xFF:02X}" for k in range(16))
    assert one_diff(cl, got) == [(old, old.replace("Block 18: 20", "Block 18: 21"))]
    t4 = wr.T4_TEXT
    got = cc.one_byte_change(t4, RULES)
    line = "NDEF Data: D1 01 0C 55 04 65 78 61 6D 70 6C 65 2E 63 6F 6D"
    assert one_diff(t4, got) == [(line, line[:-2] + "6C")]
    unknown = re.sub(  # every data block (not block 0, not a trailer) held as ??
        r"(?m)^Block ([1-9]\d*): (?!.*FF 07 80 69).*$",
        lambda m: f"Block {m.group(1)}: " + " ".join(["??"] * 16),
        cl,
    )
    ulc = cr.base.HDR + "Device type: Mifare Ultralight C\nUID: 04 01 02 03 04 05 06\n"
    for text in (DESFIRE_DUMP, ulc, unknown, t4.replace("Size: 16", "Size: 0")):
        assert cc.one_byte_change(text, RULES) is None


def test_private_copies_equal_the_write_helpers():
    table = RULES.data["write"]["ultralight"]["last_user_page"]
    types = list(table) + ["Mifare Ultralight C", "NTAG I2C Plus 2K", "Type 4 Tag"]
    for t in types:
        for key in ("Device type", "NTAG/Ultralight type"):
            text = f"{key}: {t}\nUID: 04 01 02\n"
            fx = Fixture(Path("x.nfc"), "x.nfc", text, parse_nfc(text), t, None, "")
            assert cc._ul_write_type(fx.pairs, RULES) == write.ul_write_type(fx, RULES)
    big = "".join(
        f"Block {n}: " + " ".join([f"{n & 0xFF:02X}"] * 16) + "\n" for n in range(256)
    )
    texts = [wr.classic_text(), wr.classic_text(unknown=5), big, "Block 1: 00 11\n"]
    for text in texts:
        assert cc._classic_data_blocks(text) == write.classic_data_blocks(text)


def test_verify_cleanup_and_keys(tmp_path, monkeypatch):
    e = Env(tmp_path)
    pair = keyed(e)
    assert e.run(pair=[pair]) == 0
    assert [r["verdict"] for r in e.rows(None)] == ["PASS", "PASS"]
    assert (e.d0.files, e.d0.keys) == ({}, [])
    orig, n = FakeBoard.c_read, [0]

    def c_read(self, a):
        n[0] += 1
        if n[0] == 2:  # the replay row reads once; check B's read is the second
            self.world.fail_read = True
        return orig(self, a)

    monkeypatch.setattr(FakeBoard, "c_read", c_read)
    assert e.run(pair=[pair]) == 1
    rep, v = e.rows(None)
    assert (rep["verdict"], v["verdict"], v["summary"], v["device_verify"]) == (
        "PASS",
        "FAIL-READ",
        cr.READ_FAILED,
        "n/a",
    )
    assert (e.d0.files, e.d0.keys) == ({}, [])


def _left_ref(self, a):
    if a and a[0] == "hwref":
        return self._p("Remove failed: -5 (EIO)", True)
    return ORIG_RM(self, a)


ORIG_RM = FakeBoard.c_rm


def test_verify_leftover_ref_is_error(tmp_path, monkeypatch):
    e = Env(tmp_path)
    e.card("lbl", full(P4))
    monkeypatch.setattr(FakeBoard, "c_rm", _left_ref)
    assert e.run(pair=["dk0/1:dk0/0"]) == 1
    rep, v = e.rows(None)
    assert rep["verdict"] == "PASS"  # the replay row cleaned up before the reference
    assert (v["verdict"], v["summary"], v["notes"]) == (
        "ERROR",
        "equal for the card, different for a one-byte change; cleanup failed",
        ["LEFT ON DEVICE: cards"],
    )


def _boom(text, rules):
    raise RuntimeError("A1 B2 C3 D4 E5 F6 A1B2C3D4E5F6")


@pytest.mark.parametrize(
    "how, verdict, summary",
    [
        ("pass", "PASS", "equal for the card, different for a one-byte change"),
        ("diff", "FAIL", "device verify said different for an unchanged card"),
        ("equal", "FAIL", "device verify said equal for a changed copy"),
        ("noverify", "ERROR", "verify failed: unknown"),
        ("fail_read", "FAIL-READ", cr.READ_FAILED),
        ("internal", "ERROR", "internal error: RuntimeError"),
        ("internal_late", "ERROR", "internal error: RuntimeError"),
        ("silent", "ERROR", "read timed out"),
        ("unstable", "SKIP", "not byte-faithful"),
        ("nokeys", "SKIP", "keys not available"),
    ],
)
def test_verify_never_prints_keys(tmp_path, capsys, monkeypatch, how, verdict, summary):
    e = Env(tmp_path)
    pair = keyed(e)
    if how == "diff":
        e.w.verify_force = "different"
    elif how == "equal":
        e.w.verify_force = "equal"
    elif how == "noverify":
        monkeypatch.delattr(FakeBoard, "c_verify")
    elif how in ("fail_read", "silent"):
        orig, n = FakeBoard.c_read, [0]

        def c_read(self, a):
            n[0] += 1
            setattr(
                self.world, how + ("" if how == "fail_read" else "_read"), n[0] == 2
            )
            return orig(self, a)

        monkeypatch.setattr(FakeBoard, "c_read", c_read)
    elif how == "internal":
        monkeypatch.setattr(cc, "one_byte_change", _boom)
    elif how == "internal_late":  # after the puts and the keys: cleanup still runs
        monkeypatch.setattr(cc, "_answer", lambda *a: _boom("", None))
    elif how == "unstable":
        e.w.readback_hook = lambda text, who, n: text.replace("SAK: 09", "SAK: 08")
    elif how == "nokeys":
        e.keys.unlink()
    capsys.readouterr()
    e.run(pair=[pair])
    v = e.rows(None)[1]
    assert (v["case_kind"], v["verdict"], v["summary"]) == (
        "card-verify",
        verdict,
        summary,
    )
    assert (e.d0.files, e.d0.keys) == ({}, [])
    out = e.outputs(capsys.readouterr())
    for k in cr.CLASSIC_KEYS:
        for f in cr.forms(k):
            assert f not in out


def test_report_matrix_skips_card_verify_rows(tmp_path):
    e = Env(tmp_path)
    e.card("lbl", full(P4))
    assert e.run(pair=["dk0/1:dk0/0"]) == 0
    assert [r["verdict"] for r in e.rows(None)] == ["PASS", "PASS"]
    js, md = tmp_path / "r.json", tmp_path / "r.md"
    assert hw_report.main([str(e.res), "--json", str(js), "-o", str(md)]) in (0, 1)
    assert json.loads(js.read_text())["matrix"]["cells"] == {
        "NTAG/Ultralight": {"dk0/1": {"E": [1, 1]}, "dk0/0": {"R": [1, 1]}}
    }
    text = md.read_text()
    assert "| NTAG/Ultralight | R 1/1 (100.0%) | E 1/1 (100.0%) |" in text
    rows = text.split("## Rows", 1)[1]
    for cid in (rid("lbl", "dk0/1", "dk0/0"), vid("lbl", "dk0/1", "dk0/0")):
        assert cid in rows


def test_expected_skips_of_the_verify():
    entries = tomllib.loads((hr.CFG_DIR / "rules.toml").read_text())["expected_skip"]
    assert [x["reason"] for x in entries[-2:]] == [
        "^not byte-faithful$",
        "^no one-byte change defined for ",
    ]
    assert all(x["why"] and "\n" not in x["why"] for x in entries[-2:])
    assert set(entries[-1]) == set(entries[-2]) == {"reason", "why"}
    assert not RULES.is_expected_skip("not byte-faithful yet")
