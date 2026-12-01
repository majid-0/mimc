# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later
"""The unattended card replay against the fake shell: rows, keys, save-back, record."""

import hashlib
import json
import re
import subprocess
import sys
import tomllib
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import hw_report  # noqa: E402
import hw_replay as hr  # noqa: E402
import test_hw_replay as base  # noqa: E402
import test_hw_replay_write as wr  # noqa: E402
from fake_nfc_shell import FakeBoard  # noqa: E402
from hwtest_helpers import (  # noqa: E402,F401
    PN,
    DESFIRE,
    P4,
    fail_second_key_add,
    full,
    init_cards_root,
    run_check_cards,
    stamp_clock,
)
from nfchw import cards  # noqa: E402
from nfchw.cases.cards import write_card_meta  # noqa: E402

RULES = base.RULES
PAIRS = [("dk0/0", "dk0/2"), ("dk0/1", "dk0/0"), ("dk0/1", "dk0/2"), ("dk0/2", "dk0/0")]
ISO = base.HDR + "Device type: ISO15693\nUID: E0 04 01 11 22 33 44 55\n"
CLASSIC_KEYS = ("A1B2C3D4E5F6", "0A1B2C3D4E5F")
META = {"started": "x", "commit": "abc1234", "rules_file": "r", "radios": {}}


def rid(label, c, r):
    return f"card-replay:cards/{label}.nfc@{c},{r}"


def vid(label, c, r):
    return f"card-verify:cards/{label}.nfc@{c},{r}"


def forms(hexs: str) -> list[str]:
    return [hexs, " ".join(hexs[i : i + 2] for i in range(0, len(hexs), 2))]


@pytest.fixture(autouse=True)
def _stamp(monkeypatch):
    stamp_clock(monkeypatch)


class Env:
    """A git root that ignores the key file, committed cards, the three-radio fake board."""

    def __init__(self, tmp: Path):
        self.tmp = tmp
        self.root, self.cards, self.keys = init_cards_root(tmp)
        self.res = tmp / "res"
        self.fx, self.w, self.d0, self.shells, _ = base.three_radio_setup(tmp, {})
        self.shells["dk0"].verbose = True
        self.cfgp = base.cfg_file(tmp, "")

    def card(self, label: str, text: str, keys: str = "none") -> None:
        p = self.cards / f"{label}.nfc"
        p.write_text(text)
        dev = re.search(r"(?m)^Device type: (.*)$", text).group(1)
        write_card_meta(
            self.cards / f"{label}.card.toml",
            {
                "schema": 1,
                "label": label,
                "type": dev,
                "protocol": RULES.protocol(dev, None) or dev,
                "provenance": "test card",
                "sensitivity": "personal",
                "sha256": cards.sha256_of(p),
                "keys": keys,
                "commit": "abc1234",
                "date": "2026-11-21",
                "read": [
                    {"radio": "nfc-st25r", "result": "PASS", "case_id": "x"},
                ],
            },
        )

    def args(self, **kw):
        opts = dict(
            mode="cards-replay",
            cards=["lbl"],
            cards_dir=str(self.cards),
            cards_record=False,
            verbose=True,
        )
        opts.update(kw)
        return base.mkargs(self.tmp, self.fx, self.cfgp, **opts)

    def run(self, **kw) -> int:
        return hr.run(self.args(**kw), self.shells)

    def rows(self, kind="card-replay"):
        """The rows of one case_kind (default the replay rows); None: every row."""
        return [
            r
            for r in base.results_of(self.tmp)
            if kind is None or r["case_kind"] == kind
        ]

    def meta(self, label="lbl") -> dict:
        return tomllib.loads((self.cards / f"{label}.card.toml").read_text())

    def snapshot(self) -> dict:
        return {p.name: p.read_bytes() for p in self.cards.iterdir()}

    def outputs(self, captured) -> str:
        texts = [captured.out, captured.err]
        texts += [(self.res / n).read_text() for n in ("results.json", "report.md")]
        changed = self.res / "cards-changed"
        if changed.is_dir():
            texts += [p.read_text() for p in changed.iterdir()]
        out = "\n".join(texts).replace(str(self.tmp), "<tmp>")
        return re.sub(r"\b[0-9a-f]{64}\b", "<sha>", out)

    def caps(self) -> str:
        p = self.tmp / "caps.json"
        radios = hr.discover(self.shells["dk0"], "dk0", [])
        p.write_text(json.dumps(hr.caps_to_json(radios)))
        return str(p)


def row_cmds(log: list[str]) -> list[str]:
    """The commands of one row from its put to its last cat, without the bookkeeping."""
    a = log.index("nfc put hwrsrc")
    b = len(log) - 1 - log[::-1].index("nfc cat -r hwrsrc")
    return [c for c in log[a : b + 1] if c not in ("nfc keys ls", "nfc rm hwrend")]


def test_replay_ids_in_order(tmp_path, capsys):
    e = Env(tmp_path)
    e.card("lbl", full(P4))
    assert e.run() == 0
    rows = e.rows(None)
    ids = [x for c, r in PAIRS for x in (rid("lbl", c, r), vid("lbl", c, r))]
    assert [r["case_id"] for r in rows] == ids
    assert {(r["card_label"], r["kind"], r["case_kind"]) for r in rows} == {
        ("lbl", "replay", "card-replay"),
        ("lbl", "replay", "card-verify"),
    }
    assert [r["verdict"] for r in rows] == ["PASS"] * 8
    assert (e.d0.files, e.d0.keys) == ({}, [])
    caps = e.caps()
    capsys.readouterr()
    argv = ["--mode", "cards-replay", "--cards-dir", str(e.cards), "--dry-run"]
    assert hr.main(argv + ["--caps", caps, "--config", e.cfgp, "--cards", "lbl"]) == 0
    want = ["cards-replay: 8 planned"] + [f"  {x}" for x in ids]
    assert capsys.readouterr().out.splitlines() == want
    # no --cards: every label with both files; a label no pair can carry is one SKIP
    e.card("iso", ISO)
    (e.cards / "half.nfc").write_text(full(P4))  # no card.toml: not a label
    assert hr.main(argv + ["--caps", caps, "--config", e.cfgp]) == 0
    assert capsys.readouterr().out.splitlines() == want
    assert e.run(cards=[]) == 0
    rows = e.rows(None)
    assert [(r["case_id"], r["verdict"], r["summary"]) for r in rows[:1]] == [
        (
            "card-replay:cards/iso.nfc@-",
            "SKIP",
            "no capable coupled pair for ISO15693-3",
        )
    ]
    assert [r["case_id"] for r in rows[1:]] == ids
    capsys.readouterr()
    assert e.run(cards=["nope"]) == 2
    assert capsys.readouterr().err.splitlines()[-1] == "cards/nope.nfc not found"
    assert e.run(cards=["half"]) == 2
    assert capsys.readouterr().err.splitlines()[-1] == "cards/half.card.toml not found"


def test_replay_row_values_and_commands(tmp_path):
    e = Env(tmp_path)
    e.card("lbl", full(P4))
    assert e.run(pair=["dk0/1:dk0/0"]) == 0
    (row,) = e.rows()
    assert (
        row["verdict"],
        row["summary"],
        row["device_verify"],
        row["card_changed"],
        row["notes"],
    ) == ("PASS", "identical", "equal", False, ["keys match: n/a"])
    assert row_cmds(e.d0.log) == [
        "nfc put hwrsrc",
        "nfc replay hwrsrc 1",
        "nfc read hwrdst 0 1",
        "nfc verify hwrsrc 0 1",
        "nfc stop",
        "nfc cat -r hwrdst",
        "nfc cat -r hwrsrc",
    ]
    assert not [c for c in e.d0.log if c.startswith("nfc emulate")]
    assert not (e.res / "cards-changed").exists()
    # the two new keys belong to card rows only
    rs = [
        hr.Result("a.nfc", "x", "dk0/0", "dk0/1", "PASS"),
        hr.Result(
            "cards/l.nfc",
            "x",
            "-",
            "dk0/0",
            "PASS",
            kind="real",
            case_kind="card-clone",
        ),
    ]
    hr.write_reports(tmp_path / "w", rs, META, RULES)
    got = json.loads((tmp_path / "w" / "results.json").read_text())["results"]
    assert [("device_verify" in r, "card_changed" in r) for r in got] == [
        (False, False),
        (True, False),
    ]


def test_keyed_card_joins_keys_and_never_prints_them(tmp_path, capsys, monkeypatch):
    e = Env(tmp_path)
    public, secrets = cards.strip(wr.classic_text(), RULES)
    e.card("lbl", public, keys="stripped")
    cards.save_keys(e.keys, "lbl", secrets)
    radios = hr.discover(e.shells["dk0"], "dk0", [])
    fx = hr.load_fixtures(e.cards)
    first = hr.plan(fx, radios, RULES, hr.Coupling({}), {}, dedupe=False)[0]
    pair = f"{first.card.id}:{first.reader.id}"
    assert pair == "dk0/2:dk0/0"
    pasted, orig = [], hr.Shell.put

    def put(self, name, text, timeout):
        pasted.append(text)
        return orig(self, name, text, timeout)

    monkeypatch.setattr(hr.Shell, "put", put)
    capsys.readouterr()
    assert e.run(pair=[pair]) == 0
    (row,) = e.rows()
    assert (row["verdict"], row["summary"], row["notes"]) == (
        "PASS",
        "identical",
        ["keys match: yes"],
    )
    ct = wr.classic_text().rstrip("\n")
    b18 = "Block 18: " + " ".join(f"{(18 * 16 + k) & 0xFF:02X}" for k in range(16))
    changed = ct.replace(b18, "Block 18: 21" + b18[12:])
    # the replay row's put, then the verify row's reference, card and one-byte copy
    assert [t.rstrip("\n") for t in pasted] == [ct, ct, ct, changed]
    out = e.outputs(capsys.readouterr())
    for k in CLASSIC_KEYS:
        for f in forms(k):
            assert f not in out
    assert e.d0.keys == []
    # without the key entry: SKIP, nothing put
    e.keys.unlink()
    e.d0.log.clear()
    assert e.run(pair=[pair]) == 4  # nothing executed
    assert [(r["verdict"], r["summary"]) for r in e.rows()] == [
        ("SKIP", "keys not available")
    ]
    assert "nfc put hwrsrc" not in e.d0.log
    # a key kind the shell cannot add: SKIP, nothing put
    cards.save_keys(e.keys, "lbl", {"keys_file": ["mfp 0011"]})
    assert e.run(pair=[pair]) == 4
    assert [(r["verdict"], r["summary"]) for r in e.rows()] == [
        ("SKIP", "key kind not addable over the shell")
    ]
    assert "nfc put hwrsrc" not in e.d0.log


def test_card_changed_recorded_and_reference_untouched(tmp_path, capsys):
    e = Env(tmp_path / "a")
    e.card("lbl", full(base.TAG))
    e.w.bump_counter = True
    before = e.snapshot()
    assert e.run(pair=["dk0/1:dk0/0"]) == 0
    (row,) = e.rows()
    assert (row["verdict"], row["card_changed"], row["device_verify"]) == (
        "PASS",
        True,
        "equal",
    )
    copy = e.res / "cards-changed" / "lbl@dk0_1,dk0_0.nfc"
    assert cards.is_stripped(copy.read_text())
    assert copy.read_text() == full(base.TAG).replace("Counter 2: 1", "Counter 2: 2")
    base_p = copy.parent / "lbl@dk0_1,dk0_0.nfc.base"  # the dump this copy grew from
    assert sorted(p.name for p in copy.parent.iterdir()) == [copy.name, base_p.name]
    assert base_p.read_text() == cards.sha256_of(e.cards / "lbl.nfc") + "\n"
    assert re.fullmatch(r"[0-9a-f]{64}\n", base_p.read_text())
    assert e.snapshot() == before
    # a read-back whose key differs from the key file: FAIL, marker without a copy
    e = Env(tmp_path / "b")
    public, secrets = cards.strip(wr.classic_text(), RULES)
    e.card("lbl", public, keys="stripped")
    cards.save_keys(e.keys, "lbl", secrets)
    e.w.readback_hook = lambda text, who, n: text.replace(
        "A1 B2 C3 D4 E5 F6", "A1 B2 C3 D4 E5 F7"
    )
    before = e.snapshot()
    capsys.readouterr()
    assert e.run(pair=["dk0/2:dk0/0"]) == 1
    (row,) = e.rows()
    assert (row["verdict"], row["summary"], row["notes"], row["card_changed"]) == (
        "FAIL",
        "keys differ from keys.local.toml",
        ["keys match: no"],
        False,
    )
    changed = e.res / "cards-changed"
    assert sorted(p.name for p in changed.iterdir()) == [
        "lbl@dk0_2,dk0_0.nfc.keys-changed"
    ]
    assert (changed / "lbl@dk0_2,dk0_0.nfc.keys-changed").read_bytes() == b""
    assert e.snapshot() == before
    out = e.outputs(capsys.readouterr())
    for k in CLASSIC_KEYS + ("A1B2C3D4E5F7",):
        for f in forms(k):
            assert f not in out


def test_device_verify_recorded_not_judged(tmp_path, monkeypatch):
    e = Env(tmp_path)
    e.card("lbl", full(P4))
    e.w.verify_force = "different"
    assert e.run(pair=["dk0/1:dk0/0"]) == 1  # the verify row judges the answer
    (row,) = e.rows()
    assert (row["verdict"], row["device_verify"], row["notes"]) == (
        "PASS",
        "different",
        ["keys match: n/a"],
    )
    e.w.verify_force = None
    monkeypatch.delattr(FakeBoard, "c_verify")
    assert e.run(pair=["dk0/1:dk0/0"]) == 1
    (row,) = e.rows()
    assert (row["verdict"], row["device_verify"], row["notes"]) == (
        "PASS",
        "n/a",
        ["verify: unknown", "keys match: n/a"],
    )


def tab(c, r, cref, rref, result="PASS", **kw):
    t = {"card_radio": c, "reader_radio": r, "result": result}
    t.update(kw)
    t.update(
        {
            "rules": t.pop("rules", []),
            "device_verify": t.pop("device_verify", "equal"),
            "card_changed": False,
            "case_id": rid(t.pop("label", "lbl"), cref, rref),
            "date": "2026-11-21",
            "commit": "abc1234",
        }
    )
    return t


def test_record_flag_writes_replay_tables(tmp_path):
    e = Env(tmp_path)
    e.card("lbl", full(P4))
    e.card("k2", cards.strip(wr.classic_text(), RULES)[0], keys="stripped")
    before = e.snapshot()
    assert e.run(cards=[]) == 0
    assert e.snapshot() == before
    want = [
        tab("nfc-ce", "nfc-pn7160", "dk0/1", "dk0/2"),
        tab("nfc-ce", "nfc-st25r", "dk0/1", "dk0/0"),
        tab("nfc-pn7160", "nfc-st25r", "dk0/2", "dk0/0"),
        tab("nfc-st25r", "nfc-pn7160", "dk0/0", "dk0/2"),
    ]
    k2 = [
        {
            "card_radio": "nfc-pn7160",
            "reader_radio": "nfc-st25r",
            "result": "SKIP",
            "reason": "keys not available",
            "rules": [],
            "device_verify": "n/a",
            "card_changed": False,
            "case_id": rid("k2", "dk0/2", "dk0/0"),
            "date": "2026-11-21",
            "commit": "abc1234",
        }
    ]
    for _ in range(2):
        assert e.run(cards=[], cards_record=True) == 0
        assert e.meta()["replay"] == want
        assert e.meta("k2")["replay"] == k2
    meta = e.meta()
    assert meta["read"] == [{"radio": "nfc-st25r", "result": "PASS", "case_id": "x"}]
    assert (
        meta["sha256"] == hashlib.sha256((e.cards / "lbl.nfc").read_bytes()).hexdigest()
    )
    e.w.readback_hook = lambda text, who, n: text.replace(
        "Page 4: 01 02 03 04", "Page 4: 01 02 03 05"
    )
    assert e.run(pair=["dk0/1:dk0/0"], cards_record=True) == 1
    assert [(r["verdict"], r["summary"]) for r in e.rows()] == [
        ("FAIL", "1 unexplained of 1 diffs")
    ]
    want[1] = tab(
        "nfc-ce", "nfc-st25r", "dk0/1", "dk0/0", "FAIL", device_verify="different"
    )
    assert e.meta()["replay"] == want
    r = run_check_cards(e.root)
    # the tables pass check_cards; only the release list of the bare test root is missing
    assert [ln.split(": ", 1)[1] for ln in r.stdout.splitlines()] == [
        "CD5 docs/CARD_PRIVACY.md is missing but k2 is personal",
        "CD5 docs/CARD_PRIVACY.md is missing but lbl is personal",
    ]


def test_card_replay_rows_count_in_the_report_matrix(tmp_path):
    e = Env(tmp_path)
    e.card("lbl", full(P4))
    assert e.run(pair=["dk0/1:dk0/0"]) == 0
    js, md = tmp_path / "r.json", tmp_path / "r.md"
    assert hw_report.main([str(e.res), "--json", str(js), "-o", str(md)]) in (0, 1)
    assert json.loads(js.read_text())["matrix"]["cells"] == {
        "NTAG/Ultralight": {"dk0/1": {"E": [1, 1]}, "dk0/0": {"R": [1, 1]}}
    }
    assert "| NTAG/Ultralight | R 1/1 (100.0%) | E 1/1 (100.0%) |" in md.read_text()


def test_replay_failed_key_rollback_warns_with_the_label(tmp_path, capsys, monkeypatch):
    e = Env(tmp_path)
    public = cards.strip(full(wr.ul_text("NTAG215")), RULES)[0]
    e.card("lbl", public, keys="stripped")
    cards.save_keys(e.keys, "lbl", {"ulpwd": "11223344", "keys_file": [DESFIRE]})
    fail_second_key_add(monkeypatch)
    capsys.readouterr()
    assert e.run(pair=["dk0/1:dk0/0"]) == 1
    cap = capsys.readouterr()
    assert [ln for ln in cap.err.splitlines() if ln.startswith("keys may remain")] == [
        "keys may remain on dk0 (ulpwd,desfire for lbl): remove with nfc keys rm <index>"
    ]
    (row,) = e.rows()
    assert (row["verdict"], row["summary"], row["notes"]) == (
        "ERROR",
        "keys add failed: Key add failed: -12 (ENOMEM); cleanup failed",
        ["LEFT ON DEVICE: keys"],
    )
    out = e.outputs(cap)
    for key in ("11223344", "00112233445566778899AABBCCDDEEFF"):
        for i in range(len(key) - 3):
            assert key[i : i + 4] not in out, key[i : i + 4]


def test_replay_across_two_boards_puts_on_the_reader_board_first(tmp_path, monkeypatch):
    e = Env(tmp_path)
    w = base.World()
    w.coupled = lambda a, b: True
    d0 = FakeBoard(w, "dk0", [(0, "nfc-ce", base.NFCT)])
    d1 = FakeBoard(w, "dk1", [(0, "nfc-st25r", base.ST25R)])
    e.shells = {
        b.name: hr.Shell(b, b.name, drain_quiet_s=0, poll_s=0, line_delay_s=0)
        for b in (d0, d1)
    }
    e.cfgp = base.cfg_file(
        tmp_path,
        '[[board]]\nid="dk1"\nport="y"\n[coupling]\ngroups=[["dk0/0","dk1/0"]]\n',
    )
    e.card("lbl", full(P4))
    puts, orig = [], hr.Shell.put

    def put(self, name, text, timeout):
        puts.append((self.name, name, text))
        return orig(self, name, text, timeout)

    monkeypatch.setattr(hr.Shell, "put", put)
    assert e.run() == 0
    assert [(r["case_id"], r["verdict"], r["device_verify"]) for r in e.rows()] == [
        (rid("lbl", "dk0/0", "dk1/0"), "PASS", "equal")
    ]
    assert [(b, n) for b, n, _ in puts] == [
        ("dk1", "hwrsrc"),
        ("dk0", "hwrsrc"),
        ("dk1", "hwref"),  # the verify row: the reference on the reader board
        ("dk0", "hwrsrc"),
        ("dk0", "hwrsrc"),
    ]
    assert puts[0][2] == puts[1][2]
    assert "nfc verify hwrsrc 0 1" in d1.log and "nfc replay hwrsrc 0" in d0.log
    assert (d0.files, d1.files, d0.keys, d1.keys) == ({}, {}, [], [])


def _stop_corrupts_copy(self, a):
    if "hwrsrc" in self.files:
        self.files["hwrsrc"] += "\nPage 4: DE AD"
    return ORIG_STOP(self, a)


ORIG_STOP = FakeBoard.c_stop
READ_FAILED = "read failed: Read failed: -116 (ETIMEDOUT), pages 0/0"


@pytest.mark.parametrize(
    "how, verdict, summary, put",
    [
        ("keyfile", "ERROR", "keys file {keys}: mode must be 0600", False),
        ("toml", "ERROR", "cards/lbl.card.toml: CD1 not valid TOML", False),
        ("unstripped", "ERROR", "cards/lbl.nfc is not a stripped dump", False),
        ("unstrippable", "ERROR", "cards/lbl.nfc is not a stripped dump", False),
        ("join", "ERROR", "join failed: secret 'ulc' does not fit this card", False),
        ("fail_read", "FAIL-READ", READ_FAILED, True),
        ("silent_read", "ERROR", "read timed out", True),
        ("readback", "ERROR", "read-back refused by the strip", True),
        ("copy", "ERROR", "device copy refused by the strip", True),
        ("internal", "ERROR", "internal error: RuntimeError", True),
    ],
)
def test_replay_refusals_fail_closed(
    tmp_path, capsys, monkeypatch, how, verdict, summary, put
):
    e = Env(tmp_path)
    e.card("lbl", full(P4))
    if how == "keyfile":
        cards.save_keys(e.keys, "lbl", {"ulpwd": "11223344"})
        e.keys.chmod(0o644)
    elif how == "toml":
        (e.cards / "lbl.card.toml").write_text("x = \n")
    elif how == "unstripped":
        e.card("lbl", wr.classic_text(), keys="stripped")
        cards.save_keys(e.keys, "lbl", cards.strip(wr.classic_text(), RULES)[1])
    elif how == "unstrippable":
        e.card("lbl", P4)
    elif how == "join":
        cards.save_keys(e.keys, "lbl", {"ulc": "00112233445566778899AABBCCDDEEFF"})
    elif how in ("fail_read", "silent_read"):
        setattr(e.w, how, True)
    elif how == "readback":
        e.w.readback_hook = lambda text, who, n: text + "\nPage 4: DE AD"
    elif how == "copy":
        monkeypatch.setattr(FakeBoard, "c_stop", _stop_corrupts_copy)
    else:

        def boom(text, rules):
            raise RuntimeError("A1 B2 C3 D4 E5 F6")

        monkeypatch.setattr(cards, "mask_personal", boom)
    capsys.readouterr()
    pair = "dk0/2:dk0/0" if how == "unstripped" else "dk0/1:dk0/0"  # Classic: dk0/2
    assert e.run(pair=[pair]) == 1
    (row,) = e.rows()
    want = summary.format(keys=e.keys)
    assert (row["verdict"], row["summary"], row["card_changed"]) == (
        verdict,
        want,
        False,
    )
    assert row["notes"] == []  # a refusal keeps no line of the device
    assert ("nfc put hwrsrc" in e.d0.log) is put
    assert (e.d0.files, e.d0.keys) == ({}, [])
    assert not (e.res / "cards-changed").exists()
    out = e.outputs(capsys.readouterr())
    for k in CLASSIC_KEYS + ("11223344",):
        for f in forms(k):
            assert f not in out


def test_verify_timeout_is_na(tmp_path, monkeypatch):
    e = Env(tmp_path)
    e.card("lbl", full(P4))
    monkeypatch.setattr(FakeBoard, "c_verify", lambda self, a: None)
    assert e.run(pair=["dk0/1:dk0/0"]) == 1
    (row,) = e.rows()
    assert (row["verdict"], row["device_verify"], row["notes"]) == (
        "PASS",
        "n/a",
        ["verify: timed out", "keys match: n/a"],
    )


def test_no_complete_label_plans_nothing(tmp_path, capsys):
    e = Env(tmp_path)
    (e.cards / "half.nfc").write_text(full(P4))  # no card.toml: not a label
    capsys.readouterr()
    assert e.run(cards=[]) == 4
    assert e.rows() == []
    assert "nfc put hwrsrc" not in e.d0.log
    caps = e.caps()
    capsys.readouterr()
    argv = ["--mode", "cards-replay", "--cards-dir", str(e.cards), "--dry-run"]
    assert hr.main(argv + ["--caps", caps, "--config", e.cfgp]) == 0
    assert capsys.readouterr().out.splitlines() == ["cards-replay: 0 planned"]


def test_record_with_a_bad_card_toml_keeps_the_run(tmp_path, capsys, monkeypatch):
    e = Env(tmp_path)
    e.card("lbl", full(P4))
    e.card("zed", full(P4))
    (e.cards / "zed.card.toml").write_text("x = \n")
    capsys.readouterr()
    assert e.run(cards=[], cards_record=True) == 1
    assert [(r["verdict"], r["summary"]) for r in e.rows()][3:] == [
        ("PASS", "identical")
    ] + [("ERROR", "cards/zed.card.toml: CD1 not valid TOML")] * 4
    assert len(e.meta()["replay"]) == 4
    assert (e.cards / "zed.card.toml").read_text() == "x = \n"
    assert [
        ln for ln in capsys.readouterr().err.splitlines() if "not recorded" in ln
    ] == []
    # a card file broken while the stage runs: its tables are not written, the run is kept
    e.card("zed", full(P4))
    zed = e.cards / "zed.card.toml"
    orig = FakeBoard.c_stop

    def stop(self, a):
        zed.write_text("x = \n")
        return orig(self, a)

    monkeypatch.setattr(FakeBoard, "c_stop", stop)
    assert e.run(cards=["zed"], cards_record=True) == 1
    assert [(r["verdict"], r["summary"]) for r in e.rows()] == [
        ("PASS", "identical")
    ] + [("ERROR", "cards/zed.card.toml: CD1 not valid TOML")] * 3
    assert zed.read_text() == "x = \n"
    assert [
        ln for ln in capsys.readouterr().err.splitlines() if "not recorded" in ln
    ] == ["cards/zed.card.toml: not recorded: not valid TOML"]


def test_expected_skips_of_the_replay():
    entries = tomllib.loads((hr.CFG_DIR / "rules.toml").read_text())["expected_skip"]
    assert entries[-4:-2] == [
        {"reason": "^keys not available$", "why": entries[-4]["why"]},
        {"reason": "^key kind not addable over the shell$", "why": entries[-3]["why"]},
    ]
    assert all(x["why"] and "\n" not in x["why"] for x in entries[-4:-2])
    for s in ("keys not available", "key kind not addable over the shell"):
        assert RULES.is_expected_skip(s)
    for s in ("keys not available yet", "a key kind not addable over the shell"):
        assert not RULES.is_expected_skip(s)


def test_changed_copy_is_masked(tmp_path, monkeypatch):
    e = Env(tmp_path)
    raw = (hr.REPO / "mimc" / "tests" / "fixtures" / "emv" / "Emv_visa.nfc").read_text()
    e.card("lbl", cards.mask_personal(cards.strip(raw, RULES)[0], RULES))
    changed = raw.replace("SAK: 20", "SAK: 28")

    def unmask(self, a):  # a changed device copy that holds the full PAN
        if "hwrsrc" in self.files:
            self.files["hwrsrc"] = changed
        return ORIG_STOP(self, a)

    monkeypatch.setattr(FakeBoard, "c_stop", unmask)
    assert e.run(pair=["dk0/1:dk0/0"]) == 0
    (row,) = e.rows()
    copy = (e.res / "cards-changed" / "lbl@dk0_1,dk0_0.nfc").read_text()
    assert row["card_changed"] is True
    want = cards.mask_personal(cards.strip(changed, RULES)[0], RULES)
    assert copy == want.rstrip("\n") + "\n"
    assert "9999999999999999" not in copy and "99 99 99 99 99 99 99 99" not in copy


def test_record_refused_alone_makes_the_run_fail(tmp_path, capsys):
    e = Env(tmp_path)
    e.card("lbl", full(P4))
    meta = e.cards / "lbl.card.toml"
    meta.write_text(meta.read_text().replace('date = "2026-11-21"', "date = 1.5"))
    before = meta.read_bytes()
    capsys.readouterr()
    assert e.run(pair=["dk0/1:dk0/0"], cards_record=True) == 1
    assert [r["verdict"] for r in e.rows()] == ["PASS"]
    assert meta.read_bytes() == before
    assert [
        ln for ln in capsys.readouterr().err.splitlines() if "not recorded" in ln
    ] == [
        "cards/lbl.card.toml: not recorded: card.toml: a value is not a string, "
        "integer or list"
    ]


DISCOVERY = {"nfc radios", "nfc info 0", "nfc info 1", "nfc info 2", "nfc rm hwrend"}


def _meta_edit(e, old, new, label="lbl"):
    p = e.cards / f"{label}.card.toml"
    text = p.read_text()
    assert old in text
    p.write_text(text.replace(old, new))


@pytest.mark.parametrize(
    "how, summary",
    [
        ("schema", "cards/lbl.card.toml: CD1 bad value for 'schema'"),
        ("no_schema", "cards/lbl.card.toml: CD1 missing key 'schema'"),
        ("toml", "cards/lbl.card.toml: CD1 not valid TOML"),
        ("sha", "cards/lbl.card.toml: CD3 sha256 mismatch for lbl"),
        ("unstripped", "cards/lbl.nfc is not a stripped dump"),
        ("tracked", "keys file {keys} is tracked by git"),
        ("not_ignored", "keys file {keys} is not ignored by git"),
        ("absent_not_ignored", "keys file {keys} is not ignored by git"),
    ],
)
def test_card_and_key_file_refused_before_any_board_command(tmp_path, how, summary):
    e = Env(tmp_path)
    public, secrets = cards.strip(wr.classic_text(), RULES)
    e.card("lbl", public, keys="stripped")
    cards.save_keys(e.keys, "lbl", secrets)
    e.card("two", full(P4))
    if how == "schema":
        _meta_edit(e, "schema = 1\n", "schema = true\n")
    elif how == "no_schema":
        _meta_edit(e, "schema = 1\n", "")
    elif how == "toml":
        (e.cards / "lbl.card.toml").write_text("x = \n")
    elif how == "sha":
        (e.cards / "lbl.nfc").write_text(public + "\n")
    elif how == "unstripped":
        (e.cards / "lbl.nfc").write_text(wr.classic_text())
        meta = e.meta()
        meta["sha256"] = cards.sha256_of(e.cards / "lbl.nfc")
        write_card_meta(e.cards / "lbl.card.toml", meta)
    elif how == "tracked":
        subprocess.run(["git", "-C", str(e.root), "add", "-f", str(e.keys)], check=True)
    else:  # also without a key file: a save would land where git takes it
        (e.root / ".gitignore").write_text("")
        if how == "absent_not_ignored":
            e.keys.unlink()
    before = e.snapshot()
    rc = e.run(cards=[], cards_record=True)
    rows = e.rows()
    if how in ("tracked", "not_ignored", "absent_not_ignored"):  # every row, no command
        assert rc == 1
        want = summary.format(keys=e.keys)
        assert {(r["verdict"], r["summary"]) for r in rows} == {("ERROR", want)}
        assert len(rows) == 5
        assert set(e.d0.log) <= DISCOVERY
    else:  # the card file: every pair of that label, the other label runs
        assert rc == 1
        mine = [r for r in rows if r["card_label"] == "lbl"]
        assert [(r["verdict"], r["summary"], r["notes"]) for r in mine] == [
            ("ERROR", summary, [])
        ]
        assert [r["verdict"] for r in rows if r["card_label"] == "two"] == ["PASS"] * 4
        assert not any(c.startswith("nfc keys add") for c in e.d0.log)  # lbl never ran
        # two's 4 replay rows, then its 4 verify rows (card and changed copy each)
        assert sum(c == "nfc put hwrsrc" for c in e.d0.log) == 12
        assert sum(c == "nfc put hwref" for c in e.d0.log) == 4
    after = e.snapshot()
    assert after["lbl.card.toml"] == before["lbl.card.toml"]  # never recorded
    assert (e.d0.files, e.d0.keys) == ({}, [])


def test_record_only_rows_that_ran_a_pair(tmp_path, monkeypatch):
    e = Env(tmp_path)
    e.card("lbl", full(P4))
    monkeypatch.setattr(
        FakeBoard, "c_replay", lambda self, a: self._p("No radio 9", True)
    )
    assert e.run(pair=["dk0/1:dk0/0"], cards_record=True) == 1
    assert [(r["verdict"], r["summary"]) for r in e.rows()] == [
        ("ERROR", "replay failed: No radio 9")
    ]
    assert "replay" not in e.meta()
    monkeypatch.undo()
    e.w.readback_hook = lambda text, who, n: text.replace(
        "Page 4: 01 02 03 04", "Page 4: 01 02 03 05"
    )
    assert e.run(pair=["dk0/1:dk0/0"], cards_record=True) == 1
    assert [t["result"] for t in e.meta()["replay"]] == ["FAIL"]


def _two_boards(e, tmp_path):
    w = base.World()
    w.coupled = lambda a, b: True
    d0 = FakeBoard(w, "dk0", [(0, "nfc-pn7160", PN)])
    d1 = FakeBoard(w, "dk1", [(0, "nfc-st25r", base.ST25R)])
    e.w, e.d0, e.d1 = w, d0, d1
    e.shells = {
        b.name: hr.Shell(b, b.name, drain_quiet_s=0, poll_s=0, line_delay_s=0)
        for b in (d0, d1)
    }
    e.cfgp = base.cfg_file(
        tmp_path,
        '[[board]]\nid="dk1"\nport="y"\n[coupling]\ngroups=[["dk0/0","dk1/0"]]\n',
    )


@pytest.mark.parametrize(
    "path, verdict, summary, notes",
    [
        ("put", "ERROR", "put timed out", []),
        ("keys", "ERROR", "keys timed out", []),
        ("replay", "ERROR", "replay timed out", []),
        ("stop", "ERROR", "stop timed out", []),
        ("cat", "ERROR", "cat timed out", []),
        (
            "rm",
            "ERROR",
            "identical; cleanup failed",
            ["keys match: yes", "LEFT ON DEVICE: cards"],
        ),
        ("second_put", "ERROR", "put failed: Bad name hwrsrc", []),
        ("card_file", "ERROR", "cards/lbl.card.toml: CD3 sha256 mismatch for lbl", []),
        ("key_file", "ERROR", "keys file {keys} is not ignored by git", []),
    ],
)
def test_no_key_piece_on_any_failure_path(
    tmp_path, capsys, monkeypatch, path, verdict, summary, notes
):
    e = Env(tmp_path)
    public, secrets = cards.strip(wr.classic_text(), RULES)
    e.card("lbl", public, keys="stripped")
    cards.save_keys(e.keys, "lbl", secrets)
    pair = "dk0/2:dk0/0"
    if path == "second_put":
        _two_boards(e, tmp_path)
        pair = "dk0/0:dk1/0"
        orig_put = FakeBoard.c_put

        def put(self, a):
            if self.name == "dk0":
                return self._p(f"Bad name {a[0]}", True)
            return orig_put(self, a)

        monkeypatch.setattr(FakeBoard, "c_put", put)
    elif path == "put":
        monkeypatch.setattr(FakeBoard, "c_put", lambda self, a: None)
    elif path == "keys":
        orig_keys = FakeBoard.c_keys
        monkeypatch.setattr(
            FakeBoard,
            "c_keys",
            lambda self, a: None if a[0] == "add" else orig_keys(self, a),
        )
    elif path == "replay":
        monkeypatch.setattr(FakeBoard, "c_replay", lambda self, a: None)
    elif path == "stop":
        orig_stop = FakeBoard.c_stop
        state = {"n": 0}

        def stop(self, a):  # the replay's own stop (after the read) is silent once
            if self.world.emulating and "hwrdst" in self.files and not state["n"]:
                state["n"] = 1
                return None
            return orig_stop(self, a)

        monkeypatch.setattr(FakeBoard, "c_stop", stop)
    elif path == "cat":
        orig_cat, orig_rm = FakeBoard.c_cat, FakeBoard.c_rm
        state = {"mute": False}

        def cat_(self, a):  # the dump with its keys is printed, the end never comes
            state["mute"] = a[-1] == "hwrdst"
            return orig_cat(self, a)

        def rm(self, a):
            if a[0] == "hwrend" and state["mute"]:
                state["mute"] = False
                return None
            return orig_rm(self, a)

        monkeypatch.setattr(FakeBoard, "c_cat", cat_)
        monkeypatch.setattr(FakeBoard, "c_rm", rm)
    elif path == "rm":
        orig_rm = FakeBoard.c_rm
        monkeypatch.setattr(
            FakeBoard,
            "c_rm",
            lambda self, a: self._p("Remove failed: -5 (EIO)", True)
            if a[0] == "hwrsrc"
            else orig_rm(self, a),
        )
    elif path == "card_file":
        (e.cards / "lbl.nfc").write_text(public + "\n")
    else:
        (e.root / ".gitignore").write_text("")
    capsys.readouterr()
    assert e.run(pair=[pair]) == 1
    (row,) = e.rows()
    assert (row["verdict"], row["summary"], row["notes"]) == (
        verdict,
        summary.format(keys=e.keys),
        notes,
    )
    if path in ("card_file", "key_file"):
        assert set(e.d0.log) <= DISCOVERY
    out = e.outputs(capsys.readouterr())
    for k in CLASSIC_KEYS:
        for f in forms(k):
            assert f not in out
        for i in range(0, len(k) - 5, 2):  # every 3-byte piece, plain and spaced
            assert (
                k[i : i + 6] not in out and " ".join(forms(k[i : i + 6])[1:]) not in out
            )


def test_record_refuses_a_card_toml_that_would_not_read_back(tmp_path):
    # Fails if the update policy's refusal stops being a ValueError: the record step lets
    # it through as a traceback instead of one "not recorded" line.
    from types import SimpleNamespace

    from nfchw.cases.cards import record_replays

    path = tmp_path / "lbl.card.toml"
    path.write_text('label = "a\\U0001F600"\n')  # written back as a surrogate pair
    before = path.read_bytes()
    res = SimpleNamespace(
        case_kind="card-replay",
        card="dk0/0",
        reader="dk0/1",
        verdict="PASS",
        summary="",
        card_label="lbl",
        rules_used=[],
        device_verify="-",
        card_changed=False,
        fixture="lbl",
    )
    radios = [SimpleNamespace(id="dk0/0", name="a"), SimpleNamespace(id="dk0/1", name="b")]
    errors = record_replays([res], radios, tmp_path, {"date": "2026-01-01", "commit": "x"})
    assert errors == [
        "cards/lbl.card.toml: not recorded: the card.toml would not read back as written"
    ]
    assert path.read_bytes() == before
    with pytest.raises(ValueError):
        write_card_meta(tmp_path / "x.card.toml", {"label": "a\U0001f600"})
