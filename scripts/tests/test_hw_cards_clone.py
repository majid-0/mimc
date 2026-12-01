# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later
"""The attended card clone against the fake shell: dump, card.toml and keys."""

import hashlib
import json
import os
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
from fake_nfc_shell import FakeBoard  # noqa: E402
from nfchw import cards  # noqa: E402
from hwtest_helpers import (  # noqa: E402,F401
    DESFIRE,
    P4,
    fail_second_key_add,
    full,
    init_cards_root,
    stamp_clock,
)
from nfchw.cases.cards import CloneCase, run_card_clone, write_card_meta  # noqa: E402

RULES = base.RULES
NTAG = "NTAG/Ultralight"
PROMPT = "Press Enter when the card is in place (or type skip): "
EMV_FX = hr.REPO / "mimc" / "tests" / "fixtures" / "emv" / "Emv_visa.nfc"
TRAILER = "A1 B2 C3 D4 E5 F6 FF 07 80 69 0A 1B 2C 3D 4E 5F"


def cid(label, ref):
    return f"card-clone:cards/{label}.nfc@-,{ref}"


def rd(radio, result, ref, agrees=(), **kw) -> dict:
    """One expected `[[read]]` table of label `lbl`."""
    return dict(
        radio=radio,
        result=result,
        case_id=cid("lbl", ref),
        agrees_with=list(agrees),
        **kw,
    )


@pytest.fixture(autouse=True)
def _stamp(monkeypatch):
    stamp_clock(monkeypatch)


class Env:
    """A git root that ignores the key file, the three-radio fake board, one run per call."""

    def __init__(self, tmp: Path, cfg_text: str = ""):
        self.tmp = tmp
        self.root, self.cards, self.keys = init_cards_root(tmp)
        self.fx, self.w, self.d0, self.shells, _ = base.three_radio_setup(tmp, {})
        self.shells["dk0"].verbose = True
        self.cfgp = base.cfg_file(tmp, cfg_text)
        self.prompts: list[str] = []

    def run(self, answers, **kw) -> int:
        it = iter(answers)

        def ask(p):
            self.prompts.append(p)
            return next(it)

        opts = dict(
            mode="cards-clone",
            cards=["lbl"],
            cards_dir=str(self.cards),
            card_type=NTAG,
            provenance="test card",
            cards_update=False,
            verbose=True,
            ask=ask,
            say=lambda t: None,
        )
        opts.update(kw)
        return hr.run(base.mkargs(self.tmp, self.fx, self.cfgp, **opts), self.shells)

    def meta(self, label="lbl") -> dict:
        return tomllib.loads((self.cards / f"{label}.card.toml").read_text())

    def rows(self):
        return [
            (r["reader"], r["verdict"], r["summary"]) for r in base.results_of(self.tmp)
        ]

    def files(self) -> list[str]:
        return sorted(p.name for p in self.cards.iterdir())

    def snapshot(self) -> dict:
        return {p.name: p.read_bytes() for p in self.cards.iterdir()}

    def outputs(self, captured) -> str:
        """stdout, stderr, results.json, report.md and every public file of cards/."""
        texts = [captured.out, captured.err]
        texts += [
            (self.tmp / "res" / n).read_text() for n in ("results.json", "report.md")
        ]
        texts += [
            p.read_text() for p in self.cards.iterdir() if p.name != self.keys.name
        ]
        out = "\n".join(texts).replace(str(self.tmp), "<tmp>")
        return re.sub(r"\b[0-9a-f]{64}\b", "<sha>", out)


def forms(hexs: str) -> list[str]:
    return [hexs, " ".join(hexs[i : i + 2] for i in range(0, len(hexs), 2))]


def test_two_readers_write_dump_and_evidence(tmp_path):
    e = Env(tmp_path)
    e.w.tag = full(P4)
    assert e.run(["", ""]) == 0
    nfc = e.cards / "lbl.nfc"
    assert nfc.read_text() == full(P4)
    assert e.meta() == {
        "schema": 1,
        "label": "lbl",
        "type": "Mifare Ultralight 11",
        "protocol": NTAG,
        "provenance": "test card",
        "sensitivity": "personal",
        "sha256": hashlib.sha256(nfc.read_bytes()).hexdigest(),
        "keys": "none",
        "commit": "abc1234",
        "date": "2026-11-21",
        "read": [
            rd("nfc-st25r", "PASS", "dk0/0", ["nfc-pn7160"]),
            rd("nfc-pn7160", "PASS", "dk0/2", ["nfc-st25r"]),
        ],
    }
    rows = base.results_of(tmp_path)
    assert [
        (r["case_kind"], r["card_label"], r["kind"], r["reader"], r["verdict"])
        for r in rows
    ] == [
        ("card-clone", "lbl", "real", "dk0/0", "PASS"),
        ("card-clone", "lbl", "real", "dk0/2", "PASS"),
    ]
    assert [r["case_id"] for r in rows] == [cid("lbl", "dk0/0"), cid("lbl", "dk0/2")]
    assert (e.d0.files, e.d0.keys) == ({}, [])
    assert e.files() == ["lbl.card.toml", "lbl.nfc"]


def test_classic_strips_and_masks_everything(tmp_path, capsys):
    e = Env(tmp_path)
    e.w.tag = wr.classic_text()
    assert e.run(["", ""], card_type="Mifare Classic") == 0
    text = (e.cards / "lbl.nfc").read_text()
    assert cards.is_stripped(text)
    out = e.outputs(capsys.readouterr())
    for secret in forms("A1B2C3D4E5F6") + forms("0A1B2C3D4E5F"):
        assert secret not in out
    assert cards.load_keys(e.keys)["lbl"] == cards.strip(wr.classic_text(), RULES)[1]
    assert e.keys.stat().st_mode & 0o777 == 0o600
    assert e.meta()["keys"] == "stripped"
    fixture = EMV_FX.read_text()
    e.w.tag = fixture
    assert e.run(["", ""], cards=["visa"], card_type="EMV") == 0
    # the strip drops the one comment line this stack never writes
    want = cards.mask_personal(cards.strip(fixture, RULES)[0], RULES)
    assert (e.cards / "visa.nfc").read_text() == want
    out = e.outputs(capsys.readouterr())
    assert "9999999999999999" not in out and "99 99 99 99 99 99 99 99" not in out
    assert e.meta("visa")["keys"] == "none"


def test_provisions_keys_and_skips_unaddable(tmp_path):
    e = Env(tmp_path)
    cards.save_keys(e.keys, "lbl", {"ulpwd": "11223344"})
    e.w.tag = full(wr.ul_text("NTAG215"))
    assert e.run(["", ""]) == 0
    log = e.d0.log
    for k, idx in enumerate((0, 2)):  # each reader gets the key before its clone
        clone = log.index(f"nfc clone hwrdst {idx} 1")
        assert log[:clone].count("nfc keys add ulpwd 11223344") == k + 1
    assert len([c for c in log if c == "nfc keys add ulpwd 11223344"]) == 2
    assert not any(c.startswith("nfc read ") for c in log)
    assert (e.d0.files, e.d0.keys) == ({}, [])
    e.w.tag = None  # the clone fails: the keys still go
    assert e.run(["", ""]) == 1
    assert (e.d0.files, e.d0.keys) == ({}, [])
    cards.save_keys(e.keys, "mfp", {"keys_file": ["mfp 0011"]})
    e.w.tag = full(wr.ul_text("NTAG215"))
    n = len(e.d0.log)
    assert e.run([], cards=["mfp"]) == 4
    assert e.rows() == [
        ("dk0/0", "SKIP", "key kind not addable over the shell"),
        ("dk0/2", "SKIP", "key kind not addable over the shell"),
    ]
    assert not any(c.startswith("nfc keys add") for c in e.d0.log[n:])
    assert not (e.cards / "mfp.nfc").exists()


def test_no_card_skip_and_clean_device(tmp_path, capsys):
    e = Env(tmp_path)
    assert e.run(["", "skip"]) == 1
    rows = e.rows()
    assert rows[0][:2] == ("dk0/0", "FAIL-READ")
    assert rows[0][2].startswith("read failed: No card found")
    assert rows[1] == ("dk0/2", "SKIP", "operator skipped this reader")
    assert (e.files(), e.d0.files) == ([], {})
    capsys.readouterr()
    assert e.run(["skip", "skip"]) == 4
    assert "no case was executed" in capsys.readouterr().err
    assert e.files() == []


def test_readers_compared_with_cross_rules_only(tmp_path):
    e = Env(tmp_path / "a")
    e.w.tag = full(base.TAG)
    e.w.tag_mut = {("dk0", 2): ("Counter 2", "3")}
    assert e.run(["", ""]) == 0
    rows = base.results_of(e.tmp)
    assert [(r["verdict"], r["rules_used"]) for r in rows] == [
        ("PASS", []),
        ("PASS-EXPECTED", ["cross-nfc-counter-rises"]),
    ]
    assert (e.cards / "lbl.nfc").read_text() == full(base.TAG)
    assert [t["result"] for t in e.meta()["read"]] == ["PASS", "PASS"]
    e = Env(tmp_path / "b")
    e.w.tag = full(P4)
    e.w.tag_mut = {("dk0", 2): ("Page 4", "0A 0B 0C 0D")}
    assert e.run(["", ""]) == 1
    rows = base.results_of(e.tmp)
    assert [(r["verdict"], r["summary"]) for r in rows] == [
        ("PASS", "baseline read"),
        ("FAIL", "1 unexplained of 1 diffs"),
    ]
    assert rows[0]["notes"] == ["not written: readers disagree"]
    assert e.files() == []


def _fault_run(tmp_path, monkeypatch, which):
    e = Env(tmp_path / which)
    cards.save_keys(e.keys, "lbl", {"ulpwd": "11223344"})
    e.w.tag = full(wr.ul_text("NTAG215"))
    with monkeypatch.context() as m:
        if which == "error":
            orig, n = FakeBoard.c_keys, [0]

            def keys(self, a):
                if a[0] == "rm":
                    n[0] += 1
                    if n[0] == 2:
                        return self._p("Key remove failed: -2 (ENOENT)", True)
                return orig(self, a)

            m.setattr(FakeBoard, "c_keys", keys)
        elif which == "fail-read":
            orig = FakeBoard.c_read

            def read(self, a):
                if int(a[1]) == 2:
                    return self._p("Read failed: -116 (ETIMEDOUT), pages 0/0", True)
                return orig(self, a)

            # `c_clone = c_read` binds the function at class creation: patch both names
            m.setattr(FakeBoard, "c_read", read)
            m.setattr(FakeBoard, "c_clone", read)
        e.run(["", "skip"] if which == "skip" else ["", ""])
    return e


def test_result_mapping_and_reason(tmp_path, monkeypatch):
    skipped = {"reason": "operator skipped this reader"}
    want = {"error": ("FAIL", {}), "fail-read": ("FAIL", {}), "skip": ("SKIP", skipped)}
    for which, (result, kw) in want.items():
        e = _fault_run(tmp_path, monkeypatch, which)
        reads = e.meta()["read"]
        pn = rd("nfc-pn7160", result, "dk0/2", **kw)
        assert reads == [rd("nfc-st25r", "PASS", "dk0/0"), pn]
        assert {t["result"] for t in reads} <= {"PASS", "FAIL", "SKIP"}
    assert [v for _, v, _ in e.rows()] == ["PASS", "SKIP"]


def test_protocol_unknown_is_error(tmp_path):
    e = Env(tmp_path)
    e.w.tag = base.HDR + "Device type: Foo\nUID: 04 01 02 03\n"
    assert e.run(["", ""], card_type=None) == 1
    assert e.rows() == [
        ("dk0/0", "ERROR", "protocol unknown: pass --card-type"),
        ("dk0/2", "ERROR", "protocol unknown: pass --card-type"),
    ]
    assert (e.files(), e.d0.files) == ([], {})


def test_expected_skip_entries_match_the_skip_texts():
    text = (hr.CFG_DIR / "rules.toml").read_text()
    heads = re.findall(r"(?m)^\[\[?([^\]]+)\]\]?", text)
    last = max(i for i, h in enumerate(heads) if h not in ("known", "expected_skip"))
    first = min(i for i, h in enumerate(heads) if h in ("known", "expected_skip"))
    assert last < first
    entries = tomllib.loads(text)["expected_skip"]
    assert [x["reason"] for x in entries[-6:-4]] == [
        "^operator skipped this reader$",
        "^no board radio can read ",
    ]
    assert all(set(x) == {"reason", "why"} for x in entries)

    def hits(s):
        return [x["reason"] for x in entries if re.search(x["reason"], s)]

    assert hits("operator skipped this reader") == ["^operator skipped this reader$"]
    assert hits("no board radio can read ISO14443-3B") == ["^no board radio can read "]
    assert hits("key kind not addable over the shell") == [
        "^key kind not addable over the shell$"
    ]


def test_strip_refusal_is_error_and_writes_nothing(tmp_path, capsys):
    e = Env(tmp_path)
    uid = "04 01 02 03 04 05 06"
    e.w.tag = base.HDR + f"Device type: Mifare Plus\nUID: {uid}\nATQA: 00 44\nSAK: 20\n"
    assert e.run(["", ""], card_type="ISO14443-4A") == 1
    msg = "lbl: device type not supported for stripping"
    assert e.rows() == [("dk0/0", "ERROR", msg), ("dk0/2", "ERROR", msg)]
    assert (e.files(), e.d0.files) == ([], {})
    out = e.outputs(capsys.readouterr())
    assert "Mifare Plus" not in out and uid not in out


def test_trailer_row_differs_between_reads_writes_nothing(tmp_path, capsys):
    e = Env(tmp_path / "a")
    e.w.tag = wr.classic_text()
    e.w.tag_mut = {("dk0", 2): ("Block 7", TRAILER.replace("E5 F6", "E5 F7"))}
    assert e.run(["", ""], card_type="Mifare Classic") == 1
    rows = base.results_of(e.tmp)
    assert [(r["verdict"], r["summary"]) for r in rows] == [
        ("PASS", "baseline read"),
        ("FAIL", "keys differ between readers"),
    ]
    assert rows[0]["notes"] == ["not written: readers disagree"]
    assert (e.files(), e.d0.files) == ([], {})
    out = e.outputs(capsys.readouterr())
    for secret in forms("A1B2C3D4E5F6") + forms("A1B2C3D4E5F7"):
        assert secret not in out

    def moved(text, ref, n):  # dk0/2: Block 7 lost, its bytes under the number 6
        if ref != "dk0/2":
            return text
        text = re.sub(r"(?m)^Block 6: .*$", f"Block 6: {TRAILER}", text)
        return re.sub(r"(?m)^Block 7: .*\n?", "", text)

    e = Env(tmp_path / "b")  # the strip refuses the damaged read (every row, in order)
    e.w.tag, e.w.readback_hook = wr.classic_text(), moved
    assert e.run(["", ""], card_type="Mifare Classic") == 1
    assert e.rows()[1] == ("dk0/2", "ERROR", "lbl: missing line 'Block 7'")
    clean = cards.strip(wr.classic_text(), RULES)[
        0
    ]  # dk0/0 confirmed it by a second read
    assert (e.cards / "lbl.nfc").read_text() == clean.rstrip("\n") + "\n"
    assert e.d0.files == {}
    out = e.outputs(capsys.readouterr())
    assert not any(s in out for s in forms("A1B2C3D4E5F6") + forms("0A1B2C3D4E5F"))


def test_single_reader_reads_twice(tmp_path):
    e = Env(tmp_path / "a")
    e.w.tag = full(P4)
    assert e.run(["", "skip"]) == 0
    assert e.d0.log.count("nfc clone hwrdst 0 1") == 2
    assert e.prompts == [PROMPT, PROMPT]
    assert (e.cards / "lbl.nfc").read_text() == full(P4)
    assert [t["result"] for t in e.meta()["read"]] == ["PASS", "SKIP"]

    def drift(text, ref, n):
        return (
            text.replace("Page 4: 01 02 03 04", "Page 4: 0A 0B 0C 0D")
            if n > 1
            else text
        )

    e = Env(tmp_path / "b")
    e.w.tag, e.w.readback_hook = full(P4), drift
    assert e.run(["", "skip"]) == 1
    assert e.rows()[0] == ("dk0/0", "FAIL", "1 unexplained of 1 diffs")
    assert e.files() == []
    e = Env(tmp_path / "c")
    e.w.tag = full(P4)
    orig = FakeBoard._scan_read

    def second_fails(self, idx, secs):
        if self.world.reads >= 1:
            self._p("Read failed: -116 (ETIMEDOUT), pages 0/0", True)
            return None
        return orig(self, idx, secs)

    with pytest.MonkeyPatch.context() as m:
        m.setattr(FakeBoard, "_scan_read", second_fails)
        assert e.run(["", "skip"]) == 1
    assert e.rows()[0] == (
        "dk0/0",
        "ERROR",
        "second read failed: Read failed: -116 (ETIMEDOUT), pages 0/0",
    )
    assert (e.files(), e.d0.files) == ([], {})


def test_failed_key_rollback_warns_with_the_label(tmp_path, capsys, monkeypatch):
    e = Env(tmp_path)
    cards.save_keys(e.keys, "lbl", {"ulpwd": "11223344", "keys_file": [DESFIRE]})
    before = e.keys.read_bytes()
    e.w.tag = full(wr.ul_text("NTAG215"))
    fail_second_key_add(monkeypatch)
    capsys.readouterr()
    assert e.run(["", ""]) == 1
    cap = capsys.readouterr()
    assert [ln for ln in cap.err.splitlines() if ln.startswith("keys may remain")] == [
        "keys may remain on dk0 (ulpwd,desfire for lbl): remove with nfc keys rm <index>"
    ]
    row = base.results_of(e.tmp)[0]
    assert (row["verdict"], row["summary"], row["notes"]) == (
        "ERROR",
        "keys add failed: Key add failed: -12 (ENOMEM); cleanup failed",
        ["LEFT ON DEVICE: keys"],
    )
    assert e.files() == ["keys.local.toml"] and e.keys.read_bytes() == before
    out = e.outputs(cap)
    for key in ("11223344", "00112233445566778899AABBCCDDEEFF"):
        assert not any(key[i : i + 4] in out for i in range(len(key) - 3))


def test_real_entry_main_opens_the_shells(tmp_path, monkeypatch):
    e = Env(tmp_path)
    e.w.tag = full(P4)
    monkeypatch.setattr(hr, "_open_shells_for", lambda args, cfg: e.shells)
    closed = []
    monkeypatch.setattr(FakeBoard, "close", lambda self: closed.append(self.name))
    it = iter(["", ""])
    monkeypatch.setattr("builtins.input", lambda p="": next(it))
    argv = ["--config", e.cfgp, "--mode", "cards-clone", "--cards", "lbl"]
    argv += ["--cards-dir", str(e.cards), "--card-type", NTAG]
    argv += ["--provenance", "bench", "--results", str(tmp_path / "res")]
    assert hr.main(argv) == 0
    assert closed == ["dk0"]  # the shells it opened are closed
    assert e.meta()["provenance"] == "bench"
    data = json.loads((tmp_path / "res" / "results.json").read_text())
    assert [r["verdict"] for r in data["results"]] == ["PASS", "PASS"]
    m = data["meta"]
    assert (len(m["rules_sha256"]), m["profile"], m["stage"]) == (64, None, None)
    assert (e.cards / "lbl.nfc").read_text() == full(P4)
    assert os.path.exists(e.cards / "lbl.card.toml")


def _bad_mode(e, case):
    """Arrange one fail-closed case; returns the run's keyword arguments."""
    if case == "timeout":
        e.w.tag, e.w.silent_read = full(P4), True
    elif case == "keyfile":
        e.keys.write_text("")
        e.keys.chmod(0o644)
    elif case == "no-reader":
        return {"card_type": "ISO14443-3B"}
    elif case == "save":
        (e.root / ".gitignore").write_text("cards/keys.local.toml\n")
        e.w.tag = wr.classic_text()
        return {"card_type": "Mifare Classic"}
    elif case == "provenance":
        e.w.tag = full(P4)
        return {"provenance": None}
    return {}


BAD = {
    "timeout": (1, ["read timed out"] * 2),
    "keyfile": (1, ["keys file <keys>: mode must be 0600"] * 2),
    "no-reader": (4, ["no board radio can read ISO14443-3B"]),
    "save": (1, ["not written: temporary file <tmpkeys> is not ignored by git"] * 2),
    "provenance": (1, ["not written: no provenance given"] * 2),
}


@pytest.mark.parametrize("case", sorted(BAD))
def test_fail_closed_branches_write_nothing(tmp_path, case):
    e = Env(tmp_path)
    kw = _bad_mode(e, case)
    keep = e.snapshot()
    rc, summaries = BAD[case]
    assert e.run(["", "", ""], **kw) == rc
    got = [s.replace(str(e.keys), "<keys>") for _, _, s in e.rows()]
    tmpkeys = str(e.cards / ".keys.local.toml.tmp")
    assert [s.replace(tmpkeys, "<tmpkeys>") for s in got] == summaries
    assert e.snapshot() == keep and e.d0.files == {}
    assert (e.prompts == []) == (case in ("keyfile", "no-reader"))


def test_provenance_is_asked_on_a_new_card(tmp_path):
    e = Env(tmp_path)
    e.w.tag = full(P4)
    assert e.run(["", "", "my desk"], provenance=None) == 0
    assert e.prompts[-1] == "Provenance (where the card comes from): "
    assert e.meta()["provenance"] == "my desk"
    e = Env(tmp_path / "eof")  # `_ask` answers EOF with skip: not a provenance
    e.w.tag = full(P4)
    assert e.run(["", "", "skip"], provenance=None) == 1
    assert {s for _, _, s in e.rows()} == {"not written: no provenance given"}
    assert e.files() == []


def test_learned_protocol_skips_a_reader_that_cannot_read_it(tmp_path):
    e = Env(tmp_path)
    e.w.tag = full(P4)
    radios = hr.discover(e.shells["dk0"], "dk0", [])
    r0, r2 = radios[0], radios[2]
    r2.protocols = {"EMV": (True, False)}
    it = iter([""])
    args = base.mkargs(
        tmp_path, e.fx, e.cfgp, cards_dir=str(e.cards), provenance="p", verbose=True
    )
    args.ask, args.say = (lambda p: next(it)), (lambda t: None)
    cases = [CloneCase("lbl", None, r0), CloneCase("lbl", None, r2)]
    stamp = {"commit": "c", "date": "2026-11-21"}
    rows = run_card_clone(cases, e.shells, RULES, base.CFG, args, stamp)
    assert [(r.reader, r.proto, r.verdict, r.summary) for r in rows] == [
        ("dk0/0", NTAG, "PASS", "matches the previous read"),
        ("dk0/2", NTAG, "SKIP", "reader cannot read NTAG/Ultralight"),
    ]
    assert e.meta()["protocol"] == NTAG

    def refused(text, ref, n):
        return text if n == 1 else base.HDR + "Device type: Foo\nUID: 04 01 02 03\n"

    e = Env(tmp_path / "b")
    e.w.tag, e.w.readback_hook = full(P4), refused
    assert e.run(["", "skip"]) == 1
    assert e.rows()[0] == (
        "dk0/0",
        "ERROR",
        "second read failed: lbl: device type not supported for stripping",
    )
    assert e.files() == []


def test_not_ready_radio_and_interrupt(tmp_path, monkeypatch):
    e = Env(tmp_path, '[[board.radio]]\nindex = 2\nname = "nfc-pn7160"\n')
    e.d0.not_ready = {2}
    assert e.run([]) == 3
    e.d0.not_ready = set()
    e.w.tag = full(P4)

    def interrupt(p):
        e.d0.files["hwrsrc"] = "left"
        raise KeyboardInterrupt

    with pytest.raises(KeyboardInterrupt):
        e.run([], ask=interrupt)
    assert e.d0.files == {} and e.files() == []


def test_reads_differ_in_line_order_writes_nothing(tmp_path):
    def swapped(text, ref, n):  # same lines, other order: the parsed maps are equal
        if ref != "dk0/2":
            return text
        a, b = "Pages total: 20", "Pages read: 20"  # page rows must stay ascending
        return text.replace(a, "@").replace(b, a).replace("@", b)

    e = Env(tmp_path)
    e.w.tag, e.w.readback_hook = full(P4), swapped
    assert e.run(["", ""]) == 1
    rows = base.results_of(e.tmp)
    assert [(r["verdict"], r["summary"]) for r in rows] == [
        ("PASS", "baseline read"),
        ("FAIL", "reads differ in line order or format"),
    ]
    assert rows[0]["notes"] == ["not written: readers disagree"]
    assert e.files() == []


def test_bad_card_argument_in_a_run_is_rc_2(tmp_path, capsys):
    e = Env(tmp_path)
    (e.cards / "lbl.card.toml").write_text('protocol = "Mifare Classic"\n')
    assert e.run([]) == 2
    assert capsys.readouterr().err.splitlines()[-1] == (
        "--card-type 'NTAG/Ultralight' differs from cards/lbl.card.toml "
        "protocol 'Mifare Classic'"
    )
    assert e.prompts == [] and e.files() == ["lbl.card.toml"]
    for bad in ({"schema": True}, {"label": {"x": "y"}}):
        with pytest.raises(ValueError):
            write_card_meta(tmp_path / "x.card.toml", bad)
    assert not (tmp_path / "x.card.toml").exists()


# ---------------------------------------------- the key types of a Classic card

KEY_TYPES = re.compile(r"^(|\d{1,2}:(A|B|AB)(,\d{1,2}:(A|B|AB))*)$")
NO_B = "A1 B2 C3 D4 E5 F6 FF 07 80 69 ?? ?? ?? ?? ?? ??"
NO_AB = "?? ?? ?? ?? ?? ?? FF 07 80 69 ?? ?? ?? ?? ?? ??"


def classic_1k_text(trailers=None) -> str:
    """A 1K card (16 sectors, 64 blocks): data blocks distinct, every trailer TRAILER (keys A
    and B known) unless `trailers` gives the sector's trailer row."""
    trailers = trailers or {}
    rows = []
    for n in range(64):
        if n == 0:
            row = "04 DE AD BE 89 08 00 04 FF FF FF FF FF FF FF FF"
        elif n % 4 == 3:
            row = trailers.get(n // 4, TRAILER)
        else:
            row = " ".join(f"{(n * 16 + k) & 0xFF:02X}" for k in range(16))
        rows.append(f"Block {n}: {row}")
    return (
        base.HDR
        + "Device type: Mifare Classic\nUID: 04 DE AD BE\nATQA: 00 04\nSAK: 08\n"
        + "Mifare Classic type: 1K\n"
        + "\n".join(rows)
        + "\n"
    )


def key_pieces() -> list[str]:
    """Every 6-character piece of either key, unspaced and spaced (3 bytes)."""
    out = []
    for k in ("A1B2C3D4E5F6", "0A1B2C3D4E5F"):
        for i in range(0, len(k) - 5):
            p = k[i : i + 6]
            out.append(p)
            if i % 2 == 0:
                out.append(" ".join(p[j : j + 2] for j in range(0, 6, 2)))
    return out


def test_classic_keys_recorded_per_sector(tmp_path):
    e = Env(tmp_path / "all")
    e.w.tag = classic_1k_text()
    assert e.run(["", ""], card_type="Mifare Classic") == 0
    want = ",".join(f"{s}:AB" for s in range(16))
    assert e.meta()["classic_keys"] == want
    e = Env(tmp_path / "some")
    e.w.tag = classic_1k_text({1: NO_B, 2: NO_AB})
    assert e.run(["", ""], card_type="Mifare Classic") == 0
    want = "0:AB,1:A," + ",".join(f"{s}:AB" for s in range(3, 16))
    assert e.meta()["classic_keys"] == want


def test_classic_keys_holds_no_key_byte(tmp_path, capsys):
    e = Env(tmp_path)
    e.w.tag = classic_1k_text({1: NO_B})
    assert e.run(["", ""], card_type="Mifare Classic") == 0
    value = e.meta()["classic_keys"]
    toml = (e.cards / "lbl.card.toml").read_text()
    out = e.outputs(capsys.readouterr())
    hits = sum(p in toml or p in out for p in key_pieces())
    assert hits == 0
    assert KEY_TYPES.fullmatch(value) is not None


def test_classic_keys_absent_for_other_types(tmp_path):
    e = Env(tmp_path)
    e.w.tag = full(P4)
    assert e.run(["", ""]) == 0
    assert "classic_keys" not in e.meta()
    assert "classic_keys" not in (e.cards / "lbl.card.toml").read_text()


def _classic_keys_values(n: int, seed: int = 4480) -> int:
    """Fuzz the builder: `n` random Classic secrets dicts (Mini, 1K, 4K); the number of
    violations (pattern, exactly the sectors with a known half, no hex run of 4+)."""
    import random

    from nfchw.cases.cards import classic_keys_value

    rnd = random.Random(seed)
    bad = 0
    for _ in range(n):
        sectors = rnd.choice((5, 16, 40))
        secrets = {}
        known = set()
        for s in range(sectors):
            if rnd.random() < 0.3:
                continue
            a = rnd.choice(("", "%012X" % rnd.getrandbits(48)))
            b = rnd.choice(("", "%012X" % rnd.getrandbits(48)))
            secrets[str(RULES.trailer_block(s))] = f"{a}:{b}"
            if a or b:
                known.add(s)
        got = classic_keys_value(
            {"classic": secrets} if secrets else {}, sectors, RULES
        )
        named = {int(x.split(":")[0]) for x in got.split(",")} if got else set()
        if (
            KEY_TYPES.fullmatch(got) is None
            or named != known
            or re.search(r"[0-9A-Fa-f]{4}", got.replace(",", " ").replace(":", " "))
        ):
            bad += 1
    return bad


def test_classic_keys_value_fuzz():
    assert _classic_keys_values(2000) == 0
