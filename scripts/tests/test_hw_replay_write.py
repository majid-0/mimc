# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later
"""hw_replay.py --mode write against the fake `nfc` shell: an emulated blank copy of a
fixture is written by `nfc write` and compared by data page. No hardware."""

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import hw_replay as hr  # noqa: E402
import test_hw_replay as base  # noqa: E402
from fake_nfc_shell import FakeBoard, World  # noqa: E402

RULES, CFG, HDR = base.RULES, base.CFG, base.HDR
UL_W = {"NTAG/Ultralight": (True, True)}
PWD = "11223344"


def ul_text(dev="NTAG215", uid="04 51 5C FA 6F 73 81", pwd=PWD, locks=False):
    """A synthetic fixture: every page distinct and non-zero, the real page layout."""
    last = {
        "Mifare Ultralight": 15,
        "Mifare Ultralight 11": 15,
        "Mifare Ultralight 21": 35,
        "NTAG213": 39,
        "NTAG215": 129,
        "NTAG216": 225,
    }[dev]
    total = last + 6 if dev.startswith("NTAG") else last + 5
    b = [int(x, 16) for x in uid.split()]
    bcc0 = 0x88 ^ b[0] ^ b[1] ^ b[2]
    bcc1 = b[3] ^ b[4] ^ b[5] ^ b[6]
    lines = [
        f"Device type: {dev}",
        f"UID: {uid}",
        f"Pages total: {total}",
        f"Pages read: {total}",
        "Counter 2: 0",
    ]
    for n in range(total):
        if n == 0:
            v = f"{b[0]:02X} {b[1]:02X} {b[2]:02X} {bcc0:02X}"
        elif n == 1:
            v = " ".join(f"{x:02X}" for x in b[3:])
        elif n == 2:
            v = f"{bcc1:02X} 48 " + ("0F 00" if locks else "00 00")
        elif n in (total - 4, total - 3):  # CFG0 (AUTH0 04), CFG1
            v = "00 00 00 04" if n == total - 4 else "00 00 00 00"
        elif n == total - 2:
            v = " ".join(pwd[i : i + 2] for i in range(0, 8, 2))
        elif n == total - 1:
            v = "00 00 00 00"
        elif n == last + 1 and dev != "Mifare Ultralight 11":
            v = "01 00 0F BD" if locks else "00 00 0F BD"
        else:
            v = f"A5 {n >> 8:02X} {n & 0xFF:02X} {(n * 3) & 0xFF | 1:02X}"
        lines.append(f"Page {n}: {v}")
    return HDR + "\n".join(lines) + "\n"


def make(tmp_path, files, **world):
    fx, w, d0, shells = base.make(tmp_path, files)
    w.write_w5 = True
    for k, v in world.items():
        setattr(w, k, v)
    d0.write_protos = {"NTAG/Ultralight"}
    return fx, w, d0, shells


def plan_write(fx, shells, **kw):
    radios = hr.discover(shells["dk0"], "dk0", [])
    return hr.plan_write(
        hr.load_fixtures(fx), radios, RULES, hr.Coupling(CFG), CFG, **kw
    )


def live_cases(cases):
    return [c for c in cases if not c.skip]


def one_case(tmp_path, text=None, **world):
    fx, w, d0, shells = make(tmp_path, {"n.nfc": text or ul_text()}, **world)
    cases = live_cases(plan_write(fx, shells))
    assert len(cases) == 1
    return cases[0], w, d0, shells


def run_case(tmp_path, refusal=False, text=None, **world):
    case, w, d0, shells = one_case(tmp_path, text, **world)
    cfg = {**CFG, "write": {"timeout_s": 1}}
    r = hr.run_write_mode_case(case, shells, RULES, cfg, base.ARGS, refusal=refusal)
    return r, w, d0


# ---- plan


def test_write_plan_only_writable_pairs(tmp_path):
    ulc = ul_text().replace(
        "Device type: NTAG215",
        "Device type: NTAG/Ultralight\nNTAG/Ultralight type: Mifare Ultralight C",
    )
    fx, _, d0, shells = make(
        tmp_path, {"a.nfc": ul_text(), "c.nfc": ulc, "e.nfc": base.EMV}
    )
    cases = plan_write(fx, shells)
    live = live_cases(cases)
    # one writable fixture; the card radio only emulates (dk0/1), the reader writes (dk0/0)
    assert [(c.fixture.rel, c.card.id, c.reader.id) for c in live] == [
        ("a.nfc", "dk0/1", "dk0/0")
    ]
    skips = {c.fixture.rel: c.skip for c in cases if c.skip}
    assert "not writable" in skips["c.nfc"]
    assert "e.nfc" not in {c.fixture.rel for c in cases}
    # a reader that cannot write plans nothing for it
    d0.write_protos = set()
    cases = plan_write(fx, shells)
    assert not live_cases(cases) and any("no capable" in (c.skip or "") for c in cases)


def test_radio_can_write(tmp_path):
    _, _, _, shells = make(tmp_path, {})
    radios = hr.discover(shells["dk0"], "dk0", [])
    r0, r1 = radios[0], radios[1]
    assert r0.can("NTAG/Ultralight", "write") and not r1.can("NTAG/Ultralight", "write")


# ---- target derivation

TYPES = [
    ("Mifare Ultralight", 15),
    ("Mifare Ultralight 11", 15),
    ("Mifare Ultralight 21", 35),
    ("NTAG213", 39),
    ("NTAG215", 129),
    ("NTAG216", 225),
]


def fixture_of(text):
    return hr.Fixture(Path("x.nfc"), "x.nfc", text, hr.parse_nfc(text), None, None, "")


@pytest.mark.parametrize("dev,last", TYPES)
def test_target_derivation_zeroes_data_pages_only(dev, last):
    text = ul_text(dev)
    out, (first, end) = hr.write_target(fixture_of(text), RULES)
    assert (first, end) == (4, last)
    want = dict(hr.parse_nfc(text))
    got = dict(hr.parse_nfc(out))
    assert set(want) == set(got)
    for k, v in want.items():
        if k.startswith("Page ") and 4 <= int(k.split()[1]) <= last:
            assert got[k] == "00 00 00 00", k
        else:
            assert got[k] == v, k


def test_target_derivation_clears_lock_bytes_and_skips_other_types():
    out, _ = hr.write_target(fixture_of(ul_text(locks=True)), RULES)
    got = dict(hr.parse_nfc(out))
    assert got["Page 2"].split()[2:] == ["00", "00"]
    assert (
        got["Page 130"].split()[:2] == ["00", "00"]
        and got["Page 130"].split()[3] == "BD"
    )
    ulc = ul_text().replace(
        "Device type: NTAG215",
        "Device type: NTAG/Ultralight\nNTAG/Ultralight type: Mifare Ultralight C",
    )
    assert hr.write_target(fixture_of(ulc), RULES) is None


def test_uid_bump_recomputes_bcc():
    out = hr.bump_uid(ul_text())
    m = dict(hr.parse_nfc(out))
    assert m["UID"] == "04 51 5C FA 6F 73 82"
    assert m["Page 0"] == f"04 51 5C {0x88 ^ 0x04 ^ 0x51 ^ 0x5C:02X}"
    assert m["Page 1"] == "FA 6F 73 82"
    assert m["Page 2"].split()[0] == f"{0xFA ^ 0x6F ^ 0x73 ^ 0x82:02X}"
    assert (
        m["Page 2"].split()[1:] == dict(hr.parse_nfc(ul_text()))["Page 2"].split()[1:]
    )
    # the last byte wraps
    assert dict(hr.parse_nfc(hr.bump_uid(ul_text(uid="04 51 5C FA 6F 73 FF"))))[
        "UID"
    ] == ("04 51 5C FA 6F 73 00")
    assert hr.bump_uid(base.EMV) is None


@pytest.mark.parametrize("dev,last", TYPES)
def test_refusal_target_holds_other_data_and_no_lock_bits(dev, last):
    """The refusal card: another UID, no lock bits, and in the write range data the file does
    not hold (so NW-2 refuses it for the UID, not for lock bits, and never writes it)."""
    text = ul_text(dev, locks=True)
    out = hr.refusal_target(fixture_of(text), RULES)
    got, src = dict(hr.parse_nfc(out)), dict(hr.parse_nfc(text))
    assert got["UID"] != src["UID"]
    assert got["UID"] == dict(hr.parse_nfc(hr.bump_uid(text)))["UID"]
    assert got["Page 2"].split()[2:] == ["00", "00"]
    if dev not in ("Mifare Ultralight", "Mifare Ultralight 11"):
        assert got[f"Page {last + 1}"].split()[:2] == ["00", "00"]
    held = [
        n
        for n in range(4, last + 1)
        if got[f"Page {n}"] not in ("00 00 00 00", src[f"Page {n}"])
        and not (n == 4 and got[f"Page {n}"] == "03 00 FE 00")
    ]
    assert held, "the range must hold data that differs from the file"
    # outside the range and the lock bytes: the fixture's (config, PWD, counters)
    for k, v in src.items():
        if k.startswith("Page ") and int(k.split()[1]) > last + 1:
            assert got[k] == v, k


def test_refusal_target_type4_differs_in_message_and_classic_is_bumped():
    out = hr.refusal_target(fixture_of_t4(), RULES)
    got, src = dict(hr.parse_nfc(out)), dict(hr.parse_nfc(T4_TEXT))
    assert got["UID"] == "04 A1 B2 C3 D4 E5 F7"
    assert got["NDEF Data Size"] == src["NDEF Data Size"]
    assert got["NDEF Data"] != src["NDEF Data"]
    assert len(got["NDEF Data"].split()) == len(src["NDEF Data"].split())
    # Classic: same UID only (NW-2), the fixture under another UID as before
    assert hr.refusal_target(fixture_of_classic(classic_text()), RULES) == hr.bump_uid(
        classic_text()
    )


def test_write_refusal_case_locked_fixture_is_refused_for_uid(tmp_path):
    r, _, d0 = run_case(tmp_path, refusal=True, text=ul_text(locks=True))
    assert r.verdict == "PASS" and "refused" in r.summary, (r.summary, r.diffs)
    assert not any("updated by reader" in c for c in d0.log)


# ---- cases


def test_write_case_pass_on_equal_data_pages(tmp_path):
    r, w, d0 = run_case(tmp_path)
    assert r.kind == "write" and r.verdict == "PASS", (r.summary, r.diffs)
    cmds = [c for c in d0.log if c.startswith(("nfc write", "nfc emulate", "nfc put"))]
    assert cmds == [
        "nfc put hwrtgt",
        "nfc emulate hwrtgt 1",
        "nfc put hwrsrc",
        "nfc write hwrsrc 0 1",
    ] or sorted(cmds) == sorted(
        [
            "nfc put hwrtgt",
            "nfc emulate hwrtgt 1",
            "nfc put hwrsrc",
            "nfc write hwrsrc 0 1",
        ]
    )
    assert d0.files == {} and d0.keys == [] and w.emulating is None


def test_write_case_fail_on_config_page_change(tmp_path):
    r, _, d0 = run_case(tmp_path, write_extra=(131,))
    assert r.verdict == "FAIL" and "Page 131" in " ".join(r.diffs + [r.summary]), (
        r.summary
    )
    assert d0.files == {}


def test_write_case_fail_on_data_page_missed(tmp_path):
    r, _, _ = run_case(tmp_path, write_corrupt=5)
    assert r.verdict == "FAIL" and "data page" in r.summary


def test_write_case_fail_write_on_refusal_line(tmp_path):
    r, _, d0 = run_case(
        tmp_path, write_refuse="Write refused: the card has lock bits set (page 2)"
    )
    assert r.verdict == "FAIL-WRITE" and "lock bits" in r.summary
    assert d0.files == {} and d0.keys == []


def test_write_refusal_case_expects_refusal_and_no_saveback(tmp_path):
    r, _, d0 = run_case(tmp_path, refusal=True)
    assert r.verdict == "PASS" and "refused" in r.summary, (r.summary, r.diffs)
    assert not any("updated by reader" in c for c in d0.log)
    # a card that was written although its UID differs is a FAIL
    r, _, _ = run_case(tmp_path / "w", refusal=True, write_ignores_uid=True)
    assert r.verdict == "FAIL", r.summary


def test_write_keys_removed_after_case(tmp_path):
    r, _, d0 = run_case(tmp_path)
    assert r.keys_added == {"ulpwd": 1}
    assert any(c.startswith("nfc keys add ulpwd") for c in d0.log)
    assert d0.keys == []
    # and after a failed case
    r, _, d0 = run_case(tmp_path / "f", write_corrupt=5)
    assert r.verdict == "FAIL" and d0.keys == []


def test_write_report_has_no_key_hex(tmp_path):
    r, _, _ = run_case(tmp_path)
    out = tmp_path / "rep"
    hr.write_reports(
        out,
        [r],
        {"started": "t", "commit": "c", "radios": {}, "rules_file": "r"},
        RULES,
    )
    for f in ("report.md", "results.json"):
        assert PWD not in (out / f).read_text(), f
    assert PWD not in json.dumps(r.__dict__)


def test_mode_write_run_end_to_end(tmp_path):
    fx, _, d0, shells = make(tmp_path, {"n.nfc": ul_text()})
    cfgp = base.cfg_file(tmp_path, "")
    args = base.mkargs(tmp_path, fx, cfgp, mode="write", write_refusal=True)
    assert hr.run(args, shells) == 0
    rows = base.results_of(tmp_path)
    assert {r["kind"] for r in rows} == {"write"}
    assert [r["verdict"] for r in rows] == ["PASS", "PASS"]
    # default mode is read and does not write
    args = base.mkargs(tmp_path, fx, cfgp)
    d0.log.clear()
    hr.run(args, shells)
    assert not any(c.startswith("nfc write") for c in d0.log)


# ---- Type 4

T4_PROTO = "Type 4 Tag"
T4_TEXT = (
    HDR + "Device type: Type 4 Tag\nUID: 04 A1 B2 C3 D4 E5 F6\nATQA: 00 44\nSAK: 20\n"
    "T0: 77\nTA(1): 80\nTB(1): 70\nTC(1): 02\nNDEF Data Size: 16\n"
    "NDEF Data: D1 01 0C 55 04 65 78 61 6D 70 6C 65 2E 63 6F 6D\n"
)
T4_ALL = {**UL_W, T4_PROTO: (True, True)}


def make_t4(tmp_path, files, **world):
    fx = tmp_path / "fix"
    fx.mkdir(parents=True, exist_ok=True)
    for n, t in files.items():
        (fx / n).write_text(t)
    w = World()
    w.write_w5 = True
    for k, v in world.items():
        setattr(w, k, v)
    d0 = FakeBoard(
        w,
        "dk0",
        [(0, "nfc-st25r", T4_ALL), (1, "nfc-ce", {k: (False, True) for k in T4_ALL})],
    )
    d0.write_protos = {"NTAG/Ultralight", T4_PROTO}
    shells = {"dk0": hr.Shell(d0, "dk0", drain_quiet_s=0, poll_s=0, line_delay_s=0)}
    return fx, w, d0, shells


def test_write_plan_includes_type4(tmp_path):
    fx, _w, d0, shells = make_t4(
        tmp_path,
        {
            "t.nfc": T4_TEXT,
            "e.nfc": T4_TEXT.replace("NDEF Data Size: 16", "NDEF Data Size: 0"),
        },
    )
    cases = plan_write(fx, shells)
    live = live_cases(cases)
    assert [(c.fixture.rel, c.proto, c.card.id, c.reader.id) for c in live] == [
        ("t.nfc", T4_PROTO, "dk0/1", "dk0/0")
    ]
    assert any(c.fixture.rel == "e.nfc" and "no NDEF" in c.skip for c in cases)
    # a reader that cannot write Type 4 plans nothing for it
    d0.write_protos = {"NTAG/Ultralight"}
    assert not live_cases(plan_write(fx, shells))


def test_t4_target_has_empty_ndef():
    out, (first, last) = hr.write_target(fixture_of_t4(), RULES)
    m = dict(hr.parse_nfc(out))
    assert m["NDEF Data Size"] == "0" and "NDEF Data" not in m
    assert (first, last) == (0, 15)
    want = dict(hr.parse_nfc(T4_TEXT))
    for k, v in want.items():
        if not k.startswith("NDEF Data"):
            assert m[k] == v, k
    bumped = dict(hr.parse_nfc(hr.bump_uid(T4_TEXT)))
    assert bumped["UID"] == "04 A1 B2 C3 D4 E5 F7"


def fixture_of_t4():
    return hr.Fixture(
        Path("t.nfc"),
        "t.nfc",
        T4_TEXT,
        hr.parse_nfc(T4_TEXT),
        "Type 4 Tag",
        "04A1B2C3D4E5F6",
        "",
    )


def run_t4_case(tmp_path, refusal=False, **world):
    fx, w, d0, shells = make_t4(tmp_path, {"t.nfc": T4_TEXT}, **world)
    case = live_cases(plan_write(fx, shells))[0]
    cfg = {**CFG, "write": {"timeout_s": 1}}
    r = hr.run_write_mode_case(case, shells, RULES, cfg, base.ARGS, refusal=refusal)
    return r, w, d0


def test_t4_write_case_compares_ndef_data(tmp_path):
    r, w, d0 = run_t4_case(tmp_path)
    assert r.kind == "write" and r.verdict == "PASS", (r.summary, r.diffs)
    assert "NDEF message 16 B written" in r.notes
    assert d0.files == {} and d0.keys == [] and w.emulating is None
    # a message byte that did not arrive is a FAIL on the NDEF Data field
    r, _, d0 = run_t4_case(tmp_path / "x", write_corrupt=3)
    assert r.verdict == "FAIL" and "NDEF" in r.summary, r.summary
    assert d0.files == {}
    # the refusal case: another UID with data is refused and unchanged
    r, _, _ = run_t4_case(tmp_path / "y", refusal=True)
    assert r.verdict == "PASS", (r.summary, r.diffs)
    r, _, _ = run_t4_case(tmp_path / "z", refusal=True, write_ignores_uid=True)
    assert r.verdict == "FAIL"


# ---- MIFARE Classic

CL_PROTO = "Mifare Classic"
CL_ALL = {**UL_W, CL_PROTO: (True, True)}


def classic_text(uid="04 DE AD BE", unknown=None):
    """A Mini card (5 sectors, 20 blocks): data blocks distinct and non-zero, block 0 holding
    the UID, every trailer a key A, access bits and a key B. `unknown`: a data block held as ??."""
    rows = []
    for n in range(20):
        if n == 0:
            bcc = 0
            for x in uid.split():
                bcc ^= int(x, 16)
            row = f"{uid} {bcc:02X} 08 00 04 FF FF FF FF FF FF FF FF"
        elif n % 4 == 3:
            row = "A1 B2 C3 D4 E5 F6 FF 07 80 69 0A 1B 2C 3D 4E 5F"
        elif n == unknown:
            row = " ".join(["??"] * 16)
        else:
            row = " ".join(f"{(n * 16 + k) & 0xFF:02X}" for k in range(16))
        rows.append(f"Block {n}: {row}")
    return (
        HDR
        + f"Device type: Mifare Classic\nUID: {uid}\nATQA: 00 04\nSAK: 09\n"
        + "Mifare Classic type: Mini\n"
        + "\n".join(rows)
        + "\n"
    )


def make_classic(tmp_path, files, **world):
    fx = tmp_path / "fix"
    fx.mkdir(parents=True, exist_ok=True)
    for n, t in files.items():
        (fx / n).write_text(t)
    w = World()
    w.write_w5 = True
    for k, v in world.items():
        setattr(w, k, v)
    d0 = FakeBoard(
        w,
        "dk0",
        [
            (0, "nfc-st25r", {**CL_ALL, CL_PROTO: (True, False)}),
            (1, "nfc-ce", {k: (False, True) for k in CL_ALL}),
        ],
    )
    d0.write_protos = {CL_PROTO}
    shells = {"dk0": hr.Shell(d0, "dk0", drain_quiet_s=0, poll_s=0, line_delay_s=0)}
    return fx, w, d0, shells


def run_classic_case(tmp_path, text=None, refusal=False, **world):
    fx, w, d0, shells = make_classic(
        tmp_path, {"c.nfc": text or classic_text()}, **world
    )
    cases = live_cases(plan_write(fx, shells))
    assert len(cases) == 1
    cfg = {**CFG, "write": {"timeout_s": 1}}
    r = hr.run_write_mode_case(cases[0], shells, RULES, cfg, base.ARGS, refusal=refusal)
    return r, w, d0


def fixture_of_classic(text):
    return hr.Fixture(
        Path("c.nfc"),
        "c.nfc",
        text,
        hr.parse_nfc(text),
        CL_PROTO,
        "04DEADBE",
        "",
    )


def test_classic_target_zeroes_only_data_blocks():
    out, (first, last) = hr.write_target(fixture_of_classic(classic_text()), RULES)
    want = dict(hr.parse_nfc(classic_text()))
    got = dict(hr.parse_nfc(out))
    assert (first, last) == (1, 18)
    for n in range(20):
        if n == 0 or n % 4 == 3:
            assert got[f"Block {n}"] == want[f"Block {n}"], n  # block 0, trailers: kept
        else:
            assert got[f"Block {n}"] == " ".join(["00"] * 16), n
    bumped = hr.bump_uid(classic_text())
    assert dict(hr.parse_nfc(bumped))["UID"] == "04 DE AD BF"
    assert dict(hr.parse_nfc(bumped))["Block 0"].startswith("04 DE AD BF C8 ")


def test_classic_write_plan_needs_data_blocks_and_keys(tmp_path):
    fx, _, _, shells = make_classic(
        tmp_path,
        {
            "c.nfc": classic_text(),
            "nokeys.nfc": classic_text().replace(
                "A1 B2 C3 D4 E5 F6 FF 07 80 69 0A 1B 2C 3D 4E 5F", " ".join(["??"] * 16)
            ),
        },
    )
    cases = plan_write(fx, shells)
    assert [(c.fixture.rel, c.card.id, c.reader.id) for c in live_cases(cases)] == [
        ("c.nfc", "dk0/1", "dk0/0")
    ]
    assert any(c.fixture.rel == "nokeys.nfc" and c.skip for c in cases)


def test_classic_write_case_compares_data_blocks(tmp_path):
    r, w, d0 = run_classic_case(tmp_path)
    assert r.kind == "write" and r.verdict == "PASS", (r.summary, r.diffs)
    assert "data blocks 1..18 written" in r.notes
    assert any(c.startswith("nfc keys add classic") for c in d0.log)
    assert d0.files == {} and d0.keys == [] and w.emulating is None
    # a data block that did not arrive is a FAIL on that block
    r, _, d0 = run_classic_case(tmp_path / "x", write_corrupt=5)
    assert r.verdict == "FAIL" and "data blocks" in r.summary, r.summary
    assert d0.files == {} and d0.keys == []
    # a trailer written too (keys or access bits changed) is a FAIL outside the data
    r, _, _ = run_classic_case(tmp_path / "y", write_extra=(7,))
    assert r.verdict == "FAIL" and "Block 7" in " ".join(r.diffs + [r.summary]), (
        r.summary
    )
    # block 0 written too
    r, _, _ = run_classic_case(tmp_path / "z", write_extra=(0,))
    assert r.verdict == "FAIL" and "Block 0" in " ".join(r.diffs + [r.summary])


def test_classic_write_refusal_case_expects_refusal(tmp_path):
    r, _, d0 = run_classic_case(tmp_path, refusal=True)
    assert r.verdict == "PASS" and "refused" in r.summary, (r.summary, r.diffs)
    assert not any("updated by reader" in c for c in d0.log)
    r, _, _ = run_classic_case(tmp_path / "w", refusal=True, write_ignores_uid=True)
    assert r.verdict == "FAIL"


def test_classic_write_report_has_no_key_hex(tmp_path):
    r, _, _ = run_classic_case(tmp_path)
    out = tmp_path / "rep"
    hr.write_reports(
        out,
        [r],
        {"started": "t", "commit": "c", "radios": {}, "rules_file": "r"},
        RULES,
    )
    for f in ("report.md", "results.json"):
        text = (out / f).read_text().replace(" ", "").upper()
        assert "A1B2C3D4E5F6" not in text and "0A1B2C3D4E5F" not in text, f


def test_write_refusal_case_saves_the_password_under_the_card_uid(tmp_path):
    """A password-protected card of another UID is refused for the password first unless a
    password is saved for its UID (h_write_auth runs before the blank check), so the refusal
    case saves the file's PWD under the refusal card's UID: the outcome is the UID refusal."""
    _, _, d0 = run_case(tmp_path, refusal=True)
    adds = [c for c in d0.log if c.startswith("nfc keys add ulpwd")]
    assert adds and all(c.endswith(" 04515CFA6F7382") for c in adds), adds
    _, _, d0 = run_case(tmp_path / "w")
    adds = [c for c in d0.log if c.startswith("nfc keys add ulpwd")]
    assert adds and all(c.endswith(" 04515CFA6F7381") for c in adds), adds


def test_password_refusal_line_is_seen_not_dropped_as_a_key_echo(tmp_path):
    """The shell's PASSWORD_NEEDED refusal names `nfc keys add ulpwd <8 hex> <uid hex>`; the
    key-echo filter must drop only lines with a key value, or the case waits out the write
    (ERROR) instead of reporting the refusal."""
    line = (
        "Write refused: the card is password protected; add its password: "
        "nfc keys add ulpwd <8 hex> <uid hex>"
    )
    r, _, _ = run_case(tmp_path, refusal=True, write_refuse=line)
    assert r.verdict == "FAIL-WRITE" and "password protected" in r.summary, r.summary


def test_write_refusal_case_counter_change_is_not_a_write(tmp_path):
    """An NTAG with NFC_CNT_EN counts the reader's first READ: the card is `updated by reader`
    though nothing was written. A change the rules explain (the NFC counter) is PASS-EXPECTED;
    a written page is still a FAIL."""
    r, _, _ = run_case(tmp_path, refusal=True, bump_counter=True)
    assert r.verdict == "PASS-EXPECTED" and "refused" in r.summary, (r.summary, r.diffs)
    r, _, _ = run_case(
        tmp_path / "w", refusal=True, write_ignores_uid=True, bump_counter=True
    )
    assert r.verdict == "FAIL", r.summary
