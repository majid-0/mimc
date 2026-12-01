# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later
"""Known failures (K-F1) and expected skips: data in rules.toml, tagged per row."""

import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import hw_replay as hr  # noqa: E402
import test_hw_replay as base  # noqa: E402
import test_hw_replay_write as wr  # noqa: E402

RULES = hr.Rules(hr.load_toml(hr.CFG_DIR / "rules.toml"))
RAD = {
    "dk0/0": {"name": "nfc-st25r"},
    "dk0/1": {"name": "nfc-ce"},
    "dk0/2": {"name": "nfc-pn7160"},
}
ET = "write failed: Write failed: -116 (ETIMEDOUT)"


def row(**kw):
    bad = kw.pop("bad", None)
    r = {
        "case_kind": "write",
        "fixture": "flipper_ours/Ntag215.nfc",
        "proto": "NTAG/Ultralight",
        "card": "dk0/0",
        "reader": "dk0/2",
        "verdict": "FAIL-WRITE",
        "summary": ET,
        "repeats": {
            "runs": 1,
            "pass": 0,
            "bad": [{"verdict": "FAIL-WRITE", "summary": ET}],
        },
    }
    r.update(kw)
    if bad is not None:
        r["repeats"] = {
            "runs": len(bad),
            "pass": 0,
            "bad": [{"verdict": v, "summary": s} for v, s in bad],
        }
    return r


tag = lambda r, rad=RAD: RULES.known_tag(r, rad)  # noqa: E731


def test_f1_write_etimedout_is_known():
    assert tag(row()) == "K-F1"
    assert tag(row(verdict="FLAKY", bad=[("FAIL-WRITE", ET)] * 30)) == "K-F1"


def test_f1_covers_ntag213_locked_and_refusal():
    assert tag(row(fixture="flipper_ours/Ntag213_locked.nfc")) == "K-F1"
    assert (
        tag(row(case_kind="write-refusal", fixture="flipper_ours/Ntag213_locked.nfc"))
        == "K-F1"
    )
    assert tag(row(case_kind="write-refusal")) == "K-F1"


def test_f1_other_symptom_is_new():
    s = "write failed: Write failed: verify mismatch"
    assert tag(row(summary=s, bad=[("FAIL-WRITE", s)])) is None


def test_f1_other_pair_is_new():
    assert tag(row(card="dk0/1", reader="dk0/2")) is None
    assert tag(row(card="dk0/0", reader="dk0/1")) is None
    assert tag(row(card="dk0/2", reader="dk0/0")) is None


def test_f1_read_row_is_new():
    s = "read failed: Read failed: -116 (ETIMEDOUT)"
    assert (
        tag(
            row(
                case_kind="read",
                fixture="type4/Type4_1200.nfc",
                verdict="FAIL-READ",
                summary=s,
                bad=[("FAIL-READ", s)],
            )
        )
        is None
    )
    assert (
        tag(
            row(
                case_kind="read",
                fixture="type4/Type4_1200.nfc",
                verdict="ERROR",
                summary="read failed: -116 (ETIMEDOUT)",
                bad=[("ERROR", "read failed: -116 (ETIMEDOUT)")],
            )
        )
        is None
    )


def test_flaky_with_one_foreign_bad_run_is_new():
    assert (
        tag(
            row(
                verdict="FLAKY",
                bad=[
                    ("FAIL-WRITE", ET),
                    ("FAIL-WRITE", ET),
                    ("FAIL-READ", "No card found"),
                ],
            )
        )
        is None
    )
    assert (
        tag(
            row(
                verdict="FLAKY",
                bad=[("FAIL-WRITE", ET)] * 29
                + [("FAIL-WRITE", "write failed: Write failed: verify mismatch")],
            )
        )
        is None
    )


def test_verdict_compared_per_bad_run():
    assert tag(row(verdict="FLAKY", bad=[("ERROR", ET)] * 2)) == "K-F1"
    assert tag(row(verdict="FLAKY", bad=[("ERROR", ET), ("FAIL-WRITE", ET)])) == "K-F1"
    assert tag(row(verdict="FLAKY", bad=[("FAIL", ET)])) is None


def test_known_tag_needs_repeats_bad():
    r = {
        "kind": "write",
        "fixture": "flipper_ours/Ntag215.nfc",
        "proto": "NTAG/Ultralight",
        "card": "dk0/0",
        "reader": "dk0/2",
        "verdict": "FLAKY",
        "summary": (
            "passed 4/5; failing run: FAIL-WRITE write failed: Write failed: "
            "-116 (ETIMEDOUT)"
        ),
        "notes": [],
    }
    assert tag(r) is None
    with_bad = dict(
        r,
        repeats={
            "runs": 5,
            "pass": 4,
            "bad": [{"verdict": "FAIL-WRITE", "summary": ET}],
        },
    )
    assert tag(with_bad) == "K-F1"


def test_rows_without_repeats_use_the_row_verdict():
    a = {
        "kind": "write",
        "fixture": "flipper_ours/Ntag215.nfc",
        "proto": "NTAG/Ultralight",
        "card": "dk0/0",
        "reader": "dk0/2",
        "verdict": "FAIL-WRITE",
        "summary": ET,
    }
    assert tag(a) == "K-F1"
    b = dict(a, verdict="FLAKY", summary="passed 4/5; failing run: FAIL-WRITE x")
    assert tag(b) is None
    c = {
        "kind": "replay",
        "fixture": "type4/Type4_1200.nfc",
        "proto": "Type 4 Tag",
        "card": "dk0/0",
        "reader": "dk0/2",
        "verdict": "FLAKY",
        "summary": "passed 29/30; failing run: ERROR cat timed out",
    }
    assert tag(c) is None
    d = dict(a, notes=["refusal case: another UID, other data in the range"])
    assert tag(d) == "K-F1"


def test_f1_boundaries():
    assert tag(row(verdict="FAIL", bad=[("FAIL", ET)])) is None
    assert tag(row(proto="ISO14443-4A")) is None
    assert RULES.known_tag(row(), {}) is None
    rad = dict(RAD)
    rad["dk0/0"] = {"name": "nfc-ce"}
    assert tag(row(), rad) is None
    timed = ET.replace("ETIMEDOUT", "timed out")
    assert tag(row(summary=timed, bad=[("FAIL-WRITE", timed)])) is None
    lower = ET.replace("ETIMEDOUT", "etimedout")
    assert tag(row(summary=lower, bad=[("FAIL-WRITE", lower)])) is None
    assert tag(row(verdict="PASS", repeats={"runs": 1, "pass": 1, "bad": []})) is None
    assert tag(row(verdict="SKIP", summary=ET)) is None


PART = "write failed: Write failed part way: -116 (ETIMEDOUT): "
# The summaries of the run with the ST25R3916B as a Type 2 card, as the records hold them
# (two of them cut off). The first two name an unconfirmed WRITE, the last names none.
NO_ACK = PART + "no pages written, page 4 not confirmed (may be torn); run nfc write w"
NO_ACK_CLEARED = (
    PART + "no pages written, page 4 not confirmed (may be torn), page 4 cleared; run"
)
NO_NAK = PART + "no pages written; run nfc write hwrsrc again"
# K-F1's own symptom: pages were written before the write stopped.
SOME_PAGES = PART + "pages 4..99 written, page 100 not confirmed (may be torn); run"
LOCKED = "flipper_ours/Ntag213_locked.nfc"


def said(s, **kw):
    return row(summary=s, bad=[("FAIL-WRITE", s)], **kw)


def test_a_write_the_st25r_card_left_unacknowledged_is_new():
    # The ST25R3916B sends the 4-bit ACK and NAK as a card (zephyr-nfc-stack 4cd7e91,
    # b930d92): the K-ST25R-ACK and K-ST25R-NAK blocks are gone, so such a row is new.
    cases = [(NO_ACK, {}), (NO_ACK_CLEARED, {}), (NO_NAK, {}), (NO_NAK, {"fixture": LOCKED})]
    for s, kw in cases:
        for kind in ("write", "write-refusal"):
            assert tag(said(s, case_kind=kind, **kw)) is None, (s, kind)
    ids = {b["id"] for b in RULES.data["known"]}
    assert not ids & {"K-ST25R-ACK", "K-ST25R-NAK"}


def test_f1_keeps_its_own_symptom_and_no_longer_takes_a_write_of_no_pages():
    assert tag(said(SOME_PAGES)) == "K-F1"
    other = PART + "no pages written, page 9 not confirmed (may be torn); run"
    assert tag(said(other)) is None
    assert tag(said(NO_NAK)) != "K-F1"
    f1 = next(b for b in RULES.data["known"] if b["id"] == "K-F1")
    for s in (NO_ACK, NO_ACK_CLEARED, NO_NAK):
        assert not re.search(f1["symptom"], s), s


def test_4b_read_is_no_known_failure():
    # The 4B card of the PN7160 is found and read by the ST25R3916B; its one difference is
    # covered by the rule pn7160-listen-4b-protocol-info. A failing 4B read is a new failure.
    for verdict, s in (
        ("FAIL-READ", "read failed: No card found (10 s)"),
        ("FAIL", "1 unexplained of 1 diffs"),
    ):
        r = row(
            case_kind="read",
            fixture="iso14443_4b/Iso14443_4b_sample.nfc",
            proto="ISO14443-4B",
            card="dk0/2",
            reader="dk0/0",
            verdict=verdict,
            summary=s,
            bad=[(verdict, s)],
        )
        assert tag(r) is None


def test_expected_skip_reasons():
    good = [
        "needs operator (--manual-reader phone)",
        "no capable coupled pair for NTAG/Ultralight",
        "same content as a.nfc",
        "type not writable",
        "no NDEF message",
        "not a card file (no Device type)",
        "ping-pong needs both radios to read and emulate NTAG/Ultralight",
        "no 7-byte UID to change",
    ]
    bad = ["foo", "no blank target derivation for this card type", ""]
    assert all(RULES.is_expected_skip(s) for s in good)
    assert not any(RULES.is_expected_skip(s) for s in bad)
    assert len(RULES.data["expected_skip"]) == 14
    assert all(b.get("reason") and b.get("why") for b in RULES.data["expected_skip"])


def test_shipped_known_blocks_fields():
    k = RULES.data["known"]
    assert [b["id"] for b in k] == ["K-F1"]
    (f1,) = k
    assert f1["case_kinds"] == ["write", "write-refusal"]
    assert f1["card_names"] == ["nfc-st25r", "st25r@0"]
    assert f1["reader_names"] == ["nfc-pn7160", "pn7160@28"]
    assert f1["protocols"] == ["NTAG/Ultralight"]
    assert f1["verdicts"] == ["FAIL-WRITE", "ERROR"]
    assert f1["symptom"] == r"ETIMEDOUT(?!\): no pages written)"
    assert all(b.get("reason") and b.get("tracking") for b in k)


def test_rules_toml_known_block_is_last():
    text = (hr.CFG_DIR / "rules.toml").read_text()
    lines = text.splitlines()
    heads = [
        (i + 1, ln)
        for i, ln in enumerate(lines)
        if ln.startswith("[[") or (ln.startswith("[") and not ln.startswith("[["))
    ]
    others = [
        n for n, h in heads if not h.startswith(("[[known]]", "[[expected_skip]]"))
    ]
    ours = [n for n, h in heads if h.startswith(("[[known]]", "[[expected_skip]]"))]
    assert ours and min(ours) > max(others)
    tail = [h for _, h in heads][-15:]
    assert tail == ["[[known]]"] + ["[[expected_skip]]"] * 14
    last = hr.load_toml(hr.CFG_DIR / "rules.toml")["expected_skip"][-1]
    assert set(last) == {"reason", "why"}
    ids = [r["id"] for r in hr.load_toml(hr.CFG_DIR / "rules.toml")["rule"]]
    assert ids == [
        "isodep-ta1-106",
        "isodep-tc1-no-nad",
        "isodep-fsci-clamp",
        "isodep-tb1-stack-fwi",
        "pn7160-listen-fsci-8",
        "pn7160-listen-rid-random",
        "pn7160-listen-4b-protocol-info",
        "ul-unauth-pages-read-minus-2",
        "ul-partial-read-without-key",
        "ul-pages-beyond-read",
        "ntag21x-tearing-not-read",
        "ul-nfc-counter-increments",
        "card-nfc-counter-increments",
        "gen-nfc-counter-rises",
        "pp-nfc-counter-rises",
        "gen-pn7160-rid-random",
        "pp-pn7160-rid-random",
        "pp-pn7160-listen-fsci-8",
        "pp-rf-listen-tb1-stack-fwi",
        "pp-rf-listen-tc1-stack",
        "cross-nfc-counter-rises",
        "felica-listen-mrt-widened",
        "felica-key-version-not-read",
    ]


def test_run_sets_known_on_rows(tmp_path):
    import json

    fx, w, d0, shells, _ = base.three_radio_setup(
        tmp_path, {"n.nfc": wr.ul_text(dev="NTAG215")}
    )
    w.write_w5 = True
    d0.write_protos = {"NTAG/Ultralight"}
    w.write_refuse = "Write failed: -116 (ETIMEDOUT)"
    args = base.mkargs(
        tmp_path,
        fx,
        base.cfg_file(tmp_path, ""),
        pair=["dk0/0:dk0/2", "dk0/1:dk0/0"],
        mode="write",
    )
    assert hr.run(args, shells) == 1
    rows = json.loads((tmp_path / "res" / "results.json").read_text())["results"]
    got = {r["case_id"]: r for r in rows}
    assert got["write:n.nfc@dk0/0,dk0/2"]["known"] == "K-F1"
    assert got["write:n.nfc@dk0/1,dk0/0"]["known"] is None
    assert (
        json.loads((tmp_path / "res" / "results.json").read_text())["meta"]["radios"][
            "dk0/0"
        ]["name"]
        == "nfc-st25r"
    )


def test_write_reports_uses_every_bad_run(tmp_path):
    import json

    bad = [{"verdict": "FAIL-WRITE", "summary": ET}] * 29 + [
        {"verdict": "FAIL-READ", "summary": "No card found"}
    ]
    r = hr.Result(
        "flipper_ours/Ntag215.nfc",
        "NTAG/Ultralight",
        "dk0/0",
        "dk0/2",
        "FLAKY",
        "passed 29/30",
        kind="write",
    )
    r.repeats = {"runs": 30, "pass": 29}
    r.bad_runs = bad
    out = tmp_path / "out"
    rad = {k: {**v, "protocols": {}, "max_frame": 256} for k, v in RAD.items()}
    hr.write_reports(
        out,
        [r],
        {"started": "t", "commit": "c", "rules_file": "r", "radios": rad},
        RULES,
    )
    row = json.loads((out / "results.json").read_text())["results"][0]
    assert row["repeats"]["bad"] == bad
    assert row["known"] is None

    good = [{"verdict": "FAIL-WRITE", "summary": ET}] * 30
    r.bad_runs = good
    out2 = tmp_path / "out2"
    hr.write_reports(
        out2,
        [r],
        {"started": "t", "commit": "c", "rules_file": "r", "radios": rad},
        RULES,
    )
    assert (
        json.loads((out2 / "results.json").read_text())["results"][0]["known"] == "K-F1"
    )


def test_write_reports_known_with_empty_radios(tmp_path):
    import json

    r = hr.Result(
        "n.nfc", "NTAG/Ultralight", "dk0/0", "dk0/2", "FAIL-WRITE", ET, kind="write"
    )
    p = hr.Result(
        "n.nfc", "NTAG/Ultralight", "dk0/1", "dk0/0", "PASS", "", kind="write"
    )
    out = tmp_path / "out"
    hr.write_reports(
        out,
        [r, p],
        {"started": "t", "commit": "c", "rules_file": "r", "radios": {}},
        RULES,
    )
    rows = json.loads((out / "results.json").read_text())["results"]
    assert all(row["known"] is None for row in rows)


I2C = "flipper_ours/MfUltralight_NTAG_I2C_Plus_2K.nfc"
ENOTSUP = "put failed: Bad line 9: -ENOTSUP"


def i2c_row(**kw):
    args = {
        "case_kind": "read",
        "fixture": I2C,
        "verdict": "ERROR",
        "bad": [("ERROR", ENOTSUP)],
    }
    args.update(kw)
    return row(**args)


def test_i2c2k_enotsup_is_new_on_every_pair():
    # The bench image holds the NTAG I2C 2K types: a refused put is a new failure.
    for card, reader in (("dk0/0", "dk0/2"), ("dk0/1", "dk0/0"), ("dk0/1", "dk0/2")):
        assert tag(i2c_row(card=card, reader=reader)) is None
    assert tag(i2c_row(verdict="FLAKY", bad=[("ERROR", ENOTSUP)] * 5)) is None


def test_enotsup_on_another_fixture_is_new():
    assert tag(i2c_row(fixture="flipper_ours/Ntag215.nfc")) is None
    assert tag(i2c_row(fixture="flipper_ours/MfUltralight_NTAG_I2C_1K.nfc")) is None


def test_fixtures_key_limits_a_block():
    rules = hr.Rules(
        {
            "known": [
                {
                    "id": "K-X",
                    "case_kinds": ["read"],
                    "fixtures": ["a.nfc"],
                    "verdicts": ["ERROR"],
                    "symptom": "boom",
                }
            ]
        }
    )
    hit = row(
        case_kind="read", fixture="a.nfc", verdict="ERROR", bad=[("ERROR", "boom")]
    )
    assert rules.known_tag(hit, RAD) == "K-X"
    hit["fixture"] = "b.nfc"
    assert rules.known_tag(hit, RAD) is None
