# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later
"""The shipped profiles: content, planning, budgets and the pass criteria."""

import copy
import fnmatch
import json
import re
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
FIX = REPO / "mimc" / "tests" / "fixtures"
CFG = REPO / "scripts" / "hw_replay"

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import hw_replay as hr  # noqa: E402
import hw_report  # noqa: E402

PROFILES = hr.load_toml(CFG / "profiles.toml")
BASE_PROFILES = ["smoke", "functional", "stress", "soak", "known-rates"]
PROFILE_IDS = BASE_PROFILES  # the profiles the tests below iterate
ALL_PROFILES = BASE_PROFILES + ["cards", "verify"]
SELECTION_PROFILES = BASE_PROFILES
CARD_MODES = ("cards-clone", "cards-replay")
STAGE_IDS = {
    "smoke": ["reads", "write"],
    "functional": ["reads", "writes", "pingpong", "generations"],
    "stress": [
        "reads-x5",
        "reads-x30",
        "writes-emulated",
        "writes-type4",
        "pingpong",
        "generations",
    ],
    "soak": ["loop"],
    "known-rates": ["writes", "read-4b"],
    "cards": ["clone", "replay"],
    "verify": ["reads", "writes", "replay"],
}
SAMPLES = {
    "read": [
        "flipper_ours/Ntag215.nfc",
        "flipper_ours/MfClassic_1K_4b.nfc",
        "type4/Type4_1200.nfc",
        "felica/Felica_standard.nfc",
        "desfire/MfDesfire_2app.nfc",
        "isodep/Iso14443_4a_sample.nfc",
    ],
    "write": [
        "flipper_ours/Ntag215.nfc",
        "flipper_ours/MfClassic_1K_4b.nfc",
        "type4/Type4_1200.nfc",
    ],
    "chain": [
        "flipper_ours/Ntag215.nfc",
        "flipper_ours/MfClassic_1K_4b.nfc",
        "type4/Type4_1200.nfc",
        "felica/Felica_standard.nfc",
    ],
}
STAGE_KEYS = hr.STAGE_KEYS
CASE_KINDS = {
    "read",
    "write",
    "write-refusal",
    "generation",
    "pingpong",
    "real",
    "conformance",
    "soak-reset",
}

CAPS = {
    "dk0/0": {
        "name": "nfc-st25r",
        "ready": True,
        "max_frame": 256,
        "protocols": {
            "ISO14443-3A": [True, True],
            "NTAG/Ultralight": [True, True],
            "ISO14443-4A": [True, True],
            "Type 4 Tag": [True, True],
            "Mifare DESFire": [True, True],
            "EMV": [True, True],
            "Aliro": [True, True],
            "Mifare Classic": [True, False],
            "ISO14443-3B": [True, False],
            "ISO14443-4B": [True, False],
            "FeliCa": [True, True],
            "ISO15693-3": [True, False],
            "SLIX": [True, False],
        },
        "write": [
            "Mifare Classic",
            "Mifare DESFire",
            "NTAG/Ultralight",
            "Type 4 Tag",
        ],
    },
    "dk0/1": {
        "name": "nfc-ce",
        "ready": True,
        "max_frame": 255,
        "protocols": {
            "ISO14443-3A": [False, True],
            "NTAG/Ultralight": [False, True],
            "ISO14443-4A": [False, True],
            "Type 4 Tag": [False, True],
            "Mifare DESFire": [False, True],
            "EMV": [False, True],
            "Aliro": [False, True],
            "Mifare Classic": [False, True],
            "ISO14443-3B": [False, False],
            "ISO14443-4B": [False, False],
            "FeliCa": [False, False],
            "ISO15693-3": [False, False],
            "SLIX": [False, False],
        },
        "write": [],
    },
    "dk0/2": {
        "name": "nfc-pn7160",
        "ready": True,
        "max_frame": 254,
        "protocols": {
            "ISO14443-3A": [True, False],
            "NTAG/Ultralight": [True, False],
            "ISO14443-4A": [True, True],
            "Type 4 Tag": [True, True],
            "Mifare DESFire": [True, True],
            "EMV": [True, True],
            "Aliro": [True, True],
            "Mifare Classic": [True, False],
            "ISO14443-3B": [True, False],
            "ISO14443-4B": [True, True],
            "FeliCa": [True, False],
            "ISO15693-3": [True, False],
            "SLIX": [True, False],
        },
        "write": [
            "Mifare Classic",
            "Mifare DESFire",
            "NTAG/Ultralight",
            "Type 4 Tag",
        ],
    },
}


def caps_file(tmp_path):
    path = tmp_path / "caps.json"
    path.write_text(json.dumps(CAPS))
    return path


def empty_cards(tmp_path):
    """An empty cards directory: the card stages plan nothing."""
    path = tmp_path / "cards-empty"
    path.mkdir(exist_ok=True)
    return path


def plan(name, tmp_path):
    caps = caps_file(tmp_path)
    res = tmp_path / f"plan-{name}"
    code = hr.main(
        [
            "--profile",
            name,
            "--dry-run",
            "--caps",
            str(caps),
            "--fixtures",
            str(FIX),
            "--cards-dir",
            str(empty_cards(tmp_path)),
            "--results",
            str(res),
        ]
    )
    assert code == 0, name
    stages = json.loads((res / "campaign.json").read_text())["stages"]
    assert [s["id"] for s in stages] == STAGE_IDS[name]
    return stages


def stage_of(stages, stage_id):
    return next(s for s in stages if s["id"] == stage_id)


def plain_read_ids(tmp_path, capsys):
    caps = caps_file(tmp_path)
    assert hr.main(["--dry-run", "--caps", str(caps), "--fixtures", str(FIX)]) == 0
    out = capsys.readouterr().out
    ids = []
    for line in out.splitlines():
        if not line.startswith("RUN   "):
            continue
        fixture, rest = line[len("RUN   ") :].split("  ", 1)
        card_part, rest = rest.split(" -> ", 1)
        reader_part = rest.split("  ", 1)[0]
        card = card_part.split("(")[0]
        reader = reader_part.split("(")[0]
        if card.startswith("manual/") or reader.startswith("manual/"):
            continue
        ids.append(f"read:{fixture}@{card},{reader}")
    return ids


def device_type(fixture_rel):
    for line in (FIX / fixture_rel).read_text().splitlines():
        if line.startswith("Device type:"):
            return line.split(":", 1)[1].strip()
    return ""


def counts(planned):
    reads = [p for p in planned if p.startswith("read:")]
    classic = [
        p for p in reads if device_type(hr.parse_case_id(p)[1]) == "Mifare Classic"
    ]
    return (
        len(reads),
        len(classic),
        len([p for p in planned if p.startswith("write:")]),
        len([p for p in planned if p.startswith("write-refusal:")]),
        len([p for p in planned if p.startswith("pingpong:")]),
        len([p for p in planned if p.startswith("generation:")]),
    )


def estimate_min(stages, profile):
    total = 0.0
    for stage, pstage in zip(stages, profile["stage"]):
        mode = pstage.get("mode", "read")
        if mode == "soak":
            total += pstage["minutes"] * 60.0
            continue
        read, classic, write, refusal, pp, gen = counts(stage["planned"])
        repeat = pstage.get("repeat", 1)
        total += repeat * (7 * read + 4 * classic + 21 * write + 21 * refusal)
        total += pstage.get("pingpong", 0) * 2.5 * pp
        total += pstage.get("generations", 0) * 6 * gen
        total += 84 * pstage.get("runs", 0)
    return total / 60.0


def test_five_profiles_exist():
    assert set(PROFILES["profile"]) == set(ALL_PROFILES)
    for name in ALL_PROFILES:
        profile = PROFILES["profile"][name]
        assert [s["id"] for s in profile["stage"]] == STAGE_IDS[name]
        assert isinstance(profile["description"], str) and profile["description"]
        assert isinstance(profile["budget_min"], int) and profile["budget_min"] > 0
    for name, fixtures in SAMPLES.items():
        assert PROFILES["samples"][name]["fixtures"] == fixtures
    text = (CFG / "profiles.toml").read_text()
    assert len(re.findall(r"^\[profile\.", text, re.M)) == 7


def test_stage_keys_are_cli_flags():
    for name in ALL_PROFILES:
        for stage in PROFILES["profile"][name]["stage"]:
            assert set(stage) <= STAGE_KEYS, (name, stage["id"])
            mode = stage.get("mode", "read")
            assert mode in ("read", "write", "conformance", "soak") + CARD_MODES
            selected = [k for k in ("samples", "only", "case") if k in stage]
            assert ("cards" in stage) <= (mode in CARD_MODES)
            if mode in CARD_MODES:
                assert set(stage) <= {"id", "mode", "cards", "pair"}
                assert selected == []
            elif mode == "conformance":
                assert selected == []
            else:
                assert len(selected) == 1, (name, stage["id"], selected)
            if "samples" in stage:
                assert stage["samples"] in PROFILES["samples"]
            if "repeat" in stage:
                assert isinstance(stage["repeat"], int) and stage["repeat"] >= 1
            for pair in stage.get("pair", []):
                assert re.fullmatch(r"dk\d+/\d+:dk\d+/\d+", pair), pair
            if "pingpong" in stage:
                assert mode == "read" and isinstance(stage["pingpong"], int)
            if "generations" in stage:
                assert mode == "read" and isinstance(stage["generations"], int)
            if "runs" in stage:
                assert mode == "conformance" and isinstance(stage["runs"], int)
            if "minutes" in stage:
                assert mode == "soak" and stage["minutes"] > 0
            if "write_refusal" in stage:
                assert mode == "write"
            for cid in stage.get("case", []):
                assert hr.parse_case_id(cid)[0] in CASE_KINDS


def _assert_selections(profiles, stages_by_name):
    for name in SELECTION_PROFILES:
        for stage, item in zip(
            profiles["profile"][name]["stage"], stages_by_name[name]
        ):
            planned = item["planned"]
            for cid in stage.get("case", []):
                assert cid in planned, (stage["id"], cid)
            if "only" in stage:
                fixtures = [
                    hr.parse_case_id(cid)[1]
                    for cid in planned
                    if hr.parse_case_id(cid)[0] not in ("conformance", "soak-reset")
                ]
                for glob in stage["only"]:
                    assert any(
                        fnmatch.fnmatchcase(fx.lower(), glob.lower()) for fx in fixtures
                    ), (stage["id"], glob)
            if "samples" in stage:
                for fixture in profiles["samples"][stage["samples"]]["fixtures"]:
                    assert any(
                        hr.parse_case_id(cid)[1] == fixture for cid in planned
                    ), (stage["id"], fixture)


def test_every_selection_matches_a_planned_case(tmp_path, capsys):
    stages_by_name = {name: plan(name, tmp_path) for name in SELECTION_PROFILES}
    for name in SELECTION_PROFILES:
        for item, stage in zip(
            stages_by_name[name], PROFILES["profile"][name]["stage"]
        ):
            if stage.get("mode") not in CARD_MODES:  # an empty cards dir plans nothing
                assert item["planned"], (name, item["id"])
            for cid in item["planned"]:
                kind, fixture, card, reader = hr.parse_case_id(cid)
                if card == "-" or reader == "-":
                    assert kind == "soak-reset", cid
                if kind not in ("conformance", "soak-reset"):
                    assert (FIX / fixture).exists(), cid
    _assert_selections(PROFILES, stages_by_name)

    bad = copy.deepcopy(PROFILES)
    bad["samples"]["read"]["fixtures"][0] = "flipper_ours/Ntag215_renamed.nfc"
    with pytest.raises(AssertionError):
        _assert_selections(bad, stages_by_name)


def test_stress_has_every_part(tmp_path, capsys):
    stress = plan("stress", tmp_path)
    functional = plan("functional", tmp_path)
    smoke = plan("smoke", tmp_path)

    full = plain_read_ids(tmp_path, capsys)
    reads_x5 = stage_of(stress, "reads-x5")
    assert set(reads_x5["planned"]) == set(full)
    assert stage_of(PROFILES["profile"]["stress"]["stage"], "reads-x5")["repeat"] == 5

    reads_x30 = stage_of(stress, "reads-x30")
    assert set(reads_x30["planned"]) == set(stage_of(smoke, "reads")["planned"])
    assert stage_of(PROFILES["profile"]["stress"]["stage"], "reads-x30")["repeat"] == 30

    writes = stage_of(stress, "writes-emulated")
    expected = set()
    for fixture in SAMPLES["write"]:
        for pair in ("dk0/1:dk0/0", "dk0/1:dk0/2"):
            ref = pair.replace(":", ",")
            expected.add(f"write:{fixture}@{ref}")
            expected.add(f"write-refusal:{fixture}@{ref}")
    assert set(writes["planned"]) == expected
    assert len(expected) == 12
    assert (
        stage_of(PROFILES["profile"]["stress"]["stage"], "writes-emulated")["repeat"]
        == 30
    )

    type4 = stage_of(stress, "writes-type4")
    expected = {
        "write:type4/Type4_1200.nfc@dk0/0,dk0/2",
        "write:type4/Type4_1200.nfc@dk0/2,dk0/0",
        "write-refusal:type4/Type4_1200.nfc@dk0/0,dk0/2",
        "write-refusal:type4/Type4_1200.nfc@dk0/2,dk0/0",
    }
    assert set(type4["planned"]) == expected
    assert (
        stage_of(PROFILES["profile"]["stress"]["stage"], "writes-type4")["repeat"] == 30
    )

    pingpong = stage_of(stress, "pingpong")
    expected = {
        "pingpong:type4/Type4_1200.nfc@dk0/0,dk0/2",
        "pingpong:desfire/MfDesfire_2app.nfc@dk0/0,dk0/2",
        "pingpong:isodep/Iso14443_4a_sample.nfc@dk0/0,dk0/2",
        "pingpong:type4/Type4_1200.nfc@dk0/2,dk0/0",
    }
    assert set(pingpong["planned"]) == expected
    assert (
        stage_of(PROFILES["profile"]["stress"]["stage"], "pingpong")["pingpong"] == 100
    )

    generations = stage_of(stress, "generations")
    pairs = {
        "flipper_ours/Ntag215.nfc": ["dk0/0:dk0/2", "dk0/1:dk0/0", "dk0/1:dk0/2"],
        "flipper_ours/MfClassic_1K_4b.nfc": ["dk0/1:dk0/0", "dk0/1:dk0/2"],
        "type4/Type4_1200.nfc": [
            "dk0/0:dk0/2",
            "dk0/1:dk0/0",
            "dk0/1:dk0/2",
            "dk0/2:dk0/0",
        ],
        "felica/Felica_standard.nfc": ["dk0/0:dk0/2"],
    }
    expected = {
        f"generation:{fixture}@{pair.replace(':', ',')}"
        for fixture, plist in pairs.items()
        for pair in plist
    }
    gen_ids = [cid for cid in generations["planned"] if cid.startswith("generation:")]
    assert set(gen_ids) == expected
    assert len(expected) == 10
    assert (
        stage_of(PROFILES["profile"]["stress"]["stage"], "generations")["generations"]
        == 20
    )

    # no conformance stage in stress either: its DK suites are removed
    assert "conformance" not in [s["id"] for s in PROFILES["profile"]["stress"]["stage"]]
    assert stage_of(functional, "reads")  # planned above


def test_known_rates_not_in_stress(tmp_path, capsys):
    stress = plan("stress", tmp_path)
    known = plan("known-rates", tmp_path)
    k_4b = "read:iso14443_4b/Iso14443_4b_sample.nfc@dk0/2,dk0/0"
    k_f1 = set()
    for name in ("smoke", "functional", "soak"):
        for item in plan(name, tmp_path):
            for cid in item["planned"]:
                kind, fixture, card, reader = hr.parse_case_id(cid)
                if (
                    kind in ("write", "write-refusal")
                    and card == "dk0/0"
                    and reader == "dk0/2"
                    and fixture.startswith("flipper_ours/")
                    and re.match(
                        r"(Ntag213_locked|Ntag215|Ntag216|Ultralight_)",
                        Path(fixture).name,
                    )
                ):
                    k_f1.add(cid)

    for item in stress:
        if item["id"] == "reads-x5":
            assert k_4b in item["planned"]
            assert not any(cid in k_f1 for cid in item["planned"])
        else:
            assert not set(item["planned"]) & (k_f1 | {k_4b})

    writes = stage_of(known, "writes")
    assert sorted(writes["planned"]) == [
        "write:flipper_ours/Ntag213_locked.nfc@dk0/0,dk0/2",
        "write:flipper_ours/Ntag215.nfc@dk0/0,dk0/2",
    ]
    assert stage_of(known, "read-4b")["planned"] == [k_4b]
    assert "write_refusal" not in stage_of(
        PROFILES["profile"]["known-rates"]["stage"], "writes"
    )

    functional = stage_of(plan("functional", tmp_path), "writes")
    for name in ("smoke", "soak"):
        for item in plan(name, tmp_path):
            if name == "functional" and item["id"] == "writes":
                continue
            assert not (set(item["planned"]) & k_f1), (name, item["id"])
    assert k_f1 <= set(functional["planned"])


REF_COUNTS = {
    "smoke": [(18, 2, 0, 0, 0, 0), (0, 0, 1, 0, 0, 0)],
    "functional": [
        (107, 26, 0, 0, 0, 0),
        (0, 0, 49, 49, 0, 0),
        (0, 0, 0, 0, 1, 0),
        (0, 0, 0, 0, 0, 10),
        (0, 0, 0, 0, 0, 0),
    ],
    "stress": [
        (107, 26, 0, 0, 0, 0),
        (18, 2, 0, 0, 0, 0),
        (0, 0, 6, 6, 0, 0),
        (0, 0, 2, 2, 0, 0),
        (0, 0, 0, 0, 4, 0),
        (0, 0, 0, 0, 0, 10),
        (0, 0, 0, 0, 0, 0),
    ],
    "known-rates": [(0, 0, 2, 0, 0, 0), (1, 0, 0, 0, 0, 0)],
}
REF_EST = {
    "smoke": 2.58,
    "functional": 53.33,
    "stress": 356.75,
    "soak": 90.0,
    "known-rates": 22.17,
}


def test_budget_estimate(tmp_path, capsys):
    for name in ("cards", "verify"):  # attended or unbounded by cards: no formula
        budget = PROFILES["profile"][name]["budget_min"]
        assert isinstance(budget, int) and budget > 0
    for name in SELECTION_PROFILES:
        stages = plan(name, tmp_path)
        budget = PROFILES["profile"][name]["budget_min"]
        est = estimate_min(stages, PROFILES["profile"][name])
        assert abs(est - budget) <= 0.5 * budget, (name, est, budget)
        if name in REF_COUNTS:
            got = [counts(item["planned"]) for item in stages]
            if got == REF_COUNTS[name]:
                assert round(est, 2) == REF_EST[name], (name, est)


def test_smoke_functional_content(tmp_path, capsys):
    smoke = plan("smoke", tmp_path)
    functional = plan("functional", tmp_path)
    reads = plain_read_ids(tmp_path, capsys)

    expected_smoke = [
        cid for cid in reads if hr.parse_case_id(cid)[1] in SAMPLES["read"]
    ]
    assert set(stage_of(smoke, "reads")["planned"]) == set(expected_smoke)
    assert stage_of(smoke, "write")["planned"] == [
        "write:flipper_ours/Ntag215.nfc@dk0/1,dk0/0"
    ]

    assert set(stage_of(functional, "reads")["planned"]) == set(reads)
    writes = stage_of(functional, "writes")["planned"]
    write_ids = [cid for cid in writes if cid.startswith("write:")]
    refusal_ids = [cid for cid in writes if cid.startswith("write-refusal:")]
    assert len(write_ids) == len(refusal_ids)
    assert {cid.replace("write:", "write-refusal:") for cid in write_ids} == set(
        refusal_ids
    )
    assert stage_of(functional, "pingpong")["planned"] == [
        "pingpong:type4/Type4_1200.nfc@dk0/0,dk0/2"
    ]
    assert (
        stage_of(PROFILES["profile"]["functional"]["stage"], "pingpong")["pingpong"]
        == 10
    )
    assert (
        stage_of(PROFILES["profile"]["functional"]["stage"], "generations")[
            "generations"
        ]
        == 3
    )
    assert (
        len(
            [
                cid
                for cid in stage_of(functional, "generations")["planned"]
                if cid.startswith("generation:")
            ]
        )
        == 10
    )
    # the profile has no conformance stage
    assert [s["id"] for s in PROFILES["profile"]["functional"]["stage"]] == [
        "reads",
        "writes",
        "pingpong",
        "generations",
    ]
    assert [s.get("repeat", 1) for s in PROFILES["profile"]["functional"]["stage"]] == [
        1,
        1,
        1,
        1,
    ]


def test_soak_content(tmp_path, capsys):
    stages = plan("soak", tmp_path)
    assert len(stages) == 1
    assert PROFILES["profile"]["soak"]["stage"][0]["mode"] == "soak"
    assert PROFILES["profile"]["soak"]["stage"][0]["minutes"] == 90
    planned = stages[0]["planned"]
    assert "write:flipper_ours/Ntag215.nfc@dk0/1,dk0/0" in planned
    assert "soak-reset:dk0@-" not in planned
    reads = [cid for cid in planned if cid.startswith("read:")]
    assert set(reads) == set(stage_of(plan("smoke", tmp_path), "reads")["planned"])
    assert not any(cid.startswith("conformance:") for cid in planned)
    budget = PROFILES["profile"]["soak"]["budget_min"]
    assert abs(90.0 - budget) <= 0.5 * budget


def test_pass_criteria_documented():
    lines = (REPO / "docs/hardware/results-schema.md").read_text().splitlines()
    starts = [i for i, line in enumerate(lines) if line == "## Pass criteria"]
    assert len(starts) == 1
    end = next(
        (i for i in range(starts[0] + 1, len(lines)) if lines[i].startswith("## ")),
        len(lines),
    )
    section = "\n".join(lines[starts[0] : end])
    for number in range(1, 6):
        assert f"{number}. " in section
    items = {}
    current = None
    for line in section.splitlines():
        match = re.match(r"^([1-5])\. (.*)$", line)
        if match:
            current = int(match.group(1))
            items[current] = match.group(2)
        elif current is not None and not line.startswith("A criterion whose stage"):
            items[current] += "\n" + line
    assert set(items) == {1, 2, 3, 4, 5}
    checks = {
        1: ("last wrapper invocation", "completed"),
        2: ("Not run", "planned"),
        3: ("non-known failure", "unexpected SKIP", "suspect"),
        4: ("Conformance", "configured suite"),
        5: ("Soak", "uptime", "+10 %"),
    }
    for number, terms in checks.items():
        for term in terms:
            assert term in items[number], (number, term)
    for number, (_, name) in enumerate(hw_report.CRITERIA, 1):
        assert name in items[number], (number, name)
    assert "N/A, not FAIL" in section
    assert "A run always exits rc 1 while K-F1 rows exist" in section
    assert "A host sleep is never a failure by itself" in section


def test_dry_run_each_profile_rc_0(tmp_path, capsys, monkeypatch):
    serial = __import__("serial")

    def boom(*args, **kwargs):
        raise AssertionError("a dry run touched the serial port")

    monkeypatch.setattr(serial, "Serial", boom)
    caps = caps_file(tmp_path)
    for name in ALL_PROFILES:
        res = tmp_path / f"dry-{name}"
        code = hr.main(
            [
                "--profile",
                name,
                "--dry-run",
                "--caps",
                str(caps),
                "--fixtures",
                str(FIX),
                "--cards-dir",
                str(empty_cards(tmp_path)),
                "--results",
                str(res),
            ]
        )
        assert code == 0, name
        campaign = json.loads((res / "campaign.json").read_text())
        assert campaign["profile"] == name
        assert [s["id"] for s in campaign["stages"]] == STAGE_IDS[name]
        for item in campaign["stages"]:
            assert item["status"] == "todo"
            assert item["dir"] == item["id"]
        out = capsys.readouterr().out
        for item in campaign["stages"]:
            line = next(
                ln for ln in out.splitlines() if ln.startswith(f"stage {item['id']} ")
            )
            assert int(line.split(": ")[1].split()[0]) == len(item["planned"])
            if name in ("cards", "verify") and item["id"] in ("clone", "replay"):
                assert item["planned"] == []
                assert line.endswith(": 0 planned")


def test_example_profile_removed():
    assert "example" not in PROFILES["profile"]
    assert "example" not in PROFILES["samples"]
    proc = subprocess.run(
        [sys.executable, "-m", "pytest", "scripts/tests/test_hw_profiles.py", "-q"],
        cwd=REPO,
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert proc.returncode == 0, proc.stdout[-2000:]
    grep = subprocess.run(
        [
            "grep",
            "-rn",
            "--include=*.py",
            'profile.example\\|"example"',
            "scripts/tests",
        ],
        cwd=REPO,
        capture_output=True,
        text=True,
    )
    hits = [
        line
        for line in grep.stdout.splitlines()
        if not line.startswith("scripts/tests/test_hw_shipped_profiles.py:")
    ]
    assert hits == []


def test_steady_soak_criterion_2(tmp_path):
    planned = plan("soak", tmp_path)[0]["planned"]
    assert "soak-reset:dk0@-" not in planned
    executed = [cid for cid in planned if not cid.startswith("soak-reset:")]
    root = tmp_path / "soak"
    root.mkdir()
    (root / "campaign.json").write_text(
        json.dumps(
            {
                "profile": "soak",
                "stages": [
                    {
                        "id": "loop",
                        "status": "complete",
                        "planned": planned,
                        "dir": "loop",
                    }
                ],
            }
        )
    )
    for name, uptime in (("loop-001", 1000), ("loop-002", 1100)):
        loop_dir = root / "loop" / name
        loop_dir.mkdir(parents=True)
        rows = []
        for cid in executed:
            kind, fixture, card, reader = hr.parse_case_id(cid)
            rows.append(
                {
                    "case_kind": kind,
                    "fixture": fixture,
                    "card": card,
                    "reader": reader,
                    "verdict": "PASS",
                }
            )
        (loop_dir / "results.json").write_text(
            json.dumps(
                {
                    "schema_version": 2,
                    "meta": {"partial": False, "uptime_ms": {"dk0": uptime}},
                    "results": rows,
                }
            )
        )
    report = tmp_path / "report.md"
    js_path = tmp_path / "report.json"
    assert hw_report.main([str(root), "-o", str(report), "--json", str(js_path)]) in (0, 1)
    js = json.loads(js_path.read_text())
    criterion = next(c for c in js["criteria"] if c["id"] == 2)
    assert criterion["result"] == "PASS"
    assert js["not_run"]["planned_missing"] == []
    assert "Planned, no executed row: none" in report.read_text()
