# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later
"""hw_report failures: known/new/suspect rows, not run, and criteria 2-3."""

import json
from datetime import date
import re
import shutil
import sys
import tomllib
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "scripts"))
sys.path.insert(0, str(REPO / "scripts" / "tests"))

import hw_report  # noqa: E402
import test_hw_report as t5  # noqa: E402

D = "scripts/tests/data/hw_report"
R = "scripts/hw_replay/rules.toml"
KNOWN = {b["id"]: b for b in tomllib.loads((REPO / R).read_text())["known"]}


def reason(tag):
    return KNOWN[tag]["reason"]


def tracking(tag):
    return KNOWN[tag]["tracking"]


@pytest.fixture(autouse=True)
def _cwd(monkeypatch):
    monkeypatch.chdir(REPO)


def body(md, heading):
    return t5.body(md, heading)


def report(tmp_path, dirs, rules=R):
    out = tmp_path / "r.md"
    js = tmp_path / "r.json"
    rc = hw_report.main([*dirs, "-o", str(out), "--json", str(js), "--rules", rules])
    return rc, out.read_text(), json.loads(js.read_text())


def crit(md, n):
    return next(ln for ln in body(md, "Verdict") if ln.startswith(f"- Criterion {n} ("))


def test_known_rows_tagged(tmp_path):
    rc, md, js = report(tmp_path, [f"{D}/t1-write"])
    assert rc in (0, 1)
    assert body(md, "Known failures") == [
        "| tag | case ID | pass/runs | reason | tracking |",
        "|---|---|---|---|---|",
        f"| K-F1 | write:flipper_ours/Ntag213_locked.nfc@dk0/0,dk0/2 | 0/1 | {reason('K-F1')} | {tracking('K-F1')} |",
        f"| K-F1 | write:flipper_ours/Ntag215.nfc@dk0/0,dk0/2 | 0/1 | {reason('K-F1')} | {tracking('K-F1')} |",
        f"| K-F1 | write:flipper_ours/Ntag216.nfc@dk0/0,dk0/2 | 0/1 | {reason('K-F1')} | {tracking('K-F1')} |",
        f"| K-F1 | write:flipper_ours/Ultralight_21.nfc@dk0/0,dk0/2 | 0/1 | {reason('K-F1')} | {tracking('K-F1')} |",
    ]
    assert body(md, "New failures") == ["none"]
    assert body(md, "Suspect rows") == ["none"]
    assert [k["case_id"] for k in js["known_failures"]] == [
        "write:flipper_ours/Ntag213_locked.nfc@dk0/0,dk0/2",
        "write:flipper_ours/Ntag215.nfc@dk0/0,dk0/2",
        "write:flipper_ours/Ntag216.nfc@dk0/0,dk0/2",
        "write:flipper_ours/Ultralight_21.nfc@dk0/0,dk0/2",
    ]
    assert all(
        set(k) == {"tag", "case_id", "pass", "runs", "reason", "tracking"}
        for k in js["known_failures"]
    )
    f1 = next(
        k
        for k in js["known_failures"]
        if k["case_id"] == "write:flipper_ours/Ntag213_locked.nfc@dk0/0,dk0/2"
    )
    assert (f1["tag"], f1["pass"], f1["runs"], f1["reason"], f1["tracking"]) == (
        "K-F1",
        0,
        1,
        reason("K-F1"),
        tracking("K-F1"),
    )


def test_known_refusal_row_tagged(tmp_path):
    rc, md, _ = report(tmp_path, [f"{D}/known-v2"])
    assert rc in (0, 1)
    assert body(md, "Known failures") == [
        "| tag | case ID | pass/runs | reason | tracking |",
        "|---|---|---|---|---|",
        f"| K-F1 | write-refusal:flipper_ours/Ultralight_21.nfc@dk0/0,dk0/2 | 0/1 | {reason('K-F1')} | {tracking('K-F1')} |",
    ]


def test_foreign_bad_run_is_new(tmp_path):
    rc, md, _ = report(tmp_path, [f"{D}/flaky"])
    assert rc in (0, 1)
    et = "FAIL-WRITE write failed: Write failed part way: -116 (ETIMEDOUT): pages 4..15 written"
    assert body(md, "Known failures") == ["none"]
    assert body(md, "New failures") == [
        "| case ID | pass/runs | bad runs | dir |",
        "|---|---|---|---|",
        f"| write:flipper_ours/Ultralight_11.nfc@dk0/0,dk0/2 | 27/30 | {et}<br>{et}<br>FAIL-WRITE write failed: verify mismatch at page 7 | {D}/flaky |",
    ]

    src = REPO / D / "flaky/results.json"
    copy = tmp_path / "b"
    copy.mkdir()
    data = json.loads(src.read_text())
    ets = "write failed: Write failed part way: -116 (ETIMEDOUT): pages 4..15 written"
    data["results"][0]["repeats"]["bad"][2] = {"verdict": "FAIL-WRITE", "summary": ets}
    (copy / "results.json").write_text(json.dumps(data, indent=1))
    rc, md, _ = report(tmp_path, [str(copy)])
    assert rc in (0, 1)
    assert body(md, "New failures") == ["none"]
    assert len(body(md, "Known failures")) == 3


def test_stored_known_tag_ignored(tmp_path):
    rc, md, _ = report(tmp_path, [f"{D}/known-v2"])
    assert rc in (0, 1)
    assert body(md, "New failures") == [
        "| case ID | pass/runs | bad runs | dir |",
        "|---|---|---|---|",
        f"| read:felica/Felica_lite_v4.nfc@dk0/0,dk0/2 | 0/1 | FAIL-READ read failed: No card found (10 s) | {D}/known-v2 |",
    ]
    assert crit(md, 3).endswith("FAIL (new 1, unexpected SKIP 0, suspect 0)")


def test_sleep_overlap_is_suspect_not_known(tmp_path):
    rc, md, js = report(tmp_path, [f"{D}/sleep"])
    assert rc in (0, 1)
    assert body(md, "Suspect rows") == [
        "| case ID | verdict | row t_start..t_end | sleep window | dir |",
        "|---|---|---|---|---|",
        f"| write:flipper_ours/Ntag215.nfc@dk0/0,dk0/2 | FAIL-WRITE | 1510..1550 | 1500..1560 | {D}/sleep/s1 |",
    ]
    assert body(md, "New failures") == ["none"]
    assert body(md, "Known failures") == ["none"]
    assert crit(md, 3) == (
        "- Criterion 3 (no new failure, unexpected SKIP or suspect row): "
        "FAIL (new 0, unexpected SKIP 0, suspect 1)"
    )
    assert body(md, "Radio x protocol") == ["none"]
    assert "| write:flipper_ours/Ntag215.nfc@dk0/0,dk0/2 | 0/1 |" in body(md, "Rows")
    assert js["suspect"]


def test_suspect_window_boundaries(tmp_path, monkeypatch):
    for variant, tick, suspect, known in [
        ("a", 5.0, ["f2", "f3", "f5"], ["f1", "f4"]),
        ("b", None, ["f2", "f3", "f5"], ["f1", "f4"]),
        ("c", 1.0, ["f5"], ["f1", "f2", "f3", "f4"]),
    ]:
        b = tmp_path / variant
        (b / "s").mkdir(parents=True)
        run = {
            "verdict": "host-slept",
            "exit": 68,
            "child_rc": -2,
            "argv": [],
            "commit": "x",
            "start": 1000.0,
            "end": 1700.0,
            "wall_s": 700.0,
            "awake_s": 640.0,
            "slept_s": 60.0,
            "events": [],
            "invocation": 1,
            "sleep_events": [
                {"start": 1500.0, "end": 1560.0, "seconds": 60.0, "signal": "drift"}
            ],
        }
        if tick is not None:
            run["tick_s"] = tick
        (b / "run.1.json").write_text(json.dumps(run))
        times = {
            "f1": (1000.0, 1489.9),
            "f2": (1000.0, 1490.0),
            "f3": (1570.0, 1600.0),
            "f4": (1570.1, 1600.0),
            "f5": (1520.0, 1530.0),
            "f6": (1000.0, 1010.0),
        }
        base_meta = {
            "started": "2026-11-20 10:00:00",
            "started_epoch": 1000.0,
            "ended": None,
            "ended_epoch": None,
            "partial": False,
            "commit": "0123abcd",
            "argv": [],
            "rules_file": "~/rules.toml",
            "rules_sha256": None,
            "radios": {"dk0/0": {"name": "nfc-st25r"}, "dk0/2": {"name": "nfc-pn7160"}},
            "profile": None,
            "stage": None,
        }
        et = "write failed: Write failed part way: -116 (ETIMEDOUT): pages 4..9 written"
        rows = []
        for name, (a, c) in times.items():
            verdict = "PASS" if name in ("f5", "f6") else "FAIL-WRITE"
            summary = "identical" if verdict == "PASS" else et
            rows.append(
                {
                    "fixture": f"x/{name}.nfc",
                    "proto": "NTAG/Ultralight",
                    "card": "dk0/0",
                    "reader": "dk0/2",
                    "kind": "replay" if verdict == "PASS" else "write",
                    "case_kind": "read" if verdict == "PASS" else "write",
                    "case_id": f"{'read' if verdict == 'PASS' else 'write'}:x/{name}.nfc@dk0/0,dk0/2",
                    "verdict": verdict,
                    "summary": summary,
                    "t_start": a,
                    "t_end": c,
                    "known": None,
                    "repeats": {
                        "runs": 1,
                        "pass": 1 if verdict == "PASS" else 0,
                        "bad": (
                            []
                            if verdict == "PASS"
                            else [{"verdict": verdict, "summary": summary}]
                        ),
                    },
                    "timings": {"total": 1.0},
                    "notes": [],
                }
            )
        (b / "s/results.json").write_text(
            json.dumps(
                {"schema_version": 2, "meta": base_meta, "results": rows}, indent=1
            )
        )
        rc, md, _ = report(tmp_path, [str(b)])
        assert rc in (0, 1)
        assert (
            sorted(
                ln.split("|")[1].strip().split("x/")[1].split(".nfc")[0]
                for ln in body(md, "Suspect rows")[2:]
            )
            == suspect
        )
        assert crit(md, 3).endswith(
            f"FAIL (new 0, unexpected SKIP 0, suspect {len(suspect)})"
        )
        cells = {
            ln.split("|")[1].strip().split("x/")[1].split(".nfc")[0]: ln.split("|")[
                2
            ].strip()
            for ln in body(md, "Rows")[2:]
            if "|" in ln and "x/" in ln
        }
        for name in suspect:
            assert cells[name] == ("1/1" if name == "f5" else "0/1"), (variant, name)
        assert (
            sorted(
                ln.split("|")[2].strip().split("x/")[1].split(".nfc")[0]
                for ln in body(md, "Known failures")[2:]
            )
            == known
        )


def test_not_run_lists_missing_planned_id(tmp_path):
    src = REPO / D / "campaign"

    rc, md, js = report(tmp_path, [f"{D}/campaign"])
    assert rc in (0, 1)
    assert body(md, "Not run") == [
        "Planned, no executed row:",
        "- read:type4/Type4_1200.nfc@dk0/0,dk0/2 (stage reads)",
        "Unexpected SKIP: none",
    ]
    assert crit(md, 2) == (
        "- Criterion 2 (no planned case left unrun): FAIL (1 not run)"
    )
    assert "Profile: smoke" in body(md, "Verdict")
    assert "Commits: 0123abcd" in body(md, "Verdict")
    assert js["not_run"]["planned_missing"] == [
        {"case_id": "read:type4/Type4_1200.nfc@dk0/0,dk0/2", "stage": "reads"}
    ]

    b = tmp_path / "b"
    shutil.copytree(src, b)
    data = json.loads((b / "reads/results.json").read_text())
    data["results"].append(
        dict(
            data["results"][0],
            fixture="type4/Type4_1200.nfc",
            case_id="read:type4/Type4_1200.nfc@dk0/0,dk0/2",
        )
    )
    (b / "reads/results.json").write_text(json.dumps(data, indent=1))
    rc, md, _ = report(tmp_path, [str(b)])
    assert body(md, "Not run") == [
        "Planned, no executed row: none",
        "Unexpected SKIP: none",
    ]
    assert crit(md, 2).endswith("PASS (0 not run)")

    c = tmp_path / "c"
    shutil.copytree(src, c)
    data = json.loads((c / "reads/results.json").read_text())
    data["results"].append(
        dict(
            data["results"][0],
            fixture="type4/Type4_1200.nfc",
            case_id="read:type4/Type4_1200.nfc@dk0/0,dk0/2",
            verdict="SKIP",
            summary="needs operator (--manual-reader phone)",
        )
    )
    (c / "reads/results.json").write_text(json.dumps(data, indent=1))
    rc, md, _ = report(tmp_path, [str(c)])
    assert (
        body(md, "Not run")[1]
        == "- read:type4/Type4_1200.nfc@dk0/0,dk0/2 (stage reads)"
    )

    d = tmp_path / "d"
    shutil.copytree(src, d)
    camp = json.loads((d / "campaign.json").read_text())
    camp["stages"].append(
        {
            "id": "writes",
            "status": "todo",
            "planned": [
                "write:flipper_ours/Ntag215.nfc@dk0/1,dk0/0",
                "write-refusal:flipper_ours/Ntag215.nfc@dk0/1,dk0/0",
            ],
            "dir": "writes",
        }
    )
    (d / "campaign.json").write_text(json.dumps(camp, indent=1))
    rc, md, _ = report(tmp_path, [str(d)])
    assert body(md, "Not run")[1:4] == [
        "- read:type4/Type4_1200.nfc@dk0/0,dk0/2 (stage reads)",
        "- write-refusal:flipper_ours/Ntag215.nfc@dk0/1,dk0/0 (stage writes)",
        "- write:flipper_ours/Ntag215.nfc@dk0/1,dk0/0 (stage writes)",
    ]
    assert crit(md, 2).endswith("FAIL (3 not run, 1 stage not complete)")


def test_unexpected_skip_listed(tmp_path):
    rc, md, _ = report(tmp_path, [f"{D}/skips", f"{D}/t2-felica"])
    assert rc in (0, 1)
    assert body(md, "Not run") == [
        "Planned, no executed row: none",
        "Unexpected SKIP:",
        "- read:felica/Felica_lite_v4.nfc@dk0/0,dk0/1: foo",
    ]
    assert crit(md, 3).endswith("FAIL (new 0, unexpected SKIP 1, suspect 0)")

    rules = tmp_path / "rules.toml"
    rules.write_text(
        (REPO / R).read_text() + '\n[[expected_skip]]\nreason = "^foo$"\nwhy = "test"\n'
    )
    rc, md, _ = report(tmp_path, [f"{D}/skips", f"{D}/t2-felica"], rules=str(rules))
    assert body(md, "Not run")[1] == "Unexpected SKIP: none"
    assert crit(md, 3).endswith("PASS (new 0, unexpected SKIP 0, suspect 0)")


def test_verdict_criteria_2_3(tmp_path):
    rc, md, js = report(tmp_path, [f"{D}/flaky"])
    assert rc in (0, 1)
    assert "Verdict: FAIL" in body(md, "Verdict")
    assert crit(md, 2) == (
        "- Criterion 2 (no planned case left unrun): N/A (no campaign.json)"
    )
    assert crit(md, 3).endswith("FAIL (new 1, unexpected SKIP 0, suspect 0)")
    assert js["verdict"] == "FAIL"
    assert js["criteria"][2] == {
        "id": 3,
        "name": "no new failure, unexpected SKIP or suspect row",
        "result": "FAIL",
        "detail": "new 1, unexpected SKIP 0, suspect 0",
    }

    rc, md, _ = report(tmp_path, [f"{D}/t1-write"])
    assert crit(md, 3).endswith("PASS (new 0, unexpected SKIP 0, suspect 0)")
    assert crit(md, 2).endswith("N/A (no campaign.json)")
    verdict = next(ln for ln in body(md, "Verdict") if ln.startswith("Verdict: "))
    assert verdict.startswith("Verdict: ") and verdict != "Verdict: PASS"

    rc, md, _ = report(tmp_path, [f"{D}/campaign"])
    assert crit(md, 2).endswith("FAIL (1 not run)")
    assert crit(md, 3).endswith("PASS (new 0, unexpected SKIP 0, suspect 0)")
    assert "Verdict: FAIL" in body(md, "Verdict")


def test_verdict_header_lines(tmp_path):
    _, md, _ = report(tmp_path, [f"{D}/t2-felica"])
    assert body(md, "Verdict")[:5] == [
        "Commits: a3d8c8f1",
        "Profile: none",
        "First run: 2026-11-19 15:19:45",
        "Last run: 2026-11-19 15:19:45",
    ] + [next(ln for ln in body(md, "Verdict") if ln.startswith("Verdict: "))]
    assert crit(md, 2).endswith("N/A (no campaign.json)")
    assert crit(md, 3).endswith("PASS (new 0, unexpected SKIP 0, suspect 0)")

    _, md, _ = report(tmp_path, [f"{D}/t2-felica", f"{D}/t1-write"])
    assert body(md, "Verdict")[0] == "Commits: a3d8c8f1"
    assert body(md, "Verdict")[2] == "First run: 2026-11-19 14:12:15"
    assert body(md, "Verdict")[3] == "Last run: 2026-11-19 15:19:45"

    _, md, _ = report(tmp_path, [f"{D}/campaign"])
    assert body(md, "Verdict")[:2] == ["Commits: 0123abcd", "Profile: smoke"]

    empty = tmp_path / "empty"
    empty.mkdir()
    _, md, _ = report(tmp_path, [str(empty)])
    assert body(md, "Verdict")[:4] == [
        "Commits: none",
        "Profile: none",
        "First run: none",
        "Last run: none",
    ]
    assert crit(md, 3).endswith("PASS (new 0, unexpected SKIP 0, suspect 0)")


def test_matrix_excludes_known_and_suspect(tmp_path):
    rc, md, _ = report(tmp_path, [f"{D}/sleep", f"{D}/t1-write"])
    assert rc in (0, 1)
    assert body(md, "Radio x protocol") == [
        "| protocol | dk0/0 (nfc-st25r) | dk0/2 (nfc-pn7160) |",
        "|---|---|---|",
        "| Mifare Classic | W 1/1 (100.0%) | - |",
        "| NTAG/Ultralight | - | W 2/2 (100.0%) |",
        "| Type 4 Tag | - | W 1/1 (100.0%) |",
        "R = read (radio was the reader), E = emulate (radio was the card), W = write (radio wrote); known failures, suspect rows and chain rows (pingpong, generation) excluded.",
    ]


def test_superseded_row_not_a_failure(tmp_path):
    _, md, _ = report(tmp_path, [f"{D}/v2-superseded"])
    assert body(md, "New failures") == ["none"]
    assert body(md, "Known failures") == ["none"]
    assert body(md, "Suspect rows") == ["none"]
    assert crit(md, 3).endswith("PASS (new 0, unexpected SKIP 0, suspect 0)")


def test_output_preflight(tmp_path):
    report_path = tmp_path / "ok.md"
    jsdir = tmp_path / "jsdir"
    jsdir.mkdir()
    assert (
        hw_report.main([f"{D}/t2-felica", "-o", str(report_path), "--json", str(jsdir)])
        == 2
    )
    assert not report_path.exists()

    js = tmp_path / "ok.json"
    outdir = tmp_path / "outdir"
    outdir.mkdir()
    assert hw_report.main([f"{D}/t2-felica", "-o", str(outdir), "--json", str(js)]) == 2
    assert not js.exists()


def test_malformed_line_without_rows(tmp_path):
    d = tmp_path / "m"
    (d / "bad").mkdir(parents=True)
    (d / "bad/results.json").write_text('{"meta": {}, "results": [')
    out = tmp_path / "r.md"
    assert hw_report.main([str(d), "-o", str(out)]) in (0, 1)
    rows = body(out.read_text(), "Rows")
    assert rows[0] == "none"
    assert rows[-1] == f"Malformed: {d}/bad/results.json"


def test_incomplete_stage_not_run_and_criterion2(tmp_path):
    d = tmp_path / "c"
    (d / "reads").mkdir(parents=True)
    camp = {
        "profile": "smoke",
        "profiles_sha256": "0000",
        "commit": "0123abcd",
        "stages": [
            {"id": "reads", "status": "complete", "planned": [], "dir": "reads"},
            {"id": "writes", "status": "todo", "planned": [], "dir": "writes"},
        ],
    }
    (d / "campaign.json").write_text(json.dumps(camp, indent=1))
    rc, md, js = report(tmp_path, [str(d)])
    assert rc in (0, 1)
    assert "stage writes: todo, not planned" in body(md, "Not run")
    assert crit(md, 2) == (
        "- Criterion 2 (no planned case left unrun): FAIL (0 not run, 1 stage not complete)"
    )
    assert js["not_run"]["incomplete_stages"] == [{"id": "writes", "status": "todo"}]
    assert js["not_run"]["planned_missing"] == []
    assert crit(md, 2).startswith("- Criterion 2 (no planned case left unrun): FAIL (")


def test_readme_row_has_no_ticket_ids():
    for line in (REPO / "scripts/README.md").read_text().splitlines():
        if line.startswith("| `hw_report.py`"):
            assert not re.search(r"T-0\d{3}", line)
            return
    pytest.fail("hw_report.py row missing")


def test_expired_known_block_is_reported_and_changes_no_verdict(tmp_path):
    # Fails if a [[known]] block past its `expires` date is not listed in the Verdict section,
    # or if listing it changes the verdict, the rows or the rule's matching.
    text = (REPO / R).read_text()
    for tag, day in (("K-F1", "2026-01-01"),):
        mark = f'id = "{tag}"\n'
        assert mark in text
        text = text.replace(mark, mark + f'expires = "{day}"\n', 1)
    rules = tmp_path / "rules.toml"
    rules.write_text(text)
    dirs = [f"{D}/t1-write"]
    _, base_md, base_js = report(tmp_path, dirs)
    rc, md, js = report(tmp_path, dirs, rules=str(rules))
    assert body(md, "Verdict")[-1] == "Known blocks expired: K-F1 (2026-01-01)"
    assert js["not_run"]["known_expired"] == ["K-F1 (2026-01-01)"]
    assert js["verdict"] == base_js["verdict"]
    assert js["criteria"] == base_js["criteria"]
    assert js["known_failures"] == base_js["known_failures"]


def test_known_block_without_expires_never_expires():
    rules = hw_report.Rules({"known": [{"id": "K-X"}, {"id": "K-Y", "expires": "2026-12-01"}]})
    assert rules.expired_known(date(2026, 12, 1)) == []
    assert rules.expired_known(date(2026, 12, 2)) == [("K-Y", "2026-12-01")]


def test_verdict_lists_expected_skips_and_known_blocks_not_matched(tmp_path):
    # Fails if a radio that lost a protocol (its cases become the expected SKIP "no capable
    # coupled pair") or a [[known]] block that no longer matches anything stays invisible.
    rc, md, js = report(tmp_path, [f"{D}/t1-write", f"{D}/t1-b4"])
    unmatched = sorted(set(KNOWN) - {"K-F1"})
    assert body(md, "Verdict")[-3:] == [
        "Expected SKIP: needs operator 6; type not writable 1",
        "Known blocks not matched: " + (", ".join(unmatched) or "none"),
        "Known blocks expired: none",
    ]
    assert js["not_run"]["known_not_matched"] == unmatched
    assert js["not_run"]["expected_skip"] == [
        {"reason": "needs operator", "count": 6, "case_ids": []},
        {"reason": "type not writable", "count": 1, "case_ids": []},
    ]

    copy = tmp_path / "lost"
    copy.mkdir()
    data = json.loads((REPO / D / "skips/results.json").read_text())
    lost = next(r for r in data["results"] if r.get("summary") == "foo")
    lost["summary"] = "no capable coupled pair"
    (copy / "results.json").write_text(json.dumps(data, indent=1))
    rc, md, js = report(tmp_path, [str(copy)])
    cid = "read:felica/Felica_lite_v4.nfc@dk0/0,dk0/1"
    assert body(md, "Verdict")[-3:-1] == [
        f"Expected SKIP: needs operator 1; no capable coupled pair 1 ({cid})",
        "Known blocks not matched: " + ", ".join(sorted(KNOWN)),
    ]
    assert body(md, "Not run")[1] == "Unexpected SKIP: none"
    assert {"reason": "no capable coupled pair", "count": 1, "case_ids": [cid]} in js[
        "not_run"
    ]["expected_skip"]
