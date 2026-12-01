# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later
"""hw_report chains, conformance rows, findings and criterion 4."""

import json
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "scripts"))
sys.path.insert(0, str(REPO / "scripts" / "tests"))

import hw_report  # noqa: E402
import test_hw_report as t5  # noqa: E402

D = "scripts/tests/data/hw_report"
R = "scripts/hw_replay/rules.toml"
C = "scripts/hw_replay/conformance.toml"


@pytest.fixture(autouse=True)
def _cwd(monkeypatch):
    monkeypatch.chdir(REPO)


def body(md, heading):
    return t5.body(md, heading)


def report(tmp_path, dirs, rules=R, conf=None):
    out = tmp_path / "r.md"
    js = tmp_path / "r.json"
    argv = [*dirs, "-o", str(out), "--json", str(js), "--rules", rules]
    if conf is not None:
        argv += ["--conformance", conf]
    rc = hw_report.main(argv)
    return (
        rc,
        out.read_text() if out.exists() else "",
        (json.loads(js.read_text()) if js.exists() else {}),
    )


def crit(md, n):
    return next(ln for ln in body(md, "Verdict") if ln.startswith(f"- Criterion {n} ("))


def crow(cid, run, verdict, summary, cases, hist=None, pair="dk0/0->dk0/1"):
    return {
        "id": cid,
        "scenario": "x",
        "pair": pair,
        "verdict": verdict,
        "summary": summary,
        "counts": {},
        "cases": cases,
        "histogram": hist,
        "findings": [],
        "twister": "",
        "log": "",
        "twister_rc": 0,
        "run": run,
        "case_kind": "conformance",
        "case_id": f"conformance:{cid}@{pair.replace('->', ',')}",
    }


def test_chains_section(tmp_path):
    _rc, md, js = report(tmp_path, [f"{D}/t6-gen", f"{D}/t6-pp"])
    assert body(md, "Chains") == [
        "| case ID | length | verdict | summary | dir |",
        "|---|---|---|---|---|",
        f"| generation:felica/Felica_standard.nfc@dk0/0,dk0/2 | 20 | PASS | 20 generations identical | {D}/t6-gen |",
        f"| generation:flipper_ours/MfClassic_1K_4b.nfc@dk0/1,dk0/0 | 20 | PASS | 20 generations identical | {D}/t6-gen |",
        f"| generation:flipper_ours/Ntag215.nfc@dk0/0,dk0/2 | 20 | PASS-EXPECTED | 20 generations, 19 diffs, all covered: gen-nfc-counter-rises | {D}/t6-gen |",
        f"| generation:type4/Type4_1200.nfc@dk0/0,dk0/2 | 20 | PASS | 20 generations identical | {D}/t6-gen |",
        f"| pingpong:type4/Type4_1200.nfc@dk0/2,dk0/0 | 100 | PASS-EXPECTED | 100 hops, 1 diffs, all covered: pn7160-listen-fsci-8 | {D}/t6-pp |",
    ]
    assert js["chains"][4] == {
        "case_id": "pingpong:type4/Type4_1200.nfc@dk0/2,dk0/0",
        "length": 100,
        "verdict": "PASS-EXPECTED",
        "summary": "100 hops, 1 diffs, all covered: pn7160-listen-fsci-8",
        "dir": f"{D}/t6-pp",
    }
    _rc, md, _ = report(tmp_path, [f"{D}/t2-felica"])
    assert body(md, "Chains") == ["none"]


def test_chains_failing_row_also_new_failure(tmp_path):
    d = tmp_path / "c"
    d.mkdir()
    (d / "results.json").write_text(
        json.dumps(
            {
                "schema_version": 2,
                "meta": json.loads(
                    (REPO / D / "v2-superseded/results.json").read_text()
                )["meta"],
                "results": [
                    {
                        "fixture": "type4/Type4_1200.nfc",
                        "proto": "Type 4 Tag",
                        "card": "dk0/0",
                        "reader": "dk0/2",
                        "kind": "generation",
                        "case_kind": "generation",
                        "case_id": "generation:type4/Type4_1200.nfc@dk0/0,dk0/2",
                        "verdict": "FAIL",
                        "summary": "generation 7 differs: 2 diffs",
                        "t_start": 1010.0,
                        "t_end": 1020.0,
                        "repeats": {"runs": 1, "pass": 0, "bad": []},
                        "timings": {"total": 1.0},
                        "notes": [],
                    }
                ],
            },
            indent=1,
        )
    )
    _rc, md, _ = report(tmp_path, [str(d)])
    assert body(md, "Chains")[2] == (
        f"| generation:type4/Type4_1200.nfc@dk0/0,dk0/2 | 7 | FAIL | "
        f"generation 7 differs: 2 diffs | {d} |"
    )
    assert body(md, "New failures")[2] == (
        f"| generation:type4/Type4_1200.nfc@dk0/0,dk0/2 | 0/1 | "
        f"FAIL generation 7 differs: 2 diffs | {d} |"
    )
    assert body(md, "Radio x protocol") == ["none"]


def test_t3_conf_rows(tmp_path):
    _rc, md, js = report(tmp_path, [f"{D}/t3-conf"])
    assert body(md, "Conformance") == [
        "| dir | run | suite | verdict | tag | summary | HW-3 latency | findings |",
        "|---|---|---|---|---|---|---|---|",
        f"| {D}/t3-conf | 1 | st25r_poll_dut | PASS | - | 20 pass, 0 fail, 52 expected skip, 0 unexpected skip | - | - |",
        f"| {D}/t3-conf | 1 | nfct_dut | PASS | - | 19 pass, 0 fail, 55 expected skip, 0 unexpected skip | min 197 max 200 us, late 0, timeouts 0, bad 0 | - |",
        "Findings: none",
    ]
    assert crit(md, 4) == (
        "- Criterion 4 (conformance runs all pass): PASS (2 suite runs)"
    )
    assert js["criteria"][3] == {
        "id": 4,
        "name": "conformance runs all pass",
        "result": "PASS",
        "detail": "2 suite runs",
    }
    assert body(md, "New failures") == ["none"]


def test_unexpected_skip_is_a_finding(tmp_path):
    _rc, md, _ = report(tmp_path, [f"{D}/conf-v2"])
    assert body(md, "Conformance")[:5] == [
        "| dir | run | suite | verdict | tag | summary | HW-3 latency | findings |",
        "|---|---|---|---|---|---|---|---|",
        f"| {D}/conf-v2 | 1 | st25r_poll_dut | PASS | - | ok | - | - |",
        f"| {D}/conf-v2 | 2 | st25r_poll_dut | PASS | - | ok | - | - |",
        f"| {D}/conf-v2 | 1 | nfct_dut | PASS | - | ok | min 196 max 200 us, late 0, timeouts 0, bad 0 | - |",
    ]
    assert body(md, "Conformance")[5] == (
        f"| {D}/conf-v2 | 2 | nfct_dut | UNEXPECTED-SKIP | - | 19 pass, 0 fail, "
        "55 expected skip, 1 unexpected skip | min 198 max 201 us, late 0, "
        "timeouts 0, bad 0 | unexpected SKIP test_brand_new_case |"
    )
    assert body(md, "Conformance")[6:] == [
        "Findings:",
        f"- {D}/conf-v2 nfct_dut run 2: unexpected SKIP test_brand_new_case",
    ]
    assert crit(md, 4).endswith("FAIL (1 of 4 suite runs failed)")
    assert "Verdict: FAIL" in body(md, "Verdict")


def test_latency_line(tmp_path):
    _rc, md, _ = report(tmp_path, [f"{D}/t3-conf"])
    assert "min 197 max 200 us, late 0, timeouts 0, bad 0" in body(md, "Conformance")[3]
    _rc, md, _ = report(tmp_path, [f"{D}/conf-v2"])
    assert "min 196 max 200 us, late 0, timeouts 0, bad 0" in body(md, "Conformance")[4]
    assert "min 198 max 201 us, late 0, timeouts 0, bad 0" in body(md, "Conformance")[5]
    assert "reads" not in "\n".join(body(md, "Conformance"))
    assert "reselects" not in "\n".join(body(md, "Conformance"))


def test_criterion_4_na_without_conformance(tmp_path):
    _rc, md, js = report(tmp_path, [f"{D}/t2-felica"])
    assert body(md, "Conformance") == ["none"]
    assert crit(md, 4).endswith("N/A (no conformance rows)")
    assert js["criteria"][3]["result"] == "N/A"

    d = tmp_path / "b"
    d.mkdir()
    campaign = {
        "profile": "soak",
        "profiles_sha256": "0",
        "commit": "0123abcd",
        "stages": [
            {
                "id": "loop",
                "status": "todo",
                "planned": ["read:type4/Type4_1200.nfc@dk0/0,dk0/2"],
                "dir": "loop",
            }
        ],
    }
    (d / "campaign.json").write_text(json.dumps(campaign, indent=1))
    _rc, md, _ = report(tmp_path, [str(d)])
    assert crit(md, 4).endswith("N/A (no conformance rows)")

    campaign["stages"][0]["planned"].append("conformance:nfct_dut@dk0/1,dk0/0")
    (d / "campaign.json").write_text(json.dumps(campaign, indent=1))
    _rc, md, _ = report(tmp_path, [str(d)])
    assert crit(md, 4).endswith("FAIL (planned, no conformance rows)")


def test_histogram_limits_and_stored_findings_ignored(tmp_path):
    d = tmp_path / "h"
    d.mkdir()
    meta = json.loads((REPO / D / "v2-superseded/results.json").read_text())["meta"]
    rows = []
    cases = [{"name": "test_listen_reply_latency_histogram", "status": "PASS"}]
    data = [
        ("nfct_dut", 1, 196, 2499, 0, 0, 0),
        ("nfct_dut", 2, 196, 2500, 0, 0, 0),
        ("nfct_dut", 3, 196, 200, 1, 2, 3),
        ("nfct_dut", 4, None, None, None, None, None),
        ("nfct_dut", 5, 196, 200, 0, 0, 0),
        ("st25r_poll_dut", 6, None, None, None, None, None),
    ]
    for sid, run, mn, mx, late, bad, to in data:
        hist = (
            None
            if mn is None
            else {
                "reads": 10000,
                "count": 10000,
                "min_us": mn,
                "max_us": mx,
                "late": late,
                "timeouts": to,
                "bad": bad,
                "reselects": 0,
            }
        )
        rows.append(
            crow(
                sid,
                run,
                "PASS",
                "ok",
                (
                    cases
                    if sid == "nfct_dut"
                    else [{"name": "test_st25r_poll_dut_wired", "status": "PASS"}]
                ),
                hist,
                "dk0/1->dk0/0" if sid == "nfct_dut" else "dk0/0->dk0/1",
            )
        )
    (d / "results.json").write_text(
        json.dumps(
            {
                "schema_version": 2,
                "meta": meta,
                "results": [],
                "sections": {"conformance": rows},
            },
            indent=1,
        )
    )
    _rc, md, _ = report(tmp_path, [str(d)])
    lines = body(md, "Conformance")
    findings = [ln for ln in lines if ln.startswith("- ")]
    assert findings == [
        f"- {d} nfct_dut run 2: histogram max 2500 us >= 2500 us",
        f"- {d} nfct_dut run 3: histogram late 1 > 0; histogram bad 2 > 0; histogram timeouts 3 > 0",
        f"- {d} nfct_dut run 4: latency histogram line missing",
    ]
    assert crit(md, 4).endswith("FAIL (3 of 6 suite runs failed)")


def test_missing_required_and_failed_case(tmp_path):
    d = tmp_path / "m"
    d.mkdir()
    meta = json.loads((REPO / D / "v2-superseded/results.json").read_text())["meta"]
    cases = [
        [],
        [{"name": "test_st25r_poll_dut_wired", "status": "FAIL"}],
        [{"name": "test_st25r_poll_dut_wired", "status": "SKIP-EXPECTED"}],
        [
            {"name": "test_st25r_poll_dut_wired", "status": "PASS"},
            {"name": "test_x_unknown_suite_case", "status": "FAIL"},
        ],
    ]
    rows = [crow("st25r_poll_dut", i + 1, "PASS", "ok", c) for i, c in enumerate(cases)]
    (d / "results.json").write_text(
        json.dumps(
            {
                "schema_version": 2,
                "meta": meta,
                "results": [],
                "sections": {"conformance": rows},
            },
            indent=1,
        )
    )
    _rc, md, _ = report(tmp_path, [str(d)])
    findings = [ln for ln in body(md, "Conformance") if ln.startswith("- ")]
    assert findings == [
        f"- {d} st25r_poll_dut run 1: required case test_st25r_poll_dut_wired did not PASS (not run)",
        f"- {d} st25r_poll_dut run 2: FAIL test_st25r_poll_dut_wired; required case test_st25r_poll_dut_wired did not PASS (FAIL)",
        f"- {d} st25r_poll_dut run 3: unexpected SKIP test_st25r_poll_dut_wired; required case test_st25r_poll_dut_wired did not PASS (SKIP-EXPECTED)",
        f"- {d} st25r_poll_dut run 4: FAIL test_x_unknown_suite_case",
    ]
    assert crit(md, 4).endswith("FAIL (4 of 4 suite runs failed)")


def test_v2_restore_error_is_a_finding(tmp_path):
    meta = json.loads((REPO / D / "v2-superseded/results.json").read_text())["meta"]
    d = tmp_path / "v2"
    d.mkdir()
    data = {
        "schema_version": 2,
        "meta": meta,
        "results": [],
        "sections": {
            "conformance": [
                crow(
                    "restore",
                    1,
                    "ERROR",
                    "restore flash failed rc 2",
                    [],
                    None,
                    "-",
                )
            ]
        },
    }
    (d / "results.json").write_text(json.dumps(data, indent=1))
    _rc, md, _ = report(tmp_path, [str(d)])
    assert "verdict ERROR: restore flash failed rc 2" in body(md, "Conformance")[2]
    assert f"- {d} restore run 1: verdict ERROR: restore flash failed rc 2" in body(
        md, "Conformance"
    )
    assert crit(md, 4).endswith("FAIL (1 of 1 suite runs failed)")


def test_conformance_toml_option_and_unknown_suite(tmp_path, capsys):
    custom = tmp_path / "c.toml"
    text = (REPO / C).read_text()
    text = text.replace(
        'required_pass = ["test_listen_reply_latency_histogram"]',
        'required_pass = ["test_listen_reply_latency_histogram", "test_never_run"]',
    )
    custom.write_text(text)
    _rc, md, _ = report(tmp_path, [f"{D}/t3-conf"], conf=str(custom))
    assert (
        f"- {D}/t3-conf nfct_dut run 1: required case test_never_run did not PASS (not run)"
        in body(md, "Conformance")
    )
    assert crit(md, 4).endswith("FAIL (1 of 2 suite runs failed)")

    d = tmp_path / "mystery"
    d.mkdir()
    meta = json.loads((REPO / D / "v2-superseded/results.json").read_text())["meta"]
    (d / "results.json").write_text(
        json.dumps(
            {
                "schema_version": 2,
                "meta": meta,
                "results": [],
                "sections": {
                    "conformance": [
                        crow(
                            "mystery_dut",
                            1,
                            "SKIP",
                            "x",
                            [{"name": "test_a", "status": "SKIP"}],
                        )
                    ]
                },
            },
            indent=1,
        )
    )
    _rc, md, _ = report(tmp_path, [str(d)])
    assert "unexpected SKIP test_a" in body(md, "Conformance")[4]

    missing = tmp_path / "missing.toml"
    out = tmp_path / "x.md"
    rc = hw_report.main([f"{D}/t3-conf", "-o", str(out), "--conformance", str(missing)])
    assert rc == 2
    assert (
        capsys.readouterr().err
        == f"hw_report: cannot read conformance file {missing}\n"
    )
    assert not out.exists()


def test_planned_conformance_counts_as_run(tmp_path):
    """A conformance stage's rows live in sections.conformance; criterion 2 must see them."""
    d = tmp_path / "camp"
    (d / "conf").mkdir(parents=True)
    pass_summary = "20 pass, 0 fail, 0 expected skip, 0 unexpected skip"
    rows = [
        crow("st25r_poll_dut", 1, "PASS", pass_summary, []),
        crow("nfct_dut", 1, "PASS", pass_summary, [], pair="dk0/1->dk0/0"),
    ]
    for row in rows:  # the engine's rows, as written at ee51aa45, carry no case_id
        row.pop("case_id")
    results = {
        "schema_version": 2,
        "meta": {"partial": False, "profile": "p", "stage": "conformance"},
        "counts": {},
        "summary": "",
        "sections": {"conformance": rows},
        "results": [],
    }
    (d / "conf" / "results.json").write_text(json.dumps(results, indent=1))
    campaign = {
        "profile": "p",
        "profiles_sha256": "0",
        "commit": "0123abcd",
        "stages": [
            {
                "id": "conformance",
                "status": "complete",
                "planned": [
                    "conformance:st25r_poll_dut@dk0/0,dk0/1",
                    "conformance:nfct_dut@dk0/1,dk0/0",
                ],
                "dir": "conf",
            }
        ],
    }
    (d / "campaign.json").write_text(json.dumps(campaign, indent=1))
    _rc, md, _ = report(tmp_path, [str(d)])
    assert crit(md, 2).endswith("PASS (0 not run)")
    assert "Planned, no executed row: none" in md
