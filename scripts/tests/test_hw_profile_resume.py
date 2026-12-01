# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later
"""--resume: skip complete stages, rerun suspect cases/runs, keep superseded rows."""

import hashlib
import json
import re
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import hw_replay as hr  # noqa: E402
from hwtest_helpers import (  # noqa: E402
    drop_radio_on_first_read,
    host_slept_run,
    interrupt_on_second_read,
)
import test_hw_profile_run as tr  # noqa: E402
import test_hw_replay as base  # noqa: E402

P4 = base.UL11 + "Page 4: 01 02 03 04\n"
T0 = 1_700_000_000.0
S2 = [
    "read:a.nfc@dk0/0,dk0/2",
    "read:a.nfc@dk0/1,dk0/0",
    "read:a.nfc@dk0/1,dk0/2",
]
PR_STAGES = [
    {"id": "s1", "mode": "read", "samples": "s", "pair": ["dk0/1:dk0/0"]},
    {
        "id": "s2",
        "mode": "read",
        "samples": "s",
        "pair": ["dk0/0:dk0/2", "dk0/1:dk0/0", "dk0/1:dk0/2"],
    },
]


def PR():
    return tr.profile_toml(PR_STAGES)


def res(tmp):
    return Path(tmp) / "res"


def first(tmp, stages=PR_STAGES):
    fx, w, d0, shells, cfgp, args = tr.rig(tmp, tr.profile_toml(stages))
    assert hr.run(args, shells) == 0
    times = {
        "s1": [(T0, T0 + 10)],
        "s2": [(T0 + 100, T0 + 110), (T0 + 140, T0 + 150), (T0 + 180, T0 + 190)],
    }
    for sid, spans in times.items():
        p = res(tmp) / sid / "results.json"
        if not p.exists():
            continue
        data = json.loads(p.read_text())
        for row, (a, b) in zip(data["results"], spans):
            row["t_start"], row["t_end"] = a, b
        p.write_text(json.dumps(data))
    d0.log.clear()
    return fx, w, d0, shells, cfgp, args


def runjson(tmp, n, windows, tick=5):
    data = host_slept_run(T0, n, windows, tick)
    (res(tmp) / f"run.{n}.json").write_text(json.dumps(data))


def filtered(out):
    return [
        ln
        for ln in out.splitlines()
        if ln.startswith("stage ") or ln.startswith("report:")
    ]


def rows_ids(rows):
    return [r["case_id"] for r in rows]


def test_resume_skips_complete_stage(tmp_path, capsys):
    _, _, d0, shells, _, args = first(tmp_path)
    s1_before = (res(tmp_path) / "s1" / "results.json").read_bytes()
    c = tr.camp(tmp_path)
    c["stages"][1]["status"] = "running"
    (res(tmp_path) / "campaign.json").write_text(json.dumps(c))
    p = res(tmp_path) / "s2" / "results.json"
    data = json.loads(p.read_text())
    data["results"] = data["results"][:1]
    data["meta"]["partial"] = True
    data["meta"]["ended"] = None
    p.write_text(json.dumps(data))
    capsys.readouterr()
    args.resume = True
    assert hr.run(args, shells) == 0
    assert tr.reads(d0) == ["0", "2"]
    cap = capsys.readouterr().out
    assert filtered(cap) == [
        "stage s1: complete, skipped",
        "stage s2: resuming, 2 of 3 cases to run",
        f"report: {res(tmp_path)}/s2/report.md",
    ]
    assert (res(tmp_path) / "s1" / "results.json").read_bytes() == s1_before
    new = tr.rj(tmp_path, "s2")
    assert rows_ids(new["results"]) == S2
    assert new["results"][0] == data["results"][0]
    assert new["meta"]["partial"] is False
    assert new["counts"] == {"PASS": 3}
    assert new["superseded"] == []
    assert tr.st(tmp_path) == ["complete", "complete"]


def test_resume_reruns_suspect_rows(tmp_path, capsys):
    _, _, d0, shells, _, args = first(tmp_path)
    old = tr.rj(tmp_path, "s2")["results"]
    runjson(tmp_path, 1, [(T0 + 145, T0 + 155)])
    capsys.readouterr()
    args.resume = True
    assert hr.run(args, shells) == 0
    assert tr.reads(d0) == ["0"]
    out = filtered(capsys.readouterr().out)
    assert "stage s1: complete, skipped" in out
    assert "stage s2: resuming, 1 of 3 cases to run" in out
    new = tr.rj(tmp_path, "s2")
    assert rows_ids(new["results"]) == S2
    assert new["results"][0] == old[0]
    assert new["results"][2] == old[2]
    assert new["results"][1] != old[1]
    assert new["results"][1]["t_start"] > T0 + 1e6
    assert new["results"][1]["t_end"] >= new["results"][1]["t_start"]
    assert new["superseded"] == [old[1]]
    assert new["counts"] == {"PASS": 3}
    assert tr.st(tmp_path) == ["complete", "complete"]

    d0.log.clear()
    assert hr.run(args, shells) == 0
    assert tr.reads(d0) == []
    snaps = filtered(capsys.readouterr().out)
    assert snaps == ["stage s1: complete, skipped", "stage s2: complete, skipped"]
    assert tr.rj(tmp_path, "s2")["superseded"] == [old[1]]


def test_resume_reopens_complete_stage_with_suspect_row(tmp_path, capsys):
    _, _, d0, shells, _, args = first(tmp_path)
    runjson(tmp_path, 1, [])
    runjson(tmp_path, 2, [(T0 + 3, T0 + 8)])
    runjson(tmp_path, 10, [(T0 + 185, T0 + 186)])
    old_row2 = tr.rj(tmp_path, "s2")["results"][2]
    capsys.readouterr()
    args.resume = True
    assert hr.run(args, shells) == 0
    assert tr.reads(d0) == ["0", "2"]
    out = filtered(capsys.readouterr().out)
    assert out == [
        "stage s1: resuming, 1 of 1 cases to run",
        "stage s2: resuming, 1 of 3 cases to run",
        f"report: {res(tmp_path)}/s1/report.md",
        f"report: {res(tmp_path)}/s2/report.md",
    ]
    assert len(tr.rj(tmp_path, "s1")["superseded"]) == 1
    assert tr.rj(tmp_path, "s2")["superseded"] == [old_row2]
    assert tr.st(tmp_path) == ["complete", "complete"]


@pytest.mark.parametrize(
    "tick,window,expected",
    [
        (5, (T0 + 120.0, T0 + 125.0), 1),
        (5, (T0 + 120.5, T0 + 125.0), 0),
        (1, (T0 + 112.0, T0 + 113.0), 1),
        (1, (T0 + 112.5, T0 + 113.0), 0),
        (5, (T0 + 162.0, T0 + 170.0), 1),
        (5, (T0 + 162.0, T0 + 169.5), 0),
        (None, (T0 + 120.0, T0 + 125.0), 1),
        (None, (T0 + 120.5, T0 + 125.0), 0),
    ],
)
def test_resume_suspect_boundaries(tmp_path, tick, window, expected):
    _, _, d0, shells, _, args = first(tmp_path)
    runjson(tmp_path, 1, [window], tick=tick)
    args.resume = True
    assert hr.run(args, shells) == 0
    assert len(tr.reads(d0)) == expected
    assert len(tr.rj(tmp_path, "s2")["superseded"]) == expected


def test_resume_keeps_nonsuspect_failures(tmp_path, capsys):
    _, w, d0, shells, _, args = tr.rig(tmp_path, PR())
    w.readback_hook = (
        lambda t, b, n: t.replace("Page 4: 01 02 03 04", "Page 4: 01 02 03 05")
        if n == 2
        else t
    )
    assert hr.run(args, shells) == 1
    tr.rj(tmp_path, "s2")  # write times are not needed: no windows
    before = (res(tmp_path) / "s2" / "results.json").read_bytes()
    d0.log.clear()
    capsys.readouterr()
    args.resume = True
    assert hr.run(args, shells) == 1
    assert tr.reads(d0) == []
    assert filtered(capsys.readouterr().out) == [
        "stage s1: complete, skipped",
        "stage s2: complete, skipped",
    ]
    assert (res(tmp_path) / "s2" / "results.json").read_bytes() == before
    assert tr.st(tmp_path) == ["complete", "complete"]


def test_resume_on_fresh_dir_is_an_error(tmp_path, capsys):
    _, _, d0, shells, _, args = tr.rig(tmp_path, PR())
    args.resume = True
    assert hr.run(args, shells) == 2
    assert (
        capsys.readouterr().err
        == f"--resume: {res(tmp_path)}/campaign.json not found\n"
    )
    assert not res(tmp_path).exists()
    assert tr.reads(d0) == []

    idx = tr.rig(tmp_path / "b", PR())
    idx[5].resume = True
    idx[5].profile = None
    assert hr.run(idx[5], idx[3]) == 2
    assert capsys.readouterr().err == "--resume needs --profile\n"


def test_profile_changed_since_campaign(tmp_path, capsys):
    fx, _, d0, shells, cfgp, args = first(tmp_path)
    campaign = tr.camp(tmp_path)
    campaign_before = (res(tmp_path) / "campaign.json").read_bytes()
    profiles = tmp_path / "profiles.toml"
    profiles.write_text(profiles.read_text() + "\n# edited\n")
    args.resume = True
    assert hr.run(args, shells) == 2
    err = capsys.readouterr().err.strip()
    m = re.match(
        r"^profiles file changed since the campaign: campaign sha256 ([0-9a-f]{64}), "
        r"now ([0-9a-f]{64})$",
        err,
    )
    assert m
    assert m.group(1) == campaign["profiles_sha256"]
    assert m.group(2) == hashlib.sha256(profiles.read_bytes()).hexdigest()
    assert m.group(1) != m.group(2)
    assert tr.reads(d0) == []
    assert (res(tmp_path) / "campaign.json").read_bytes() == campaign_before

    profiles.write_text(profiles.read_text().replace("\n# edited\n", "\n"))
    profiles.write_text(
        profiles.read_text()
        + "\n[profile.q]\n[[profile.q.stage]]\nid='s1'\nsamples='s'\n"
    )
    args2 = base.mkargs(
        tmp_path,
        fx,
        cfgp,
        profile="q",
        profiles=str(profiles),
        results=str(res(tmp_path)),
        dry_run=False,
    )
    args2.resume = True
    assert hr.run(args2, shells) == 2
    assert capsys.readouterr().err == "campaign is for profile 'p', not 'q'\n"


def test_resume_failed_stage_restarts(tmp_path, capsys):
    stages = [
        {"id": "s1", "mode": "read", "samples": "s", "pair": ["dk0/1:dk0/0"]},
        {"id": "s2", "mode": "read", "samples": "s", "pair": ["dk0/2:dk0/0"]},
        {"id": "s3", "mode": "read", "samples": "s", "pair": ["dk0/1:dk0/2"]},
    ]
    _, _, d0, shells, _, args = tr.rig(tmp_path, tr.profile_toml(stages))
    drop_radio_on_first_read(d0)
    assert hr.run(args, shells) == 3
    assert tr.st(tmp_path) == ["complete", "failed", "todo"]
    s1_before = (res(tmp_path) / "s1" / "results.json").read_bytes()
    d0.not_ready.clear()
    d0.log.clear()
    capsys.readouterr()
    args.resume = True
    assert hr.run(args, shells) == 0
    assert filtered(capsys.readouterr().out) == [
        "stage s1: complete, skipped",
        "stage s2: resuming, 1 of 1 cases to run",
        "stage s3: resuming, 1 of 1 cases to run",
        f"report: {res(tmp_path)}/s2/report.md",
        f"report: {res(tmp_path)}/s3/report.md",
    ]
    assert tr.reads(d0) == ["0", "2"]
    assert tr.st(tmp_path) == ["complete"] * 3
    assert (res(tmp_path) / "s1" / "results.json").read_bytes() == s1_before

    _, _, d0, shells, _, args = first(tmp_path / "b")
    c = tr.camp(tmp_path / "b")
    c["stages"][1]["status"] = "failed"
    (res(tmp_path / "b") / "campaign.json").write_text(json.dumps(c))
    p = res(tmp_path / "b") / "s2" / "results.json"
    data = json.loads(p.read_text())
    data["results"] = data["results"][:1]
    p.write_text(json.dumps(data))
    d0.log.clear()
    args.resume = True
    assert hr.run(args, shells) == 0
    out = filtered(capsys.readouterr().out)
    assert "stage s2: resuming, 2 of 3 cases to run" in out
    assert tr.rj(tmp_path / "b", "s2")["results"][0]["case_id"] == S2[0]


def test_resume_unreadable_run_file_is_an_error(tmp_path, capsys):
    _, _, d0, shells, _, args = first(tmp_path)
    s1_before = (res(tmp_path) / "s1" / "results.json").read_bytes()
    s2_before = (res(tmp_path) / "s2" / "results.json").read_bytes()
    (res(tmp_path) / "run.1.json").write_text("{")
    args.resume = True
    assert hr.run(args, shells) == 2
    err = capsys.readouterr().err
    assert err.startswith("--resume: cannot read ") and "run.1.json" in err
    assert tr.reads(d0) == []
    assert (res(tmp_path) / "s1" / "results.json").read_bytes() == s1_before
    assert (res(tmp_path) / "s2" / "results.json").read_bytes() == s2_before

    for bad in (
        "[]",
        '{"tick_s": null, "sleep_events": []}',
        '{"sleep_events": [{"start": 1}]}',
    ):
        (res(tmp_path) / "run.1.json").write_text(bad)
        assert hr.run(args, shells) == 2
        err = capsys.readouterr().err
        assert err.startswith("--resume: cannot read ") and "run.1.json" in err

    (res(tmp_path) / "run.1.json").write_text(json.dumps({"sleep_events": []}))
    assert hr.run(args, shells) == 0
    assert tr.reads(d0) == []

    campaign = res(tmp_path) / "campaign.json"
    campaign_before = campaign.read_bytes()
    campaign.write_text("{")
    assert hr.run(args, shells) == 2
    err = capsys.readouterr().err
    assert err.startswith("--resume: cannot read ") and "campaign.json" in err
    assert tr.reads(d0) == []
    campaign.write_bytes(campaign_before)


def test_real_entry_resume_read_stage(tmp_path, capsys):
    _, _, d0, shells, _, args = first(tmp_path)
    c = tr.camp(tmp_path)
    c["stages"][1]["status"] = "running"
    (res(tmp_path) / "campaign.json").write_text(json.dumps(c))
    p = res(tmp_path) / "s2" / "results.json"
    data = json.loads(p.read_text())
    data["results"] = data["results"][:1]
    p.write_text(json.dumps(data))
    d0.log.clear()
    capsys.readouterr()
    args.shell_factory = lambda *a: shells
    args.resume = True
    assert hr.run(args, None) == 0
    assert tr.reads(d0) == ["0", "2"]
    new = tr.rj(tmp_path, "s2")
    assert rows_ids(new["results"]) == S2
    assert new["superseded"] == []
    assert tr.st(tmp_path) == ["complete", "complete"]


@pytest.mark.parametrize(
    "kept, expected_reads", [(0, ["2", "0", "2"]), (1, ["0", "2"])]
)
def test_real_entry_resume_failed_stage(tmp_path, capsys, kept, expected_reads):
    _, _, d0, shells, _, args = first(tmp_path)
    old = tr.rj(tmp_path, "s2")["results"]
    c = tr.camp(tmp_path)
    c["stages"][1]["status"] = "failed"
    (res(tmp_path) / "campaign.json").write_text(json.dumps(c))
    p = res(tmp_path) / "s2" / "results.json"
    data = json.loads(p.read_text())
    data["results"] = data["results"][:kept]
    data["meta"]["partial"] = True
    p.write_text(json.dumps(data))
    d0.log.clear()
    capsys.readouterr()
    args.shell_factory = lambda *a: shells
    args.resume = True
    assert hr.run(args, None) == 0
    assert filtered(capsys.readouterr().out) == [
        "stage s1: complete, skipped",
        f"stage s2: resuming, {3 - kept} of 3 cases to run",
        f"report: {res(tmp_path)}/s2/report.md",
    ]
    assert tr.reads(d0) == expected_reads
    new = tr.rj(tmp_path, "s2")
    assert rows_ids(new["results"]) == S2
    assert new["results"][:kept] == old[:kept]
    assert new["superseded"] == []
    assert new["counts"] == {"PASS": 3}
    assert tr.st(tmp_path) == ["complete", "complete"]


def test_real_entry_conformance_resume(tmp_path, capsys):
    stages = [{"id": "c1", "mode": "conformance", "runs": 3}]
    logs = tmp_path / "logs"
    (logs / "x" / "sc.poll").mkdir(parents=True)
    (logs / "x" / "sc.poll" / "handler.log").write_text(tr.GOOD)
    _, _, _, shells, _, args = tr.rig(
        tmp_path,
        tr.profile_toml(stages, samples=""),
        conf=tr.CONF.format(out=tmp_path / "tw"),
        conformance_logs=str(logs),
    )
    assert hr.run(args, shells) == 0
    p = res(tmp_path) / "c1" / "results.json"
    data = json.loads(p.read_text())
    rows = data["sections"]["conformance"]
    for row, (a, b) in zip(
        rows, [(T0, T0 + 10), (T0 + 100, T0 + 110), (T0 + 200, T0 + 210)]
    ):
        row["t_start"], row["t_end"] = a, b
    p.write_text(json.dumps(data))
    old = rows[1]
    runjson(tmp_path, 1, [(T0 + 105, T0 + 106)])
    capsys.readouterr()
    args.shell_factory = lambda *a: shells
    args.resume = True
    assert hr.run(args, None) == 0
    out = capsys.readouterr().out
    hbs = [ln for ln in out.splitlines() if ln.startswith("HB ")]
    assert len(hbs) == 1 and re.match(
        r"^HB \d\d:\d\d:\d\d conf st25r_poll_dut run 2/3$", hbs[0]
    )
    new = tr.rj(tmp_path, "c1")
    got = new["sections"]["conformance"]
    assert [(r["case_id"], r["run"]) for r in got] == [
        ("conformance:st25r_poll_dut@dk0/0,dk0/1", 1),
        ("conformance:st25r_poll_dut@dk0/0,dk0/1", 2),
        ("conformance:st25r_poll_dut@dk0/0,dk0/1", 3),
    ]
    assert new["superseded"] == [old]


def test_resume_flag_parsed_by_main(capsys):
    assert hr.main(["--resume"]) == 2
    assert capsys.readouterr().err == "--resume needs --profile\n"


def test_main_resume_continues_campaign(tmp_path, capsys, monkeypatch):
    fx, _, d0, shells, cfgp, _ = first(tmp_path)
    runjson(tmp_path, 1, [(T0 + 145, T0 + 155)])
    old = tr.rj(tmp_path, "s2")["results"]
    monkeypatch.setattr(hr, "open_shells", lambda *a, **k: shells)
    capsys.readouterr()
    rc = hr.main(
        [
            "--config",
            str(cfgp),
            "--fixtures",
            str(fx),
            "--results",
            str(res(tmp_path)),
            "--profile",
            "p",
            "--profiles",
            str(tmp_path / "profiles.toml"),
            "--resume",
        ]
    )
    assert rc == 0
    assert filtered(capsys.readouterr().out) == [
        "stage s1: complete, skipped",
        "stage s2: resuming, 1 of 3 cases to run",
        f"report: {res(tmp_path)}/s2/report.md",
    ]
    assert tr.reads(d0) == ["0"]
    new = tr.rj(tmp_path, "s2")
    assert rows_ids(new["results"]) == S2
    assert new["results"][0] == old[0] and new["results"][2] == old[2]
    assert new["results"][1] != old[1] and new["results"][1]["t_start"] > T0 + 1e6
    assert new["superseded"] == [old[1]]
    assert new["counts"] == {"PASS": 3}
    assert tr.st(tmp_path) == ["complete", "complete"]


def test_resume_two_passes_keep_superseded(tmp_path, capsys):
    _, _, d0, shells, _, args = first(tmp_path)
    old = tr.rj(tmp_path, "s2")["results"]
    runjson(tmp_path, 1, [(T0 + 145, T0 + 155)])
    args.resume = True
    assert hr.run(args, shells) == 0
    first_new = tr.rj(tmp_path, "s2")["results"][1]
    assert tr.rj(tmp_path, "s2")["superseded"] == [old[1]]
    runjson(tmp_path, 2, [(first_new["t_start"], first_new["t_end"])])
    d0.log.clear()
    capsys.readouterr()
    assert hr.run(args, shells) == 0
    assert tr.reads(d0) == ["0"]
    data = tr.rj(tmp_path, "s2")
    assert rows_ids(data["results"]) == S2
    assert data["superseded"] == [old[1], first_new]
    assert data["counts"] == {"PASS": 3}


def test_resume_kept_fail_returns_rc1(tmp_path, capsys):
    _, w, d0, shells, _, args = tr.rig(tmp_path, PR())
    w.readback_hook = (
        lambda t, b, n: t.replace("Page 4: 01 02 03 04", "Page 4: 01 02 03 05")
        if n == 2
        else t
    )
    assert hr.run(args, shells) == 1
    c = tr.camp(tmp_path)
    c["stages"][1]["status"] = "running"
    (res(tmp_path) / "campaign.json").write_text(json.dumps(c))
    p = res(tmp_path) / "s2" / "results.json"
    data = json.loads(p.read_text())
    data["results"] = data["results"][:2]
    p.write_text(json.dumps(data))
    d0.log.clear()
    capsys.readouterr()
    args.resume = True
    assert hr.run(args, shells) == 1
    assert tr.reads(d0) == ["2"]
    new = tr.rj(tmp_path, "s2")
    assert new["results"][0]["verdict"] == "FAIL"
    assert new["superseded"] == []
    assert tr.st(tmp_path) == ["complete", "complete"]


def test_resume_conformance_run_in_window(tmp_path, capsys):
    stages = [{"id": "c1", "mode": "conformance", "runs": 3}]
    logs = tmp_path / "logs"
    (logs / "x" / "sc.poll").mkdir(parents=True)
    (logs / "x" / "sc.poll" / "handler.log").write_text(tr.GOOD)
    _, _, _, shells, _, args = tr.rig(
        tmp_path,
        tr.profile_toml(stages, samples=""),
        conf=tr.CONF.format(out=tmp_path / "tw"),
        conformance_logs=str(logs),
    )
    assert hr.run(args, shells) == 0
    p = res(tmp_path) / "c1" / "results.json"
    data = json.loads(p.read_text())
    rows = data["sections"]["conformance"]
    assert [r["run"] for r in rows] == [1, 2, 3]
    for row, (a, b) in zip(
        rows, [(T0, T0 + 10), (T0 + 100, T0 + 110), (T0 + 200, T0 + 210)]
    ):
        row["t_start"], row["t_end"] = a, b
    p.write_text(json.dumps(data))
    old = rows[1]
    runjson(tmp_path, 1, [(T0 + 105, T0 + 106)])
    capsys.readouterr()
    args.resume = True
    assert hr.run(args, shells) == 0
    out = capsys.readouterr().out
    assert filtered(out) == [
        "stage c1: resuming, 1 of 3 runs to run",
        f"report: {res(tmp_path)}/c1/report.md",
    ]
    hbs = [ln for ln in out.splitlines() if ln.startswith("HB ")]
    assert len(hbs) == 1 and re.match(
        r"^HB \d\d:\d\d:\d\d conf st25r_poll_dut run 2/3$", hbs[0]
    )
    new = tr.rj(tmp_path, "c1")
    got = new["sections"]["conformance"]
    assert [(r["case_id"], r["run"]) for r in got] == [
        ("conformance:st25r_poll_dut@dk0/0,dk0/1", 1),
        ("conformance:st25r_poll_dut@dk0/0,dk0/1", 2),
        ("conformance:st25r_poll_dut@dk0/0,dk0/1", 3),
    ]
    assert got[0] == rows[0] and got[2] == rows[2]
    assert got[1]["t_start"] > T0 + 1e6
    assert new["superseded"] == [old]


def test_interrupt_writes_planned_before_first_case(tmp_path):
    stages = [
        {
            "id": "s1",
            "mode": "read",
            "samples": "s",
            "pair": ["dk0/0:dk0/2", "dk0/1:dk0/0", "dk0/1:dk0/2"],
        },
    ]
    _, _, d0, shells, _, args = tr.rig(tmp_path, tr.profile_toml(stages))
    interrupt_on_second_read(d0)
    args.shell_factory = lambda *a: shells
    with pytest.raises(KeyboardInterrupt):
        hr.run(args, None)
    c = tr.camp(tmp_path)
    assert c["stages"][0]["planned"] == S2
    assert c["stages"][0]["status"] == "running"


def test_resume_fills_empty_planned(tmp_path):
    _, _, d0, shells, _, args = first(tmp_path)
    args.shell_factory = lambda *a: shells
    c = tr.camp(tmp_path)
    c["stages"][1]["planned"] = []
    c["stages"][1]["status"] = "running"
    (res(tmp_path) / "campaign.json").write_text(json.dumps(c))
    p = res(tmp_path) / "s2" / "results.json"
    data = json.loads(p.read_text())
    data["results"] = data["results"][:1]
    p.write_text(json.dumps(data))
    args.resume = True
    assert hr.run(args, None) == 0
    assert tr.camp(tmp_path)["stages"][1]["planned"] == S2
    assert tr.reads(d0) == ["0", "2"]
    data = tr.rj(tmp_path, "s2")
    assert rows_ids(data["results"]) == S2
    assert data["counts"] == {"PASS": 3}
    assert data["superseded"] == []
    assert tr.st(tmp_path) == ["complete", "complete"]
