# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later
"""Profile runs: stages in order, campaign status, exit codes and the live port."""

import hashlib
import json
import os
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import hw_replay as hr  # noqa: E402
from hwtest_helpers import (  # noqa: E402
    drop_radio_on_first_read,
    interrupt_on_second_read,
    write_handler_log,
)
import test_hw_matrix as mx  # noqa: E402
import test_hw_replay as base  # noqa: E402
import test_hw_replay_write as wr  # noqa: E402

P4 = base.UL11 + "Page 4: 01 02 03 04\n"
RADIOS = (
    '[[board.radio]]\nindex=0\nname="nfc-st25r"\n'
    '[[board.radio]]\nindex=1\nname="nfc-ce"\n'
    '[[board.radio]]\nindex=2\nname="nfc-pn7160"\n'
)
CONF = (
    "[conformance]\nserial_board='dk0'\nboard='b'\nfixture='f'\ntest_root='t'\n"
    "out='{out}'\n"
    "[[conformance.suite]]\nid='st25r_poll_dut'\nscenario='sc.poll'\n"
    "dut='dk0/0'\npeer='dk0/1'\n"
)
LIVE_CONF = CONF.replace(
    "out='{out}'\n",
    "out='{out}'\n"
    'restore=["scripts/hw_bench.sh", "--radio", "three-radio", "flash"]\n'
    "restore_settle_s=4\n",
)
GOOD = mx.SAMPLE_LOG.replace(
    " FAIL - test_raw_four_bit_ack_size_bits_4",
    " PASS - test_raw_four_bit_ack_size_bits_4",
).replace(" SKIP - test_surprise_new_case", " PASS - test_surprise_new_case")
PE = "[samples.s]\nfixtures=['a.nfc']\n"
P3_STAGES = [
    {"id": "s1", "mode": "read", "samples": "s", "pair": ["dk0/1:dk0/0"]},
    {"id": "s2", "mode": "read", "samples": "s", "pair": ["dk0/2:dk0/0"]},
    {"id": "s3", "mode": "read", "samples": "s", "pair": ["dk0/1:dk0/2"]},
]


def profile_toml(stages, samples=PE):
    lines = [samples.rstrip("\n"), "[profile.p]"]
    for stage in stages:
        lines.append("[[profile.p.stage]]")
        lines += [f"{k} = {json.dumps(v)}" for k, v in stage.items()]
    return "\n".join(lines) + "\n"


def rig(tmp, profile_text, files=None, conf="", **kw):
    Path(tmp).mkdir(parents=True, exist_ok=True)
    fx, w, d0, shells, _ = base.three_radio_setup(
        tmp, files if files is not None else {"a.nfc": P4}
    )
    d0.write_protos = {"NTAG/Ultralight"}
    w.write_w5 = True
    profiles = tmp / "profiles.toml"
    profiles.write_text(profile_text)
    cfgp = base.cfg_file(tmp, RADIOS + conf)
    args = base.mkargs(
        tmp,
        fx,
        cfgp,
        profile="p",
        profiles=str(profiles),
        results=str(tmp / "res"),
        dry_run=False,
        **kw,
    )
    return fx, w, d0, shells, cfgp, args


def P3():
    return profile_toml(P3_STAGES)


def reads(d0):
    return [c.split()[3] for c in d0.log if c.startswith("nfc read ")]


def camp(tmp):
    return json.loads((Path(tmp) / "res" / "campaign.json").read_text())


def st(tmp):
    return [s["status"] for s in camp(tmp)["stages"]]


def rj(tmp, sid):
    return json.loads((Path(tmp) / "res" / sid / "results.json").read_text())


def ids(rows):
    return {r["case_id"] for r in rows if r["verdict"] != "SKIP"}


def test_profile_runs_stages_in_order(tmp_path, capsys):
    _, _, d0, shells, _, args = rig(tmp_path, P3())
    assert hr.run(args, shells) == 0
    res = tmp_path / "res"
    assert sorted(os.listdir(res)) == ["campaign.json", "s1", "s2", "s3"]
    assert st(tmp_path) == ["complete", "complete", "complete"]
    assert reads(d0) == ["0", "0", "2"]
    want = {
        "s1": "read:a.nfc@dk0/1,dk0/0",
        "s2": "read:a.nfc@dk0/2,dk0/0",
        "s3": "read:a.nfc@dk0/1,dk0/2",
    }
    c = camp(tmp_path)
    for i, sid in enumerate(("s1", "s2", "s3")):
        data = rj(tmp_path, sid)
        assert ids(data["results"]) == set(c["stages"][i]["planned"]) == {want[sid]}
        assert data["meta"]["partial"] is False
    assert c["stages"][0]["planned"] == ["read:a.nfc@dk0/1,dk0/0"]
    assert c["profile"] == "p"
    assert (
        c["profiles_sha256"]
        == hashlib.sha256((tmp_path / "profiles.toml").read_bytes()).hexdigest()
    )
    out = capsys.readouterr().out
    assert [ln for ln in out.splitlines() if ln.startswith("report: ")] == [
        f"report: {res}/s1/report.md",
        f"report: {res}/s2/report.md",
        f"report: {res}/s3/report.md",
    ]


def test_campaign_status_updates_while_running(tmp_path, monkeypatch):
    _, _, d0, shells, _, args = rig(tmp_path, P3())
    snaps = []
    orig = d0.c_read

    def snap(a):
        snaps.append(st(tmp_path))
        return orig(a)

    monkeypatch.setattr(d0, "c_read", snap)
    assert hr.run(args, shells) == 0
    assert snaps == [
        ["running", "todo", "todo"],
        ["complete", "running", "todo"],
        ["complete", "complete", "running"],
    ]
    assert st(tmp_path) == ["complete"] * 3


def test_stage_meta_profile_and_stage(tmp_path):
    fx, _, _, shells, cfgp, args = rig(tmp_path, P3())
    assert hr.run(args, shells) == 0
    for sid in ("s1", "s2", "s3"):
        meta = rj(tmp_path, sid)["meta"]
        assert meta["profile"] == "p" and meta["stage"] == sid

    plain_args = base.mkargs(
        tmp_path / "plain",
        fx,
        cfgp,
        only=["a.nfc"],
        pair=["dk0/1:dk0/0"],
        results=str(tmp_path / "plain" / "res"),
    )
    assert hr.run(plain_args, shells) == 0
    meta = json.loads((tmp_path / "plain" / "res" / "results.json").read_text())["meta"]
    assert meta["profile"] is None and meta["stage"] is None


def test_stage_options_do_not_leak_between_stages(tmp_path):
    stages = [
        {
            "id": "s1",
            "mode": "read",
            "samples": "s",
            "pair": ["dk0/1:dk0/0"],
            "repeat": 2,
        },
        {"id": "s2", "mode": "read", "samples": "s", "pair": ["dk0/1:dk0/0"]},
    ]
    _, _, d0, shells, _, args = rig(tmp_path, profile_toml(stages))
    assert hr.run(args, shells) == 0
    assert reads(d0) == ["0", "0", "0"]
    assert rj(tmp_path, "s1")["results"][0]["repeats"]["runs"] == 2
    assert rj(tmp_path, "s2")["results"][0]["repeats"]["runs"] == 1


def test_radio_missing_aborts_profile(tmp_path, capsys):
    _, _, d0, shells, _, args = rig(tmp_path, P3())
    drop_radio_on_first_read(d0)
    assert hr.run(args, shells) == 3
    cap = capsys.readouterr()
    assert st(tmp_path) == ["complete", "failed", "todo"]
    assert reads(d0) == ["0"]
    assert not (tmp_path / "res" / "s2").exists()
    assert not (tmp_path / "res" / "s3").exists()
    assert "PROBLEM dk0/2 (nfc-pn7160): not ready" in cap.err
    assert rj(tmp_path, "s1")["meta"]["partial"] is False

    _, _, d0, shells, _, args = rig(tmp_path / "two", P3())
    d0.not_ready = {2}
    assert hr.run(args, shells) == 3
    assert st(tmp_path / "two") == ["failed", "todo", "todo"]
    assert not (tmp_path / "two" / "res" / "s1").exists()
    assert camp(tmp_path / "two")["stages"][0]["status"] == "failed"


def test_exit_code_is_worst_stage(tmp_path):
    _, w, d0, shells, _, args = rig(tmp_path, P3())
    w.readback_hook = (
        lambda t, b, n: t.replace("Page 4: 01 02 03 04", "Page 4: 01 02 03 05")
        if n == 2
        else t
    )
    assert hr.run(args, shells) == 1
    assert st(tmp_path) == ["complete"] * 3
    assert rj(tmp_path, "s1")["results"][0]["verdict"] == "PASS"
    assert rj(tmp_path, "s2")["results"][0]["verdict"] == "FAIL"
    assert rj(tmp_path, "s3")["results"][0]["verdict"] == "PASS"
    assert reads(d0) == ["0", "0", "2"]


def test_stage_with_nothing_runnable(tmp_path, capsys):
    stages = P3_STAGES + [{"id": "s4", "mode": "read", "only": ["sig.nfc"]}]
    _, _, _, shells, _, args = rig(
        tmp_path,
        profile_toml(stages),
        files={"a.nfc": P4, "sig.nfc": base.SIGNAL},
    )
    assert hr.run(args, shells) == 0
    assert camp(tmp_path)["stages"][3]["planned"] == []
    assert st(tmp_path) == ["complete"] * 4
    rows = rj(tmp_path, "s4")["results"]
    assert len(rows) == 1 and rows[0]["verdict"] == "SKIP"
    assert "no case was executed" in capsys.readouterr().err

    _, _, _, shells, _, args = rig(
        tmp_path / "only",
        profile_toml([{"id": "s4", "mode": "read", "only": ["sig.nfc"]}]),
        files={"a.nfc": P4, "sig.nfc": base.SIGNAL},
    )
    assert hr.run(args, shells) == 4
    assert st(tmp_path / "only") == ["complete"]


def test_stage_planned_but_not_executed_is_failed_and_continues(tmp_path, monkeypatch):
    _, _, _, shells, _, args = rig(tmp_path, P3())
    orig = hr.run_case
    calls = {"n": 0}

    def forced(c, sh, rules, cfg, a):
        calls["n"] += 1
        if calls["n"] == 1:
            return hr.Result(
                c.fixture.rel, c.proto, c.card.id, c.reader.id, "SKIP", "forced"
            )
        return orig(c, sh, rules, cfg, a)

    monkeypatch.setattr(hr, "run_case", forced)
    assert hr.run(args, shells) == 0
    assert st(tmp_path) == ["failed", "complete", "complete"]
    assert rj(tmp_path, "s1")["results"][0]["summary"] == "forced"
    assert rj(tmp_path, "s2")["results"][0]["verdict"] == "PASS"
    assert rj(tmp_path, "s3")["results"][0]["verdict"] == "PASS"


def test_write_and_conformance_stages(tmp_path):
    logs = tmp_path / "logs"
    (logs / "x" / "sc.poll").mkdir(parents=True)
    (logs / "x" / "sc.poll" / "handler.log").write_text(GOOD)
    text = (
        "[samples.w]\nfixtures=['n.nfc']\n[profile.p]\n"
        "[[profile.p.stage]]\nid='w1'\nmode='write'\nsamples='w'\n"
        "pair=['dk0/1:dk0/0']\nwrite_refusal=true\n"
        "[[profile.p.stage]]\nid='c1'\nmode='conformance'\nruns=2\n"
    )
    _, _, d0, shells, _, args = rig(
        tmp_path,
        text,
        files={"a.nfc": P4, "n.nfc": wr.ul_text(dev="NTAG215")},
        conf=CONF.format(out=tmp_path / "tw"),
        conformance_logs=str(logs),
    )
    assert hr.run(args, shells) == 0
    w1 = rj(tmp_path, "w1")["results"]
    assert ids(w1) == {
        "write:n.nfc@dk0/1,dk0/0",
        "write-refusal:n.nfc@dk0/1,dk0/0",
    }
    assert all(r["verdict"] == "PASS" for r in w1 if r["verdict"] != "SKIP")
    assert rj(tmp_path, "w1")["sections"]["conformance"] == []
    c1 = rj(tmp_path, "c1")
    rows = c1["sections"]["conformance"]
    assert [(r["case_id"], r["run"]) for r in rows] == [
        ("conformance:st25r_poll_dut@dk0/0,dk0/1", 1),
        ("conformance:st25r_poll_dut@dk0/0,dk0/1", 2),
    ]
    assert c1["results"] == []
    assert not [c for c in d0.log if c.startswith("nfc read ")]
    c = camp(tmp_path)
    assert c["stages"][0]["planned"] == [
        "write:n.nfc@dk0/1,dk0/0",
        "write-refusal:n.nfc@dk0/1,dk0/0",
    ]
    assert c["stages"][1]["planned"] == ["conformance:st25r_poll_dut@dk0/0,dk0/1"]
    assert st(tmp_path) == ["complete", "complete"]


def test_interrupt_leaves_running_stage_and_partial_results(tmp_path):
    _, _, d0, shells, _, args = rig(tmp_path, P3())
    interrupt_on_second_read(d0)
    with pytest.raises(KeyboardInterrupt):
        hr.run(args, shells)
    assert st(tmp_path) == ["complete", "running", "todo"]
    assert rj(tmp_path, "s2")["meta"]["partial"] is True
    assert not (tmp_path / "res" / "s3").exists()
    assert rj(tmp_path, "s1")["meta"]["partial"] is False


def test_live_conformance_stage_releases_and_reopens_the_port(tmp_path, monkeypatch):
    live = tmp_path / "live"
    live.mkdir(parents=True, exist_ok=True)
    events = []
    fx, w, d0, shells, _ = base.three_radio_setup(live, {"a.nfc": P4})
    d0.write_protos = {"NTAG/Ultralight"}
    w.write_w5 = True
    stages = [
        {"id": "s1", "mode": "read", "samples": "s", "pair": ["dk0/1:dk0/0"]},
        {"id": "c1", "mode": "conformance", "runs": 1},
        {"id": "s2", "mode": "read", "samples": "s", "pair": ["dk0/1:dk0/0"]},
    ]
    profiles = live / "profiles.toml"
    profiles.write_text(profile_toml(stages))
    cfgp = base.cfg_file(live, RADIOS + LIVE_CONF.format(out=live / "tw"))

    def factory(cfg, boards, args):
        events.append(("factory",))
        return shells

    def conf_run(cmd, env, cwd, timeout):
        if cmd[0] == "west":
            events.append(("twister",))
            write_handler_log(cmd, GOOD)
            return 0, ""
        events.append(("restore",))
        return 0, ""

    orig_close = d0.close

    def closing():
        events.append(("close",))
        return orig_close()

    monkeypatch.setattr(d0, "close", closing)
    monkeypatch.setattr(hr, "_settle_sleep", lambda s: events.append(("sleep", s)))
    args = base.mkargs(
        live,
        fx,
        cfgp,
        profile="p",
        profiles=str(profiles),
        results=str(live / "res"),
        dry_run=False,
        shell_factory=factory,
        conf_run=conf_run,
    )
    assert hr.run(args, None) == 0
    assert events == [
        ("factory",),
        ("close",),
        ("factory",),
        ("close",),
        ("twister",),
        ("restore",),
        ("sleep", 4.0),
        ("factory",),
        ("close",),
        ("factory",),
        ("close",),
    ]
    assert st(live) == ["complete"] * 3
    c = camp(live)
    assert c["stages"][0]["planned"] == ["read:a.nfc@dk0/1,dk0/0"]
    assert c["stages"][1]["planned"] == ["conformance:st25r_poll_dut@dk0/0,dk0/1"]
    assert c["stages"][2]["planned"] == ["read:a.nfc@dk0/1,dk0/0"]
    assert rj(live, "s2")["results"][0]["verdict"] == "PASS"


def test_stage_rc2_fails_and_stops(tmp_path, monkeypatch):
    _, _, d0, shells, _, args = rig(tmp_path, P3())
    orig = hr.run

    def fake(a, sh=None):
        return 2

    monkeypatch.setattr(hr, "run", fake)
    assert orig(args, shells) == 2
    assert st(tmp_path) == ["failed", "todo", "todo"]
    assert reads(d0) == []


def test_real_run_recomputes_planned_after_nocaps_dry_run(tmp_path, monkeypatch):
    fx, _, d0, shells, cfgp, args = rig(tmp_path, P3())
    dry = base.mkargs(
        tmp_path,
        fx,
        cfgp,
        dry_run=True,
        profile="p",
        profiles=str(tmp_path / "profiles.toml"),
        results=str(tmp_path / "res"),
    )
    assert hr.run(dry) == 0
    assert camp(tmp_path)["stages"][0]["planned"] == []
    snaps = []
    orig = d0.c_read

    def snap(a):
        snaps.append([s["planned"] for s in camp(tmp_path)["stages"]])
        return orig(a)

    monkeypatch.setattr(d0, "c_read", snap)
    assert hr.run(args, shells) == 0
    assert snaps[0][0] == ["read:a.nfc@dk0/1,dk0/0"]
    c = camp(tmp_path)
    assert [s["planned"] for s in c["stages"]] == [
        ["read:a.nfc@dk0/1,dk0/0"],
        ["read:a.nfc@dk0/2,dk0/0"],
        ["read:a.nfc@dk0/1,dk0/2"],
    ]
    assert st(tmp_path) == ["complete"] * 3


def test_existing_campaign_without_resume_is_error(tmp_path, capsys):
    fx, _, d0, shells, cfgp, args = rig(tmp_path, P3())
    assert hr.run(args, shells) == 0
    camp_before = (tmp_path / "res" / "campaign.json").read_bytes()
    s1_before = (tmp_path / "res" / "s1" / "results.json").read_bytes()
    reads_before = reads(d0)
    assert hr.run(args, shells) == 2
    assert capsys.readouterr().err == (
        f"{tmp_path}/res/campaign.json has stages that are not todo: "
        "use --resume or a new --results DIR\n"
    )
    assert (tmp_path / "res" / "campaign.json").read_bytes() == camp_before
    assert (tmp_path / "res" / "s1" / "results.json").read_bytes() == s1_before
    assert reads(d0) == reads_before

    fx, _, d0, shells, cfgp, args = rig(tmp_path / "dry", P3())
    caps = tmp_path / "dry" / "caps.json"
    caps.write_text(
        json.dumps(hr.caps_to_json(hr.discover_all(shells, hr.load_toml(Path(cfgp)))))
    )
    dry = base.mkargs(
        tmp_path / "dry",
        fx,
        cfgp,
        dry_run=True,
        caps=str(caps),
        profile="p",
        profiles=str(tmp_path / "dry" / "profiles.toml"),
        results=str(tmp_path / "dry" / "res2"),
    )
    assert hr.run(dry) == 0
    args.results = str(tmp_path / "dry" / "res2")
    assert hr.run(args, shells) == 0
    campaign = json.loads((tmp_path / "dry" / "res2" / "campaign.json").read_text())
    assert [s["status"] for s in campaign["stages"]] == ["complete"] * 3
