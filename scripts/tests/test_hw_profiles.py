# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later
"""Profiles: load and validate, stage flags, and the profile dry-run."""

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import hw_replay as hr  # noqa: E402
import test_hw_replay as base  # noqa: E402
import test_hw_replay_write as wr  # noqa: E402

P4 = base.UL11 + "Page 4: 01 02 03 04\n"
FILES = {
    "a.nfc": P4,
    "n.nfc": wr.ul_text(dev="NTAG215"),
    "b.nfc": P4,
    "sig.nfc": base.SIGNAL,
}
CONF = (
    "[conformance]\n"
    "[[conformance.suite]]\n"
    "id='st25r_poll_dut'\nscenario='s.a'\ndut='dk0/0'\npeer='dk0/1'\n"
    "[[conformance.suite]]\n"
    "id='nfct_dut'\nscenario='s.b'\ndut='dk0/1'\npeer='dk0/0'\n"
)
PE = "[samples.s]\nfixtures=['a.nfc']\n"


@pytest.fixture(autouse=True)
def _commit(monkeypatch):
    monkeypatch.setattr(hr, "_commit", lambda: "abc1234")


def world(tmp, files=None):
    Path(tmp).mkdir(parents=True, exist_ok=True)
    fx, w, d0, shells, cfg = base.three_radio_setup(
        tmp, FILES if files is None else files
    )
    d0.write_protos = {"NTAG/Ultralight"}
    caps = tmp / "caps.json"
    caps.write_text(json.dumps(hr.caps_to_json(hr.discover_all(shells, cfg))))
    cfgp = base.cfg_file(tmp, CONF)
    return fx, w, d0, shells, cfg, caps, cfgp


def prof(tmp, text):
    tmp.mkdir(parents=True, exist_ok=True)
    p = tmp / "profiles.toml"
    p.write_text(text)
    return p


def A(tmp, fx, cfgp, caps, p, name="p", **kw):
    return base.mkargs(
        tmp,
        fx,
        cfgp,
        dry_run=True,
        caps=str(caps),
        profile=name,
        profiles=str(p),
        results=str(tmp / "res"),
        **kw,
    )


def run_profile(tmp, text, name="p", files=None, **kw):
    fx, _, _, _, _, caps, cfgp = world(tmp, files)
    p = prof(tmp, text)
    return hr.run(A(tmp, fx, cfgp, caps, p, name=name, **kw))


def stage_toml(stage, extra_profiles=""):
    lines = ["[profile.p]", "[[profile.p.stage]]"]
    lines += [f"{k} = {json.dumps(v)}" for k, v in stage.items()]
    return "\n".join(lines) + "\n" + extra_profiles


def test_load_stage_maps_to_flags(tmp_path):
    fx, _, _, _, _, _, cfgp = world(tmp_path)
    base_args = base.mkargs(tmp_path, fx, cfgp, mode="read")
    samples = {"s": {"fixtures": ["n.nfc"]}}
    stage = {
        "id": "w",
        "mode": "write",
        "samples": "s",
        "pair": ["dk0/1:dk0/0"],
        "repeat": 3,
        "write_refusal": True,
    }
    got = hr.stage_args(base_args, stage, samples)
    want = base.mkargs(
        tmp_path,
        fx,
        cfgp,
        only=["n.nfc"],
        pair=["dk0/1:dk0/0"],
        repeat=3,
        mode="write",
        write_refusal=True,
    )
    assert vars(got) == vars(want)

    c = hr.stage_args(
        base_args, {"id": "c", "mode": "conformance", "runs": 10}, samples
    )
    assert vars(c) == dict(
        vars(base_args), conformance=True, conformance_only=True, conformance_runs=10
    )

    k = hr.stage_args(
        base_args,
        {
            "id": "k",
            "mode": "soak",
            "only": ["a.nfc"],
            "minutes": 90,
            "write_case": "write:n.nfc@dk0/1,dk0/0",
        },
        samples,
    )
    assert vars(k) == dict(
        vars(base_args),
        only=["a.nfc"],
        soak_minutes=90,
        soak_write="write:n.nfc@dk0/1,dk0/0",
    )

    r = hr.stage_args(
        base_args,
        {"id": "r", "mode": "read", "case": ["read:a.nfc@dk0/1,dk0/0"]},
        samples,
    )
    assert r.case == ["read:a.nfc@dk0/1,dk0/0"] and r.only == []


def test_stage_args_do_not_leak_between_stages(tmp_path):
    fx, _, _, _, _, _, cfgp = world(tmp_path)
    base_args = base.mkargs(tmp_path, fx, cfgp, mode="read")
    samples = {"s": {"fixtures": ["n.nfc"]}}
    s1 = {
        "id": "a",
        "mode": "write",
        "samples": "s",
        "repeat": 3,
        "write_refusal": True,
        "pair": ["dk0/1:dk0/0"],
    }
    s2 = {"id": "b", "mode": "read", "only": ["a.nfc"]}
    ns1 = hr.stage_args(base_args, s1, samples)
    ns2 = hr.stage_args(base_args, s2, samples)
    ns1.only.append("zzz")
    assert base_args.only == [] and base_args.repeat == 1
    assert base_args.mode == "read" and not hasattr(base_args, "write_refusal")
    assert ns2.repeat == 1 and ns2.mode == "read" and ns2.pair == []
    assert getattr(ns2, "write_refusal", False) is False
    assert ns2.only == ["a.nfc"]
    assert samples["s"]["fixtures"] == ["n.nfc"]


def test_unknown_stage_key_is_an_error(tmp_path, capsys):
    text = stage_toml({"id": "r", "mode": "read", "samples": "s", "repat": 3}, PE)
    assert run_profile(tmp_path, text) == 2
    cap = capsys.readouterr()
    assert cap.err == "profile 'p' stage 'r': unknown key 'repat'\n"
    assert "stage " not in cap.out
    assert not (tmp_path / "res" / "campaign.json").exists()


def test_duplicate_stage_id_is_an_error(tmp_path, capsys):
    text = (
        "[profile.p]\n"
        "[[profile.p.stage]]\nid='r'\nmode='read'\nsamples='s'\n"
        "[[profile.p.stage]]\nid='r'\nmode='read'\nsamples='s'\n" + PE
    )
    assert run_profile(tmp_path, text) == 2
    assert capsys.readouterr().err == "profile 'p': duplicate stage id 'r'\n"
    text2 = (
        "[profile.p]\n"
        "[[profile.p.stage]]\nid='r'\nmode='read'\nsamples='s'\n"
        "[[profile.p.stage]]\nmode='read'\nsamples='s'\n" + PE
    )
    assert run_profile(tmp_path / "two", text2) == 2
    assert capsys.readouterr().err == "profile 'p': stage 2 has no id\n"


def test_selection_exactly_one_of(tmp_path, capsys):
    cases = [
        (
            {"id": "r", "mode": "read", "samples": "s", "only": ["a.nfc"]},
            "exactly one of samples, only, case is required (got samples, only)",
        ),
        (
            {
                "id": "r",
                "mode": "read",
                "samples": "s",
                "only": ["a.nfc"],
                "case": ["x"],
            },
            "exactly one of samples, only, case is required (got samples, only, case)",
        ),
        (
            {"id": "r", "mode": "read"},
            "exactly one of samples, only, case is required (got none)",
        ),
        (
            {"id": "r", "mode": "write"},
            "exactly one of samples, only, case is required (got none)",
        ),
        (
            {"id": "c", "mode": "conformance", "only": ["a.nfc"]},
            "conformance stages take no samples, only or case",
        ),
        (
            {"id": "r", "mode": "soak", "minutes": 5},
            "exactly one of samples, only, case is required (got none)",
        ),
    ]
    for i, (stage, msg) in enumerate(cases):
        assert run_profile(tmp_path / str(i), stage_toml(stage, PE)) == 2
        cap = capsys.readouterr()
        assert cap.err == f"profile 'p' stage '{stage['id']}': {msg}\n"
        assert "stage " not in cap.out
        assert not (tmp_path / str(i) / "res" / "campaign.json").exists()


def test_stage_value_validation(tmp_path, capsys):
    samples = PE
    cases = [
        (
            {"id": "r", "mode": "bogus", "samples": "s"},
            "mode must be one of read, write, conformance, soak, cards-clone, "
            "cards-replay (got 'bogus')",
        ),
        (
            {"id": "r", "mode": "read", "samples": "s", "repeat": 0},
            "repeat must be an integer >= 1",
        ),
        (
            {"id": "r", "mode": "read", "samples": "s", "repeat": -2},
            "repeat must be an integer >= 1",
        ),
        (
            {"id": "r", "mode": "read", "samples": "s", "repeat": "3"},
            "repeat must be an integer >= 1",
        ),
        (
            {"id": "r", "mode": "read", "samples": "s", "repeat": True},
            "repeat must be an integer >= 1",
        ),
        (
            {"id": "r", "mode": "read", "samples": "s", "write_refusal": True},
            "write_refusal is only valid in a write stage",
        ),
        (
            {"id": "r", "mode": "write", "samples": "s", "pingpong": 3},
            "pingpong is only valid in a read stage",
        ),
        (
            {"id": "r", "mode": "write", "samples": "s", "generations": 2},
            "generations is only valid in a read stage",
        ),
        (
            {"id": "r", "mode": "read", "samples": "s", "runs": 2},
            "runs is only valid in a conformance stage",
        ),
        ({"id": "r", "mode": "conformance", "runs": 0}, "runs must be an integer >= 1"),
        (
            {"id": "r", "mode": "soak", "samples": "s", "minutes": 0},
            "minutes must be a number > 0",
        ),
        (
            {"id": "r", "mode": "soak", "samples": "s", "minutes": -1},
            "minutes must be a number > 0",
        ),
        (
            {"id": "r", "mode": "read", "samples": "s", "minutes": 5},
            "minutes is only valid in a soak stage",
        ),
        (
            {"id": "r", "mode": "read", "samples": "s", "write_case": "x"},
            "write_case is only valid in a soak stage",
        ),
        (
            {"id": "r", "mode": "read", "samples": "s", "pair": ["dk0/0"]},
            "pair 'dk0/0': expected CARD:READER",
        ),
        (
            {"id": "r", "mode": "read", "samples": "s", "pair": "dk0/0:dk0/2"},
            "pair must be a list of strings",
        ),
        (
            {"id": "r", "mode": "read", "only": []},
            "only must be a non-empty list of strings",
        ),
        (
            {"id": "r", "mode": "read", "samples": "nosuch"},
            "unknown samples 'nosuch' (defined: s)",
        ),
    ]
    for i, (stage, msg) in enumerate(cases):
        assert run_profile(tmp_path / str(i), stage_toml(stage, samples)) == 2
        assert capsys.readouterr().err == f"profile 'p' stage 'r': {msg}\n"

    assert (
        run_profile(tmp_path / "ok", stage_toml({"id": "r", "samples": "s"}, samples))
        == 0
    )
    out = capsys.readouterr().out
    assert out.splitlines()[0] == "stage r [read]: 4 planned"


def test_sample_fixture_missing_is_error(tmp_path, capsys):
    fx, _, _, _, _, caps, cfgp = world(tmp_path)
    p = prof(
        tmp_path,
        stage_toml(
            {"id": "r", "samples": "s"}, "[samples.s]\nfixtures=['a.nfc','typo.nfc']\n"
        ),
    )
    assert hr.run(A(tmp_path, fx, cfgp, caps, p)) == 2
    assert capsys.readouterr().err == (
        f"profile 'p' stage 'r': samples 's': fixture 'typo.nfc' not found under {fx}\n"
    )


def test_profiles_file_errors(tmp_path, capsys):
    fx, _, _, _, _, caps, cfgp = world(tmp_path)
    missing = tmp_path / "nope.toml"
    assert hr.run(A(tmp_path, fx, cfgp, caps, missing)) == 2
    assert capsys.readouterr().err == f"profiles file not found: {missing}\n"

    bad = prof(tmp_path / "bad", "[profile.p")
    assert hr.run(A(tmp_path / "bad", fx, cfgp, caps, bad)) == 2
    err = capsys.readouterr().err
    assert err.startswith(f"profiles file {bad}: ") and len(err.strip()) > 20

    only_samples = prof(tmp_path / "only", "[samples.s]\nfixtures=['a.nfc']\n")
    assert hr.run(A(tmp_path / "only", fx, cfgp, caps, only_samples)) == 2
    assert capsys.readouterr().err == "profile 'p' not found; profiles: (none)\n"

    args = base.mkargs(
        tmp_path / "noprof",
        fx,
        cfgp,
        dry_run=True,
        caps=str(caps),
        profiles=str(missing),
    )
    assert hr.run(args) == 0


def test_unknown_profile_lists_names(tmp_path, capsys):
    text = (
        "[profile.alpha]\n[[profile.alpha.stage]]\nid='r'\nsamples='s'\n"
        "[profile.beta]\n[[profile.beta.stage]]\nid='r'\nsamples='s'\n" + PE
    )
    assert run_profile(tmp_path, text, name="nope") == 2
    assert (
        capsys.readouterr().err == "profile 'nope' not found; profiles: alpha, beta\n"
    )


def test_profile_cannot_combine_with_stage_flags(tmp_path, capsys):
    fx, _, _, _, _, caps, cfgp = world(tmp_path)
    p = prof(tmp_path, stage_toml({"id": "r", "samples": "s"}, PE))
    flags = [
        ({"only": ["a.nfc"]}, "--only"),
        ({"case": ["x"]}, "--case"),
        ({"pair": ["dk0/0:dk0/2"]}, "--pair"),
        ({"repeat": 3}, "--repeat"),
        ({"mode": "write"}, "--mode"),
        ({"write_refusal": True}, "--write-refusal"),
        ({"pingpong": 3}, "--pingpong"),
        ({"generations": 3}, "--generations"),
        ({"conformance": True}, "--conformance"),
        ({"conformance_only": True}, "--conformance-only"),
    ]
    for i, (kw, flag) in enumerate(flags):
        assert hr.run(A(tmp_path / str(i), fx, cfgp, caps, p, **kw)) == 2
        cap = capsys.readouterr()
        assert cap.err == f"--profile cannot be combined with {flag}\n"
        assert "stage " not in cap.out

    assert (
        hr.run(
            A(
                tmp_path / "ok",
                fx,
                cfgp,
                caps,
                p,
                config=str(cfgp),
                rules=str(hr.CFG_DIR / "rules.toml"),
                fixtures=str(fx),
                conformance_logs=str(tmp_path / "logs"),
                verbose=False,
            )
        )
        == 0
    )


def test_demo_profile_loader(tmp_path, capsys):
    _, _, _, _, _, caps, cfgp = world(tmp_path, {})
    fix = hr.REPO / "mimc" / "tests" / "fixtures"
    profiles = tmp_path / "profiles.toml"
    profiles.write_text(
        "[samples.demo]\n"
        'fixtures = ["flipper_ours/Ntag215.nfc", "type4/Type4_1200.nfc"]\n'
        "\n[profile.demo]\n"
        'description = "one read and one write pass over two fixtures"\n'
        "\n[[profile.demo.stage]]\n"
        'id = "reads"\nmode = "read"\nsamples = "demo"\n'
        "\n[[profile.demo.stage]]\n"
        'id = "writes"\nmode = "write"\nsamples = "demo"\n'
    )
    data = hr.load_toml(profiles)
    assert sorted(data["profile"]) == ["demo"]
    stages = [
        (s["id"], s.get("mode", "read")) for s in data["profile"]["demo"]["stage"]
    ]
    assert stages == [("reads", "read"), ("writes", "write")]
    sample_fixtures = data["samples"]["demo"]["fixtures"]
    assert sample_fixtures == ["flipper_ours/Ntag215.nfc", "type4/Type4_1200.nfc"]
    assert all((fix / f).exists() for f in sample_fixtures)

    args = base.mkargs(
        tmp_path,
        fix,
        cfgp,
        dry_run=True,
        caps=str(caps),
        profiles=str(profiles),
        profile="demo",
        results=str(tmp_path / "res"),
    )
    assert hr.run(args) == 0
    lines = capsys.readouterr().out.splitlines()
    assert lines[0].startswith("stage reads [read]: ") and lines[0].endswith(" planned")
    start = lines.index(next(ln for ln in lines if ln.startswith("stage writes ")))
    read_lines, write_lines = lines[1:start], lines[start + 1 :]
    assert int(lines[0].split(": ")[1].split()[0]) >= 1
    assert read_lines and all(
        ln.startswith("  read:flipper_ours/Ntag215.nfc@")
        or ln.startswith("  read:type4/Type4_1200.nfc@")
        for ln in read_lines
    )
    assert write_lines and all(ln.startswith("  write:") for ln in write_lines)
    assert all(ln.startswith("stage ") for ln in (lines[0], lines[start]))
