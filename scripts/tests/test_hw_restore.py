# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later
"""Conformance restore: the three-radio shell image, settle time and radio check."""

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import hw_replay as hr  # noqa: E402
import test_hw_matrix as mx  # noqa: E402
import test_hw_replay as base  # noqa: E402
from hwtest_helpers import (
    RESTORE,
    conf_args,
    count_closes,
    logs_mode_args,
    write_handler_log,
)  # noqa: E402

GOOD = mx.SAMPLE_LOG.replace(
    " FAIL - test_raw_four_bit_ack_size_bits_4",
    " PASS - test_raw_four_bit_ack_size_bits_4",
).replace(" SKIP - test_surprise_new_case", " PASS - test_surprise_new_case")
TOML = (
    '[[board.radio]]\nindex=0\nname="nfc-st25r"\n'
    '[[board.radio]]\nindex=1\nname="nfc-ce"\n'
    '[[board.radio]]\nindex=2\nname="nfc-pn7160"\n'
    "[conformance]\nserial_board='dk0'\nboard='b'\nfixture='f'\n"
    "out='{out}'\n{restore}{settle}"
    "[[conformance.suite]]\nid='st25r_poll_dut'\nscenario='sc.poll'\n"
    "dut='dk0/0'\npeer='dk0/1'\n"
)


def rig(tmp, monkeypatch, restore=RESTORE, settle=4, factory_effect=None, restore_rc=0):
    Path(tmp).mkdir(parents=True, exist_ok=True)
    fx, _, d0, shells, _ = base.three_radio_setup(tmp, {"a.nfc": base.UL11})
    rest = (
        ""
        if restore is None
        else "restore=[" + ",".join(repr(x) for x in restore) + "]\n"
    )
    settle_s = "" if settle is None else f"restore_settle_s={settle!r}\n"
    cfgp = base.cfg_file(
        tmp, TOML.format(out=tmp / "tw", restore=rest, settle=settle_s)
    )
    events = []

    def conf_run(cmd, env, cwd, timeout):
        if cmd[0] == "west":
            events.append(("twister",))
            write_handler_log(cmd, GOOD)
            return 0, ""
        events.append(("restore", cmd, env, cwd, timeout))
        return restore_rc, ""

    def factory(cfg, boards, args):
        events.append(("factory", boards, args))
        if factory_effect:
            factory_effect(d0)
        return shells

    close_calls = count_closes(d0, monkeypatch)
    args = conf_args(tmp, fx, cfgp, conf_run=conf_run, shell_factory=factory)
    monkeypatch.setattr(hr, "_settle_sleep", lambda s: events.append(("sleep", s)))
    return args, shells, d0, events, close_calls, cfgp, fx


def run_rig(args, shells):
    return hr.run(args, shells)


def rows(tmp):
    p = tmp / "res" / "results.json"
    return json.loads(p.read_text())["sections"]["conformance"]


def test_shipped_boards_configure_no_conformance_suite():
    assert "conformance" not in hr.load_toml(hr.CFG_DIR / "boards.toml")


def test_restore_then_radio_check_ok(tmp_path, capsys, monkeypatch):
    args, shells, _, events, close_calls, *_ = rig(tmp_path, monkeypatch)
    rc = run_rig(args, shells)
    assert rc == 0
    assert events == [
        ("twister",),
        ("restore", RESTORE, {}, str(hr.REPO), 600.0),
        ("sleep", 4.0),
        ("factory", [], args),
    ]
    got = rows(tmp_path)
    assert len(got) == 1
    assert got[0]["case_id"] == "conformance:st25r_poll_dut@dk0/0,dk0/1"
    assert got[0]["verdict"] == "PASS"
    assert not [r for r in got if r["case_id"] == "conformance:restore@-"]
    assert close_calls["n"] == 1
    assert "[conformance] restore image: rc 0" in capsys.readouterr().out


def test_restore_radio_missing_is_error(tmp_path, capsys, monkeypatch):
    args, shells, _, _, *_ = rig(
        tmp_path,
        monkeypatch,
        factory_effect=lambda d: setattr(d, "radios", d.radios[:2]),
    )
    assert run_rig(args, shells) == 1
    got = [r for r in rows(tmp_path) if r["case_id"] == "conformance:restore@-"]
    assert len(got) == 1 and got[0]["verdict"] == "ERROR"
    want = (
        "radios not ready after restore: dk0/2 (nfc-pn7160): configured but the "
        "board does not report it"
    )
    assert got[0]["summary"] == want and got[0]["findings"] == [want]
    assert f"[conformance] restore: ERROR {want}" in capsys.readouterr().out

    args2, shells2, _, *_ = rig(
        tmp_path / "two",
        monkeypatch,
        factory_effect=lambda d: setattr(d, "radios", d.radios[:1]),
    )
    assert run_rig(args2, shells2) == 1
    got = [r for r in rows(tmp_path / "two") if r["case_id"] == "conformance:restore@-"]
    want2 = (
        "radios not ready after restore: dk0/1 (nfc-ce): configured but the board "
        "does not report it; dk0/2 (nfc-pn7160): configured but the board does not "
        "report it"
    )
    assert got[0]["summary"] == want2


def test_restore_radio_not_ready_is_error(tmp_path, monkeypatch):
    args, shells, _, *_ = rig(
        tmp_path, monkeypatch, factory_effect=lambda d: d.not_ready.add(2)
    )
    assert run_rig(args, shells) == 1
    got = [r for r in rows(tmp_path) if r["case_id"] == "conformance:restore@-"]
    assert got[0]["summary"] == (
        "radios not ready after restore: dk0/2 (nfc-pn7160): not ready"
    )


def test_restore_disabled_radio_is_not_required(tmp_path, monkeypatch):
    fx, _, d0, shells, _ = base.three_radio_setup(tmp_path, {"a.nfc": base.UL11})
    cfgp = base.cfg_file(
        tmp_path,
        TOML.format(
            out=tmp_path / "tw",
            restore="restore=[" + ",".join(repr(x) for x in RESTORE) + "]\n",
            settle="restore_settle_s=4\n",
        ).replace(
            '[[board.radio]]\nindex=2\nname="nfc-pn7160"\n',
            '[[board.radio]]\nindex=2\nname="nfc-pn7160"\nenabled=false\n',
        ),
    )
    events = []

    def conf_run(cmd, env, cwd, timeout):
        if cmd[0] == "west":
            events.append(("twister",))
            write_handler_log(cmd, GOOD)
            return 0, ""
        events.append(("restore", cmd, env, cwd, timeout))
        return 0, ""

    def factory(cfg, boards, args):
        events.append(("factory", boards, args))
        d0.radios = d0.radios[:2]
        return shells

    args = conf_args(
        tmp_path,
        fx,
        cfgp,
        conf_run=conf_run,
        shell_factory=factory,
    )
    monkeypatch.setattr(hr, "_settle_sleep", lambda s: events.append(("sleep", s)))
    assert run_rig(args, shells) == 0
    assert events == [
        ("twister",),
        ("restore", RESTORE, {}, str(hr.REPO), 600.0),
        ("sleep", 4.0),
        ("factory", [], args),
    ]
    assert not [r for r in rows(tmp_path) if r["case_id"] == "conformance:restore@-"]


def test_restore_rc_nonzero_is_error(tmp_path, capsys, monkeypatch):
    args, shells, _, events, close_calls, *_ = rig(tmp_path, monkeypatch, restore_rc=1)
    assert run_rig(args, shells) == 1
    assert events == [("twister",), ("restore", RESTORE, {}, str(hr.REPO), 600.0)]
    assert close_calls["n"] == 0
    got = [r for r in rows(tmp_path) if r["case_id"] == "conformance:restore@-"]
    assert got[0]["summary"] == "restore command exited 1"
    assert "[conformance] restore image: rc 1" in capsys.readouterr().out


def test_settle_default_zero_and_waited(tmp_path, monkeypatch):
    args, shells, _, events, *_ = rig(tmp_path, monkeypatch, settle=4)
    run_rig(args, shells)
    assert events == [
        ("twister",),
        ("restore", RESTORE, {}, str(hr.REPO), 600.0),
        ("sleep", 4.0),
        ("factory", [], args),
    ]

    args, shells, _, events, *_ = rig(tmp_path / "absent", monkeypatch, settle=None)
    assert run_rig(args, shells) == 0
    assert events == [
        ("twister",),
        ("restore", RESTORE, {}, str(hr.REPO), 600.0),
        ("factory", [], args),
    ]

    args, shells, _, events, *_ = rig(tmp_path / "half", monkeypatch, settle=0.5)
    run_rig(args, shells)
    assert [e[0] for e in events] == ["twister", "restore", "sleep", "factory"]
    assert events[2] == ("sleep", 0.5)
    assert events[3][0] == "factory"


def test_unset_restore_stays_error_no_settle_no_check(tmp_path, capsys, monkeypatch):
    args, shells, _, events, *_ = rig(tmp_path, monkeypatch, restore=None, settle=4)
    # rebuild the config with settle but no restore: rig always writes restore when not None
    assert run_rig(args, shells) == 1
    assert events == [("twister",)]
    got = [r for r in rows(tmp_path) if r["case_id"] == "conformance:restore@-"]
    want = (
        "[conformance].restore is not set: the board stays on the conformance image "
        "after twister; flash the shell image back by hand"
    )
    assert got[0]["summary"] == want
    assert "WARNING " + want in capsys.readouterr().err


def test_logs_mode_never_restores_or_waits(tmp_path):
    logs = tmp_path / "logs"
    (logs / "x" / "sc.poll").mkdir(parents=True)
    (logs / "x" / "sc.poll" / "handler.log").write_text(GOOD)
    fx, _, _, shells, _ = base.three_radio_setup(tmp_path, {"a.nfc": base.UL11})
    cfgp = base.cfg_file(
        tmp_path,
        TOML.format(
            out=tmp_path / "tw",
            restore="restore=[" + ",".join(repr(x) for x in RESTORE) + "]\n",
            settle="restore_settle_s=4\n",
        ),
    )
    events = []
    args = logs_mode_args(tmp_path, fx, cfgp, logs, events)
    args.conformance_logs = str(logs)
    assert run_rig(args, shells) == 0
    assert events == []
    assert not [r for r in rows(tmp_path) if r["case_id"] == "conformance:restore@-"]


def test_reopen_failure_is_error_row(tmp_path):
    def boom(cfg, boards, args):
        raise OSError("port busy")

    fx, _, _, shells, _ = base.three_radio_setup(tmp_path, {"a.nfc": base.UL11})
    cfgp = base.cfg_file(
        tmp_path,
        TOML.format(
            out=tmp_path / "tw",
            restore="restore=[" + ",".join(repr(x) for x in RESTORE) + "]\n",
            settle="restore_settle_s=4\n",
        ),
    )

    def conf_run(cmd, env, cwd, timeout):
        if cmd[0] == "west":
            write_handler_log(cmd, GOOD)
            return 0, ""
        return 0, ""

    args = conf_args(
        tmp_path,
        fx,
        cfgp,
        conf_run=conf_run,
        shell_factory=boom,
    )
    assert run_rig(args, shells) == 1
    got = [r for r in rows(tmp_path) if r["case_id"] == "conformance:restore@-"]
    assert got[0]["summary"] == (
        "radios not ready after restore: cannot reopen shells: OSError"
    )
    data = json.loads((tmp_path / "res" / "results.json").read_text())
    assert data["meta"]["partial"] is False
