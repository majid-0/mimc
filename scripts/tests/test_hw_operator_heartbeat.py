# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later
"""Operator-wait heartbeat: `_ask` prints `HB <hh:mm:ss> wait operator <s>s`."""

import argparse
import os
import re
import sys
import threading
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import nfchw.cases.common  # noqa: E402
from nfchw.cases.manual import operator_verdict  # noqa: E402

HB_FIND = re.compile(r"HB \d\d:\d\d:\d\d wait operator \d+s")


@pytest.fixture
def clock(monkeypatch):
    monkeypatch.setenv("TZ", "UTC")
    time.tzset()
    monkeypatch.setattr(nfchw.cases.common, "_wall_now", lambda: 1_700_000_000.0)
    yield
    time.tzset()


def hb_lines(out):
    # input() prints its prompt without a newline, so search rather than anchor.
    return HB_FIND.findall(out)


def sleeper(secs, value="p"):
    def ask(prompt):
        time.sleep(secs)
        return value

    return ask


def pipe_stdin(monkeypatch, delay, data):
    r, w = os.pipe()
    monkeypatch.setattr(sys, "stdin", os.fdopen(r))

    def feed():
        time.sleep(delay)
        if data:
            os.write(w, data)
        os.close(w)

    t = threading.Thread(target=feed, daemon=True)
    t.start()
    return t


def test_hb_while_ask_blocks(capsys, clock):
    args = argparse.Namespace(operator_hb_s=1.0, ask=sleeper(2.5))
    assert nfchw.cases.common._ask(args, "Result? ") == "p"
    L = hb_lines(capsys.readouterr().out)
    assert L[:2] == ["HB 22:13:20 wait operator 1s", "HB 22:13:20 wait operator 2s"]
    assert len(L) in (2, 3)


def test_no_hb_when_answer_is_fast(capsys, clock):
    args = argparse.Namespace(operator_hb_s=1.0, ask=lambda p: "f")
    assert nfchw.cases.common._ask(args, "Result? ") == "f"
    assert "HB" not in capsys.readouterr().out


def test_real_stdin_pipe_not_a_tty(monkeypatch, capsys, clock):
    t = pipe_stdin(monkeypatch, 2.3, b"p\n")
    args = argparse.Namespace(operator_hb_s=1.0)
    assert nfchw.cases.common._ask(args, "x ") == "p"
    t.join()
    L = hb_lines(capsys.readouterr().out)
    assert L[:2] == ["HB 22:13:20 wait operator 1s", "HB 22:13:20 wait operator 2s"]
    assert len(L) in (2, 3)
    assert sys.stdin.isatty() is False


def test_eof_returns_skip_with_hb_intact(monkeypatch, capsys, clock):
    t = pipe_stdin(monkeypatch, 1.3, b"")
    args = argparse.Namespace(operator_hb_s=1.0)
    assert nfchw.cases.common._ask(args, "x ") == "skip"
    t.join()
    assert hb_lines(capsys.readouterr().out) == ["HB 22:13:20 wait operator 1s"]


def test_exception_from_ask_propagates(capsys, clock):
    def boom(prompt):
        time.sleep(0.2)
        raise RuntimeError("boom")

    args = argparse.Namespace(operator_hb_s=1.0, ask=boom)
    with pytest.raises(RuntimeError, match="boom"):
        nfchw.cases.common._ask(args, "Result? ")
    assert "HB" not in capsys.readouterr().out


def test_disabled_interval(capsys, clock):
    args = argparse.Namespace(operator_hb_s=0, ask=sleeper(1.2))
    cpu0 = time.process_time()
    assert nfchw.cases.common._ask(args, "Result? ") == "p"
    assert time.process_time() - cpu0 < 0.5
    assert "HB" not in capsys.readouterr().out


def test_hb_never_carries_prompt_or_keys(capsys, clock):
    args = argparse.Namespace(operator_hb_s=1.0, ask=sleeper(1.2))
    nfchw.cases.common._ask(args, "Place card AABBCCDDEEFF ")
    out = capsys.readouterr().out
    assert hb_lines(out) == ["HB 22:13:20 wait operator 1s"]
    assert out.splitlines() == ["HB 22:13:20 wait operator 1s"]


def test_operator_verdict_uses_ask_with_hb(capsys, clock):
    answers = iter(["p", ""])

    def ask(prompt):
        time.sleep(1.2)
        return next(answers)

    args = argparse.Namespace(operator_hb_s=1.0, ask=ask)
    assert operator_verdict(args) == ("PASS", "")
    assert hb_lines(capsys.readouterr().out) == [
        "HB 22:13:20 wait operator 1s",
        "HB 22:13:20 wait operator 1s",
    ]


def test_real_input_hb_starts_at_column_zero(monkeypatch, capsys, clock):
    t = pipe_stdin(monkeypatch, 2.3, b"p\n")
    args = argparse.Namespace(operator_hb_s=1.0)
    assert nfchw.cases.common._ask(args, "x ") == "p"
    t.join()
    lines = capsys.readouterr().out.split("\n")
    hbs = [ln for ln in lines if "HB " in ln]
    assert len(hbs) in (2, 3)
    assert all(ln.startswith("HB ") for ln in hbs)
    assert lines[0] == "x "


def test_quiet_adds_no_newline(monkeypatch, capsys, clock):
    monkeypatch.setattr(nfchw.cases.common, "_HB_QUIET", True)
    t = pipe_stdin(monkeypatch, 1.5, b"p\n")
    args = argparse.Namespace(operator_hb_s=1.0)
    assert nfchw.cases.common._ask(args, "x ") == "p"
    t.join()
    assert capsys.readouterr().out == "x "
