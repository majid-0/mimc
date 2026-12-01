# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later
"""The read case (replay): one fixture through one (card, reader) pair.

Moved verbatim from scripts/hw_replay.py; hw_replay re-exports every name.
"""

from __future__ import annotations

import time
from nfchw.commands import (
    DST_NAME,
    EMULATE_FAIL_RE,
    EMULATING_RE,
    READ_FAIL_RE,
    SAVED_DST_RE,
    SRC_NAME,
    STOPPED_RE,
    cmd_emulate,
    cmd_read,
    cmd_stop,
)
from nfchw.diff import (
    as_map,
    diff_maps,
    fmt_diff,
    parse_nfc,
)
from nfchw.rules import Rules
from nfchw.transport import (
    StepFailed,
    StepTimeout,
)
from nfchw.cases.common import (
    Case,
    Result,
    _clean,
    _add_keys,
    _idle_others,
    _quiet_cleanup,
    _read_grace,
    _run_guarded,
    _timeouts,
    cat,
    keys_snapshot,
    put_check,
)

__all__ = [
    "run_case",
    "_case_body",
]


def run_case(case: Case, shells: dict, rules: Rules, cfg: dict, args) -> Result:
    """One (fixture, card radio, reader radio) replay. Cleanup (stop, rm, keys rm, leftover
    check) always runs, whatever is raised; an unexpected Exception becomes an ERROR row and a
    BaseException (Ctrl-C) is re-raised after the cleanup."""
    fx, c, r = case.fixture, case.card, case.reader
    res = Result(fx.rel, case.proto, c.id, r.id, "ERROR")

    def body(state):
        _case_body(case, shells, rules, cfg, args, res, state)

    return _run_guarded(body, shells, rules, case, res)


def _case_body(
    case: Case, shells: dict, rules: Rules, cfg: dict, args, res: Result, state: dict
) -> None:
    fx, c, r = case.fixture, case.card, case.reader
    cs, rs = shells[c.board], shells[r.board]
    t_put, t_step, t_read = _timeouts(cfg, args)
    tm = res.timings
    key_list = rules.keys_for(fx.pairs)
    step = "setup"

    def lap(name, t):
        tm[name] = round(time.monotonic() - t, 2)

    try:
        step = "cleanup"
        _idle_others(shells, cs, rs)
        for sh in {id(cs): cs, id(rs): rs}.values():
            _quiet_cleanup(sh)
        step = "put"
        t = time.monotonic()
        cs.put(SRC_NAME, fx.text, t_put)
        lap("put", t)
        canon_src = cat(cs, SRC_NAME, t_step)
        step = "keys"
        if key_list:
            state["keys_before"] = len(keys_snapshot(rs))
            _add_keys(rs, key_list, fx, res, t_step)
        step = "emulate"
        t = time.monotonic()
        cs.run(
            cmd_emulate(SRC_NAME, c.index),
            EMULATING_RE,
            EMULATE_FAIL_RE,
            t_step,
            "emulate",
        )
        lap("emulate", t)
        step = "read"
        t = time.monotonic()
        rs.run(
            cmd_read(DST_NAME, r.index, t_read),
            SAVED_DST_RE,
            READ_FAIL_RE,
            t_read + _read_grace(cfg),
            "read",
        )
        lap("read", t)
        step = "stop"
        for sh in {id(cs): cs, id(rs): rs}.values():
            sh.run(cmd_stop(), STOPPED_RE, None, t_step, "stop")
        step = "cat"
        t = time.monotonic()
        canon_dst = cat(rs, DST_NAME, t_step)
        card_after = cat(cs, SRC_NAME, t_step)
        lap("cat", t)
    except StepFailed as e:
        res.verdict = "FAIL-READ" if step == "read" else "ERROR"
        res.summary = f"{step} failed: {_clean(e.line)}"
        return
    except StepTimeout as e:
        res.verdict = "ERROR"
        res.summary = f"{step} timed out"
        if e.lines:
            res.notes.append("last line: " + _clean(e.lines[-1]))
        return

    prot = rules.protection(fx.pairs)
    got_key = bool({"ulc", "ulpwd"} & set(res.keys_added))
    ctx = {
        "keys_added": set(res.keys_added),
        "card_max_frame": c.max_frame,
        "protected_no_key": prot["protected"] and not got_key,
        "auth0": prot["auth0"],
        "device_type": prot["device_type"],
        "card_names": {c.name},
    }
    src_m = as_map(parse_nfc(canon_src))
    dst_m = as_map(parse_nfc(canon_dst))
    card_m = as_map(parse_nfc(card_after))
    reader_d = rules.explain(
        diff_maps(src_m, dst_m), "reader", case.proto, src_m, dst_m, ctx
    )
    card_d = rules.explain(
        diff_maps(src_m, card_m), "card", case.proto, src_m, card_m, ctx
    )
    put_strict, put_soft = put_check(rules, fx.pairs, canon_src)
    all_d = (
        [("read-back", x) for x in reader_d]
        + [("card-side", x) for x in card_d]
        + [("put", x) for x in put_strict]
    )
    if put_soft:
        res.notes.append(
            "put-check: header fields normalised by the board: "
            + ", ".join(sorted(set(put_soft))[:6])
        )
    bad = [(w, x) for w, x in all_d if not x.rule]
    res.diffs = [f"{w}: {fmt_diff(x, rules.show)}" for w, x in all_d]
    res.rules_used = sorted({x.rule for _, x in all_d if x.rule})
    if bad:
        res.verdict = "FAIL"
        res.summary = f"{len(bad)} unexplained of {len(all_d)} diffs"
    elif all_d:
        res.verdict = "PASS-EXPECTED"
        res.summary = f"{len(all_d)} diffs, all covered: " + ", ".join(res.rules_used)
    else:
        res.verdict = "PASS"
        res.summary = "identical"
