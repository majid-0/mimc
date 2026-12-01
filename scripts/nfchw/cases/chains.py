# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later
"""The generation (emulate, read, re-emulate) and ping-pong (two-way handover) cases.

Moved verbatim from scripts/hw_replay.py; hw_replay re-exports every name.
"""

from __future__ import annotations

import re
import time
from nfchw.commands import (
    DST_NAME,
    EMULATE_FAIL_RE,
    EMULATING_RE,
    READ_FAIL_RE,
    REMOVED_RE,
    REMOVE_DONE_RE,
    REMOVE_FAIL_RE,
    SAVED_DST_RE,
    SRC_NAME,
    STOPPED_RE,
    cmd_emulate,
    cmd_read,
    cmd_rm,
    cmd_stop,
)
from nfchw.diff import (
    Diff,
    as_map,
    diff_maps,
    fmt_diff,
    parse_nfc,
)
from nfchw.rules import Rules
from nfchw.transport import (
    PROMPT_RE,
    StepFailed,
    StepTimeout,
)
from nfchw.cases import common
from nfchw.cases.common import (
    Case,
    Result,
    _case_ctx,
    _clean,
    _add_keys,
    _idle_others,
    _leftovers,
    _note_left,
    _quiet_cleanup,
    _read_grace,
    _run_guarded,
    _timeouts,
    cat,
    keys_snapshot,
    remove_keys,
)

__all__ = [
    "handover_text",
    "run_generation_case",
    "_gen_body",
    "run_pingpong_case",
    "_pingpong_body",
]

# ---------------------------------------------------------------- generations


def handover_text(canon: str) -> str:
    """The text to `nfc put` for the next generation, built only from the parsed card fields
    (`Key: value`). Never raw captured lines: a capture can hold a command echo or a prompt, and
    any line starting with `nfc ` aborts a paste on the real shell."""
    out = []
    for k, v in parse_nfc(canon):
        if (
            re.match(r"^nfc\b", k)
            or PROMPT_RE.match(k)
            or "nfc " in k
            or "nfc " in v
            or "~$" in k
            or not k
        ):
            continue
        out.append(f"{k}: {v}")
    return "\n".join(out) + "\n"


def run_generation_case(
    case: Case, shells: dict, rules: Rules, cfg: dict, args, n_gen: int
) -> Result:
    """Emulate the source, read it to copy 1, emulate copy 1, read it to copy 2, ... copy N.
    Copy k+1 must equal copy k; a difference is a FAIL unless a rule with side = "generation"
    covers it. Cleanup always runs, as in run_case."""
    fx, c, r = case.fixture, case.card, case.reader
    res = Result(fx.rel, case.proto, c.id, r.id, "ERROR", kind="generation")

    def body(state):
        _gen_body(case, shells, rules, cfg, args, res, state, n_gen)

    return _run_guarded(body, shells, rules, case, res)


def _gen_body(
    case: Case,
    shells: dict,
    rules: Rules,
    cfg: dict,
    args,
    res: Result,
    state: dict,
    n_gen: int,
) -> None:
    fx, c, r = case.fixture, case.card, case.reader
    cs, rs = shells[c.board], shells[r.board]
    t_put, t_step, t_read = _timeouts(cfg, args)
    key_list = rules.keys_for(fx.pairs)
    copies: list[str] = []
    step = "setup"
    try:
        step = "cleanup"
        _idle_others(shells, cs, rs)
        for sh in {id(cs): cs, id(rs): rs}.values():
            _quiet_cleanup(sh)
        step = "put"
        cs.put(SRC_NAME, fx.text, t_put)
        step = "keys"
        if key_list:
            state["keys_before"] = len(keys_snapshot(rs))
            _add_keys(rs, key_list, fx, res, t_step)
        for g in range(1, n_gen + 1):
            common.hb(f"generation:{fx.rel}@{c.id},{r.id} gen {g}/{n_gen}")
            step = f"gen {g} emulate"
            cs.run(
                cmd_emulate(SRC_NAME, c.index),
                EMULATING_RE,
                EMULATE_FAIL_RE,
                t_step,
                "emulate",
            )
            step = f"gen {g} read"
            rs.run(
                cmd_read(DST_NAME, r.index, t_read),
                SAVED_DST_RE,
                READ_FAIL_RE,
                t_read + _read_grace(cfg),
                "read",
            )
            step = f"gen {g} stop"
            for sh in {id(cs): cs, id(rs): rs}.values():
                sh.run(cmd_stop(), STOPPED_RE, None, t_step, "stop")
            step = f"gen {g} cat"
            copies.append(cat(rs, DST_NAME, t_step))
            if g < n_gen:
                step = f"gen {g} hand over"
                rs.run(cmd_rm(DST_NAME), REMOVED_RE, REMOVE_FAIL_RE, t_step, "rm")
                cs.run(cmd_rm(SRC_NAME), REMOVED_RE, REMOVE_FAIL_RE, t_step, "rm")
                cs.put(SRC_NAME, handover_text(copies[-1]), t_put)
    except StepFailed as e:
        res.verdict = "FAIL-READ" if step.endswith("read") else "ERROR"
        res.summary = f"{step} failed: {_clean(e.line)}"
        return
    except StepTimeout:
        res.verdict = "ERROR"
        res.summary = f"{step} timed out"
        return
    ctx = _case_ctx(rules, fx, res, c)
    maps = [as_map(parse_nfc(t)) for t in copies]
    all_d: list[tuple[str, Diff]] = []
    for k in range(len(maps) - 1):
        ds = rules.explain(
            diff_maps(maps[k], maps[k + 1]),
            "generation",
            case.proto,
            maps[k],
            maps[k + 1],
            ctx,
        )
        all_d += [(f"gen {k + 1}->{k + 2}", x) for x in ds]
    bad = [x for _, x in all_d if not x.rule]
    res.diffs = [f"{w}: {fmt_diff(x, rules.show)}" for w, x in all_d]
    res.rules_used = sorted({x.rule for _, x in all_d if x.rule})
    if bad:
        res.verdict = "FAIL"
        res.summary = (
            f"{len(bad)} unexplained of {len(all_d)} diffs over {n_gen} generations"
        )
    elif all_d:
        res.verdict = "PASS-EXPECTED"
        res.summary = (
            f"{n_gen} generations, {len(all_d)} diffs, all covered: "
            + ", ".join(res.rules_used)
        )
    else:
        res.verdict = "PASS"
        res.summary = f"{n_gen} generations identical"


# ---------------------------------------------------------------- ping-pong


def run_pingpong_case(
    case: Case, shells: dict, rules: Rules, cfg: dict, args, n_hops: int
) -> Result:
    """Ping-pong chain: the pair's radios swap roles each hop. Hop 1: the card radio A emulates
    the fixture and B reads copy 1; hop 2: B emulates copy 1 and A reads copy 2; ... hop N.
    Copy k+1 must equal copy k (rules with side = "pingpong"); the last copy against the source
    takes the reader rules and the pingpong rules. Both radios must read and emulate the type.
    Cleanup (stop, cards, keys added on either board) always runs."""
    fx, a, b = case.fixture, case.card, case.reader
    res = Result(fx.rel, case.proto, a.id, b.id, "ERROR", kind="pingpong")
    own = list(
        {
            id(shells[a.board]): shells[a.board],
            id(shells[b.board]): shells[b.board],
        }.values()
    )
    keys_before: dict = {}
    t0 = time.monotonic()
    try:
        _pingpong_body(case, shells, rules, cfg, args, res, keys_before, n_hops)
    except Exception as e:  # noqa: BLE001
        res.verdict = "ERROR"
        res.summary = f"internal error: {type(e).__name__}"
    finally:
        left = []
        for sh in own:
            _quiet_cleanup(sh)
            try:
                if id(sh) in keys_before and not remove_keys(
                    sh, keys_before[id(sh)], fx.uid
                ):
                    left.append("keys")
            except Exception:  # noqa: BLE001
                left.append("cleanup-unverified")
        left += _leftovers(own)
        _note_left(res, left, t0)
    return res


def _pingpong_body(
    case: Case,
    shells: dict,
    rules: Rules,
    cfg: dict,
    args,
    res: Result,
    keys_before: dict,
    n_hops: int,
) -> None:
    fx, a, b = case.fixture, case.card, case.reader
    t_put, t_step, t_read = _timeouts(cfg, args)
    key_list = rules.keys_for(fx.pairs)
    sa, sb = shells[a.board], shells[b.board]
    own = list({id(sa): sa, id(sb): sb}.values())
    copies: list[str] = []
    step = "setup"
    try:
        step = "cleanup"
        _idle_others(shells, sa, sb)
        for sh in own:
            _quiet_cleanup(sh)
        step = "put"
        sa.put(SRC_NAME, fx.text, t_put)
        canon_src = cat(sa, SRC_NAME, t_step)
        step = "keys"
        if key_list:
            for sh in own:  # each radio reads at some hop
                keys_before[id(sh)] = len(keys_snapshot(sh))
                _add_keys(sh, key_list, fx, res, t_step)
        card, reader = a, b
        for h in range(1, n_hops + 1):
            common.hb(f"pingpong:{fx.rel}@{a.id},{b.id} hop {h}/{n_hops}")
            cs, rs = shells[card.board], shells[reader.board]
            step = f"hop {h} emulate"
            cs.run(
                cmd_emulate(SRC_NAME, card.index),
                EMULATING_RE,
                EMULATE_FAIL_RE,
                t_step,
                "emulate",
            )
            step = f"hop {h} read"
            rs.run(
                cmd_read(DST_NAME, reader.index, t_read),
                SAVED_DST_RE,
                READ_FAIL_RE,
                t_read + _read_grace(cfg),
                "read",
            )
            step = f"hop {h} stop"
            for sh in own:
                sh.run(cmd_stop(), STOPPED_RE, None, t_step, "stop")
            step = f"hop {h} cat"
            copies.append(cat(rs, DST_NAME, t_step))
            step = f"hop {h} hand over"
            for sh in own:
                sh.run(cmd_rm(SRC_NAME), REMOVE_DONE_RE, None, t_step, "rm")
                sh.run(cmd_rm(DST_NAME), REMOVE_DONE_RE, None, t_step, "rm")
            if h < n_hops:
                rs.put(
                    SRC_NAME, handover_text(copies[-1]), t_put
                )  # the reader emulates next
            card, reader = reader, card
    except StepFailed as e:
        res.verdict = "FAIL-READ" if step.endswith("read") else "ERROR"
        res.summary = f"{step} failed: {_clean(e.line)}"
        return
    except StepTimeout:
        res.verdict = "ERROR"
        res.summary = f"{step} timed out"
        return
    ctx = _case_ctx(rules, fx, res, a)
    ctx["card_max_frame"] = min(
        x for x in (a.max_frame, b.max_frame, 256) if x is not None
    )
    ctx["card_names"] = {a.name, b.name}
    maps = [as_map(parse_nfc(t)) for t in copies]
    all_d: list[tuple[str, Diff]] = []
    for k in range(len(maps) - 1):
        ds = rules.explain(
            diff_maps(maps[k], maps[k + 1]),
            "pingpong",
            case.proto,
            maps[k],
            maps[k + 1],
            ctx,
        )
        all_d += [(f"hop {k + 1}->{k + 2}", x) for x in ds]
    src_m = as_map(parse_nfc(canon_src))
    ds = rules.explain(
        diff_maps(src_m, maps[-1]),
        ("reader", "pingpong"),
        case.proto,
        src_m,
        maps[-1],
        ctx,
    )
    all_d += [(f"source->hop {n_hops}", x) for x in ds]
    bad = [x for _, x in all_d if not x.rule]
    res.diffs = [f"{w}: {fmt_diff(x, rules.show)}" for w, x in all_d]
    res.rules_used = sorted({x.rule for _, x in all_d if x.rule})
    if bad:
        res.verdict = "FAIL"
        res.summary = f"{len(bad)} unexplained of {len(all_d)} diffs over {n_hops} hops"
    elif all_d:
        res.verdict = "PASS-EXPECTED"
        res.summary = f"{n_hops} hops, {len(all_d)} diffs, all covered: " + ", ".join(
            res.rules_used
        )
    else:
        res.verdict = "PASS"
        res.summary = f"{n_hops} hops identical"
