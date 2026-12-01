# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later
"""The operator-driven cases: manual reader and real-card runs.

Moved verbatim from scripts/hw_replay.py; hw_replay re-exports every name.
"""

from __future__ import annotations

import time
from nfchw.commands import (
    DST_NAME,
    EMULATE_FAIL_RE,
    EMULATING_RE,
    KEY_ADDED_RE,
    READ_FAIL_MANUAL_RE,
    SAVED_DST_RE,
    SRC_NAME,
    STOPPED_RE,
    cmd_emulate,
    cmd_keys_add,
    cmd_read,
    cmd_stop,
)
from nfchw.diff import (
    Diff,
    as_map,
    diff_maps,
    fmt_diff,
    parse_nfc,
)
from nfchw.rules import (
    PASSING,
    Rules,
)
from nfchw.transport import (
    Shell,
    StepFailed,
    StepTimeout,
)
from pathlib import Path
from nfchw.cases import common
from nfchw.cases.common import (
    Case,
    Radio,
    Result,
    _ask,
    _clean,
    _idle_others,
    _leftovers,
    _quiet_cleanup,
    _say,
    cat,
    describe,
    keys_snapshot,
    remove_keys,
)

__all__ = [
    "manual_parties",
    "operator_verdict",
    "run_manual_reader_case",
    "_read_once",
    "run_manual_card",
]


def manual_parties(cfg: dict) -> tuple[list[Radio], list[dict]]:
    """(manual readers as radios that can read `reads`, manual cards as config dicts)."""
    readers = []
    for i, mr in enumerate(cfg.get("manual_reader", [])):
        readers.append(
            Radio(
                "manual",
                i,
                mr["id"],
                True,
                None,
                mr.get("label", ""),
                {p: (True, False) for p in mr.get("reads", [])},
                manual=True,
            )
        )
    return readers, list(cfg.get("manual_card", []))


def operator_verdict(args) -> tuple[str, str]:
    """(PASS|FAIL|SKIP, note) from stdin; EOF is a skip."""
    while True:
        a = _ask(args, "Result? [p]ass / [f]ail / [s]kip: ").strip().lower()
        v = {
            "p": "PASS",
            "pass": "PASS",
            "f": "FAIL",
            "fail": "FAIL",
            "s": "SKIP",
            "skip": "SKIP",
        }.get(a)
        if v:
            break
        _say(args, "Please answer pass, fail or skip.")
    note = _ask(args, "Note (optional, Enter for none): ").strip()
    return v, note


def run_manual_reader_case(
    case: Case, shells: dict, rules: Rules, cfg: dict, args
) -> Result:
    """Emulate the fixture on the card radio, show what to expect, ask the operator."""
    fx, c, r = case.fixture, case.card, case.reader
    cs = shells[c.board]
    d = cfg.get("defaults", {})
    res = Result(fx.rel, case.proto, c.id, r.id, "ERROR")
    t0 = time.monotonic()
    step = "put"
    try:
        _idle_others(shells, cs)
        _quiet_cleanup(cs)
        cs.put(SRC_NAME, fx.text, float(d.get("put_timeout_s", 30)))
        step = "emulate"
        cs.run(
            cmd_emulate(SRC_NAME, c.index),
            EMULATING_RE,
            EMULATE_FAIL_RE,
            float(d.get("step_timeout_s", 8)),
            "emulate",
        )
        _say(args, "")
        _say(args, f"=== {r.name}: hold it to {c.id} ({c.name}) ===")
        for ln in describe(fx):
            _say(args, "  " + ln)
        v, note = operator_verdict(args)
        res.verdict = v
        res.summary = f"operator: {v.lower()}" + (f" - {note}" if note else "")
        res.notes.append("operator")
    except StepFailed as e:
        res.summary = f"{step} failed: {_clean(e.line)}"
    except StepTimeout:
        res.summary = f"{step} timed out"
    finally:
        _quiet_cleanup(cs)
        left = _leftovers([cs])
        if left:
            res.verdict = "ERROR"
            res.summary += "; cleanup failed"
            res.notes.append("LEFT ON DEVICE: " + ",".join(sorted(set(left))))
    res.timings["total"] = round(time.monotonic() - t0, 2)
    return res


def _read_once(
    shell: Shell,
    reader: Radio,
    uid: str | None,
    key_list,
    d: dict,
    t_read: float,
    left: list,
):
    """Read the tag on `reader` into DST_NAME; return (canonical text, keys added by kind).
    Cleanup never raises over the real error; what it cannot remove is appended to `left`."""
    t_step = float(d.get("step_timeout_s", 8))
    _quiet_cleanup(shell)
    before = None
    kinds: dict = {}
    try:
        if key_list:
            before = len(keys_snapshot(shell))
            for kind, hexv in key_list:
                shell.run(
                    cmd_keys_add(kind, hexv, uid),
                    KEY_ADDED_RE,
                    r"failed|Unknown",
                    t_step,
                    "keys add",
                )
                kinds[kind] = kinds.get(kind, 0) + 1
        shell.run(
            cmd_read(DST_NAME, reader.index, t_read),
            SAVED_DST_RE,
            READ_FAIL_MANUAL_RE,
            t_read + float(d.get("read_grace_s", 5)),
            "read",
        )
        shell.run(cmd_stop(), STOPPED_RE, None, t_step, "stop")
        return cat(shell, DST_NAME, t_step), kinds
    finally:
        _quiet_cleanup(shell)
        try:
            if before is not None and not remove_keys(shell, before, uid):
                left.append("keys")
        except Exception:  # noqa: BLE001
            left.append("cleanup-unverified")
        left += _leftovers([shell])


def run_manual_card(
    mc: dict, radios: list[Radio], shells: dict, rules: Rules, cfg: dict, args
) -> list[Result]:
    """A real tag: the operator places it on each capable reader in turn; each reader reads it
    `--repeat` times. Every read is compared with the previous successful read (so readers are
    compared with each other and each reader with its own earlier reads) and with an optional
    reference file, whose keys are the only keys used. Only rules with side = "cross" excuse a
    difference between two reads of a real tag (a counter that rises)."""
    d = cfg.get("defaults", {})
    t_read = float(args.read_timeout or d.get("read_timeout_s", 10))
    n_rep = max(1, int(getattr(args, "repeat", 1) or 1))
    proto = mc["protocol"]
    readers = [
        r for r in radios if not r.manual and r.can(proto, "read") and r.board in shells
    ]
    label = mc.get("label", mc["id"])
    ref_text, ref_pairs, key_list, uid, ref_unreadable = None, None, [], None, False
    if mc.get("reference"):
        try:
            ref_text = Path(mc["reference"]).read_text(
                encoding="utf8", errors="replace"
            )
        except OSError:
            ref_unreadable = True
        else:
            ref_pairs = parse_nfc(ref_text)
            key_list = rules.keys_for(ref_pairs)
            uid = (as_map(ref_pairs).get("UID") or "").replace(" ", "") or None
    if not readers:
        return [
            Result(
                mc["id"],
                proto,
                f"manual/{mc['id']}",
                "-",
                "SKIP",
                f"no board radio can read {proto}",
                kind="real",
            )
        ]

    def all_error(why: str) -> list[Result]:
        return [
            Result(
                mc["id"], proto, f"manual/{mc['id']}", r.id, "ERROR", why, kind="real"
            )
            for r in readers
        ]

    # The reference is loaded first: a bad file must not cost the operator a tag placement.
    ref_map, ref_ctx = None, {}
    if ref_unreadable:
        return all_error("reference file could not be loaded")
    if ref_text is not None:
        sh = shells[readers[0].board]
        try:
            _quiet_cleanup(sh)
            sh.put(SRC_NAME, ref_text, float(d.get("put_timeout_s", 30)))
            ref_map = as_map(
                parse_nfc(cat(sh, SRC_NAME, float(d.get("step_timeout_s", 8))))
            )
        except Exception:  # noqa: BLE001 - StepFailed / StepTimeout / serial error
            return all_error("reference file could not be loaded")
        finally:
            _quiet_cleanup(sh)
        prot = rules.protection(ref_pairs)
        ref_ctx = {
            "auth0": prot["auth0"],
            "device_type": prot["device_type"],
            "protected_no_key": prot["protected"],
        }

    # One entry per read: [reader index, repeat number, Result, text|None, kinds]
    reads: list[list] = []
    skipped: dict[int, Result] = {}
    for ri, r in enumerate(readers):
        _say(args, f"=== Place tag '{label}' on {r.id} ({r.name}) ===")
        if (
            _ask(args, "Press Enter when the tag is in place (or type skip): ")
            .strip()
            .lower()
            == "skip"
        ):
            skipped[ri] = Result(
                mc["id"],
                proto,
                f"manual/{mc['id']}",
                r.id,
                "SKIP",
                "operator skipped this reader",
                kind="real",
            )
            continue
        for rep in range(1, n_rep + 1):
            res = Result(
                mc["id"], proto, f"manual/{mc['id']}", r.id, "ERROR", kind="real"
            )
            t0 = time.monotonic()
            text, kinds, left = None, {}, []
            try:
                _idle_others(shells, shells[r.board])
                text, kinds = _read_once(
                    shells[r.board], r, uid, key_list, d, t_read, left
                )
                res.keys_added = kinds
                res.verdict, res.summary = "PASS", "read ok"
            except StepFailed as e:
                res.verdict, res.summary = "FAIL-READ", f"read failed: {_clean(e.line)}"
            except StepTimeout:
                res.summary = "read timed out"
            if left:
                res.verdict = "ERROR"
                res.summary += "; cleanup failed"
                res.notes.append("LEFT ON DEVICE: " + ",".join(sorted(set(left))))
                text = None
            res.timings["total"] = round(time.monotonic() - t0, 2)
            reads.append([ri, rep, res, text, kinds])

    prev = None  # (reader index, repeat, parsed map) of the previous successful read
    for ent in reads:
        ri, rep, res, text, kinds = ent
        if text is None:
            continue
        m = as_map(parse_nfc(text))
        ctx = {"keys_added": set(kinds), "card_max_frame": None, **ref_ctx}
        ctx["protected_no_key"] = bool(ref_ctx.get("protected_no_key")) and not (
            {"ulc", "ulpwd"} & set(kinds)
        )
        diffs: list[tuple[str, Diff]] = []
        if prev is not None:
            pri, prep, pm = prev
            who = readers[pri].id if pri != ri else f"{readers[pri].id} #{prep}"
            diffs += [
                ("vs " + who, x)
                for x in rules.explain(diff_maps(pm, m), "cross", proto, pm, m, ctx)
            ]
        if ref_map is not None:
            diffs += [
                ("vs reference", x)
                for x in rules.explain(
                    diff_maps(ref_map, m), "reader", proto, ref_map, m, ctx
                )
            ]
        res.diffs = [f"{w}: {fmt_diff(x, rules.show)}" for w, x in diffs]
        res.rules_used = sorted({x.rule for _, x in diffs if x.rule})
        bad = [x for _, x in diffs if not x.rule]
        if bad:
            res.verdict, res.summary = (
                "FAIL",
                f"{len(bad)} unexplained of {len(diffs)} diffs",
            )
        elif diffs:
            res.verdict, res.summary = (
                "PASS-EXPECTED",
                f"{len(diffs)} diffs, all covered",
            )
        else:
            if prev is None:
                what = "baseline read"
            elif prev[0] != ri:
                what = "matches " + readers[prev[0]].id
            else:
                what = "matches the previous read"
            res.verdict, res.summary = (
                "PASS",
                what + (" and reference" if ref_map else ""),
            )
        if res.verdict in PASSING:  # a bad read is not the baseline for the next one
            prev = (ri, rep, m)

    out: list[Result] = []
    for ri in range(len(readers)):
        if ri in skipped:
            out.append(skipped[ri])
        else:
            out.append(common.merge_repeats([e[2] for e in reads if e[0] == ri]))
    return out
