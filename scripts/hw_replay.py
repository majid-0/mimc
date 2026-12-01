#!/usr/bin/env python3
# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later
"""HW-R replay: every fixture card file through every capable (card, reader) radio pair.

Black box: the tool only types `nfc ...` shell commands on a serial console and reads the
printed lines. It imports nothing from the firmware and knows no HAL or API. Capabilities are
discovered at run time (`nfc radios`, `nfc info <r>`). Boards, ports and coupling are in
scripts/hw_replay/boards.toml; legitimate read-back differences are in scripts/hw_replay/rules.toml.

Keys (Classic, Ultralight C, NTAG password) come only from the fixture file itself, are added
with `nfc keys add` before the read and removed afterwards. Key values are never printed or
written to a report.

Usage: see docs/hardware/HOWTO.md "HW-R Replay matrix" or `hw_replay.py --help`.
"""

from __future__ import annotations

import argparse
import copy
import dataclasses
import hashlib
import json
import os
import re
import signal
import subprocess
import sys
import time
from pathlib import Path

from nfchw.commands import (  # noqa: F401
    SENTINEL_CMD,
    SENTINEL_RE,
    SRC_NAME,
    DST_NAME,
    TGT_NAME,
    REF_NAME,
    SAVED_DST_RE,
    WROTE_RE,
    WRITE_REFUSED_RE,
    WRITE_FAIL_RE,
    WRITE_ABORT_RE,
    WRITE_END_FAIL_RE,
    WRITE_UID_REFUSED_RE,
    WRITE_END_FAIL_OTHER_RE,
    READ_FAIL_RE,
    READ_FAIL_MANUAL_RE,
    EMULATING_RE,
    EMULATE_FAIL_RE,
    STOPPED_RE,
    REMOVED_RE,
    REMOVE_FAIL_RE,
    REMOVE_DONE_RE,
    CLEANUP_DONE_RE,
    KEY_ADDED_RE,
    KEY_ECHO_RE,
    KEY_FAIL_RE,
    PASTE_PROMPT_RE,
    PUT_REFUSED_RE,
    PUT_FAIL_RE,
    CAT_FAIL_RE,
    FILETYPE_RE,
    VERSION_RE,
    VERIFIED_EQUAL_RE,
    VERIFIED_DIFF_RE,
    put_saved_re,
    KEYS_ADD_PREFIX,
    cmd_radios,
    cmd_info,
    cmd_cat,
    cmd_keys_ls,
    cmd_keys_rm,
    cmd_keys_add,
    cmd_emulate,
    cmd_replay,
    cmd_verify,
    cmd_read,
    cmd_clone,
    cmd_write,
    cmd_stop,
    cmd_rm,
    cmd_ls,
    cmd_help,
    cmd_put,
)
from nfchw.transport import (  # noqa: F401
    ANSI_RE,
    PROMPT_RE,
    LOG_RE,
    strip_ansi,
    StepTimeout,
    StepFailed,
    SerialTransport,
    Shell,
    open_shells,
)
from nfchw.ids import (  # noqa: F401
    REFUSAL_NOTE,
    _pair_parts,
    _case_kind_of,
    case_id,
    chain_case_kind,
    parse_case_id,
)
from nfchw.diff import (  # noqa: F401
    parse_nfc,
    as_map,
    norm,
    Diff,
    diff_maps,
    base_key,
    fmt_diff,
)
from nfchw.rules import (  # noqa: F401
    PASSING,
    BAD,
    FSX,
    fsxi_for,
    Rules,
    load_toml,
)

from nfchw.cases import common, write  # noqa: F401
from nfchw.cases.common import (  # noqa: F401
    Radio,
    parse_radios,
    parse_info,
    discover,
    Coupling,
    resolve_ref,
    Fixture,
    load_fixtures,
    Case,
    _selected,
    plan,
    _excluded,
    Result,
    merge_repeats,
    cat,
    keys_snapshot,
    remove_keys,
    put_check,
    _clean,
    _quiet_cleanup,
    _idle_others,
    _leftovers,
    _finish,
    URI_PREFIX,
    _hexbytes,
    ndef_message_bytes,
    decode_ndef,
    describe,
    _ask,
    _say,
    _case_ctx,
    _run_process,
    _wall_now,
    _HB_QUIET,
    hb,
)
from nfchw.cases.read import (  # noqa: F401
    run_case,
    _case_body,
)
from nfchw.cases.write import (  # noqa: F401
    WRITE_OK,
    WRITE_FAIL,
    has_write,
    blank_target,
    run_write_case,
    ul_write_type,
    _set_page,
    T4_PROTO,
    CLASSIC_PROTO,
    BLOCK_RE,
    classic_is_trailer,
    classic_data_blocks,
    classic_write_ok,
    classic_target,
    t4_write_ok,
    t4_target,
    write_target,
    bump_uid,
    refusal_target,
    write_proto_ok,
    plan_write,
    run_write_mode_case,
)
from nfchw.cases.chains import (  # noqa: F401
    handover_text,
    run_generation_case,
    _gen_body,
    run_pingpong_case,
    _pingpong_body,
)
from nfchw.cases.manual import (  # noqa: F401
    manual_parties,
    operator_verdict,
    run_manual_reader_case,
    _read_once,
    run_manual_card,
)
from nfchw.cards import LABEL
from nfchw.cases.cards import (  # noqa: F401
    CardsArgError,
    CloneCase,
    card_labels,
    card_ids,
    plan_cards_clone,
    plan_cards_replay,
    planned_ids,
    pull_card,
    record_replays,
    resolve_protocol,
    run_card_clone,
    run_card_replay_verify,
)
from nfchw.cases.conformance import (  # noqa: F401
    ZT_CASE_RE,
    ZT_SUM_RE,
    ZT_SUITE_RE,
    ZT_START_RE,
    HIST_RE,
    TWISTER_RE,
    parse_handler_log,
    conformance_expected,
    judge_conformance,
    find_handler_logs,
    restore_warning,
    twister_cmd,
    run_conformance,
    _conf_error,
    _pair,
    conformance_bad,
)

try:
    import tomllib
except ImportError:  # pragma: no cover - Python < 3.11
    tomllib = None

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
CFG_DIR = HERE / "hw_replay"


# ---------------------------------------------------------------- report

SECTIONS = [
    ("replay", "Replay"),
    ("generation", "Generations"),
    ("pingpong", "Ping-pong"),
    ("real", "Real cards"),
    ("write", "Writes"),
]


def pair_summary(results: list[Result], conformance: list[dict]) -> dict:
    """{pair label: {section: {"pass": n, "total": executed, "skip": n}}}; total counts executed
    rows only (a SKIP is neither pass nor fail)."""
    out: dict = {}
    for r in results:
        if r.card == "-" and r.reader == "-":
            continue
        row = out.setdefault(f"{r.card} -> {r.reader}", {})
        s = row.setdefault(r.kind, {"pass": 0, "total": 0, "skip": 0})
        if r.verdict == "SKIP":
            s["skip"] += 1
        else:
            s["total"] += 1
            s["pass"] += 1 if r.verdict in PASSING else 0
    for c in conformance:
        row = out.setdefault(c["pair"].replace("->", " -> "), {})
        s = row.setdefault("conformance", {"pass": 0, "total": 0, "skip": 0})
        n = c["counts"]
        s["pass"] += n.get("PASS", 0)
        s["total"] += n.get("PASS", 0) + n.get("FAIL", 0) + n.get("UNEXPECTED-SKIP", 0)
        s["skip"] += n.get("SKIP-EXPECTED", 0)
    return out


def _row(r: Result, show: set) -> str:
    t = r.timings
    summ = r.summary.replace("|", "/")
    if r.verdict in ("FAIL", "PASS-EXPECTED", "FLAKY") and r.diffs:
        summ += "<br>" + "<br>".join(x.replace("|", "/") for x in r.diffs[:8])
        if len(r.diffs) > 8:
            summ += f"<br>(+{len(r.diffs) - 8} more in results.json)"
    if r.notes:
        summ += "<br>" + "; ".join(r.notes)
    keys = (
        " keys:" + ",".join(f"{k}x{v}" for k, v in r.keys_added.items())
        if r.keys_added
        else ""
    )
    runs = f"{r.repeats['pass']}/{r.repeats['runs']}" if r.repeats else ""
    return (
        f"| {r.fixture} | {r.card} | {r.reader} | {r.verdict} | {runs} | {summ}{keys} | "
        f"{t.get('put', '')} | {t.get('read', t.get('write', ''))} | {t.get('total', '')} |"
    )


def _settle_sleep(seconds: float) -> None:
    """The restore settle wait: one seam for the tests (never patch `time.sleep`)."""
    time.sleep(seconds)


def _fmt_ts(epoch: float) -> str:
    return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(epoch))


def _write_json_atomic(path: Path, data: dict) -> None:
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(data, indent=1), encoding="utf8")
    os.replace(tmp, path)


def _v2_repeats(rep: Result, row: dict) -> dict:
    runs = int(rep.repeats.get("runs", 1)) if rep.repeats else 1
    if rep.repeats:
        passes = int(rep.repeats.get("pass", 0))
    else:
        passes = 1 if rep.verdict in PASSING else 0
    bad = [dict(b) for b in rep.bad_runs]
    if not bad and rep.verdict in BAD and runs == 1:
        bad = [{"verdict": rep.verdict, "summary": rep.summary}]
    return {"runs": runs, "pass": passes, "bad": bad}


def write_reports(
    outdir: Path,
    results: list[Result],
    meta: dict,
    rules: Rules,
    conformance: list[dict] | None = None,
    superseded: list[dict] | None = None,
    resume: bool = False,
) -> None:
    conformance = conformance or []
    conformance = [dict(c) for c in conformance]
    if resume:
        conformance.sort(key=lambda c: c.get("run") or 0)
    for c in conformance:
        c["case_kind"] = "conformance"
        c["case_id"] = case_id(c)
    outdir.mkdir(parents=True, exist_ok=True)
    counts: dict[str, int] = {}
    for r in results:
        counts[r.verdict] = counts.get(r.verdict, 0) + 1
    for c in conformance:
        counts[f"conformance-{c['verdict']}"] = (
            counts.get(f"conformance-{c['verdict']}", 0) + 1
        )
    summary = pair_summary(results, conformance)
    sections = {
        "replay": [],
        "generations": [],
        "pingpong": [],
        "real_cards": [],
        "conformance": conformance,
        "writes": [],
    }
    keymap = {
        "replay": "replay",
        "generation": "generations",
        "pingpong": "pingpong",
        "real": "real_cards",
        "write": "writes",
    }
    rows = []
    start_epoch = float(meta.get("started_epoch", common._wall_now()))
    end_epoch = meta.get("ended_epoch")
    now = common._wall_now()
    for r in results:
        row = dataclasses.asdict(r)
        row.pop("bad_runs", None)  # serialized as row["repeats"]["bad"]
        row["case_kind"] = _case_kind_of(row)
        row["case_id"] = case_id(row)
        row["t_start"] = float(r.t_start) if r.t_start is not None else start_epoch
        row["t_end"] = (
            float(r.t_end)
            if r.t_end is not None
            else (float(end_epoch) if end_epoch is not None else now)
        )
        if row["t_end"] < row["t_start"]:
            row["t_end"] = row["t_start"]
        row["repeats"] = _v2_repeats(r, row)
        if not row["case_kind"].startswith("card-"):
            row.pop("card_label", None)
            row.pop("device_verify", None)
        if row["case_kind"] != "card-replay":
            row.pop("card_changed", None)
        row["known"] = rules.known_tag(row, meta.get("radios") or {})
        rows.append(row)
        sections[keymap.get(r.kind, "replay")].append(row)
    _write_json_atomic(
        outdir / "results.json",
        {
            "schema_version": 2,
            "meta": {
                "started": meta.get("started"),
                "started_epoch": start_epoch,
                "ended": meta.get("ended"),
                "ended_epoch": end_epoch,
                "partial": bool(meta.get("partial", False)),
                "commit": meta.get("commit"),
                "argv": meta.get("argv", []),
                "rules_file": meta.get("rules_file"),
                "rules_sha256": meta.get("rules_sha256"),
                "radios": meta.get("radios", {}),
                "profile": meta.get("profile"),
                "stage": meta.get("stage"),
                **({"uptime_ms": meta["uptime_ms"]} if "uptime_ms" in meta else {}),
            },
            "counts": counts,
            "summary": summary,
            "sections": sections,
            "results": rows,
            "superseded": [dict(r) for r in superseded or []],
        },
    )
    md = [
        "# HW-R test matrix results",
        "",
        f"Run: {meta['started']}  commit: {meta['commit']}  rules: {meta['rules_file']}",
        "",
        "Boards and radios (discovered):",
        "",
    ]
    for rid, rc in meta["radios"].items():
        yes = ", ".join(
            f"{p} {'R' if v[0] else '-'}{'E' if v[1] else '-'}"
            for p, v in rc["protocols"].items()
            if v[0] or v[1]
        )
        md.append(f"- `{rid}` {rc['name']} max frame {rc['max_frame']}: {yes}")
    md += [
        "",
        "Totals: " + ", ".join(f"{k} {v}" for k, v in sorted(counts.items())),
        "",
    ]
    names = {
        "replay": "replay",
        "generation": "generations",
        "pingpong": "ping-pong",
        "real": "real cards",
        "write": "writes",
        "conformance": "conformance",
    }
    kinds = [k for k in names if any(k in row for row in summary.values())]
    if summary:
        md += [
            "## Summary per party pair",
            "",
            "Cells are passes/executed (skipped rows in brackets).",
            "",
            "| Pair | " + " | ".join(names[k] for k in kinds) + " |",
            "|---|" + "---|" * len(kinds),
        ]
        for pair, row in sorted(summary.items()):
            cells = []
            for k in kinds:
                s = row.get(k)
                cells.append(
                    ""
                    if s is None
                    else f"{s['pass']}/{s['total']}"
                    + (f" ({s['skip']})" if s["skip"] else "")
                )
            md.append(f"| {pair} | " + " | ".join(cells) + " |")
        md.append("")
    hdr = [
        "| Fixture | Card | Reader | Verdict | Passes | Diff summary | put s | read s | total s |",
        "|---|---|---|---|---|---|---|---|---|",
    ]
    for kind, title in SECTIONS:
        rows = [r for r in results if r.kind == kind]
        if not rows:
            continue
        md += [f"## {title}", ""] + hdr + [_row(r, rules.show) for r in rows] + [""]
    if conformance:
        md += [
            "## Conformance",
            "",
            "| Suite | Pair | Verdict | Result | Findings |",
            "|---|---|---|---|---|",
        ]
        for c in conformance:
            md.append(
                f"| {c['id']} | {c['pair']} | {c['verdict']} | {c['summary']} | "
                + ("<br>".join(c["findings"]) or "none")
                + " |"
            )
        md.append("")
        for c in conformance:
            if c["twister"]:
                md.append(f"`{c['id']}` twister: {c['twister']}")
            h = c["histogram"]
            if h:
                md.append(
                    f"`{c['id']}` HW-3 latency over {h['reads']} READs: count {h['count']}, "
                    f"min {h['min_us']} us, max {h['max_us']} us, late {h['late']}, "
                    f"timeouts {h['timeouts']}, bad {h['bad']}, re-selects {h['reselects']}"
                )
            odd = [x for x in c["cases"] if x["status"] in ("FAIL", "UNEXPECTED-SKIP")]
            for x in odd:
                md.append(
                    f"- `{c['id']}` {x['status']} {x['name']}: "
                    + " / ".join(x["detail"])
                )
            exp = [x for x in c["cases"] if x["status"] == "SKIP-EXPECTED"]
            if exp:
                md.append(
                    f"- `{c['id']}` expected skips ({len(exp)}): "
                    + ", ".join(f"{x['name']}" for x in exp)
                )
        md.append("")
    used = sorted({u for r in results for u in r.rules_used})
    md += ["Rules applied: " + (", ".join(used) if used else "none"), ""]
    (outdir / "report.md").write_text("\n".join(md), encoding="utf8")


# ---------------------------------------------------------------- main


def check_radios(radios: list, cfg: dict, shells: dict) -> list[str]:
    """Configured radios (not enabled=false) that the board does not report or reports not-ready."""
    out = []
    for b in cfg["board"]:
        if b["id"] not in shells:
            continue
        by_idx = {r.index: r for r in radios if r.board == b["id"] and not r.manual}
        for rc in b.get("radio", []):
            if not rc.get("enabled", True):
                continue
            r = by_idx.get(rc["index"])
            if r is None:
                out.append(
                    f"{b['id']}/{rc['index']} ({rc.get('name', '?')}): configured but "
                    f"the board does not report it"
                )
            elif not r.ready:
                out.append(f"{b['id']}/{rc['index']} ({r.name}): not ready")
    return out


def discover_all(shells: dict, cfg: dict) -> list[Radio]:
    radios = []
    for b in cfg["board"]:
        if b["id"] in shells:
            radios += discover(shells[b["id"]], b["id"], b.get("radio", []))
    return radios


def caps_to_json(radios) -> dict:
    return {
        r.id: {
            "name": r.name,
            "ready": r.ready,
            "max_frame": r.max_frame,
            "protocols": {k: list(v) for k, v in r.protocols.items()},
            "write": sorted(r.write_protocols),
        }
        for r in radios
        if not r.manual
    }


def caps_from_json(data: dict) -> list[Radio]:
    out = []
    for rid, c in data.items():
        b, i = rid.rsplit("/", 1)
        out.append(
            Radio(
                b,
                int(i),
                c["name"],
                c.get("ready", True),
                c.get("max_frame"),
                "",
                {k: tuple(v) for k, v in c["protocols"].items()},
                write_protocols=set(c.get("write", [])),
            )
        )
    return out


def print_caps(radios, cfg) -> None:
    for r in radios:
        print(
            f"{r.id}  {r.name}  {'ready' if r.ready else 'NOT READY'}  max frame {r.max_frame}"
        )
        for p, (rd, em) in r.protocols.items():
            print(
                f"    {p:<18} read:{'yes' if rd else 'no':<3} emulate:{'yes' if em else 'no'}"
            )
    for b in cfg["board"]:
        known = {r.index: r.name for r in radios if r.board == b["id"]}
        for cr in b.get("radio", []):
            if known.get(cr["index"]) not in (None, cr.get("name")):
                print(
                    f"WARNING {b['id']}/{cr['index']}: config name {cr.get('name')!r} but board "
                    f"reports {known[cr['index']]!r}"
                )


def print_plan(cases: list[Case]) -> None:
    run = [c for c in cases if not c.skip]
    for c in cases:
        if c.skip:
            print(f"SKIP  {c.fixture.rel}: {c.skip}")
        else:
            print(
                f"RUN   {c.fixture.rel}  {c.card.id}({c.card.name}) -> "
                f"{c.reader.id}({c.reader.name})  [{c.proto}]"
            )
    print(f"{len(run)} runs, {len(cases) - len(run)} skipped")


CARD_MODES = ("cards-clone", "cards-replay")
PROFILE_MODES = ("read", "write", "conformance", "soak") + CARD_MODES
PROFILE_KEYS = ("description", "budget_min", "stage", "evidence")
CARD_STAGE_KEYS = ("id", "mode", "cards", "pair")
STAGE_KEYS = {
    "id",
    "mode",
    "cards",
    "samples",
    "only",
    "case",
    "pair",
    "repeat",
    "write_refusal",
    "pingpong",
    "generations",
    "runs",
    "minutes",
    "write_case",
}


def _is_int(v) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def stage_args(
    args, stage: dict, samples: dict, record: bool = False
) -> argparse.Namespace:
    """A copy of `args` with only this stage's keys mapped to the CLI flags of the same
    meaning. `id` never leaks; conformance and soak stages leave `mode` as it was.
    `record` (the profile's `evidence`) sets --cards-record on a cards-replay stage."""
    ns = copy.deepcopy(args)
    mode = stage.get("mode", "read")
    if mode in ("read", "write") + CARD_MODES:
        ns.mode = mode
    if "cards" in stage:
        ns.cards = list(stage["cards"])
    if record and mode == "cards-replay":
        ns.cards_record = True
    if "samples" in stage:
        ns.only = list(samples[stage["samples"]]["fixtures"])
    elif "only" in stage:
        ns.only = list(stage["only"])
    elif "case" in stage:
        ns.case = list(stage["case"])
    for key in ("pair", "write_refusal", "pingpong", "generations"):
        if key in stage:
            value = stage[key]
            setattr(ns, key, list(value) if key == "pair" else value)
    if "repeat" in stage:
        ns.repeat = stage["repeat"]
    if mode == "conformance":
        ns.conformance = True
        ns.conformance_only = True
        ns.conformance_runs = stage.get("runs", 1)
    else:
        if hasattr(ns, "conformance"):
            ns.conformance = False
        if hasattr(ns, "conformance_logs"):
            ns.conformance_logs = None
        if hasattr(ns, "conformance_only"):
            ns.conformance_only = False
        if hasattr(ns, "conformance_runs"):
            ns.conformance_runs = 1
    if mode == "soak":
        ns.soak_minutes = stage["minutes"]
        if "write_case" in stage:
            ns.soak_write = stage["write_case"]
    return ns


def _card_stage_error(stage: dict, mode: str, cards_dir, cfg) -> str | None:
    """The first error of a cards-clone or cards-replay stage, else None."""
    if any(k in stage for k in ("samples", "only", "case")):
        return "cards stages take no samples, only or case"
    for key in stage:
        if key not in CARD_STAGE_KEYS:
            return f"{key} is not valid in a cards stage"
    if "pair" in stage and mode != "cards-replay":
        return "pair is only valid in a cards-replay stage"
    if "pair" in stage:
        v = stage["pair"]
        if not isinstance(v, list) or not all(isinstance(x, str) for x in v):
            return "pair must be a list of strings"
        for pair in v:
            if ":" not in pair:
                return f"pair '{pair}': expected CARD:READER"
    if "cards" not in stage:
        return None
    labels = stage["cards"]
    if (
        not isinstance(labels, list)
        or not labels
        or not all(isinstance(x, str) for x in labels)
    ):
        return "cards must be a non-empty list of strings"
    for i, label in enumerate(labels):
        if not LABEL.fullmatch(label):
            return f"cards '{label}': label must match [a-z0-9_]{{1,32}}"
        if label in labels[:i]:
            return f"cards '{label}' is listed twice"
    for label in labels:
        if mode == "cards-clone":
            try:
                known = resolve_protocol(label, cards_dir, cfg or {}, None)
            except CardsArgError as exc:
                return str(exc)
            if known is None:
                return (
                    f"cards '{label}': protocol unknown (no cards/{label}.card.toml, "
                    f"no [[manual_card]] {label} in boards.toml)"
                )
        elif not (Path(cards_dir) / f"{label}.nfc").is_file():
            return f"cards '{label}': cards/{label}.nfc not found"
    return None


def _stage_error(
    stage: dict,
    samples: dict,
    fx_rels: set,
    fixtures_root: str,
    cards_dir=None,
    cfg: dict | None = None,
) -> str | None:
    mode = stage.get("mode", "read")
    for key in stage:
        if key not in STAGE_KEYS:
            return f"unknown key '{key}'"
    if mode not in PROFILE_MODES:
        return (
            "mode must be one of read, write, conformance, soak, cards-clone, "
            f"cards-replay (got {mode!r})"
        )
    if "cards" in stage and mode not in CARD_MODES:
        return "cards is only valid in a cards-clone or cards-replay stage"
    if mode in CARD_MODES:
        return _card_stage_error(
            stage, mode, cards_dir if cards_dir is not None else REPO / "cards", cfg
        )
    selected = [k for k in ("samples", "only", "case") if k in stage]
    if "samples" in stage:
        name = stage["samples"]
        if not isinstance(name, str):
            return "samples must be a string"
        if name not in samples:
            defined = ", ".join(sorted(samples)) or "(none)"
            return f"unknown samples '{name}' (defined: {defined})"
        for rel in samples[name].get("fixtures") or []:
            if rel not in fx_rels:
                return (
                    f"samples '{name}': fixture '{rel}' not found under {fixtures_root}"
                )
    if "only" in stage:
        v = stage["only"]
        if not isinstance(v, list) or not v or not all(isinstance(x, str) for x in v):
            return "only must be a non-empty list of strings"
    if "case" in stage:
        v = stage["case"]
        if not isinstance(v, list) or not v or not all(isinstance(x, str) for x in v):
            return "case must be a non-empty list of strings"
    if "pair" in stage:
        v = stage["pair"]
        if not isinstance(v, list) or not all(isinstance(x, str) for x in v):
            return "pair must be a list of strings"
        for pair in v:
            if ":" not in pair:
                return f"pair '{pair}': expected CARD:READER"
    if "repeat" in stage and not (_is_int(stage["repeat"]) and stage["repeat"] >= 1):
        return "repeat must be an integer >= 1"
    if "pingpong" in stage and not _is_int(stage["pingpong"]):
        return "pingpong must be an integer"
    if "generations" in stage and not _is_int(stage["generations"]):
        return "generations must be an integer"
    if "runs" in stage and not (_is_int(stage["runs"]) and stage["runs"] >= 1):
        return "runs must be an integer >= 1"
    if "minutes" in stage:
        v = stage["minutes"]
        if isinstance(v, bool) or not isinstance(v, (int, float)) or not v > 0:
            return "minutes must be a number > 0"
    if "write_case" in stage and not isinstance(stage["write_case"], str):
        return "write_case must be a string"
    if "write_refusal" in stage and not isinstance(stage["write_refusal"], bool):
        return "write_refusal must be true or false"
    if "write_refusal" in stage and mode != "write":
        return "write_refusal is only valid in a write stage"
    if "pingpong" in stage and mode != "read":
        return "pingpong is only valid in a read stage"
    if "generations" in stage and mode != "read":
        return "generations is only valid in a read stage"
    if "runs" in stage and mode != "conformance":
        return "runs is only valid in a conformance stage"
    if "minutes" in stage and mode != "soak":
        return "minutes is only valid in a soak stage"
    if "write_case" in stage and mode != "soak":
        return "write_case is only valid in a soak stage"
    if mode == "conformance":
        if selected:
            return "conformance stages take no samples, only or case"
    elif len(selected) != 1:
        got = ", ".join(selected) if selected else "none"
        return f"exactly one of samples, only, case is required (got {got})"
    return None


def _case_ids(
    cases, kind: str, want: list, n_gen: int = 1, n_pp: int = 0, rules=None
) -> list[str] | None:
    """The stage's planned IDs in execution order; None when a wanted ID is not planned."""

    def rid(k: str, c) -> str:
        return case_id(
            {
                "case_kind": k,
                "fixture": c.fixture.rel,
                "card": c.card.id if c.card else "-",
                "reader": c.reader.id if c.reader else "-",
            }
        )

    ids: list[str] = []
    present: set = set()

    def add(name: str) -> None:
        present.add(name)
        if not want or name in want:
            ids.append(name)

    for c in cases:
        if c.skip or not (c.card and c.reader) or c.reader.manual:
            continue
        add(rid(kind, c))
        if kind == "read" and n_gen >= 2:
            add(rid("generation", c))
        if (
            kind == "read"
            and n_pp >= 2
            and c.card.can(c.proto, "read")
            and c.reader.can(c.proto, "emulate")
        ):
            add(rid("pingpong", c))
        if (
            kind == "write"
            and rules is not None
            and write.refusal_target(c.fixture, rules)
        ):
            add(rid("write-refusal", c))
    missing = [wid for wid in want if wid not in present]
    if missing:
        for wid in missing:
            print(f"no case matches --case {wid}", file=sys.stderr)
        return None
    return ids


def clone_labels(cards_dir) -> list[str]:
    """The labels that already have a `<label>.card.toml` (a seed in boards.toml is not
    one: only an explicit `cards` list names a seed)."""
    return sorted(
        p.name.removesuffix(".card.toml")
        for p in Path(cards_dir).glob("*.card.toml")
        if LABEL.fullmatch(p.name.removesuffix(".card.toml"))
    )


def _card_stage_labels(ns, mode: str) -> list[str]:
    """The labels a card stage works on: its `cards`, else the default of its mode."""
    cards_dir = getattr(ns, "cards_dir", None) or REPO / "cards"
    given = list(getattr(ns, "cards", None) or [])
    if given:
        return sorted(given)
    return clone_labels(cards_dir) if mode == "cards-clone" else card_labels(cards_dir)


def _card_stage_ids(ns, mode: str, radios, rules, cfg) -> list[str]:
    cards_dir = getattr(ns, "cards_dir", None) or REPO / "cards"
    labels = _card_stage_labels(ns, mode)
    if mode == "cards-clone":
        cases = plan_cards_clone(labels, cards_dir, radios, cfg, None)
        return planned_ids(cases)
    pairs = [tuple(p.split(":", 1)) for p in getattr(ns, "pair", None) or []]
    return card_ids(plan_cards_replay(labels, cards_dir, radios, rules, cfg, pairs))


def _stage_ids(ns, mode: str, fixtures, radios, rules, cfg) -> list[str] | None:
    if mode in CARD_MODES:
        try:
            return _card_stage_ids(ns, mode, radios, rules, cfg)
        except (CardsArgError, ValueError) as exc:
            print(exc, file=sys.stderr)
            return None
    want = list(getattr(ns, "case", None) or [])
    pairs = []
    for pair in getattr(ns, "pair", None) or []:
        pairs.append(tuple(pair.split(":", 1)))
    only = list(getattr(ns, "only", None) or [])
    dedupe = not getattr(ns, "no_dedupe", False)
    coupling = Coupling(cfg)
    if mode == "conformance":
        return [
            case_id(
                {
                    "case_kind": "conformance",
                    "id": s["id"],
                    "pair": f"{s.get('dut', '?')}->{s.get('peer', '?')}",
                }
            )
            for s in cfg.get("conformance", {}).get("suite", [])
        ]
    if mode == "write":
        cases = plan_write(fixtures, radios, rules, coupling, cfg, only, pairs, dedupe)
        wrf = bool(getattr(ns, "write_refusal", False))
        return _case_ids(cases, "write", want, rules=rules if wrf else None)
    cases = plan(fixtures, radios, rules, coupling, cfg, only, pairs, dedupe)
    ids = _case_ids(
        cases,
        "read",
        want,
        n_gen=int(getattr(ns, "generations", 1) or 1),
        n_pp=int(getattr(ns, "pingpong", 0) or 0),
    )
    if ids is None:
        return None
    if mode == "soak" and getattr(ns, "soak_write", None):
        wcases = plan_write(fixtures, radios, rules, coupling, cfg, [], pairs, dedupe)
        wids = _case_ids(wcases, "write", [], rules=None) or []
        if ns.soak_write not in wids:
            print(f"no case matches --soak-write {ns.soak_write}", file=sys.stderr)
            return None
        ids.append(ns.soak_write)
    return ids


_PROFILE_CONFLICTS = (
    ("only", "--only", bool),
    ("case", "--case", bool),
    ("pair", "--pair", bool),
    ("repeat", "--repeat", lambda v: int(v or 1) != 1),
    ("mode", "--mode", lambda v: (v or "read") != "read"),
    ("write_refusal", "--write-refusal", bool),
    ("pingpong", "--pingpong", lambda v: int(v or 0) != 0),
    ("generations", "--generations", lambda v: int(v or 1) != 1),
    ("conformance", "--conformance", bool),
    ("conformance_only", "--conformance-only", bool),
    ("cards", "--cards", bool),
    ("cards_record", "--cards-record", bool),
    ("cards_update", "--cards-update", bool),
    ("card_type", "--card-type", bool),
    ("provenance", "--provenance", bool),
    ("cards_pull", "--cards-pull", bool),
    ("from_dir", "--from", bool),
)


def _find_write_case(wid, fixtures, radios, rules, cfg):
    for c in plan_write(fixtures, radios, rules, Coupling(cfg), cfg):
        if c.skip or not (c.card and c.reader):
            continue
        cid = case_id(
            {
                "case_kind": "write",
                "fixture": c.fixture.rel,
                "card": c.card.id,
                "reader": c.reader.id,
            }
        )
        if cid == wid:
            return c
    return None


def _soak_loop(
    args,
    shells,
    cfg: dict,
    rules: Rules,
    k: int,
    loop_dir: Path,
    prev: dict,
    write_case,
    superseded=None,
) -> tuple[int, dict]:
    """One soak loop into `loop_dir`: the selected reads, the write case, uptime and reset."""
    loop_args = copy.deepcopy(args)
    loop_args.results = str(loop_dir)
    loop_args.soak_minutes = 0
    loop_args.soak_write = None
    loop_args.planned_hook = None
    loop_args.dry_run = False
    previous_quiet = common._HB_QUIET
    common._HB_QUIET = True
    try:
        rc = run(loop_args, shells)
    finally:
        common._HB_QUIET = previous_quiet
    if rc == 3:
        return 3, prev
    data = json.loads((loop_dir / "results.json").read_text())
    results = [_row_to_result(r) for r in data.get("results") or []]
    if write_case is not None:
        t0 = common._wall_now()
        wr = run_write_mode_case(write_case, shells, rules, cfg, loop_args, False)
        wr.t_start = t0
        wr.t_end = max(common._wall_now(), t0)
        results.append(wr)
    t_step = float(cfg.get("defaults", {}).get("step_timeout_s", 8))
    uptime: dict = {}
    for bid, sh in shells.items():
        try:
            line, _ = sh.run("kernel uptime", r"^Uptime: (\d+) ms", None, t_step)
            uptime[bid] = int(re.search(r"^Uptime: (\d+) ms", line).group(1))
        except StepTimeout:
            uptime[bid] = None
    for bid in uptime:
        now = uptime[bid]
        before = prev.get(bid)
        if now is None:
            text = "kernel uptime timed out"
            row = Result(
                bid,
                "-",
                "-",
                "-",
                "ERROR",
                text,
                kind="soak-reset",
                case_kind="soak-reset",
                t_start=common._wall_now(),
                t_end=common._wall_now(),
            )
            results.append(row)
            print(f"[soak-reset] {bid}: ERROR {text}", flush=True)
            continue
        if before is not None and now < before:
            text = f"uptime {before} ms -> {now} ms"
            row = Result(
                bid,
                "-",
                "-",
                "-",
                "FAIL",
                text,
                kind="soak-reset",
                case_kind="soak-reset",
                t_start=common._wall_now(),
                t_end=common._wall_now(),
            )
            results.append(row)
            print(f"[soak-reset] {bid}: FAIL {text}", flush=True)
        prev[bid] = now
    meta = data.get("meta") or {}
    meta["uptime_ms"] = uptime
    meta["partial"] = False
    write_reports(loop_dir, results, meta, rules, [], superseded=superseded)
    if not any(r.verdict != "SKIP" for r in results):
        return 4, prev
    return (1 if any(r.verdict in BAD for r in results) else 0), prev


def _run_soak(args, shells, cfg: dict, rules: Rules, write_case) -> int:
    start = common._wall_now()
    deadline = start + float(args.soak_minutes) * 60.0
    prev: dict = {}
    k = 0
    worst = 0
    while True:
        if k and common._wall_now() >= deadline:
            break
        k += 1
        common.hb(f"soak loop {k}")
        lrc, prev = _soak_loop(
            args,
            shells,
            cfg,
            rules,
            k,
            Path(args.results) / f"loop-{k:03d}",
            prev,
            write_case,
        )
        if lrc == 3:
            return 3
        if lrc == 4:
            return 4
        worst = max(worst, lrc)
        if common._wall_now() >= deadline:
            break
    return worst


def _open_shells_for(args, cfg: dict) -> dict:
    factory = getattr(args, "shell_factory", None) or open_shells
    return factory(cfg, args.board, args)


def _discover_for_planning(args, cfg: dict, shells: dict | None = None) -> list | None:
    """The one radio-discovery path for planning.

    With `shells` the radios are discovered on them (they stay open, the caller
    owns them). Without, a probe is opened and released before returning; None
    on an open error.
    """
    if shells is not None:
        return discover_all(shells, cfg)
    try:
        probe = _open_shells_for(args, cfg)
    except OSError as ex:
        print(f"--resume: cannot open shells: {type(ex).__name__}", file=sys.stderr)
        return None
    try:
        return discover_all(probe, cfg)
    finally:
        for sh in probe.values():
            try:
                sh.t.close()
            except Exception:  # noqa: BLE001
                pass


def _load_windows(out: Path) -> list[tuple[float, float, float]] | None:
    """(start, end, tick) of every wrapper sleep window; None after printing a read error."""
    windows: list[tuple[float, float, float]] = []
    for path in sorted(out.glob("run.*.json")):
        try:
            data = json.loads(path.read_text())
            if not isinstance(data, dict):
                raise ValueError("not an object")
            tick = float(data.get("tick_s", 5.0))
            for event in data.get("sleep_events") or []:
                windows.append((float(event["start"]), float(event["end"]), tick))
        except (
            OSError,
            json.JSONDecodeError,
            KeyError,
            TypeError,
            ValueError,
        ) as ex:
            print(f"--resume: cannot read {path}: {ex}", file=sys.stderr)
            return None
    return windows


def _suspect_row(row: dict, windows: list[tuple[float, float, float]]) -> bool:
    if not windows:
        return False
    t_start, t_end = row.get("t_start"), row.get("t_end")
    if t_start is None or t_end is None:
        return False
    return any(
        t_start <= end + 2 * tick and t_end >= start - 2 * tick
        for start, end, tick in windows
    )


_KIND_BY_CASE = {
    "read": "replay",
    "generation": "generation",
    "pingpong": "pingpong",
    "write": "write",
    "write-refusal": "write",
    "real": "real",
}


def _row_to_result(row: dict) -> Result:
    repeats = row.get("repeats") or {}
    return Result(
        row.get("fixture", "-"),
        row.get("proto"),
        row.get("card", "-"),
        row.get("reader", "-"),
        row.get("verdict", "ERROR"),
        row.get("summary", ""),
        diffs=row.get("diffs") or [],
        rules_used=row.get("rules_used") or [],
        keys_added=row.get("keys_added") or {},
        timings=row.get("timings") or {},
        notes=row.get("notes") or [],
        repeats=repeats,
        bad_runs=repeats.get("bad") or [],
        t_start=row.get("t_start"),
        t_end=row.get("t_end"),
        kind=_KIND_BY_CASE.get(row.get("case_kind", ""), "replay"),
        case_kind=row.get("case_kind", ""),
    )


def _rows_rc(rows: list[dict], conformance: list[dict]) -> int:
    return (
        1
        if any(r.get("verdict") in BAD for r in rows) or conformance_bad(conformance)
        else 0
    )


def _write_campaign(out: Path, campaign: dict) -> None:
    """Status/planned updates are atomic: a killed run keeps a readable campaign.json."""
    tmp = out / "campaign.json.tmp"
    tmp.write_text(json.dumps(campaign, indent=1))
    os.replace(tmp, out / "campaign.json")


def run_profile_mode(args, cfg, rules, shells=None) -> int:
    name = args.profile
    for key, flag, hit in _PROFILE_CONFLICTS:
        if hit(getattr(args, key, None)):
            print(f"--profile cannot be combined with {flag}", file=sys.stderr)
            return 2
    path = Path(getattr(args, "profiles", None) or (CFG_DIR / "profiles.toml"))
    try:
        data = load_toml(path)
    except FileNotFoundError:
        print(f"profiles file not found: {path}", file=sys.stderr)
        return 2
    except tomllib.TOMLDecodeError as ex:
        print(f"profiles file {path}: {ex}", file=sys.stderr)
        return 2
    profiles = data.get("profile") or {}
    if name not in profiles:
        names = ", ".join(sorted(profiles)) or "(none)"
        print(f"profile '{name}' not found; profiles: {names}", file=sys.stderr)
        return 2
    for key in profiles[name]:
        if key not in PROFILE_KEYS:
            print(f"profile '{name}': unknown key '{key}'", file=sys.stderr)
            return 2
    evidence = profiles[name].get("evidence", False)
    if not isinstance(evidence, bool):
        print(f"profile '{name}': evidence must be a boolean", file=sys.stderr)
        return 2
    stages = profiles[name].get("stage") or []
    samples = data.get("samples") or {}
    cards_dir = getattr(args, "cards_dir", None) or str(REPO / "cards")
    fixtures = load_fixtures(Path(args.fixtures))
    rels = {f.rel for f in fixtures}
    seen: set = set()
    for i, stage in enumerate(stages, 1):
        if "id" not in stage:
            print(f"profile '{name}': stage {i} has no id", file=sys.stderr)
            return 2
        if stage["id"] in seen:
            print(
                f"profile '{name}': duplicate stage id '{stage['id']}'",
                file=sys.stderr,
            )
            return 2
        seen.add(stage["id"])
    for stage in stages:
        message = _stage_error(stage, samples, rels, args.fixtures, cards_dir, cfg)
        if message:
            print(f"profile '{name}' stage '{stage['id']}': {message}", file=sys.stderr)
            return 2
    dry = bool(getattr(args, "dry_run", False))
    resume = bool(getattr(args, "resume", False))
    out = Path(args.results) if getattr(args, "results", None) else None
    existing = None
    windows: list[tuple[float, float, float]] = []
    if not dry:
        if out is None:
            print("--results DIR is required for a run", file=sys.stderr)
            return 2
        camp_path = out / "campaign.json"
        try:
            existing = json.loads(camp_path.read_text()) if camp_path.exists() else None
        except (OSError, json.JSONDecodeError) as ex:
            print(f"--resume: cannot read {camp_path}: {ex}", file=sys.stderr)
            return 2
        if existing is not None:
            if not resume and any(
                s.get("status") != "todo" for s in existing.get("stages") or []
            ):
                print(
                    f"{camp_path} has stages that are not todo: use --resume or "
                    "a new --results DIR",
                    file=sys.stderr,
                )
                return 2
        if resume:
            if not camp_path.exists():
                print(f"--resume: {camp_path} not found", file=sys.stderr)
                return 2
            if existing.get("profile") != name:
                print(
                    f"campaign is for profile '{existing.get('profile')}', "
                    f"not '{name}'",
                    file=sys.stderr,
                )
                return 2
            have = existing.get("profiles_sha256")
            now = hashlib.sha256(path.read_bytes()).hexdigest()
            if have != now:
                print(
                    "profiles file changed since the campaign: campaign sha256 "
                    f"{have}, now {now}",
                    file=sys.stderr,
                )
                return 2
            loaded = _load_windows(out)
            if loaded is None:
                return 2
            windows = loaded
    if dry:
        if getattr(args, "caps", None):
            radios = caps_from_json(json.loads(Path(args.caps).read_text()))
        else:
            radios = [
                Radio(b["id"], r["index"], r.get("name", "?"))
                for b in cfg["board"]
                for r in b.get("radio", [])
            ]
    elif shells is not None:
        radios = _discover_for_planning(args, cfg, shells)
    else:
        radios = None
    campaign = {
        "profile": name,
        "profiles_sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
        "commit": _commit(),
        "stages": [],
    }
    old = {item["id"]: item for item in (existing or {}).get("stages") or []}
    no_caps = dry and not getattr(args, "caps", None)
    for stage in stages:
        mode = stage.get("mode", "read")
        old_item = old.get(stage["id"]) or {}
        if resume and old_item.get("planned"):
            planned = list(old_item["planned"])
        elif (radios is None or no_caps) and mode != "conformance":
            planned = []
        else:
            planned = _stage_ids(
                stage_args(args, stage, samples, evidence),
                mode,
                fixtures,
                radios,
                rules,
                cfg,
            )
            if planned is None:
                return 4
        campaign["stages"].append(
            {
                "id": stage["id"],
                "status": old_item.get("status", "todo") if resume else "todo",
                "planned": planned,
                "dir": stage["id"],
            }
        )
    if dry:
        if not getattr(args, "caps", None):
            print(
                "(no --caps: capabilities unknown, run --list or a real run first; "
                "showing configured radios only)"
            )
        for stage, item in zip(stages, campaign["stages"]):
            mode = stage.get("mode", "read")
            print(f"stage {item['id']} [{mode}]: {len(item['planned'])} planned")
            for cid in item["planned"]:
                print(f"  {cid}")
        if out is not None:
            out.mkdir(parents=True, exist_ok=True)
            _write_campaign(out, campaign)
        return 0
    out.mkdir(parents=True, exist_ok=True)
    _write_campaign(out, campaign)
    index = {item["id"]: item for item in campaign["stages"]}
    rcs: list[int] = []
    work: list[tuple] = []

    def hook(ids, item):
        if list(item["planned"]) != list(ids):
            item["planned"] = list(ids)
            _write_campaign(out, campaign)

    for stage in stages:
        item = index[stage["id"]]
        mode = stage.get("mode", "read")
        ns = stage_args(args, stage, samples, evidence)
        ns._profile_stage = True
        ns.profile = name
        ns.stage = stage["id"]
        ns.results = str(out / stage["id"])
        ns.dry_run = False
        ns.planned_hook = lambda ids, item=item: hook(ids, item)
        skip = False
        if resume:
            data_path = out / stage["id"] / "results.json"
            data = json.loads(data_path.read_text()) if data_path.exists() else {}
            superseded_before = list(data.get("superseded") or [])
            if mode == "conformance":
                rows = data.get("sections", {}).get("conformance") or []
                runs = sorted({int(r.get("run") or 1) for r in rows})
                total = max(int(stage.get("runs", 1) or 1), max(runs or [1]))
                suspect_runs = {
                    k
                    for k in runs
                    if any(
                        _suspect_row(r, windows)
                        for r in rows
                        if int(r.get("run") or 1) == k
                    )
                }
                kept = [r for r in rows if int(r.get("run") or 1) not in suspect_runs]
                kept_runs = {int(r.get("run") or 1) for r in kept}
                want_runs = [
                    k
                    for k in range(1, total + 1)
                    if k not in kept_runs or k in suspect_runs
                ]
                if item["status"] == "complete" and not suspect_runs:
                    print(f"stage {stage['id']}: complete, skipped")
                    rcs.append(_rows_rc([], kept))
                    skip = True
                else:
                    print(
                        f"stage {stage['id']}: resuming, {len(want_runs)} of "
                        f"{total} runs to run"
                    )
                    ns.resume_conf = kept
                    ns.resume_runs = set(want_runs)
                    ns.resume_order = []
                    ns.resume_superseded = superseded_before + [
                        r for r in rows if int(r.get("run") or 1) in suspect_runs
                    ]
                    ns.conformance_runs = total
                    if not want_runs:
                        item["status"] = "complete"
                        _write_campaign(out, campaign)
                        rcs.append(_rows_rc([], kept))
                        skip = True
            elif mode == "soak":
                stage_dir = out / stage["id"]
                loop_dirs = sorted(
                    p for p in stage_dir.glob("loop-[0-9][0-9][0-9]") if p.is_dir()
                )
                total = len(loop_dirs)
                suspects: list[int] = []
                for p in loop_dirs:
                    rp = p / "results.json"
                    rows = (
                        json.loads(rp.read_text()).get("results") or []
                        if rp.exists()
                        else []
                    )
                    if any(_suspect_row(r, windows) for r in rows):
                        suspects.append(int(p.name.split("-")[1]))
                if item["status"] == "complete" and not suspects:
                    print(f"stage {stage['id']}: complete, skipped")
                    rcs.append(0)
                    skip = True
                else:
                    print(
                        f"stage {stage['id']}: resuming, {len(suspects)} of "
                        f"{total} loops to run"
                    )
                    if not item["planned"]:
                        if radios is None:
                            radios = _discover_for_planning(args, cfg)
                            if radios is None:
                                return 2
                        planned = _stage_ids(ns, mode, fixtures, radios, rules, cfg)
                        if planned is None:
                            return 4
                        item["planned"] = planned
                        _write_campaign(out, campaign)
                    wc = None
                    if getattr(ns, "soak_write", None):
                        wc = _find_write_case(
                            ns.soak_write, fixtures, radios, rules, cfg
                        )
                        if wc is None:
                            print(
                                f"no case matches --soak-write {ns.soak_write}",
                                file=sys.stderr,
                            )
                            return 4
                    ns.soak_resume = {
                        "stage_dir": stage_dir,
                        "suspects": suspects,
                        "write_case": wc,
                    }
            else:
                rows = data.get("results") or []
                suspect_ids = {
                    r.get("case_id") for r in rows if _suspect_row(r, windows)
                }
                kept = [r for r in rows if r.get("case_id") not in suspect_ids]
                kept_ids = {r.get("case_id") for r in kept}
                if item["status"] == "complete" and not suspect_ids:
                    print(f"stage {stage['id']}: complete, skipped")
                    rcs.append(_rows_rc(kept, []))
                    skip = True
                else:
                    if not item["planned"]:
                        if radios is None:
                            radios = _discover_for_planning(args, cfg)
                            if radios is None:
                                return 2
                        planned = _stage_ids(ns, mode, fixtures, radios, rules, cfg)
                        if planned is None:
                            return 4
                        item["planned"] = planned
                        _write_campaign(out, campaign)
                    if item["planned"]:
                        want = [
                            cid
                            for cid in item["planned"]
                            if cid not in kept_ids or cid in suspect_ids
                        ]
                    else:
                        want = None
                    label = (
                        f"{len(want)} of {len(item['planned'])} cases"
                        if want is not None
                        else "all cases"
                    )
                    print(f"stage {stage['id']}: resuming, {label} to run")
                    ns.resume_keep = [_row_to_result(r) for r in kept]
                    ns.resume_want = None if want is None else set(want)
                    ns.resume_order = (
                        list(item["planned"]) if want is not None else None
                    )
                    ns.resume_superseded = superseded_before + [
                        r for r in rows if r.get("case_id") in suspect_ids
                    ]
                    if want is not None and not want:
                        item["status"] = "complete"
                        _write_campaign(out, campaign)
                        rcs.append(_rows_rc(kept, []))
                        skip = True
        work.append((ns, item, skip))

    for ns, item, skip in work:
        if skip:
            continue
        if getattr(ns, "soak_resume", None):
            desc = ns.soak_resume
            own_resume = False
            if shells is None:
                shells = _open_shells_for(args, cfg)
                own_resume = True
            worst = 0
            for k in desc["suspects"]:
                d = desc["stage_dir"] / f"loop-{k:03d}"
                prev = {}
                if k - 1 >= 1:
                    pp = desc["stage_dir"] / f"loop-{k - 1:03d}" / "results.json"
                    if pp.exists():
                        prev = (
                            json.loads(pp.read_text()).get("meta", {}).get("uptime_ms")
                            or {}
                        )
                superseded = (
                    json.loads((d / "results.json").read_text()).get("results") or []
                    if (d / "results.json").exists()
                    else []
                )
                common.hb(f"soak loop {k}")
                lrc, prev = _soak_loop(
                    ns,
                    shells,
                    cfg,
                    rules,
                    k,
                    d,
                    prev,
                    desc["write_case"],
                    superseded=superseded,
                )
                worst = max(worst, lrc)
                if lrc == 3:
                    break
            if own_resume:
                for sh in shells.values():
                    try:
                        sh.t.close()
                    except Exception:  # noqa: BLE001
                        pass
                shells = None  # the next stage opens its own connection
            item["status"] = "failed" if worst == 3 else "complete"
            _write_campaign(out, campaign)
            rcs.append(worst)
            if worst == 3:
                break
            continue
        if getattr(ns, "mode", "read") in CARD_MODES and not _card_stage_labels(
            ns, ns.mode
        ):
            print(f"stage {ns.stage}: no cards, skipped")
            item["status"] = "complete"
            _write_campaign(out, campaign)
            rcs.append(0)
            continue
        if getattr(ns, "mode", "read") == "cards-clone":
            ns.cards = _card_stage_labels(ns, "cards-clone")
        item["status"] = "running"
        _write_campaign(out, campaign)
        rc = run(ns, shells)
        if not item["planned"] and getattr(ns, "planned", None):
            item["planned"] = list(ns.planned)
            _write_campaign(out, campaign)
        rcs.append(rc)
        if rc in (2, 3):
            item["status"] = "failed"
            _write_campaign(out, campaign)
            break
        if rc == 4 and item["planned"]:
            item["status"] = "failed"
        else:
            item["status"] = "complete"
        _write_campaign(out, campaign)
    if 2 in rcs:
        return 2
    return max((rc for rc in rcs if rc in (0, 1, 3)), default=4)


def main(argv=None) -> int:
    def _sigterm(signum, frame):  # noqa: ARG001 - signal handler signature
        raise KeyboardInterrupt

    ap = argparse.ArgumentParser(
        description=__doc__.split("\n\n")[0], allow_abbrev=False
    )
    ap.add_argument("--config", default=str(CFG_DIR / "boards.toml"))
    ap.add_argument("--rules", default=str(CFG_DIR / "rules.toml"))
    ap.add_argument("--fixtures", default=str(REPO / "mimc" / "tests" / "fixtures"))
    ap.add_argument("--results", help="results directory (report.md, results.json)")
    ap.add_argument(
        "--only", action="append", default=[], help="fixture glob (repeatable)"
    )
    ap.add_argument(
        "--case",
        action="append",
        default=[],
        metavar="ID",
        help="only these case IDs (repeatable); a chain ID selects that chain alone, "
        "a read: ID never adds a chain",
    )
    ap.add_argument(
        "--pair",
        action="append",
        default=[],
        metavar="CARD:READER",
        help="only this pair, radio refs board/index (repeatable)",
    )
    ap.add_argument("--board", action="append", default=[], help="only these board ids")
    ap.add_argument("--dry-run", action="store_true", help="print the plan, no serial")
    ap.add_argument(
        "--caps", help="capabilities.json from an earlier run (for --dry-run)"
    )
    ap.add_argument(
        "--list", action="store_true", help="show discovered capabilities and exit"
    )
    ap.add_argument("--read-timeout", type=int, default=0)
    ap.add_argument("--no-dedupe", action="store_true")
    ap.add_argument(
        "--manual-reader",
        action="append",
        default=[],
        metavar="ID",
        help="run the manual reader ID (phone, ...) with the operator on stdin; "
        "'all' for every one. Without it manual pairs are listed as needs operator",
    )
    ap.add_argument(
        "--manual-card",
        action="append",
        default=[],
        metavar="ID",
        help="run the manual card ID (a real tag): cross-check the readers",
    )
    ap.add_argument(
        "--repeat",
        type=int,
        default=1,
        metavar="N",
        help="run each case N times; a case that passes only sometimes is FLAKY",
    )
    ap.add_argument(
        "--generations",
        type=int,
        default=1,
        metavar="N",
        help="emulate the source, read it to copy 1, emulate copy 1, read it to copy "
        "2 ... copy N; copy k+1 must equal copy k (N >= 2 adds the generation stage)",
    )
    ap.add_argument(
        "--pingpong",
        type=int,
        default=0,
        metavar="N",
        help="ping-pong chain of N hops per pair: the radios swap card and reader "
        "each hop (A emulates, B reads copy 1, B emulates copy 1, A reads copy 2, "
        "...); needs both radios to read and emulate the type. Use --pair A:B",
    )
    ap.add_argument(
        "--mode",
        choices=("read", "write", "cards-clone", "cards-replay"),
        default="read",
        help="read (default): every fixture through every capable pair. write: an emulated "
        "blank copy of every writable Ultralight fixture is written by `nfc write` and "
        "compared by data page (emulated cards only). cards-clone: the attended "
        "clone of a real card into the cards directory (--cards LABEL). cards-replay: "
        "every committed card through every capable pair, judged on the host",
    )
    ap.add_argument(
        "--cards",
        action="append",
        default=[],
        metavar="LABEL",
        help="with --mode cards-clone or cards-replay: the card label "
        "([a-z0-9_]{1,32}), repeatable; cards-replay without it: every label",
    )
    ap.add_argument(
        "--cards-dir",
        default=str(REPO / "cards"),
        help="the cards directory (default REPO/cards)",
    )
    ap.add_argument("--card-type", help="the protocol of the one --cards label")
    ap.add_argument("--provenance", help="where the card came from")
    ap.add_argument(
        "--cards-record",
        action="store_true",
        help="with --mode cards-replay: write the [[replay]] tables of each card.toml",
    )
    ap.add_argument(
        "--cards-pull",
        metavar="LABEL",
        help="the only way a changed device copy reaches cards/: rewrite LABEL's dump from "
        "the copy a cards-replay case kept under --from DIR, for the one --pair; no board",
    )
    ap.add_argument(
        "--from",
        dest="from_dir",
        metavar="DIR",
        help="with --cards-pull: the results directory that holds cards-changed/",
    )
    ap.add_argument(
        "--cards-update",
        action="store_true",
        help="replace the files of a label that already exists",
    )
    ap.add_argument(
        "--write-refusal",
        action="store_true",
        help="with --mode write: also run the refusal case (a card of another UID that "
        "holds data must be refused, unchanged)",
    )
    ap.add_argument(
        "--write",
        action="store_true",
        help="write cases (needs `nfc write` on the reader board; else SKIP)",
    )
    ap.add_argument(
        "--conformance",
        action="store_true",
        help="run the DK conformance suites with twister device-testing (flashes "
        "the conformance images; runs last, then [conformance].restore)",
    )
    ap.add_argument(
        "--conformance-runs",
        type=int,
        default=1,
        help="run the conformance suites N times, restoring after each (default 1)",
    )
    ap.add_argument(
        "--conformance-only",
        action="store_true",
        help="with --conformance or --conformance-logs: run only the conformance suites",
    )
    ap.add_argument(
        "--profile",
        metavar="NAME",
        help="run the stages of this profile (--dry-run plans them; see profiles.toml)",
    )
    ap.add_argument(
        "--profiles",
        metavar="PATH",
        help="the profiles file (default scripts/hw_replay/profiles.toml)",
    )
    ap.add_argument(
        "--resume",
        action="store_true",
        help="continue a profile run: skip complete stages, rerun suspect cases",
    )
    ap.add_argument(
        "--soak-minutes",
        type=float,
        metavar="M",
        help="repeat the selected read cases for M minutes, checking kernel uptime",
    )
    ap.add_argument(
        "--soak-write",
        metavar="ID",
        help="with --soak-minutes: also run this write: case ID in every loop",
    )
    ap.add_argument(
        "--conformance-logs",
        metavar="DIR",
        help="do not run twister: parse the handler.log files under DIR",
    )
    ap.add_argument(
        "--matrix",
        action="store_true",
        help="the whole matrix: --generations 3 (at least), --write, --conformance, "
        "--manual-card all",
    )
    ap.add_argument("-v", "--verbose", action="store_true")
    args = ap.parse_args(argv)
    prev = None
    try:
        prev = signal.getsignal(signal.SIGTERM)
        signal.signal(signal.SIGTERM, _sigterm)
    except (AttributeError, ValueError):
        prev = None
    try:
        return run(args)
    finally:
        if prev is not None:
            try:
                signal.signal(signal.SIGTERM, prev)
            except (AttributeError, ValueError):
                pass


# (attribute, flag, value when not given): every flag a pull does not take; --from, --pair,
# --cards-dir, --rules, --config, --fixtures, --results, --dry-run and -v are accepted.
PULL_EXCLUDED = (
    ("mode", "--mode", "read"),
    ("profile", "--profile", None),
    ("profiles", "--profiles", None),
    ("resume", "--resume", False),
    ("soak_minutes", "--soak-minutes", None),
    ("soak_write", "--soak-write", None),
    ("conformance", "--conformance", False),
    ("conformance_runs", "--conformance-runs", 1),
    ("conformance_only", "--conformance-only", False),
    ("conformance_logs", "--conformance-logs", None),
    ("matrix", "--matrix", False),
    ("write", "--write", False),
    ("write_refusal", "--write-refusal", False),
    ("pingpong", "--pingpong", 0),
    ("generations", "--generations", 1),
    ("repeat", "--repeat", 1),
    ("only", "--only", []),
    ("case", "--case", []),
    ("board", "--board", []),
    ("caps", "--caps", None),
    ("list", "--list", False),
    ("manual_reader", "--manual-reader", []),
    ("manual_card", "--manual-card", []),
    ("card_type", "--card-type", None),
    ("provenance", "--provenance", None),
    ("cards_record", "--cards-record", False),
    ("cards_update", "--cards-update", False),
    ("no_dedupe", "--no-dedupe", False),
    ("read_timeout", "--read-timeout", 0),
)


def _cards_pull_mode(args) -> int:
    """--cards-pull LABEL --from DIR --pair C:R: no board, no results."""

    def fail(msg: str) -> int:
        print(msg, file=sys.stderr)
        return 2

    label, pairs = args.cards_pull, list(args.pair)
    ok = len(pairs) == 1 and args.from_dir and ":" in pairs[0]
    refs = pairs[0].split(":", 1) if ok else []
    if not ok or not all(re.fullmatch(r"[A-Za-z0-9_.-]+/[0-9]{1,3}", r) for r in refs):
        return fail("--cards-pull needs --from DIR and --pair CARD:READER")
    if getattr(args, "cards", None):
        return fail("--cards-pull takes no --cards")
    for attr, flag, idle in PULL_EXCLUDED:
        if getattr(args, attr, idle) != idle:
            return fail(f"--cards-pull cannot be combined with {flag}")
    cdir = Path(args.cards_dir)
    for name in (f"{label}.nfc", f"{label}.card.toml"):
        if not (LABEL.fullmatch(label) and (cdir / name).is_file()):
            return fail(f"cards/{name} not found")
    try:
        rules = Rules(load_toml(Path(args.rules)))
    except (OSError, ValueError):
        return fail("--rules: cannot be read")
    rc, out, err = pull_card(cdir, label, refs[0], refs[1], args.from_dir, rules)
    sys.stdout.write(out)
    sys.stderr.write(err)
    return rc


PORT_ENV = "NFC_DK_PORT_"


def apply_port_overrides(cfg: dict, environ=None) -> dict:
    """Give each [[board]] the serial port of `NFC_DK_PORT_<ID>` when that is set.

    The shipped boards.toml holds a placeholder port; the real one comes from the
    environment (for dk0: NFC_DK_PORT_DK0=/dev/tty.usbmodem...).
    """
    env = os.environ if environ is None else environ
    for b in cfg.get("board", []):
        port = env.get(PORT_ENV + str(b.get("id", "")).upper())
        if port:
            b["port"] = port
    return cfg


def load_boards(path) -> dict:
    """boards.toml with the port overrides of the environment applied."""
    return apply_port_overrides(load_toml(Path(path)))


def run(args, shells=None) -> int:
    if getattr(args, "cards_pull", None) is not None:
        return _cards_pull_mode(args)
    cfg = load_boards(args.config)
    rules = Rules(load_toml(Path(args.rules)))
    pairs = []
    for p in args.pair:
        if ":" not in p:
            print(f"--pair {p!r}: expected CARD:READER", file=sys.stderr)
            return 2
        pairs.append(tuple(p.split(":", 1)))
    profile_run = getattr(args, "profile", None) and not getattr(
        args, "_profile_stage", False
    )
    bad = None if profile_run else _cards_args_error(args)
    if bad:
        print(bad, file=sys.stderr)
        return 2
    if getattr(args, "resume", False) and not getattr(args, "profile", None):
        print("--resume needs --profile", file=sys.stderr)
        return 2
    if profile_run:
        return run_profile_mode(args, cfg, rules, shells)
    if getattr(args, "case", None) and args.only:
        print("--case and --only cannot be combined", file=sys.stderr)
        return 2
    if getattr(args, "case", None) and getattr(args, "write", False):
        print("--case does not apply to --write; use --mode write", file=sys.stderr)
        return 2
    if not args.dry_run and not args.list and not args.results:
        print("--results DIR is required for a run", file=sys.stderr)
        return 2
    if getattr(args, "matrix", False):
        args.generations = max(3, int(getattr(args, "generations", 1) or 1))
        args.write = True
        args.conformance = True
        if not args.manual_card:
            args.manual_card = ["all"]
    n_gen = int(getattr(args, "generations", 1) or 1)
    n_pp = int(getattr(args, "pingpong", 0) or 0)
    for wid in getattr(args, "case", None) or []:
        kind = chain_case_kind(wid)
        if kind == "pingpong" and n_pp < 2:
            print(f"--case {wid} needs --pingpong N (N >= 2)", file=sys.stderr)
            return 2
        if kind == "generation" and n_gen < 2:
            print(f"--case {wid} needs --generations N (N >= 2)", file=sys.stderr)
            return 2
    do_conf = bool(
        getattr(args, "conformance", False) or getattr(args, "conformance_logs", None)
    )
    conf_runs = int(getattr(args, "conformance_runs", 1) or 1)
    if getattr(args, "conformance_runs", 1) < 1:
        print("--conformance-runs must be >= 1", file=sys.stderr)
        return 2
    if getattr(args, "conformance_runs", 1) != 1 and not do_conf:
        print(
            "--conformance-runs needs --conformance or --conformance-logs",
            file=sys.stderr,
        )
        return 2
    if getattr(args, "conformance_only", False) and not do_conf:
        print(
            "--conformance-only needs --conformance or --conformance-logs",
            file=sys.stderr,
        )
        return 2
    conf_expected = {}
    if do_conf:
        ep = Path(cfg.get("conformance", {}).get("expected", "conformance.toml"))
        conf_expected = load_toml(ep if ep.is_absolute() else CFG_DIR / ep)

    soak_minutes = getattr(args, "soak_minutes", None)
    soak_write = getattr(args, "soak_write", None)
    if soak_write and not soak_minutes:
        print("--soak-write needs --soak-minutes", file=sys.stderr)
        return 2
    if soak_minutes is not None and float(soak_minutes) < 0:
        print("--soak-minutes must be >= 0", file=sys.stderr)
        return 2
    if soak_minutes and getattr(args, "mode", "read") != "read":
        print("--soak-minutes needs --mode read", file=sys.stderr)
        return 2
    if soak_write and not str(soak_write).startswith("write:"):
        print("--soak-write needs a write: case ID", file=sys.stderr)
        return 2
    if soak_write:
        kind, name, _, _ = parse_case_id(str(soak_write))
        rels = {f.rel for f in load_fixtures(Path(args.fixtures))}
        if kind != "write" or name not in rels:
            print(f"no case matches --soak-write {soak_write}", file=sys.stderr)
            return 4
    own = False
    if args.dry_run:
        if args.caps:
            radios = caps_from_json(json.loads(Path(args.caps).read_text()))
        else:
            radios = [
                Radio(b["id"], r["index"], r.get("name", "?"))
                for b in cfg["board"]
                for r in b.get("radio", [])
            ]
            print(
                "(no --caps: capabilities unknown, run --list or a real run first; "
                "showing configured radios only)"
            )
    else:
        try:
            if shells is None:
                shells = _open_shells_for(args, cfg)
                own = True
            radios = _discover_for_planning(args, cfg, shells)
        except OSError as ex:  # a port that fails (pyserial's SerialException is an OSError)
            print(
                f"PROBLEM cannot talk to the boards: {type(ex).__name__}: {ex}",
                file=sys.stderr,
            )
            if own:
                for s in shells.values():
                    try:
                        s.t.close()
                    except Exception:  # noqa: BLE001 - the port is already failing
                        pass
            return 3
    if getattr(args, "mode", "read") in ("cards-clone", "cards-replay"):
        try:
            if args.mode == "cards-replay":
                return _cards_replay_mode(args, cfg, rules, radios, shells, pairs)
            if args.dry_run:
                return _plan_cards_clone_mode(args, cfg, radios)
            return _run_cards_clone_mode(args, cfg, rules, radios, shells)
        finally:
            if own:
                for s in shells.values():
                    s.t.close()
    mreaders, mcards = manual_parties(cfg)
    board_radios = list(radios)
    radios = radios + mreaders
    problems = [] if args.dry_run else check_radios(board_radios, cfg, shells)
    try:
        if args.list:
            print_caps(radios, cfg)
            if args.results:
                out = Path(args.results)
                out.mkdir(parents=True, exist_ok=True)
                (out / "capabilities.json").write_text(
                    json.dumps(caps_to_json(radios), indent=1)
                )
            for pr in problems:
                print("PROBLEM " + pr, file=sys.stderr)
            return 3 if problems else 0
        if problems:
            for pr in problems:
                print("PROBLEM " + pr, file=sys.stderr)
            return 3
        fixtures = load_fixtures(Path(args.fixtures))
        write_mode = getattr(args, "mode", "read") == "write"
        cases = (plan_write if write_mode else plan)(
            fixtures,
            radios,
            rules,
            Coupling(cfg),
            cfg,
            args.only,
            pairs,
            not args.no_dedupe,
        )
        if getattr(args, "conformance_only", False):
            cases = []
        want = list(getattr(args, "case", None) or [])
        wrf = bool(getattr(args, "write_refusal", False))

        def row_id(kind: str, c: Case) -> str:
            return case_id(
                {
                    "case_kind": kind,
                    "fixture": c.fixture.rel,
                    "card": c.card.id if c.card else "-",
                    "reader": c.reader.id if c.reader else "-",
                }
            )

        def selected(kind: str, c: Case) -> bool:
            return not want or row_id(kind, c) in want

        def rsel(kind: str, r: Result) -> bool:
            if not want:
                return True
            return (
                case_id(
                    {
                        "case_kind": kind,
                        "fixture": r.fixture,
                        "card": r.card,
                        "reader": r.reader,
                    }
                )
                in want
            )

        if want:
            planned: set = set()
            for c in cases:
                if not (c.card and c.reader):
                    continue
                if write_mode:
                    planned.add(row_id("write", c))
                    if wrf:
                        planned.add(row_id("write-refusal", c))
                else:
                    planned.add(row_id("read", c))
                    if n_gen >= 2:
                        planned.add(row_id("generation", c))
                    if n_pp >= 2:
                        planned.add(row_id("pingpong", c))
            missing = [wid for wid in want if wid not in planned]
            if missing:
                for wid in missing:
                    print(f"no case matches --case {wid}", file=sys.stderr)
                return 4
        want_mr = set(getattr(args, "manual_reader", None) or [])
        want_mc = set(getattr(args, "manual_card", None) or [])
        if "all" in want_mr:
            want_mr = {m.name for m in mreaders}
        args.planned = (
            _case_ids(
                cases,
                "write" if write_mode else "read",
                want,
                n_gen=n_gen,
                n_pp=n_pp,
                rules=rules if (write_mode and wrf) else None,
            )
            or []
        )
        planned_hook = getattr(args, "planned_hook", None)
        if (
            planned_hook is not None
            and args.planned
            and not (getattr(args, "soak_minutes", None) and not args.dry_run)
        ):
            planned_hook(args.planned)
        if getattr(args, "soak_minutes", None) and not args.dry_run:
            wc = None
            if soak_write:
                wc = _find_write_case(soak_write, fixtures, radios, rules, cfg)
                if wc is None:
                    print(
                        f"no case matches --soak-write {soak_write}",
                        file=sys.stderr,
                    )
                    return 4
            soak_ids = (
                _case_ids(
                    cases,
                    "read",
                    want,
                    n_gen=n_gen,
                    n_pp=n_pp,
                )
                or []
            )
            if wc is not None:
                soak_ids.append(
                    case_id(
                        {
                            "case_kind": "write",
                            "fixture": wc.fixture.rel,
                            "card": wc.card.id,
                            "reader": wc.reader.id,
                        }
                    )
                )
            if planned_hook is not None and soak_ids:
                planned_hook(soak_ids)
            return _run_soak(args, shells, cfg, rules, wc)
        if args.dry_run:
            print_plan(cases)
            for mc in mcards:
                print(
                    f"MANUAL CARD {mc['id']} [{mc['protocol']}]: readers "
                    + ", ".join(
                        r.id for r in board_radios if r.can(mc["protocol"], "read")
                    )
                )
            return 0
        results = list(getattr(args, "resume_keep", []) or [])
        conformance: list[dict] = []
        total = len([c for c in cases if not c.skip])
        started_epoch = common._wall_now()
        started = _fmt_ts(started_epoch)
        try:
            rules_sha = hashlib.sha256(Path(args.rules).read_bytes()).hexdigest()
        except OSError:
            rules_sha = None

        def write_all(final: bool = False) -> None:
            ended_epoch = common._wall_now() if final else None
            meta = {
                "started": started,
                "started_epoch": started_epoch,
                "ended": _fmt_ts(ended_epoch) if ended_epoch is not None else None,
                "ended_epoch": ended_epoch,
                "partial": not final,
                "commit": _commit(),
                "argv": list(sys.argv[1:]),
                "rules_file": str(args.rules),
                "rules_sha256": rules_sha,
                "radios": caps_to_json(radios),
                "profile": getattr(args, "profile", None),
                "stage": getattr(args, "stage", None),
            }
            order = getattr(args, "resume_order", None)
            ordered = results
            if order is not None:
                index = {cid: i for i, cid in enumerate(order)}
                ordered = sorted(
                    results,
                    key=lambda r: index.get(
                        case_id(
                            {
                                "case_kind": r.case_kind,
                                "fixture": r.fixture,
                                "card": r.card,
                                "reader": r.reader,
                            }
                        ),
                        len(order),
                    ),
                )
            write_reports(
                Path(args.results),
                ordered,
                meta,
                rules,
                conformance,
                superseded=getattr(args, "resume_superseded", None),
                resume=order is not None,
            )
            (Path(args.results) / "capabilities.json").write_text(
                json.dumps(caps_to_json(radios), indent=1)
            )

        def stamp(res: "Result", t0: float) -> None:
            if res.t_start is None:
                res.t_start = t0
            if res.t_end is None:
                res.t_end = max(common._wall_now(), res.t_start)

        resume_want = getattr(args, "resume_want", None)
        try:
            n = 0
            n_rep = max(1, int(getattr(args, "repeat", 1) or 1))
            if write_mode:
                for c in cases:
                    if c.skip:
                        results.append(
                            Result(
                                c.fixture.rel,
                                c.proto,
                                "-",
                                "-",
                                "SKIP",
                                c.skip,
                                kind="write",
                            )
                        )
                        stamp(results[-1], common._wall_now())
                        write_all()
                        continue
                    if (
                        write_mode
                        and not selected("write-refusal", c)
                        and not selected("write", c)
                    ):
                        continue
                    for refusal in (
                        (False, True)
                        if getattr(args, "write_refusal", False)
                        else (False,)
                    ):
                        if not selected("write-refusal" if refusal else "write", c):
                            continue
                        if (
                            resume_want is not None
                            and row_id("write-refusal" if refusal else "write", c)
                            not in resume_want
                        ):
                            continue
                        w_t0 = common._wall_now()
                        outs = []
                        for k in range(1, n_rep + 1):
                            common.hb(
                                f"{'write-refusal' if refusal else 'write'}:"
                                f"{c.fixture.rel}@{c.card.id},{c.reader.id} "
                                f"rep {k}/{n_rep}"
                            )
                            one = run_write_mode_case(
                                c, shells, rules, cfg, args, refusal
                            )
                            outs.append(one)
                            if one.verdict == "SKIP":
                                break  # deterministic: not a flaky row
                        r = common.merge_repeats(outs)
                        stamp(r, w_t0)
                        print(
                            f"[write{'-refusal' if refusal else ''}] {r.fixture} "
                            f"{r.card}->{r.reader}: {r.verdict} {r.summary}",
                            flush=True,
                        )
                        results.append(r)
                        write_all()
                cases = []
            for c in cases:
                if c.skip:
                    results.append(
                        Result(c.fixture.rel, c.proto, "-", "-", "SKIP", c.skip)
                    )
                    if want:
                        continue
                    stamp(results[-1], common._wall_now())
                    write_all()
                    continue
                if c.reader.manual and c.reader.name not in want_mr:
                    results.append(
                        Result(
                            c.fixture.rel,
                            c.proto,
                            c.card.id,
                            c.reader.id,
                            "SKIP",
                            f"needs operator (--manual-reader {c.reader.name})",
                        )
                    )
                    stamp(results[-1], common._wall_now())
                    write_all()
                    continue
                read_wanted = (not want or selected("read", c)) and (
                    resume_want is None or row_id("read", c) in resume_want
                )
                gen_wanted = (
                    n_gen >= 2 and not c.reader.manual and selected("generation", c)
                ) and (resume_want is None or row_id("generation", c) in resume_want)
                pp_wanted = (
                    n_pp >= 2 and not c.reader.manual and selected("pingpong", c)
                ) and (resume_want is None or row_id("pingpong", c) in resume_want)
                if not (read_wanted or gen_wanted or pp_wanted):
                    continue
                if read_wanted:
                    n += 1
                    r_t0 = common._wall_now()
                    if c.reader.manual:
                        r = run_manual_reader_case(c, shells, rules, cfg, args)
                    else:
                        outs = []
                        for k in range(1, n_rep + 1):
                            common.hb(
                                f"read:{c.fixture.rel}@{c.card.id},{c.reader.id} "
                                f"rep {k}/{n_rep}"
                            )
                            outs.append(run_case(c, shells, rules, cfg, args))
                        r = common.merge_repeats(outs)
                    stamp(r, r_t0)
                    print(
                        f"[{n}/{total}] {r.fixture} {r.card}->{r.reader}: {r.verdict} {r.summary}",
                        flush=True,
                    )
                    results.append(r)
                if gen_wanted:
                    g_t0 = common._wall_now()
                    g_outs = []
                    for k in range(1, n_rep + 1):
                        common.hb(
                            f"generation:{c.fixture.rel}@{c.card.id},{c.reader.id} "
                            f"rep {k}/{n_rep}"
                        )
                        g_outs.append(
                            run_generation_case(c, shells, rules, cfg, args, n_gen)
                        )
                    g = common.merge_repeats(g_outs)
                    stamp(g, g_t0)
                    print(
                        f"[gen] {g.fixture} {g.card}->{g.reader}: {g.verdict} {g.summary}",
                        flush=True,
                    )
                    results.append(g)
                if pp_wanted:
                    p_t0 = common._wall_now()
                    if c.card.can(c.proto, "read") and c.reader.can(c.proto, "emulate"):
                        p_outs = []
                        for k in range(1, n_rep + 1):
                            common.hb(
                                f"pingpong:{c.fixture.rel}@{c.card.id},{c.reader.id} "
                                f"rep {k}/{n_rep}"
                            )
                            p_outs.append(
                                run_pingpong_case(c, shells, rules, cfg, args, n_pp)
                            )
                        p = common.merge_repeats(p_outs)
                    else:
                        p = Result(
                            c.fixture.rel,
                            c.proto,
                            c.card.id,
                            c.reader.id,
                            "SKIP",
                            "ping-pong needs both radios to read and emulate "
                            f"{c.proto}",
                            kind="pingpong",
                        )
                    stamp(p, p_t0)
                    print(
                        f"[pingpong] {p.fixture} {p.card}<->{p.reader}: {p.verdict} "
                        f"{p.summary}",
                        flush=True,
                    )
                    results.append(p)
                write_all()
            for mc in mcards:
                if mc["id"] not in want_mc and "all" not in want_mc:
                    results.append(
                        Result(
                            mc["id"],
                            mc["protocol"],
                            f"manual/{mc['id']}",
                            "-",
                            "SKIP",
                            f"needs operator (--manual-card {mc['id']})",
                            kind="real",
                        )
                    )
                    stamp(results[-1], common._wall_now())
                    write_all()
                    continue
                mc_t0 = common._wall_now()
                for r in run_manual_card(mc, board_radios, shells, rules, cfg, args):
                    if not rsel("real", r):
                        continue
                    stamp(r, mc_t0)
                    print(
                        f"[real] {r.fixture} {r.card}->{r.reader}: {r.verdict} {r.summary}",
                        flush=True,
                    )
                    results.append(r)
                    write_all()
            if getattr(args, "write", False):
                can_write: dict = {}
                wglobs = cfg.get("write", {}).get("fixtures", [])
                wcases = (
                    plan(
                        fixtures,
                        radios,
                        rules,
                        Coupling(cfg),
                        cfg,
                        wglobs,
                        pairs,
                        not args.no_dedupe,
                    )
                    if wglobs
                    else []
                )
                for c in wcases:
                    if (
                        c.skip
                        or c.reader.manual
                        or (args.only and not _selected(c.fixture, args.only))
                    ):
                        continue
                    wc_t0 = common._wall_now()
                    r = run_write_case(c, shells, rules, cfg, args, can_write)
                    stamp(r, wc_t0)
                    print(
                        f"[write] {r.fixture} {r.card}->{r.reader}: {r.verdict} {r.summary}",
                        flush=True,
                    )
                    results.append(r)
                    write_all()
                if not wglobs:
                    results.append(
                        Result(
                            "-",
                            None,
                            "-",
                            "-",
                            "SKIP",
                            "no [write] fixtures in the config",
                            kind="write",
                        )
                    )
                    stamp(results[-1], common._wall_now())
                    write_all()
            if do_conf:
                serials = {b["id"]: b.get("port", "") for b in cfg["board"]}
                if own and not getattr(args, "conformance_logs", None):
                    for (
                        sh
                    ) in shells.values():  # twister needs the serial port to itself
                        sh.t.close()
                    own = False
                    shells = {}
                live = not getattr(args, "conformance_logs", None)
                conf_cfg = cfg.get("conformance", {})
                restore = conf_cfg.get("restore")
                settle = float(conf_cfg.get("restore_settle_s", 0))
                logs_dir = getattr(args, "conformance_logs", None)
                out_root = Path(conf_cfg.get("out", "twister-out/hwm"))
                if not out_root.is_absolute() and not logs_dir:
                    out_root = REPO / out_root
                runner = getattr(args, "conf_run", None) or common._run_process
                factory = getattr(args, "shell_factory", None) or open_shells
                conformance = [dict(c) for c in getattr(args, "resume_conf", []) or []]

                def restore_row(msg: str, k: int, t0: float) -> dict:
                    row = _conf_error("restore", msg)
                    row["run"] = k
                    row["t_start"] = t0
                    row["t_end"] = common._wall_now()
                    return row

                want_runs = getattr(args, "resume_runs", None)
                for k in range(1, conf_runs + 1):
                    if want_runs is not None and k not in want_runs:
                        continue
                    run_dir = out_root / f"run-{k}" if live and not logs_dir else None
                    try:
                        for suite in conf_cfg.get("suite", []):
                            sub_cfg = {
                                **cfg,
                                "conformance": {**conf_cfg, "suite": [suite]},
                            }
                            t_start = common._wall_now()
                            rows = run_conformance(
                                sub_cfg,
                                conf_expected,
                                args,
                                serials,
                                out_dir=run_dir,
                                search_root=run_dir
                                if run_dir is not None
                                else (Path(logs_dir) if logs_dir else None),
                                run_k=k,
                                runs_n=conf_runs,
                            )
                            t_end = common._wall_now()
                            for row in rows:
                                row["run"] = k
                                row["t_start"] = t_start
                                row["t_end"] = t_end
                            conformance.extend(rows)
                            write_all()
                    except BaseException:
                        if restore and live:
                            rc2, _ = runner(
                                [str(x) for x in restore], {}, str(REPO), 600.0
                            )
                            print(f"[conformance] restore image: rc {rc2}", flush=True)
                        raise
                    if not (restore and live):
                        continue
                    r_t0 = common._wall_now()
                    rc2, _ = runner([str(x) for x in restore], {}, str(REPO), 600.0)
                    print(f"[conformance] restore image: rc {rc2}", flush=True)
                    if rc2 != 0:
                        conformance.append(
                            restore_row(f"restore command exited {rc2}", k, r_t0)
                        )
                        write_all()
                        break
                    if settle > 0:
                        _settle_sleep(settle)
                    try:
                        fresh = factory(cfg, args.board, args)
                    except OSError as ex:
                        conformance.append(
                            restore_row(
                                "radios not ready after restore: cannot reopen "
                                f"shells: {type(ex).__name__}",
                                k,
                                r_t0,
                            )
                        )
                        write_all()
                        break
                    problems = check_radios(discover_all(fresh, cfg), cfg, fresh)
                    for sh in fresh.values():
                        try:
                            sh.t.close()
                        except Exception:  # noqa: BLE001
                            pass
                    if problems:
                        conformance.append(
                            restore_row(
                                "radios not ready after restore: "
                                + "; ".join(problems),
                                k,
                                r_t0,
                            )
                        )
                        write_all()
                        break
                if live and not restore:
                    warn = restore_warning(cfg)
                    print("WARNING " + warn, file=sys.stderr)
                    row = _conf_error("restore", warn)
                    row["run"] = conf_runs
                    row["t_start"] = common._wall_now()
                    row["t_end"] = common._wall_now()
                    conformance.append(row)
                    write_all()
                for cf in conformance:
                    print(
                        f"[conformance] {cf['id']}: {cf['verdict']} {cf['summary']}",
                        flush=True,
                    )
                    write_all()
        except BaseException:
            for (
                sh
            ) in shells.values():  # interrupted: leave the boards clean, keep the table
                _quiet_cleanup(sh)
            write_all()
            raise
        write_all(final=True)
        print(f"report: {Path(args.results) / 'report.md'}")
        executed = [r for r in results if r.verdict != "SKIP"]
        if not executed and not conformance:
            print(
                "no case was executed (check --only / --pair, capabilities and coupling)",
                file=sys.stderr,
            )
            return 4
        return (
            1
            if (any(r.verdict in BAD for r in results) or conformance_bad(conformance))
            else 0
        )
    finally:
        if own:
            for s in shells.values():
                s.t.close()


def _cards_args_error(args) -> str | None:
    """The stderr line of a bad --cards argument combination, else None."""
    mode = getattr(args, "mode", "read")
    labels = list(getattr(args, "cards", None) or [])
    for label in labels:
        if not LABEL.fullmatch(label):
            return f"--cards '{label}': label must match [a-z0-9_]{{1,32}}"
    if mode == "cards-clone" and not labels:
        return "--mode cards-clone needs --cards LABEL"
    if getattr(args, "card_type", None) and len(labels) != 1:
        return "--card-type needs exactly one --cards"
    if labels and mode not in ("cards-clone", "cards-replay"):
        return "--cards needs --mode cards-clone or cards-replay"
    return None


def _plan_cards_clone_mode(args, cfg, radios) -> int:
    """--mode cards-clone --dry-run: print the planned IDs."""
    args.stamp = {"commit": _commit(), "date": _today()}
    try:
        cases = plan_cards_clone(
            args.cards, args.cards_dir, radios, cfg, getattr(args, "card_type", None)
        )
    except CardsArgError as exc:
        print(exc, file=sys.stderr)
        return 2
    ids = planned_ids(cases)
    print(f"cards-clone: {len(ids)} planned")
    for cid in ids:
        print(f"  {cid}")
    return 0


def _run_cards_clone_mode(args, cfg, rules, radios, shells) -> int:
    """--mode cards-clone: read each label on its readers, write cards/."""
    args.stamp = {"commit": _commit(), "date": _today()}
    try:
        cases = plan_cards_clone(
            args.cards, args.cards_dir, radios, cfg, getattr(args, "card_type", None)
        )
    except CardsArgError as exc:
        print(exc, file=sys.stderr)
        return 2
    problems = check_radios(radios, cfg, shells)
    for pr in problems:
        print("PROBLEM " + pr, file=sys.stderr)
    if problems:
        return 3
    t0 = common._wall_now()
    try:
        results = run_card_clone(cases, shells, rules, cfg, args, args.stamp)
    except BaseException:
        for sh in shells.values():  # interrupted: leave the boards clean
            _quiet_cleanup(sh)
        raise
    t1 = max(common._wall_now(), t0)
    for r in results:
        r.t_start, r.t_end = t0, t1
        print(f"[real] {r.fixture} {r.card}->{r.reader}: {r.verdict} {r.summary}")
    meta = {
        "started": _fmt_ts(t0),
        "started_epoch": t0,
        "ended": _fmt_ts(t1),
        "ended_epoch": t1,
        "partial": False,
        "commit": args.stamp["commit"],
        "argv": list(sys.argv[1:]),
        "rules_file": str(args.rules),
        "rules_sha256": hashlib.sha256(Path(args.rules).read_bytes()).hexdigest(),
        "radios": caps_to_json(radios),
        "profile": getattr(args, "profile", None),
        "stage": getattr(args, "stage", None),
    }
    write_reports(Path(args.results), results, meta, rules)
    print(f"report: {Path(args.results) / 'report.md'}")
    if not [r for r in results if r.verdict != "SKIP"]:
        print(
            "no case was executed (check --only / --pair, capabilities and coupling)",
            file=sys.stderr,
        )
        return 4
    return 1 if any(r.verdict in BAD for r in results) else 0


def _cards_replay_mode(args, cfg, rules, radios, shells, pairs) -> int:
    """--mode cards-replay: every committed card through every capable pair."""
    stamp = {"commit": _commit(), "date": _today()}
    labels = list(args.cards or []) or card_labels(args.cards_dir)
    try:
        cases = plan_cards_replay(labels, args.cards_dir, radios, rules, cfg, pairs)
    except (CardsArgError, ValueError) as exc:
        print(exc, file=sys.stderr)
        return 2
    if args.dry_run:
        ids = card_ids(cases)
        print(f"cards-replay: {len(ids)} planned")
        for cid in ids:
            print(f"  {cid}")
        return 0
    problems = check_radios(radios, cfg, shells)
    for pr in problems:
        print("PROBLEM " + pr, file=sys.stderr)
    if problems:
        return 3
    t0 = common._wall_now()
    try:
        results = run_card_replay_verify(cases, shells, rules, cfg, args)
    except BaseException:
        for sh in shells.values():  # interrupted: leave the boards clean
            _quiet_cleanup(sh)
        raise
    t1 = max(common._wall_now(), t0)
    for r in results:
        r.t_start, r.t_end = t0, t1
        print(
            f"[{r.case_kind}] {r.fixture} {r.card}->{r.reader}: {r.verdict} {r.summary}"
        )
    meta = {
        "started": _fmt_ts(t0),
        "started_epoch": t0,
        "ended": _fmt_ts(t1),
        "ended_epoch": t1,
        "partial": False,
        "commit": stamp["commit"],
        "argv": list(sys.argv[1:]),
        "rules_file": str(args.rules),
        "rules_sha256": hashlib.sha256(Path(args.rules).read_bytes()).hexdigest(),
        "radios": caps_to_json(radios),
        "profile": getattr(args, "profile", None),
        "stage": getattr(args, "stage", None),
    }
    write_reports(Path(args.results), results, meta, rules)
    print(f"report: {Path(args.results) / 'report.md'}")
    errors = []
    if getattr(args, "cards_record", False):
        errors = record_replays(results, radios, args.cards_dir, stamp)
        for ln in errors:
            print(ln, file=sys.stderr)
    if not [r for r in results if r.verdict != "SKIP"]:
        print(
            "no case was executed (check --cards / --pair, capabilities and coupling)",
            file=sys.stderr,
        )
        return 4
    return 1 if errors or any(r.verdict in BAD for r in results) else 0


def _today() -> str:
    return time.strftime("%Y-%m-%d")


def _commit() -> str:
    try:
        return (
            subprocess.run(
                ["git", "rev-parse", "--short", "HEAD"],
                cwd=REPO,
                capture_output=True,
                text=True,
                timeout=5,
            ).stdout.strip()
            or "?"
        )
    except Exception:  # noqa: BLE001
        return "?"


if __name__ == "__main__":
    sys.exit(main())
