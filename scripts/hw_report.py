#!/usr/bin/env python3
# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later
"""Hardware test report: case IDs, failures, suspect rows and criteria 2-3.

Reads every results.json (v2; `superseded` rows are ignored) and campaign.json
under the given directories. Sections not yet implemented print a `pending`
placeholder.
"""

import argparse
import json
import os
import re
import subprocess
import sys
import tomllib
from collections import defaultdict
from datetime import date
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from nfchw.ids import case_id, parse_case_id  # noqa: E402
from nfchw.rules import Rules, load_toml  # noqa: E402
from nfchw.support import (  # noqa: E402
    RADIOS,
    parse_suites_log,
    render_matrix_toml,
    render_readme_block,
    render_support_md,
    replace_readme_block,
    support_matrix,
)

CFG_DIR = Path(__file__).resolve().parent / "hw_replay"
REPO_DIR = Path(__file__).resolve().parent.parent
# The SKIP of a case no coupled radio pair can run: what a radio that lost a protocol leaves.
CAPABILITY_SKIP = "no capable coupled pair"
EVIDENCE_NAME = re.compile(r"\d{4}-\d{2}-\d{2}-.+-[0-9a-f]{7}\.json")

__all__ = ["case_id", "parse_case_id", "main"]

HEADINGS = [
    "Verdict",
    "Radio x protocol",
    "New failures",
    "Known failures",
    "Suspect rows",
    "Rows",
    "Chains",
    "Conformance",
    "Soak",
    "Time",
    "Not run",
]
CRITERIA = [
    (1, "last wrapper invocation completed"),
    (2, "no planned case left unrun"),
    (3, "no new failure, unexpected SKIP or suspect row"),
    (4, "conformance runs all pass"),
    (5, "soak uptime rises, read time steady"),
]
ROLE_ORDER = ("R", "E", "W")
BAD = ("FAIL", "FAIL-READ", "FAIL-WRITE", "ERROR", "FLAKY")
LEGEND = (
    "R = read (radio was the reader), E = emulate (radio was the card), "
    "W = write (radio wrote); known failures, suspect rows and chain rows "
    "(pingpong, generation) excluded."
)


def row_case_id(row: dict) -> str:
    ck = _case_kind(row)
    return case_id(
        {
            "case_kind": ck,
            "fixture": row.get("fixture"),
            "card": row.get("card"),
            "reader": row.get("reader"),
        }
    )


def _case_kind(row: dict) -> str:
    ck = row.get("case_kind")
    if ck:
        return ck
    if row.get("kind") == "replay":
        return "read"
    return row.get("kind") or "read"


def passes_runs(row: dict) -> tuple[int, int]:
    rep = row.get("repeats") or {}
    runs = int(rep.get("runs", 1))
    if "pass" in rep:
        pas = int(rep["pass"])
    else:
        pas = 1 if row.get("verdict") in ("PASS", "PASS-EXPECTED") else 0
    return pas, runs


def _cell(pas: int, runs: int) -> str:
    pct = (100.0 * pas / runs) if runs else 0.0
    return f"{pas}/{runs} ({pct:.1f}%)"


def _windows(root: Path):
    wins = []
    for path in sorted(root.rglob("run.*.json")):
        try:
            data = json.loads(path.read_text())
            if not isinstance(data, dict):
                continue
            tick = float(data.get("tick_s", 5.0))
            for event in data.get("sleep_events") or []:
                wins.append((float(event["start"]), float(event["end"]), tick))
        except (OSError, json.JSONDecodeError, KeyError, TypeError, ValueError):
            continue
    return wins


def _suspect(row: dict, windows):
    t_start, t_end = row.get("t_start"), row.get("t_end")
    if t_start is None or t_end is None:
        return None
    for start, end, tick in windows:
        if t_start <= end + 2 * tick and t_end >= start - 2 * tick:
            return (start, end)
    return None


def scan(dirs, rules: Rules):
    files = []
    malformed = []
    names: dict = {}
    totals: dict = defaultdict(lambda: [0, 0])
    entries = []
    skips = []
    skip_rows = []
    stages = []
    profiles = set()
    commits = set()
    started = []
    cells: dict = defaultdict(lambda: defaultdict(lambda: defaultdict(lambda: [0, 0])))
    chains = []
    confs = []
    soaks = []
    campaigns = []
    candidates = []
    windows = []
    for arg in dirs:
        root = Path(arg)
        windows += _windows(root)
        candidates += list(root.rglob("results.json")) + list(
            root.rglob("campaign.json")
        )
    for path in sorted(set(candidates)):
        rel = str(path)
        try:
            data = json.loads(path.read_text())
            if not isinstance(data, dict):
                raise ValueError("not an object")
            if path.name == "campaign.json":
                if data.get("profile"):
                    profiles.add(data["profile"])
                camp_stages = [
                    s for s in data.get("stages") or [] if isinstance(s, dict)
                ]
                stages.extend(camp_stages)
                campaigns.append({"root": str(path.parent), "stages": camp_stages})
                continue
            if "schema_version" not in data:
                malformed.append(f"{rel}: unsupported format (v1)")
                continue
            results = data.get("results")
            if not isinstance(results, list):
                raise ValueError("no results")
            for row in results:
                if not isinstance(row, dict) or "verdict" not in row:
                    raise ValueError("bad row")
            meta = data.get("meta") or {}
            radios = meta.get("radios") or {}
            for rid, rc in radios.items():
                if isinstance(rc, dict) and rc.get("name"):
                    names[rid] = rc["name"]
            if meta.get("profile"):
                profiles.add(meta["profile"])
            if meta.get("commit"):
                commits.add(meta["commit"])
            if meta.get("started"):
                started.append(meta["started"])
            schema = int(data["schema_version"])
            files.append(
                {
                    "path": rel,
                    "schema": schema,
                    "executed": sum(1 for r in results if r.get("verdict") != "SKIP"),
                    "skipped": sum(1 for r in results if r.get("verdict") == "SKIP"),
                    "superseded": len(data.get("superseded") or []),
                }
            )
            for row in results:
                cid = row_case_id(row)
                ck_row = _case_kind(row)
                if ck_row in ("generation", "pingpong"):
                    chains.append(
                        {
                            "case_id": cid,
                            "length": _chain_length(row.get("summary")),
                            "verdict": row.get("verdict"),
                            "summary": row.get("summary") or "",
                            "dir": str(path.parent),
                        }
                    )
                if row.get("verdict") == "SKIP":
                    skips.append({"case_id": cid, "summary": row.get("summary") or ""})
                    skip_rows.append({"cid": cid, "row": row})
                    continue
                pas, runs = passes_runs(row)
                totals[cid][0] += pas
                totals[cid][1] += runs
                window = _suspect(row, windows)
                known = None if window else rules.known_tag(row, radios)
                bad = row.get("verdict") in BAD
                entries.append(
                    {
                        "cid": cid,
                        "row": row,
                        "pass": pas,
                        "runs": runs,
                        "dir": str(path.parent),
                        "window": window,
                        "known": known,
                        "bad": bad,
                    }
                )
                if window or known:
                    continue
                ck = _case_kind(row)
                if ck in ("generation", "pingpong", "real"):
                    continue
                proto = row.get("proto") or "-"
                card, reader = row.get("card") or "-", row.get("reader") or "-"
                if ck in ("read", "card-replay"):
                    if "/" in card and not str(card).startswith("manual/"):
                        c = cells[proto][card]["E"]
                        c[0] += pas
                        c[1] += runs
                    if "/" in reader and not str(reader).startswith("manual/"):
                        c = cells[proto][reader]["R"]
                        c[0] += pas
                        c[1] += runs
                elif ck in ("write", "write-refusal"):
                    if "/" in reader and not str(reader).startswith("manual/"):
                        c = cells[proto][reader]["W"]
                        c[0] += pas
                        c[1] += runs
            meta = data.get("meta") or {}
            if meta.get("uptime_ms") is not None:
                soaks.append(
                    {
                        "dir": str(path.parent),
                        "started_epoch": meta.get("started_epoch"),
                        "uptime_ms": meta.get("uptime_ms"),
                        "rows": [r for r in results if isinstance(r, dict)],
                    }
                )
            for row in data.get("sections", {}).get("conformance") or []:
                if isinstance(row, dict):
                    confs.append(
                        {
                            "dir": str(path.parent),
                            "row": row,
                        }
                    )
        except (OSError, ValueError, json.JSONDecodeError):
            malformed.append(rel)
    return {
        "files": files,
        "malformed": malformed,
        "names": names,
        "totals": totals,
        "entries": entries,
        "skips": skips,
        "skip_rows": skip_rows,
        "stages": stages,
        "profiles": profiles,
        "commits": commits,
        "started": started,
        "cells": cells,
        "chains": chains,
        "confs": confs,
        "soaks": soaks,
        "campaigns": campaigns,
    }


def _bad_runs(entry):
    rep = entry["row"].get("repeats") or {}
    runs = rep.get("bad") or []
    if runs:
        return [f"{b.get('verdict')} {b.get('summary')}" for b in runs]
    return [f"{entry['row'].get('verdict')} {entry['row'].get('summary') or ''}"]


def _chain_length(summary):
    text = summary or ""
    m = re.search(r"(\d+) (hop|hops|generation|generations)", text)
    if not m:
        m = re.search(r"(?:hop|hops|generation|generations) (\d+)", text)
    return int(m.group(1)) if m else None


def _judge_conf(entry, specs):
    row = entry["row"]
    suite = (specs.get("suite") or {}).get(row.get("id")) or {}
    cases = row.get("cases") or []
    findings = []

    def status(name):
        for case in cases:
            if case.get("name") == name:
                return case.get("status")
        return None

    for case in cases:
        name, st = case.get("name"), case.get("status")
        if st in ("SKIP", "SKIP-EXPECTED", "UNEXPECTED-SKIP"):
            ok = any(
                re.fullmatch(b.get("match", ""), name or "")
                for b in suite.get("expected_skip") or []
            )
            if not ok:
                findings.append(f"unexpected SKIP {name}")
        elif st != "PASS":
            findings.append(f"FAIL {name}")
    for name in suite.get("required_pass") or []:
        st = status(name)
        if st != "PASS":
            findings.append(f"required case {name} did not PASS ({st or 'not run'})")
    limit = suite.get("histogram")
    if limit:
        hist = row.get("histogram")
        if not hist:
            findings.append("latency histogram line missing")
        else:
            for key in ("late", "bad", "timeouts"):
                if key in limit and hist.get(key, 0) > limit[key]:
                    findings.append(f"histogram {key} {hist.get(key)} > {limit[key]}")
            if "max_us" in limit and hist.get("max_us", 0) >= limit["max_us"]:
                findings.append(
                    f"histogram max {hist.get('max_us')} us >= {limit['max_us']} us"
                )
    if not findings and row.get("verdict") != "PASS":
        findings.append(f"verdict {row.get('verdict')}: {row.get('summary')}")
    return "-", findings


def _num(v):
    return float(v) if isinstance(v, (int, float)) and not isinstance(v, bool) else None


def _time_scan(dirs, campaigns):
    normal = []
    malformed = []
    for arg in dirs:
        root = Path(arg)
        for path in sorted(root.rglob("run.*.json")):
            m = re.fullmatch(r"run\.(\d+)\.json", path.name)
            if not m:
                continue
            try:
                data = json.loads(path.read_text())
                if not isinstance(data, dict) or any(
                    k not in data
                    for k in ("verdict", "wall_s", "slept_s", "invocation")
                ):
                    raise ValueError("bad run file")
            except (OSError, ValueError, json.JSONDecodeError):
                malformed.append(str(path))
                continue
            wall, slept = _num(data.get("wall_s")), _num(data.get("slept_s"))
            awake = wall - slept if wall is not None and slept is not None else None
            normal.append(
                {
                    "source": str(path),
                    "invocation": data.get("invocation") or int(m.group(1)),
                    "verdict": data.get("verdict") or "incomplete",
                    "wall_s": wall,
                    "awake_s": awake,
                    "slept_s": slept,
                    "_dir": str(path.parent),
                    "_n": int(m.group(1)),
                    "_name": path.name,
                }
            )
    normal.sort(key=lambda r: (r["_dir"], r["_n"], r["_name"]))
    stages = []
    for camp in campaigns:
        windows = _windows(Path(camp["root"]))
        for stage in camp["stages"]:
            source = f"stage {stage.get('id')}"
            wall = awake = slept = None
            path = (
                Path(camp["root"])
                / str(stage.get("dir") or stage.get("id"))
                / "results.json"
            )
            if path.exists():
                try:
                    meta = json.loads(path.read_text()).get("meta") or {}
                    a, b = (
                        _num(meta.get("started_epoch")),
                        _num(meta.get("ended_epoch")),
                    )
                    if a is not None and b is not None:
                        wall = b - a
                        slept = sum(
                            max(0.0, min(b, end) - max(a, start))
                            for start, end, _tick in windows
                        )
                        awake = wall - slept
                except (OSError, ValueError, json.JSONDecodeError):
                    pass
            stages.append(
                {
                    "source": source,
                    "invocation": None,
                    "verdict": stage.get("status"),
                    "wall_s": wall,
                    "awake_s": awake,
                    "slept_s": slept,
                }
            )
    rows = normal + stages
    return rows, normal, malformed


def _criterion1(dirs):
    results = []
    details = []
    for arg in dirs:
        found = []
        for path in Path(arg).glob("run.*.json"):
            m = re.fullmatch(r"run\.(\d+)\.json", path.name)
            if not m:
                continue
            try:
                data = json.loads(path.read_text())
                if not isinstance(data, dict) or any(
                    k not in data
                    for k in ("verdict", "wall_s", "slept_s", "invocation")
                ):
                    continue
            except (OSError, json.JSONDecodeError):
                continue
            found.append(
                (
                    int(data.get("invocation") or m.group(1)),
                    path,
                    data.get("verdict") or "incomplete",
                )
            )
        if not found:
            results.append("unknown")
            details.append("no run.json")
            continue
        found.sort(key=lambda x: x[0])
        result = "PASS" if found[-1][2] == "completed" else "FAIL"
        results.append(result)
        earlier = ", ".join(f"{p} {v}" for _, p, v in found[:-1]) or "none"
        details.append(f"last: {found[-1][1]} {found[-1][2]}; earlier: {earlier}")
    if "FAIL" in results:
        result = "FAIL"
    elif "unknown" in results:
        result, details = "unknown", ["no run.json"]
    else:
        result = "PASS"
    return result, " | ".join(details)


def _soak_rows(soaks):
    loops = sorted(
        soaks,
        key=lambda s: (
            s["started_epoch"] if s["started_epoch"] is not None else 0,
            s["dir"],
        ),
    )
    out = []
    for i, loop in enumerate(loops, 1):
        reads = [
            r
            for r in loop["rows"]
            if _case_kind(r) == "read"
            and r.get("verdict") != "SKIP"
            and isinstance((r.get("timings") or {}).get("total"), (int, float))
        ]
        mean = sum(r["timings"]["total"] for r in reads) / len(reads) if reads else None
        up = loop["uptime_ms"] if isinstance(loop["uptime_ms"], dict) else {}
        out.append(
            {
                "loop": i,
                "dir": loop["dir"],
                "uptime_ms": {k: up[k] for k in sorted(up)},
                "read_mean_s": mean,
                "reads": len(reads),
            }
        )
    return out


def _soak_criterion(rows, reset_rows):
    if not rows:
        return "N/A", "no soak loops"
    for i in range(1, len(rows)):
        for board in sorted(set(rows[i - 1]["uptime_ms"]) | set(rows[i]["uptime_ms"])):
            prev = rows[i - 1]["uptime_ms"].get(board)
            cur = rows[i]["uptime_ms"].get(board)
            if prev is None or cur is None:
                continue
            if cur < prev:
                return (
                    "FAIL",
                    f"uptime dropped at loop {i + 1} on {board}: {prev} -> {cur}",
                )
            if cur == prev:
                return (
                    "FAIL",
                    f"uptime did not rise at loop {i + 1} on {board}: {prev} -> {cur}",
                )
    for row in reset_rows:
        if row.get("verdict") not in ("PASS", "PASS-EXPECTED"):
            return "FAIL", f"soak-reset row {row.get('verdict')}: {row.get('summary')}"
    means = [r["read_mean_s"] for r in rows if r["read_mean_s"] is not None]
    n = len(means)
    if n < 2:
        pct = None
        text = "n/a"
    else:
        k = min(5, n // 2)
        first = sum(means[:k]) / k
        last = sum(means[-k:]) / k
        pct = (last / first - 1) * 100 if first else 0.0
        text = f"{pct:+.1f}%"
        if last > first * 1.10:
            return "FAIL", f"read mean {text}, limit +10%"
    plural = "loop" if len(rows) == 1 else "loops"
    return "PASS", f"{len(rows)} {plural}, uptime rising, read mean {text}"


def build(dirs, rules: Rules, specs=None, today=None):
    data = scan(dirs, rules)
    totals = data["totals"]
    entries = data["entries"]
    rows = [
        {"case_id": cid, "pass": totals[cid][0], "runs": totals[cid][1]}
        for cid in sorted(totals)
    ]
    new: dict = {}
    known: dict = {}
    suspect = []
    for entry in entries:
        if entry["window"]:
            start, end = entry["window"]
            suspect.append(
                {
                    "case_id": entry["cid"],
                    "verdict": entry["row"].get("verdict"),
                    "t_start": entry["row"].get("t_start"),
                    "t_end": entry["row"].get("t_end"),
                    "window_start": start,
                    "window_end": end,
                    "dir": entry["dir"],
                }
            )
        elif not entry["bad"]:
            continue
        elif entry["known"]:
            item = known.setdefault(entry["cid"], {"tags": set(), "entries": []})
            item["tags"].add(entry["known"])
            item["entries"].append(entry)
        else:
            item = new.setdefault(entry["cid"], {"entries": []})
            item["entries"].append(entry)
    new_rows = []
    for cid in sorted(new):
        bad_runs = []
        row_dirs = set()
        for entry in new[cid]["entries"]:
            bad_runs += _bad_runs(entry)
            row_dirs.add(entry["dir"])
        new_rows.append(
            {
                "case_id": cid,
                "pass": totals[cid][0],
                "runs": totals[cid][1],
                "bad_runs": bad_runs,
                "dir": ", ".join(sorted(row_dirs)),
            }
        )
    known_rows = []
    for cid in sorted(known):
        tags = sorted(known[cid]["tags"])
        tag = tags[0]
        block = next(b for b in rules.data.get("known", []) if b["id"] == tag)
        known_rows.append(
            {
                "tag": ",".join(tags),
                "case_id": cid,
                "pass": totals[cid][0],
                "runs": totals[cid][1],
                "reason": block.get("reason", ""),
                "tracking": block.get("tracking", ""),
            }
        )
    executed = {e["cid"] for e in entries}
    # conformance rows live in sections.conformance, not in results
    executed |= {case_id(c["row"]) for c in data["confs"]}
    planned_missing = []
    incomplete = []
    for stage in data["stages"]:
        if stage.get("status") != "complete":
            incomplete.append(stage)
        for cid in stage.get("planned") or []:
            if cid not in executed:
                planned_missing.append({"case_id": cid, "stage": stage.get("id")})
    planned_missing.sort(key=lambda x: x["case_id"])
    unexpected = [s for s in data["skips"] if not rules.is_expected_skip(s["summary"])]
    unexpected.sort(key=lambda x: x["case_id"])
    # The expected SKIPs by reason, in rules.toml order. A radio that lost a protocol turns
    # its cases into CAPABILITY_SKIP, so those are listed by case ID.
    by_reason: dict = {}
    for skip in data["skips"]:
        why = rules.expected_skip_reason(skip["summary"])
        if why is not None:
            by_reason.setdefault(why, []).append(skip["case_id"])
    expected_skip = [
        {
            "reason": b["reason"],
            "count": len(by_reason[b["reason"]]),
            "case_ids": sorted(by_reason[b["reason"]])
            if b["reason"] == CAPABILITY_SKIP
            else [],
        }
        for b in rules.data.get("expected_skip", [])
        if b["reason"] in by_reason
    ]
    # A [[known]] block no bad row of these runs matched: stale, or its cases were not run.
    matched = {tag for item in known.values() for tag in item["tags"]}
    known_not_matched = sorted(
        b["id"] for b in rules.data.get("known", []) if b["id"] not in matched
    )
    # A [[known]] block past its `expires` date: still applied, only reported.
    known_expired = [
        f"{tag} ({when})" for tag, when in rules.expired_known(today or date.today())
    ]
    campaign = bool(data["stages"])
    c2 = (
        {"result": "N/A", "detail": "no campaign.json"}
        if not campaign
        else {
            "result": "FAIL" if planned_missing or incomplete else "PASS",
            "detail": f"{len(planned_missing)} not run"
            + (
                f", {len(incomplete)} stage"
                + ("s" if len(incomplete) != 1 else "")
                + " not complete"
                if incomplete
                else ""
            ),
        }
    )
    c3 = {
        "result": "PASS" if not new_rows and not unexpected and not suspect else "FAIL",
        "detail": f"new {len(new_rows)}, unexpected SKIP {len(unexpected)}, "
        f"suspect {len(suspect)}",
    }
    chains = sorted(data["chains"], key=lambda c: (c["case_id"], c["dir"]))
    conf_rows = []
    conf_findings = []
    n_conf = 0
    n_bad_conf = 0
    for entry in data["confs"]:
        tag, findings = _judge_conf(entry, specs or {})
        row = entry["row"]
        n_conf += 1
        if findings or row.get("verdict") != "PASS":
            n_bad_conf += 1
        conf_rows.append({"entry": entry, "tag": tag, "findings": findings})
        if findings:
            conf_findings.append(
                f"- {entry['dir']} {row.get('id')} run {row.get('run', '-')}: "
                + "; ".join(findings)
            )
    planned = [cid for stage in data["stages"] for cid in stage.get("planned") or []]
    if n_conf == 0:
        if any(str(p).startswith("conformance:") for p in planned):
            c4 = {"result": "FAIL", "detail": "planned, no conformance rows"}
        else:
            c4 = {"result": "N/A", "detail": "no conformance rows"}
    elif n_bad_conf:
        c4 = {"result": "FAIL", "detail": f"{n_bad_conf} of {n_conf} suite runs failed"}
    else:
        c4 = {"result": "PASS", "detail": f"{n_conf} suite runs"}
    soak_rows = _soak_rows(data["soaks"])
    reset_rows = [
        e["row"]
        for e in entries
        if _case_kind(e["row"]) == "soak-reset"
        and e["row"].get("verdict") not in ("PASS", "PASS-EXPECTED")
    ]
    c5_result, c5_detail = _soak_criterion(soak_rows, reset_rows)
    c1_result, c1_detail = _criterion1(dirs)
    criteria = []
    for i, name in CRITERIA:
        if i == 1:
            criteria.append(
                {"id": i, "name": name, "result": c1_result, "detail": c1_detail}
            )
        elif i == 2:
            criteria.append({"id": i, "name": name, **c2})
        elif i == 3:
            criteria.append({"id": i, "name": name, **c3})
        elif i == 4:
            criteria.append({"id": i, "name": name, **c4})
        else:
            criteria.append(
                {"id": i, "name": name, "result": c5_result, "detail": c5_detail}
            )
    if any(c["result"] in ("FAIL", "unknown") for c in criteria):
        verdict = "FAIL"
    elif any(c["result"] == "pending" for c in criteria):
        verdict = "pending"
    else:
        verdict = "PASS"
    radios = sorted({r for proto in data["cells"].values() for r in proto})
    matrix = {
        "radios": radios,
        "names": {r: data["names"].get(r, "") for r in radios},
        "cells": {
            proto: {
                radio: {role: list(v) for role, v in roles.items()}
                for radio, roles in per_radio.items()
            }
            for proto, per_radio in data["cells"].items()
        },
    }
    return {
        "files": data["files"],
        "malformed": data["malformed"],
        "rows": rows,
        "matrix": matrix,
        "new_rows": new_rows,
        "known_rows": known_rows,
        "suspect": suspect,
        "planned_missing": planned_missing,
        "unexpected": unexpected,
        "incomplete": incomplete,
        "expected_skip": expected_skip,
        "known_not_matched": known_not_matched,
        "known_expired": known_expired,
        "criteria": criteria,
        "verdict": verdict,
        "commits": sorted(data["commits"]),
        "profiles": sorted(data["profiles"]),
        "first": min(data["started"]) if data["started"] else None,
        "last": max(data["started"]) if data["started"] else None,
        "chains": chains,
        "conf_rows": conf_rows,
        "conf_findings": conf_findings,
        "soak_rows": soak_rows,
        "time_rows": _time_scan(dirs, data["campaigns"]),
    }


def matrix_body(matrix) -> list[str]:
    if not matrix["cells"]:
        return ["none"]
    radios = matrix["radios"]
    lines = [
        "| protocol | "
        + " | ".join(f"{r} ({matrix['names'][r]})" for r in radios)
        + " |",
        "|---|" + "---|" * len(radios),
    ]
    for proto in sorted(matrix["cells"]):
        cells = []
        for radio in radios:
            roles = matrix["cells"][proto].get(radio) or {}
            parts = [
                f"{role} {_cell(*roles[role])}" for role in ROLE_ORDER if role in roles
            ]
            cells.append("; ".join(parts) if parts else "-")
        lines.append(f"| {proto} | " + " | ".join(cells) + " |")
    lines += ["", LEGEND]
    return lines


def rows_body(rows, malformed) -> list[str]:
    if not rows:
        lines = ["none"]
        if malformed:
            lines.append("Malformed: " + "; ".join(malformed))
        return lines
    lines = [
        f"Case IDs: {len(rows)}",
        "| case ID | pass/runs |",
        "|---|---|",
    ]
    lines += [f"| {r['case_id']} | {r['pass']}/{r['runs']} |" for r in rows]
    lines.append("Malformed: " + ("; ".join(malformed) if malformed else "none"))
    return lines


def new_body(rows) -> list[str]:
    if not rows:
        return ["none"]
    lines = ["| case ID | pass/runs | bad runs | dir |", "|---|---|---|---|"]
    lines += [
        f"| {r['case_id']} | {r['pass']}/{r['runs']} | "
        f"{'<br>'.join(r['bad_runs'])} | {r['dir']} |"
        for r in rows
    ]
    return lines


def known_body(rows) -> list[str]:
    if not rows:
        return ["none"]
    lines = [
        "| tag | case ID | pass/runs | reason | tracking |",
        "|---|---|---|---|---|",
    ]
    lines += [
        f"| {r['tag']} | {r['case_id']} | {r['pass']}/{r['runs']} | "
        f"{r['reason']} | {r['tracking']} |"
        for r in rows
    ]
    return lines


def suspect_body(rows) -> list[str]:
    if not rows:
        return ["none"]
    lines = [
        "| case ID | verdict | row t_start..t_end | sleep window | dir |",
        "|---|---|---|---|---|",
    ]
    lines += [
        f"| {r['case_id']} | {r['verdict']} | {r['t_start']:.0f}..{r['t_end']:.0f} | "
        f"{r['window_start']:.0f}..{r['window_end']:.0f} | {r['dir']} |"
        for r in rows
    ]
    return lines


def not_run_body(result) -> list[str]:
    if result["planned_missing"]:
        lines = ["Planned, no executed row:"]
        lines += [
            f"- {r['case_id']} (stage {r['stage']})" for r in result["planned_missing"]
        ]
    else:
        lines = ["Planned, no executed row: none"]
    if result["unexpected"]:
        lines.append("Unexpected SKIP:")
        lines += [f"- {r['case_id']}: {r['summary']}" for r in result["unexpected"]]
    else:
        lines.append("Unexpected SKIP: none")
    if result["incomplete"]:
        lines.append("Stages not complete:")
        lines += [
            f"stage {s.get('id')}: {s.get('status')}, not planned"
            for s in result["incomplete"]
        ]
    return lines


def verdict_body(result) -> list[str]:
    lines = [
        "Commits: " + (", ".join(result["commits"]) or "none"),
        "Profile: " + (", ".join(result["profiles"]) or "none"),
        "First run: " + (result["first"] or "none"),
        "Last run: " + (result["last"] or "none"),
        f"Verdict: {result['verdict']}",
    ]
    for c in result["criteria"]:
        text = c["result"]
        if c["detail"]:
            text += f" ({c['detail']})"
        lines.append(f"- Criterion {c['id']} ({c['name']}): {text}")
    skips = [
        f"{e['reason']} {e['count']}"
        + (f" ({', '.join(e['case_ids'])})" if e["case_ids"] else "")
        for e in result["expected_skip"]
    ]
    lines.append("Expected SKIP: " + ("; ".join(skips) or "none"))
    lines.append(
        "Known blocks not matched: " + (", ".join(result["known_not_matched"]) or "none")
    )
    lines.append(
        "Known blocks expired: " + (", ".join(result["known_expired"]) or "none")
    )
    return lines


def chains_body(rows) -> list[str]:
    if not rows:
        return ["none"]
    lines = ["| case ID | length | verdict | summary | dir |", "|---|---|---|---|---|"]
    for r in rows:
        length = "-" if r["length"] is None else str(r["length"])
        lines.append(
            f"| {r['case_id']} | {length} | {r['verdict']} | {r['summary']} | {r['dir']} |"
        )
    return lines


def _latency(hist):
    if not hist:
        return "-"
    return (
        f"min {hist.get('min_us')} max {hist.get('max_us')} us, "
        f"late {hist.get('late')}, timeouts {hist.get('timeouts')}, "
        f"bad {hist.get('bad')}"
    )


def conf_body(rows, findings) -> list[str]:
    if not rows:
        return ["none"]
    lines = [
        "| dir | run | suite | verdict | tag | summary | HW-3 latency | findings |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for item in rows:
        entry, row = item["entry"], item["entry"]["row"]
        found = "; ".join(item["findings"]) or "-"
        lines.append(
            f"| {entry['dir']} | {row.get('run', '-')} | {row.get('id')} | "
            f"{row.get('verdict')} | {item['tag']} | {row.get('summary')} | "
            f"{_latency(row.get('histogram'))} | {found} |"
        )
    if findings:
        lines.append("Findings:")
        lines += findings
    else:
        lines.append("Findings: none")
    return lines


def soak_body(rows) -> list[str]:
    if not rows:
        return ["none"]
    boards = sorted({b for r in rows for b in r["uptime_ms"]})
    cols = "".join(f" uptime {b} ms |" for b in boards)
    lines = [
        f"| loop | dir |{cols} read mean s | reads |",
        "|---|---|" + "---|" * len(boards) + "---|---|",
    ]
    for r in rows:
        mean = "-" if r["read_mean_s"] is None else f"{r['read_mean_s']:.2f}"
        ups = "".join(
            f" {'-' if r['uptime_ms'].get(b) is None else r['uptime_ms'][b]} |"
            for b in boards
        )
        lines.append(f"| {r['loop']} | {r['dir']} |{ups} {mean} | {r['reads']} |")
    return lines


def _fmt(v):
    return "-" if v is None else f"{v:.0f}"


def time_body(rows, normal, malformed) -> list[str]:
    if not rows:
        lines = ["none"]
        if malformed:
            lines.append("Malformed: " + "; ".join(malformed))
        return lines
    lines = [
        "| source | invocation | verdict | wall s | awake s | slept s |",
        "|---|---|---|---|---|---|",
    ]
    for r in rows:
        inv = r["invocation"]
        inv = "-" if inv is None else str(inv)
        lines.append(
            f"| {r['source']} | {inv} | {r['verdict']} | {_fmt(r['wall_s'])} | "
            f"{_fmt(r['awake_s'])} | {_fmt(r['slept_s'])} |"
        )
    walls = [r["wall_s"] for r in normal if r["wall_s"] is not None]
    awake = [r["awake_s"] for r in normal if r["awake_s"] is not None]
    slept = [r["slept_s"] for r in normal if r["slept_s"] is not None]
    lines.append(
        f"Total: wall {_fmt(sum(walls) if walls else None)} s, "
        f"awake {_fmt(sum(awake) if awake else None)} s, "
        f"slept {_fmt(sum(slept) if slept else None)} s"
    )
    not_done = []
    for r in normal:
        if r["verdict"] != "completed":
            not_done.append(f"{r['source']} ({r['verdict']})")
    lines.append("Not completed: " + ("; ".join(not_done) if not_done else "none"))
    lines.append("Malformed: " + ("; ".join(malformed) if malformed else "none"))
    return lines


def render(result) -> str:
    bodies = {h: ["pending"] for h in HEADINGS}
    bodies["Verdict"] = verdict_body(result)
    bodies["Radio x protocol"] = matrix_body(result["matrix"])
    bodies["New failures"] = new_body(result["new_rows"])
    bodies["Known failures"] = known_body(result["known_rows"])
    bodies["Suspect rows"] = suspect_body(result["suspect"])
    bodies["Rows"] = rows_body(result["rows"], result["malformed"])
    bodies["Chains"] = chains_body(result["chains"])
    bodies["Conformance"] = conf_body(result["conf_rows"], result["conf_findings"])
    bodies["Soak"] = soak_body(result["soak_rows"])
    time_rows, normal, time_bad = result["time_rows"]
    bodies["Time"] = time_body(time_rows, normal, time_bad)
    bodies["Not run"] = not_run_body(result)
    lines = ["# Hardware test report", ""]
    for heading in HEADINGS:
        lines.append(f"## {heading}")
        lines += bodies[heading]
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def to_json(result) -> dict:
    return {
        "verdict": result["verdict"],
        "criteria": result["criteria"],
        "files": result["files"],
        "malformed": result["malformed"],
        "matrix": result["matrix"],
        "rows": result["rows"],
        "new_failures": result["new_rows"],
        "known_failures": result["known_rows"],
        "suspect": result["suspect"],
        "chains": result["chains"],
        "conformance": [
            {
                "dir": item["entry"]["dir"],
                "run": item["entry"]["row"].get("run"),
                "suite": item["entry"]["row"].get("id"),
                "verdict": item["entry"]["row"].get("verdict"),
                "tag": item["tag"],
                "summary": item["entry"]["row"].get("summary"),
                "findings": item["findings"],
            }
            for item in result["conf_rows"]
        ],
        "soak": {
            "loops": result["soak_rows"],
            "change_pct": _soak_change(result["soak_rows"]),
        },
        "time": _time_json(*result["time_rows"]),
        "not_run": {
            "planned_missing": result["planned_missing"],
            "unexpected_skip": result["unexpected"],
            "incomplete_stages": [
                {"id": s.get("id"), "status": s.get("status")}
                for s in result["incomplete"]
            ],
            "expected_skip": result["expected_skip"],
            "known_not_matched": result["known_not_matched"],
            "known_expired": result["known_expired"],
        },
    }


def _soak_change(rows):
    means = [r["read_mean_s"] for r in rows if r["read_mean_s"] is not None]
    n = len(means)
    if n < 2:
        return None
    k = min(5, n // 2)
    first = sum(means[:k]) / k
    last = sum(means[-k:]) / k
    return (last / first - 1) * 100 if first else 0.0


def _time_json(rows, normal, malformed):
    return {
        "invocations": [
            {
                "source": r["source"],
                "invocation": r["invocation"],
                "verdict": r["verdict"],
                "wall_s": r["wall_s"],
                "awake_s": r["awake_s"],
                "slept_s": r["slept_s"],
            }
            for r in rows
        ],
        "rows": [
            {
                "source": r["source"],
                "invocation": r["invocation"],
                "verdict": r["verdict"],
                "wall_s": r["wall_s"],
                "awake_s": r["awake_s"],
                "slept_s": r["slept_s"],
            }
            for r in rows
        ],
        "total": {
            "wall_s": sum(r["wall_s"] for r in normal if r["wall_s"] is not None)
            or None,
            "awake_s": sum(r["awake_s"] for r in normal if r["awake_s"] is not None)
            or None,
            "slept_s": sum(r["slept_s"] for r in normal if r["slept_s"] is not None)
            or None,
        },
        "not_completed": [r["source"] for r in normal if r["verdict"] != "completed"],
        "malformed": malformed,
    }


def _preflight(path: Path) -> str | None:
    if path.exists() and path.is_dir():
        return f"cannot write {path}: is a directory"
    if not path.parent.exists():
        return f"cannot write {path}: no such directory"
    probe = path if path.exists() else path.parent
    if not os.access(probe, os.W_OK):
        return f"cannot write {path}: permission denied"
    return None


def _write(path: Path, text: str) -> str | None:
    try:
        path.write_text(text)
    except OSError as ex:
        return f"cannot write {path}: {ex}"
    return None


def _mock_evidence(args) -> int:
    if args.dirs:
        print("hw_report: --mock-evidence takes no results DIR", file=sys.stderr)
        return 2
    try:
        text = Path(args.mock_evidence).read_text()
    except OSError as ex:
        print(f"hw_report: cannot read {args.mock_evidence}: {ex}", file=sys.stderr)
        return 2
    suites = parse_suites_log(text)
    if not suites:
        print(f"hw_report: no suite lines in {args.mock_evidence}", file=sys.stderr)
        return 2
    commit = args.mock_commit
    if commit is None:
        git = subprocess.run(
            ["git", "rev-parse", "--short=7", "HEAD"],
            cwd=Path(__file__).resolve().parent,
            capture_output=True,
            text=True,
        )
        commit = git.stdout.strip()
        if git.returncode != 0 or not commit:
            print(
                "hw_report: cannot read the commit: give --mock-commit", file=sys.stderr
            )
            return 2
    record = {
        "schema": 1,
        "kind": "mock",
        "commit": commit,
        "date": args.mock_date or date.today().isoformat(),
        "suites": suites,
    }
    text = json.dumps(record, indent=1, sort_keys=True) + "\n"
    if args.o is None:
        print(text, end="")
        return 0
    out = Path(args.o)
    error = _preflight(out)
    if error is None:
        tmp = out.with_name(out.name + ".tmp")
        error = _write(tmp, text)
        if error is None:
            try:
                os.replace(tmp, out)
            except OSError as ex:
                error = f"cannot write {out}: {ex}"
    if error:
        print(f"hw_report: {error}", file=sys.stderr)
        return 2
    return 0


EVIDENCE_BAD_ORDER = ("ERROR", "FAIL", "FAIL-WRITE", "FAIL-READ", "FLAKY")
EVIDENCE_VERDICTS = frozenset(
    (
        "PASS",
        "PASS-EXPECTED",
        "FAIL",
        "FAIL-READ",
        "FAIL-WRITE",
        "ERROR",
        "FLAKY",
        "SKIP",
    )
)
EVIDENCE_KINDS = frozenset(
    (
        "read",
        "write",
        "write-refusal",
        "generation",
        "pingpong",
        "conformance",
        "soak",
        "soak-reset",
        "real",
        "card-clone",
        "card-replay",
        "card-verify",
    )
)
# The protocol rows `nfc info` prints; the rules file adds its own names.
EVIDENCE_PROTOCOLS = frozenset(
    (
        "NTAG/Ultralight",
        "FeliCa",
        "Type 4 Tag",
        "ISO15693-3",
        "Mifare Classic",
        "Mifare DESFire",
        "ISO14443-3A",
        "ISO14443-3B",
        "ISO14443-4A",
        "ISO14443-4B",
        "EMV",
        "Aliro",
        "SLIX",
        "Mifare Plus",
        "NTAG 424 DNA",
    )
)
_RX_COMMIT = re.compile(r"[0-9a-f]{7,40}")
_RX_MARKER = re.compile(r"[0-9a-f]{1,40}\n?")
_RX_PROFILE = re.compile(r"[a-z0-9-]{1,32}")
_RX_DATE = re.compile(r"\d{4}-\d{2}-\d{2}")
_RX_STARTED = re.compile(r"(\d{4}-\d{2}-\d{2}) \d{2}:\d{2}:\d{2}")
_RX_LABEL = re.compile(r"[a-z0-9_]{1,32}")
_RX_RADIO_REF = re.compile(r"[a-z0-9]+/[0-9]+|manual/[A-Za-z0-9_-]{1,32}")
_RX_RADIO_NAME = re.compile(r"[a-z0-9-]{1,32}")
_RX_FIXTURE = re.compile(r"[A-Za-z0-9_.+-]+(/[A-Za-z0-9_.+-]+){0,4}")
_RX_LEAK = re.compile(r"[0-9A-Fa-f]{12,}|/Users/|/home/")


def _feature_radio(name):
    """The features.toml radio of a printed radio name: `nfc radios` prints the stack's device
    name, `<chip>@<unit address>`, and the chip names the radio. Other names are kept as is."""
    if isinstance(name, str) and "@" in name:
        return RADIOS.get(name.split("@", 1)[0], name)
    return name


def _evidence_refuse(reasons) -> int:
    for text in reasons:
        print(f"hw_report: evidence refused: {text}", file=sys.stderr)
    return 2


def _commits_match(marker: str, commit: str) -> bool:
    short, long_ = sorted((marker, commit), key=len)
    return len(short) >= 7 and long_.startswith(short)


def _last_run(root: Path):
    """(n, record or None) of the highest run.<n>.json of DIR, or None."""
    runs = {}
    for path in root.glob("run.*.json"):
        m = re.fullmatch(r"run\.(\d+)\.json", path.name)
        if m:
            runs[int(m.group(1))] = path
    if not runs:
        return None
    n = max(runs)
    try:
        data = json.loads(runs[n].read_text())
    except (OSError, ValueError):
        data = None
    return n, data if isinstance(data, dict) else None


def _agree(values):
    values = {v for v in values if v is not None}
    if not values:
        return None
    return values.pop() if len(values) == 1 else "mixed"


def _str_or_none(value) -> bool:
    return value is None or isinstance(value, str)


def _is_count(value) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def _is_time(value) -> bool:
    return value is None or (
        isinstance(value, (int, float)) and not isinstance(value, bool)
    )


def _row_shape_ok(row) -> bool:
    """The types of every row field the evidence reads."""
    if not isinstance(row, dict) or not isinstance(row.get("verdict"), str):
        return False
    for key in (
        "fixture",
        "id",
        "proto",
        "card",
        "reader",
        "case_kind",
        "kind",
        "card_label",
        "device_verify",
        "summary",
    ):
        if not _str_or_none(row.get(key)):
            return False
    if not (_is_time(row.get("t_start")) and _is_time(row.get("t_end"))):
        return False
    if not isinstance(row.get("notes") or [], list):
        return False
    rep = row.get("repeats")
    if rep is None:
        return True
    if not isinstance(rep, dict):
        return False
    if "runs" in rep and not _is_count(rep["runs"]):
        return False
    if "pass" in rep and not _is_count(rep["pass"]):
        return False
    bad = rep.get("bad") or []
    return isinstance(bad, list) and all(
        isinstance(b, dict)
        and _str_or_none(b.get("verdict"))
        and _str_or_none(b.get("summary"))
        for b in bad
    )


def _results_file_shape_ok(data) -> bool:
    if not isinstance(data, dict) or not isinstance(data.get("results"), list):
        return False
    meta = data.get("meta")
    if not isinstance(meta, dict):
        return False
    if not isinstance(data.get("schema_version"), (int, str)):
        return False
    if not isinstance(meta.get("started"), str):
        return False
    if not (_str_or_none(meta.get("commit")) and _str_or_none(meta.get("profile"))):
        return False
    radios = meta.get("radios", {})
    if not isinstance(radios, dict):
        return False
    for radio in radios.values():
        if not isinstance(radio, dict) or not _str_or_none(radio.get("name")):
            return False
    return all(_row_shape_ok(row) for row in data["results"])


def _unreadable_files(root: Path) -> list[str]:
    """Relative paths of the results.json files that cannot be used."""
    bad = []
    found = False
    for path in sorted(root.rglob("results.json")):
        found = True
        try:
            ok = _results_file_shape_ok(json.loads(path.read_text()))
        except (OSError, ValueError, RecursionError):
            ok = False
        if not ok:
            bad.append(str(path.relative_to(root)))
    if not found:
        bad.append("")
    return bad


def _evidence_case(rows, entries):
    """One evidence entry from every row (SKIP rows included) of one case ID."""
    verdicts = [r["verdict"] for r in rows]
    unknown = next((v for v in verdicts if v not in EVIDENCE_VERDICTS), None)
    bad = next((v for v in EVIDENCE_BAD_ORDER if v in verdicts), None)
    if unknown is not None:
        verdict = unknown  # refused by the fixed set, never counted as a pass
    elif bad:
        verdict = bad
    elif all(v == "SKIP" for v in verdicts):
        verdict = "SKIP"
    elif "PASS-EXPECTED" in verdicts:
        verdict = "PASS-EXPECTED"
    else:
        verdict = "PASS"
    kind = _case_kind(rows[0])
    tags = sorted({e["known"] for e in entries if e["known"]})
    case = {
        "case_kind": kind,
        "protocol": next((r["proto"] for r in rows if r.get("proto")), None),
        "pass": sum(e["pass"] for e in entries),
        "runs": sum(e["runs"] for e in entries),
        "verdict": verdict,
        "known": tags[0] if tags else None,
        "suspect": any(e["window"] for e in entries),
    }
    if kind.startswith("card-"):
        case["card_label"] = _agree(r.get("card_label") for r in rows)
    if kind in ("card-replay", "card-verify"):
        case["device_verify"] = _agree(r.get("device_verify") for r in rows)
    return case


def _case_id_ok(cid: str) -> bool:
    kind, name, card, reader = parse_case_id(cid)
    if case_id((kind, name, card, reader)) != cid or kind not in EVIDENCE_KINDS:
        return False
    if not _RX_FIXTURE.fullmatch(name) or ".." in name:
        return False
    return all(ref == "-" or _RX_RADIO_REF.fullmatch(ref) for ref in (card, reader))


def _in(rx, value, none_ok=False) -> bool:
    if value is None:
        return none_ok
    return isinstance(value, str) and rx.fullmatch(value) is not None


def _evidence_violations(record, known_ids, protocols) -> list[str]:
    """Reasons for every value of the record that is not allowed (never the value)."""
    out = []
    if not _in(_RX_COMMIT, record["commit"]):
        out.append("commit of meta is not allowed")
    if not _in(_RX_PROFILE, record["profile"]):
        out.append("profile of meta is not allowed")
    if not _in(_RX_DATE, record["date"]):
        out.append("date of meta is not allowed")
    for ref, name in record["radios"].items():
        if not _in(_RX_RADIO_REF, ref):
            out.append("radio ref of meta is not allowed")
        if not _in(_RX_RADIO_NAME, name):
            out.append("radio name of meta is not allowed")
    for k, (cid, case) in enumerate(record["cases"].items(), 1):
        ident = cid if _case_id_ok(cid) and not _RX_LEAK.search(cid) else f"case #{k}"
        if ident != cid:
            out.append(f"case id of {ident} is not allowed")
        checks = (
            ("case_kind", case["case_kind"] in EVIDENCE_KINDS),
            ("verdict", case["verdict"] in EVIDENCE_VERDICTS),
            ("protocol", case["protocol"] is None or case["protocol"] in protocols),
            ("known", case["known"] is None or case["known"] in known_ids),
            (
                "card_label",
                "card_label" not in case or _in(_RX_LABEL, case["card_label"], True),
            ),
            (
                "device_verify",
                "device_verify" not in case
                or case["device_verify"]
                in (None, "equal", "different", "mixed", "n/a"),
            ),
        )
        out += [f"{f} of {ident} is not allowed" for f, ok in checks if not ok]
    return list(dict.fromkeys(out))


def _evidence_inner(args) -> int:
    if len(args.dirs) != 1:
        print("hw_report: --evidence takes exactly one results DIR", file=sys.stderr)
        return 2
    root = Path(args.dirs[0])
    if not root.is_dir():
        print(f"hw_report: not a directory: {root}", file=sys.stderr)
        return 2
    rules = Rules(load_toml(Path(args.rules)))
    reasons = []
    last = _last_run(root)
    if last is None:
        reasons.append(f"no run.<n>.json under {root} (run it with hw_run.py)")
    elif last[1] is None or not isinstance(last[1].get("verdict"), str):
        reasons.append(f"run.{last[0]}.json unreadable")
    elif last[1]["verdict"] != "completed":
        reasons.append(
            f"the last invocation (run.{last[0]}.json) is "
            f"{last[1]['verdict']}, not completed"
        )
    unreadable = _unreadable_files(root)
    for rel in unreadable:
        if rel:
            reasons.append(f"results.json unreadable: {rel}")
        else:
            reasons.append(f"no results.json read under {root}")
    data = None if unreadable else scan([str(root)], rules)
    if data is not None:
        for path in data["malformed"]:
            reasons.append(
                f"{Path(path).name} unreadable: {Path(path).relative_to(root)}"
            )
    if data is not None and not data["malformed"]:
        commits = sorted(data["commits"])
        profiles = sorted(data["profiles"])
        if not commits:
            reasons.append("results carry no commit")
        elif len(commits) > 1:
            reasons.append(f"results of several commits ({', '.join(commits)})")
        if not profiles:
            reasons.append("no profile in the results")
        elif len(profiles) > 1:
            reasons.append(f"results of several profiles ({', '.join(profiles)})")
    else:
        commits = []
    marker = root / "preflight.ok"
    if not marker.is_file():
        reasons.append(f"{root} has no preflight.ok (run without preflight)")
    else:
        try:
            raw = marker.read_bytes().decode("ascii")
        except (OSError, ValueError):
            raw = None
        if raw is None or not _RX_MARKER.fullmatch(raw):
            reasons.append(f"{marker} is not a commit id")
        elif len(commits) == 1 and not _commits_match(raw.strip(), commits[0]):
            reasons.append(
                f"{marker} names {raw.strip()}, the run's commit is {commits[0]}"
            )
    if reasons:
        return _evidence_refuse(reasons)
    commit, profile = commits[0], sorted(data["profiles"])[0]
    starts = data["started"]
    day = None
    if len(starts) == len(data["files"]) and all(
        _RX_STARTED.fullmatch(x) for x in starts
    ):
        day = _RX_STARTED.fullmatch(min(starts))
    by_id: dict = defaultdict(lambda: ([], []))
    for item in data["entries"]:
        by_id[item["cid"]][0].append(item["row"])
        by_id[item["cid"]][1].append(item)
    skip_only: dict = defaultdict(list)
    for item in data["skip_rows"]:
        skip_only[item["cid"]].append(item["row"])
    cases = {}
    for cid in sorted(set(by_id) | set(skip_only)):
        rows, entries = by_id[cid] if cid in by_id else ([], [])
        cases[cid] = _evidence_case(rows + skip_only.get(cid, []), entries)
    record = {
        "schema": 1,
        "commit": commit,
        "profile": profile,
        "date": day.group(1) if day else None,
        "radios": {r: _feature_radio(n) for r, n in sorted(data["names"].items())},
        "cases": cases,
    }
    known_ids = {b.get("id") for b in rules.data.get("known", [])}
    protocols = set(EVIDENCE_PROTOCOLS) | set(rules.aliases.values())
    for block in rules.data.get("rule", []) + rules.data.get("known", []):
        protocols.update(p for p in block.get("protocols") or [] if isinstance(p, str))
    bad = _evidence_violations(record, known_ids, protocols)
    text = json.dumps(record, indent=1, sort_keys=True) + "\n"
    if not bad and _RX_LEAK.search(text):
        bad = ["the record holds a path or a hex run"]
    if bad:
        return _evidence_refuse(bad)
    out_dir = Path(args.evidence)
    path = out_dir / f"{record['date']}-{profile}-{commit[:7]}.json"
    try:
        if path.exists():
            if path.read_text() == text:
                return 0
            return _evidence_refuse([f"{path} exists with other content"])
        out_dir.mkdir(parents=True, exist_ok=True)
        tmp = path.with_name(path.name + ".tmp")
        tmp.write_text(text)
        os.replace(tmp, path)
    except OSError as ex:
        print(f"hw_report: cannot write {path}: {ex}", file=sys.stderr)
        return 2
    return 0


def _evidence(args) -> int:
    try:
        return _evidence_inner(args)
    except Exception as ex:  # fail closed: refuse, never crash or half-write
        return _evidence_refuse([f"internal error ({type(ex).__name__})"])


def _support_inputs(args):
    """(features, records, card reads, mock, fixture-scoped known ids) or an error line."""
    fpath = Path(args.features)
    if not fpath.is_file():
        return f"features file not found: {fpath}"
    features, seen = load_toml(fpath).get("feature", []), set()
    for f in features:
        if f["id"] in seen:
            return f"features: duplicate id '{f['id']}'"
        seen.add(f["id"])
    rules_path = Path(args.rules)
    if not rules_path.is_file():
        return f"rules file not found: {rules_path}"
    scoped = frozenset(
        b["id"] for b in load_toml(rules_path).get("known", []) if b.get("fixtures")
    )
    records, mocks = [], []
    ev_dir = Path(args.evidence_dir)
    for path in sorted(ev_dir.glob("*.json")) if ev_dir.is_dir() else []:
        is_mock = path.name.startswith("mock-")
        if not is_mock and not EVIDENCE_NAME.fullmatch(path.name):
            continue
        try:
            rec = json.loads(path.read_text())
        except ValueError:
            return f"evidence {path.name}: not JSON"
        if rec.get("schema") != 1:
            return f"evidence {path.name}: unsupported schema {rec.get('schema')}"
        (mocks if is_mock else records).append((rec.get("date", ""), path.name, rec))
    card_reads = {}
    cards_dir = Path(args.cards_dir)
    for path in sorted(cards_dir.glob("*.card.toml")) if cards_dir.is_dir() else []:
        reads = load_toml(path).get("read", [])
        card_reads[path.name[: -len(".card.toml")]] = {
            r.get("radio") for r in reads if r.get("result") == "PASS"
        }
    records = [(n, r) for _, n, r in sorted(records, key=lambda x: x[:2])]
    mock = max(mocks, key=lambda x: x[:2])[1:] if mocks else None
    return features, records, card_reads, mock, scoped


def _support(args) -> int:
    if args.dirs:
        print("hw_report: --support takes no results DIR", file=sys.stderr)
        return 2
    inputs = _support_inputs(args)
    if isinstance(inputs, str):
        print(f"hw_report: {inputs}", file=sys.stderr)
        return 2
    rows = support_matrix(*inputs)
    text = render_matrix_toml(rows)
    out = Path(args.o or REPO_DIR / "docs" / "hardware" / "support-matrix.toml")
    old_text = out.read_text() if out.is_file() else ""
    old = {f["id"]: f["level"] for f in tomllib.loads(old_text).get("feature", [])}
    for r in rows:
        if old.get(r["id"], "none") != r["level"]:
            hw = [c for e in r["evidence"] if e["kind"] != "mock" for c in e["cases"]]
            print(
                f"{r['id']}: {old.get(r['id'], 'none')} -> {r['level']} "
                f"({min(hw) if hw else '-'})"
            )
    if text != old_text:
        error = _preflight(out) or _write(out.with_name(out.name + ".tmp"), text)
        if error is not None:
            print(f"hw_report: {error}", file=sys.stderr)
            return 2
        os.replace(out.with_name(out.name + ".tmp"), out)
    return _render(args, rows) if args.render else 0


def _replace_file(path: Path, text: str) -> str | None:
    """Write `text` to `path` through a temporary file; an error line or None."""
    if path.exists() and path.read_text() == text:
        return None
    tmp = path.with_name(path.name + ".tmp")
    error = _preflight(path) or _write(tmp, text)
    if error is None:
        os.replace(tmp, path)
    return error


def _render(args, rows) -> int:
    """SUPPORT.md and the README block, rendered from the matrix rows."""
    md = Path(args.support_md or REPO_DIR / "docs" / "hardware" / "SUPPORT.md")
    readme = Path(args.readme or REPO_DIR / "README.md")
    try:
        old = readme.read_text()
    except OSError as ex:
        print(f"hw_report: cannot read {readme}: {ex}", file=sys.stderr)
        return 2
    new = replace_readme_block(old, render_readme_block(rows))
    if new is None:
        print(f"hw_report: {readme} has no support-matrix block", file=sys.stderr)
        return 2
    for path, text in ((md, render_support_md(rows)), (readme, new)):
        error = _replace_file(path, text)
        if error is not None:
            print(f"hw_report: {error}", file=sys.stderr)
            return 2
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        prog="hw_report",
        description="hardware test report from results directories",
        allow_abbrev=False,
    )
    ap.add_argument("dirs", nargs="*", metavar="DIR")
    ap.add_argument("-o", metavar="report.md")
    ap.add_argument("--json", metavar="report.json")
    ap.add_argument("--rules", default=str(CFG_DIR / "rules.toml"))
    ap.add_argument("--conformance", default=str(CFG_DIR / "conformance.toml"))
    ap.add_argument("--mock-evidence", metavar="SUITES_LOG")
    ap.add_argument("--mock-commit", metavar="SHA")
    ap.add_argument("--mock-date", metavar="YYYY-MM-DD")
    ap.add_argument("--evidence", metavar="OUTDIR")
    ap.add_argument("--support", action="store_true")
    ap.add_argument("--render", action="store_true")
    ap.add_argument("--support-md", metavar="SUPPORT.md")
    ap.add_argument("--readme", metavar="README.md")
    ap.add_argument(
        "--features", default=str(REPO_DIR / "scripts" / "hw_replay" / "features.toml")
    )
    ap.add_argument(
        "--evidence-dir", default=str(REPO_DIR / "docs" / "hardware" / "evidence")
    )
    ap.add_argument("--cards-dir", default=str(REPO_DIR / "cards"))
    args = ap.parse_args(argv)
    if args.support:
        return _support(args)
    if args.evidence is not None:
        return _evidence(args)
    if args.mock_evidence is not None:
        return _mock_evidence(args)
    if not args.dirs:
        ap.error("the following arguments are required: DIR")
    for d in args.dirs:
        if not Path(d).is_dir():
            print(f"hw_report: not a directory: {d}", file=sys.stderr)
            return 2
    rules = Rules(load_toml(Path(args.rules)))
    try:
        specs = load_toml(Path(args.conformance))
    except (OSError, ValueError):
        print(
            f"hw_report: cannot read conformance file {args.conformance}",
            file=sys.stderr,
        )
        return 2
    result = build(args.dirs, rules, specs)
    md = render(result)
    js = to_json(result)
    out = Path(args.o) if args.o else None
    jsp = Path(args.json) if args.json else None
    for path in (out, jsp):
        if path is None:
            continue
        error = _preflight(path)
        if error:
            print(f"hw_report: {error}", file=sys.stderr)
            return 2
    if out is not None:
        error = _write(out, md)
        if error:
            print(f"hw_report: {error}", file=sys.stderr)
            return 2
    if jsp is not None:
        error = _write(jsp, json.dumps(js, indent=1))
        if error:
            print(f"hw_report: {error}", file=sys.stderr)
            return 2
    if out is None:
        print(md, end="")
    return 1 if result["verdict"] == "FAIL" else 0


if __name__ == "__main__":
    raise SystemExit(main())
