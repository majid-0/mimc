# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later
"""The conformance runs: twister command, handler-log parsing and judging.

Moved verbatim from scripts/hw_replay.py; hw_replay re-exports every name.
"""

from __future__ import annotations

import re
import shutil
import time
from nfchw.transport import strip_ansi
from pathlib import Path
from nfchw.cases import common
from nfchw.cases.common import (
    _clean,
)

__all__ = [
    "ZT_CASE_RE",
    "ZT_SUM_RE",
    "ZT_SUITE_RE",
    "ZT_START_RE",
    "HIST_RE",
    "TWISTER_RE",
    "parse_handler_log",
    "conformance_expected",
    "judge_conformance",
    "find_handler_logs",
    "restore_warning",
    "twister_cmd",
    "run_conformance",
    "_conf_error",
    "_pair",
    "conformance_bad",
]

# ---------------------------------------------------------------- conformance (twister)

ZT_CASE_RE = re.compile(
    r"^\s*(PASS|FAIL|SKIP|ABORT)\s+-\s+(\w+)\s+in\s+([\d.]+)\s+seconds"
)
ZT_SUM_RE = re.compile(r"^\s*-\s+(PASS|FAIL|SKIP|ABORT)\s+-\s+\[([\w]+)\.(\w+)\]")
ZT_SUITE_RE = re.compile(r"^Running TESTSUITE\s+(\w+)")
ZT_START_RE = re.compile(r"^START\s+-\s+(\w+)")
HIST_RE = re.compile(
    r"HW-3 NFCT reply latency over (\d+) READs: count (\d+), min (\d+) us, "
    r"max (\d+) us, late (\d+), timeouts (\d+), bad (\d+), re-selects (\d+)"
)
TWISTER_RE = re.compile(r"(\d+) of (\d+) executed test configurations passed")


def parse_handler_log(text: str) -> dict:
    """Parse a twister/ztest handler.log: per-case PASS / FAIL / SKIP, the HW-3 latency
    histogram line and the lines a failing or skipped case printed (hex runs masked)."""
    cases: dict[tuple[str, str], dict] = {}
    order: list[tuple[str, str]] = []
    suite, start, hist = "", None, None
    buf: list[str] = []
    for raw in text.splitlines():
        ln = strip_ansi(raw).rstrip()
        m = ZT_SUITE_RE.match(ln)
        if m:
            suite, buf = m.group(1), []
            continue
        m = ZT_START_RE.match(ln)
        if m:
            start, buf = m.group(1), []
            continue
        m = HIST_RE.search(ln)
        if m:
            keys = (
                "reads",
                "count",
                "min_us",
                "max_us",
                "late",
                "timeouts",
                "bad",
                "reselects",
            )
            hist = dict(zip(keys, (int(x) for x in m.groups())))
        m = ZT_CASE_RE.match(ln)
        if m:
            key = (suite, m.group(2))
            if key not in cases:
                order.append(key)
            cases[key] = {
                "suite": suite,
                "name": m.group(2),
                "status": m.group(1),
                "seconds": float(m.group(3)),
                "detail": [_clean(x) for x in buf if x.strip()][-3:],
            }
            start, buf = None, []
            continue
        m = ZT_SUM_RE.match(ln)
        if m:
            key = (m.group(2), m.group(3))
            if key not in cases and not any(k[1] == m.group(3) for k in cases):
                order.append(key)
                cases[key] = {
                    "suite": m.group(2),
                    "name": m.group(3),
                    "status": m.group(1),
                    "seconds": None,
                    "detail": [],
                }
            continue
        if start is not None and ln.strip():
            buf.append(ln.strip())
    return {"cases": [cases[k] for k in order], "histogram": hist}


def conformance_expected(data: dict, suite_id: str) -> dict:
    s = data.get("suite", {}).get(suite_id, {})
    return {
        "required_pass": s.get("required_pass", []),
        "expected_skip": s.get("expected_skip", []),
        "histogram": s.get("histogram", {}),
    }


def judge_conformance(
    suite_id: str,
    scenario: str,
    pair: str,
    parsed: dict,
    exp: dict,
    rc: int | None,
    twister_line: str = "",
    log_path: str = "",
) -> dict:
    """Verdict of one suite from its parsed handler.log. An unexpected SKIP is a finding."""
    cases = parsed["cases"]
    skip_rules = [
        (re.compile(e["match"]), e.get("why", "")) for e in exp["expected_skip"]
    ]
    rows, findings = [], []
    counts = {"PASS": 0, "FAIL": 0, "SKIP": 0, "SKIP-EXPECTED": 0, "UNEXPECTED-SKIP": 0}
    for cs in cases:
        st, why = cs["status"], ""
        if st == "SKIP":
            hit = next((w for rx, w in skip_rules if rx.fullmatch(cs["name"])), None)
            if hit is None:
                st = "UNEXPECTED-SKIP"
                findings.append(f"unexpected SKIP {cs['name']}")
            else:
                st, why = "SKIP-EXPECTED", hit
        elif st != "PASS":
            st = "FAIL"
            findings.append(f"FAIL {cs['name']}")
        counts[st] = counts.get(st, 0) + 1
        rows.append(
            {
                "suite": cs["suite"],
                "name": cs["name"],
                "status": st,
                "why": why,
                "detail": cs["detail"] if st in ("FAIL", "UNEXPECTED-SKIP") else [],
            }
        )
    names = {c["name"]: c["status"] for c in cases}
    for req in exp["required_pass"]:
        if names.get(req) != "PASS":
            findings.append(
                f"required case {req} did not PASS ({names.get(req, 'not run')})"
            )
    h, lim = parsed["histogram"], exp["histogram"]
    if lim:
        if h is None:
            findings.append("latency histogram line missing")
        else:
            for k in ("late", "bad", "timeouts"):
                if k in lim and h[k] > int(lim[k]):
                    findings.append(f"histogram {k} {h[k]} > {lim[k]}")
            if "max_us" in lim and h["max_us"] >= int(lim["max_us"]):
                findings.append(f"histogram max {h['max_us']} us >= {lim['max_us']} us")
    if not cases:
        verdict, summary = (
            "ERROR",
            "no test case in the handler.log"
            + (f" (twister rc {rc})" if rc not in (None, 0) else ""),
        )
    elif counts["FAIL"] or any(
        f.startswith(("required", "histogram", "latency")) for f in findings
    ):
        verdict = "FAIL"
    elif counts["UNEXPECTED-SKIP"]:
        verdict = "UNEXPECTED-SKIP"
    elif rc not in (None, 0):
        verdict, findings = "ERROR", findings + [f"twister exited {rc}"]
    else:
        verdict = "PASS"
    if cases:
        summary = (
            f"{counts['PASS']} pass, {counts['FAIL']} fail, {counts['SKIP-EXPECTED']} "
            f"expected skip, {counts['UNEXPECTED-SKIP']} unexpected skip"
        )
    return {
        "id": suite_id,
        "scenario": scenario,
        "pair": pair,
        "verdict": verdict,
        "summary": summary,
        "counts": counts,
        "cases": rows,
        "histogram": h,
        "findings": findings,
        "twister": twister_line,
        "log": log_path,
        "twister_rc": rc,
    }


def find_handler_logs(root: Path, scenario: str, since: float = 0.0) -> list[Path]:
    """handler.log files of exactly this scenario (the directory is named after it), not older
    than `since` (a stale log from an earlier run is never taken)."""
    hits = [
        p
        for p in root.rglob("handler.log")
        if p.parent.name == scenario and p.stat().st_mtime >= since
    ]
    return sorted(hits, key=lambda p: p.stat().st_mtime)


def restore_warning(cfg: dict) -> str | None:
    if not cfg.get("conformance", {}).get("restore"):
        return (
            "[conformance].restore is not set: the board stays on the conformance image "
            "after twister; flash the shell image back by hand"
        )
    return None


def twister_cmd(conf: dict, suite: dict, serial: str, out: Path) -> list[str]:
    root = Path(conf["test_root"])
    if not root.is_absolute():
        root = common.REPO / root
    return [
        conf.get("west", "west"),
        "twister",
        "-T",
        str(root),
        "-p",
        conf["board"],
        "--device-testing",
        "--device-serial",
        serial,
        "--fixture",
        conf["fixture"],
        "--no-sysbuild",
        "-O",
        str(out / suite["id"]),
        "-s",
        suite["scenario"],
    ]


def run_conformance(
    cfg: dict,
    expected: dict,
    args,
    serials: dict,
    *,
    out_dir: Path | None = None,
    search_root: Path | None = None,
    run_k: int | None = None,
    runs_n: int | None = None,
) -> list[dict]:
    """The DK conformance suites through twister device-testing, or (--conformance-logs DIR)
    already captured handler.logs. Board, port, fixture and module path come from config."""
    conf = cfg.get("conformance", {})
    suites = conf.get("suite", [])
    if not suites:
        return [
            judge_conformance(
                "-",
                "-",
                "-",
                {"cases": [], "histogram": None},
                {"required_pass": [], "expected_skip": [], "histogram": {}},
                None,
                "",
            )
            | {"summary": "no [[conformance.suite]] in the config", "verdict": "ERROR"}
        ]
    logs_dir = getattr(args, "conformance_logs", None)
    out = Path(logs_dir) if logs_dir else Path(conf.get("out", "twister-out/hwm"))
    if out_dir is not None:
        out = out_dir
    if not out.is_absolute() and not logs_dir:
        out = common.REPO / out
    runner = getattr(args, "conf_run", None) or common._run_process
    results = []
    t_start = time.time() - 1.0
    for suite in suites:
        if run_k is not None:
            common.hb(f"conf {suite['id']} run {run_k}/{runs_n}")
        exp = conformance_expected(expected, suite["id"])
        rc, tw_line = None, ""
        if not logs_dir:
            serial = conf.get("serial") or serials.get(conf.get("serial_board", ""), "")
            if not serial:
                results.append(
                    judge_conformance(
                        suite["id"],
                        suite["scenario"],
                        _pair(suite),
                        {"cases": [], "histogram": None},
                        exp,
                        None,
                    )
                    | {
                        "verdict": "ERROR",
                        "summary": "no serial port (conformance.serial or serial_board)",
                    }
                )
                continue
            env = {}
            mods = conf.get("extra_modules", [])
            if mods:
                env["ZEPHYR_EXTRA_MODULES"] = ";".join(
                    str(Path(m).expanduser()) for m in mods
                )
            shutil.rmtree(out / suite["id"], ignore_errors=True)
            rc, output = runner(
                twister_cmd(conf, suite, serial, out),
                env,
                conf.get("workdir") or None,
                float(conf.get("timeout_s", 1800)),
            )
            for ln in output.splitlines():
                if TWISTER_RE.search(ln):
                    tw_line = ln.strip()
        logs = find_handler_logs(
            search_root or out, suite["scenario"], 0.0 if logs_dir else t_start
        )
        if not logs:
            results.append(
                judge_conformance(
                    suite["id"],
                    suite["scenario"],
                    _pair(suite),
                    {"cases": [], "histogram": None},
                    exp,
                    rc if rc is not None else 1,
                )
                | {"summary": f"no handler.log under {out}"}
            )
            continue
        parsed = parse_handler_log(
            logs[-1].read_text(encoding="utf8", errors="replace")
        )
        results.append(
            judge_conformance(
                suite["id"],
                suite["scenario"],
                _pair(suite),
                parsed,
                exp,
                rc,
                tw_line,
                str(logs[-1]),
            )
        )
    return results


def _conf_error(cid: str, why: str) -> dict:
    return {
        "id": cid,
        "scenario": "-",
        "pair": "-",
        "verdict": "ERROR",
        "summary": why,
        "counts": {},
        "cases": [],
        "histogram": None,
        "findings": [why],
        "twister": "",
        "log": "",
        "twister_rc": None,
    }


def _pair(suite: dict) -> str:
    return f"{suite.get('dut', '?')}->{suite.get('peer', '?')}"


def conformance_bad(conformance: list[dict]) -> bool:
    return any(c["verdict"] != "PASS" for c in conformance)
