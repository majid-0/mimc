# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later
"""Run wrapper: sleep, stall, cap and verdict decisions, and the process runner.

The decisions are pure (every value comes from the ``Tick`` values the caller
injects); the runner spawns hw_replay under caffeinate and writes run.<n>.json.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shlex
import shutil
import signal
import subprocess
import sys
import time
import tomllib
from dataclasses import dataclass
from pathlib import Path

EXIT_CODES = {
    "refused": 64,
    "capped-wall": 65,
    "capped-awake": 66,
    "stalled": 67,
    "host-slept": 68,
    "crashed": 69,
}

STATUS_INTERVAL_S = 60.0

_CFG_DIR = Path(__file__).resolve().with_name("hw_replay")
BOARDS_TOML = _CFG_DIR / "boards.toml"
PROFILES_TOML = _CFG_DIR / "profiles.toml"


def have_module(name: str) -> bool:
    import importlib.util

    try:
        return importlib.util.find_spec(name) is not None
    except (ImportError, ValueError):
        return False


_TERMINAL = {
    "stall": "stalled",
    "cap-wall": "capped-wall",
    "cap-awake": "capped-awake",
}


@dataclass(frozen=True)
class Tick:
    """One observation of the wrapper loop."""

    wall: float
    mono: float
    log_size: int


@dataclass(frozen=True)
class Event:
    kind: str
    start: float
    end: float
    signal: str = ""

    @property
    def seconds(self) -> float:
        return self.end - self.start


class Watch:
    """Turn a series of ticks into sleep windows, a stall and the caps."""

    def __init__(
        self,
        tick_s: float = 5.0,
        drift_s: float = 2.0,
        gap_s: float = 30.0,
        stall_s: float = 600.0,
        wall_max_s: float = 36000.0,
        awake_max_s: float = 28800.0,
    ):
        self.tick_s = float(tick_s)
        self.drift_s = float(drift_s)
        self.gap_s = float(gap_s)
        self.stall_s = float(stall_s)
        self.wall_max_s = float(wall_max_s)
        self.awake_max_s = float(awake_max_s)
        self._first: Tick | None = None
        self._prev: Tick | None = None
        self._slept = 0.0
        self._stall_time = 0.0
        self._stall_armed = True
        self._cap_wall = False
        self._cap_awake = False

    @property
    def slept_s(self) -> float:
        return self._slept

    @property
    def awake_s(self) -> float:
        if self._prev is None:
            return 0.0
        return max(0.0, self._prev.wall - self._first.wall - self._slept)

    def step(self, tick: Tick) -> list[Event]:
        if self._prev is None:
            self._first = tick
            self._prev = tick
            return []

        prev = self._prev
        wall_d = tick.wall - prev.wall
        mono_d = tick.mono - prev.mono
        drift = wall_d - mono_d

        events: list[Event] = []
        window = 0.0
        if drift > self.drift_s:
            events.append(Event("sleep", tick.wall - drift, tick.wall, "drift"))
            window = drift
        elif wall_d > self.tick_s + self.gap_s:
            events.append(Event("sleep", prev.wall + self.tick_s, tick.wall, "gap"))
            window = wall_d - self.tick_s
        awake = max(0.0, wall_d - window)

        if tick.log_size != prev.log_size:
            # A log write starts a new stall interval; the change tick's own
            # awake time is before the write, so it does not count.
            self._stall_time = 0.0
            self._stall_armed = True
        else:
            self._stall_time += awake
            if self._stall_armed and self._stall_time >= self.stall_s:
                events.append(Event("stall", tick.wall, tick.wall))
                self._stall_armed = False

        self._slept += window
        self._prev = tick

        elapsed = tick.wall - self._first.wall
        if not self._cap_wall and elapsed >= self.wall_max_s:
            events.append(Event("cap-wall", tick.wall, tick.wall))
            self._cap_wall = True
        if not self._cap_awake and self.awake_s >= self.awake_max_s:
            events.append(Event("cap-awake", tick.wall, tick.wall))
            self._cap_awake = True
        return events


def verdict(
    child_rc: int,
    results_ok: bool,
    events: list[Event],
    tick_s: float = 5.0,
) -> tuple[str, int]:
    """Name and exit code for one wrapper invocation."""
    terminal = next((e for e in events if e.kind in _TERMINAL), None)
    if terminal is not None:
        before = [e for e in events if e.kind == "sleep" and e.end <= terminal.start]
        if before:
            nearest = max(before, key=lambda e: e.end)
            if terminal.start - nearest.end <= 2.0 * tick_s:
                return "host-slept", EXIT_CODES["host-slept"]
        name = _TERMINAL[terminal.kind]
        return name, EXIT_CODES[name]

    if child_rc == 3:
        # A missing radio writes nothing and is still a completed run.
        return "completed", child_rc
    if child_rc in (0, 1, 4):
        if results_ok:
            return "completed", child_rc
        return "crashed", EXIT_CODES["crashed"]
    return "crashed", EXIT_CODES["crashed"]


def results_ok(child_rc: int, results_dir: Path, profile: bool = False) -> bool:
    """Whether a child run left complete results (rc 3: nothing to judge)."""
    if child_rc == 3:
        return True
    root = Path(results_dir)
    try:
        lines = (root / "run.log").read_text(errors="replace").splitlines()
    except OSError:
        return False
    if not any(line.startswith("report:") for line in lines):
        return False
    try:
        if profile:
            # A profile run is judged by its campaign: every stage complete and every
            # results.json it wrote final. A soak stage writes loop-NNN/results.json only.
            campaign = json.loads((root / "campaign.json").read_text())
            for stage in campaign["stages"]:
                if stage.get("status") != "complete":
                    return False
                stage_dir = root / stage["dir"]
                files = [stage_dir / "results.json"]
                if not files[0].exists():
                    files = sorted(stage_dir.glob("loop-[0-9][0-9][0-9]/results.json"))
                    if not files:
                        return False
                for f in files:
                    if (json.loads(f.read_text()).get("meta") or {}).get(
                        "partial", False
                    ):
                        return False
            return True
        run = json.loads((root / "results.json").read_text())
        return not (run.get("meta") or {}).get("partial", False)
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return False


def _next_invocation(root: Path) -> int:
    nums = [
        int(m.group(1))
        for p in root.glob("run.*.json")
        if (m := re.fullmatch(r"run\.(\d+)\.json", p.name))
    ]
    return 1 + max(nums) if nums else 1


def _commit() -> str | None:
    try:
        out = subprocess.run(
            ["git", "rev-parse", "--short=8", "HEAD"],
            cwd=os.getcwd(),
            capture_output=True,
            text=True,
            timeout=5,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if out.returncode != 0:
        return None
    return out.stdout.strip() or None


class Status:
    """One status line per interval, with the log growth since the previous one."""

    def __init__(
        self,
        start_wall: float,
        log_size: int,
        interval_s: float = STATUS_INTERVAL_S,
    ):
        self.interval_s = float(interval_s)
        self.last_emit = float(start_wall)
        self.last_log = int(log_size)

    def update(self, wall, awake_s, slept_s, log_size) -> str | None:
        if wall < self.last_emit + self.interval_s:
            return None
        line = (
            f"hw_run {time.strftime('%H:%M', time.localtime(wall))} "
            f"awake {int(awake_s // 60)} min, slept {int(slept_s // 60)} min, "
            f"log +{int(log_size) - self.last_log}"
        )
        self.last_emit = wall
        self.last_log = int(log_size)
        return line


def _wall_s(start: float, end: float) -> float:
    return max(0.0, end - start)


def _write_run(root: Path, invocation: int, record: dict) -> None:
    tmp = root / f"run.{invocation}.json.tmp"
    tmp.write_text(json.dumps(record, indent=2) + "\n")
    os.replace(tmp, root / f"run.{invocation}.json")


def _last_log_line(path: Path) -> str:
    """The last non-empty line of the child's log, or "" when it cannot be read."""
    try:
        lines = Path(path).read_text(errors="replace").splitlines()
    except OSError:
        return ""
    for line in reversed(lines):
        if line.strip():
            return line.strip()[:200]
    return ""


def _run_report(root: Path) -> int | None:
    report = Path(__file__).resolve().with_name("hw_report.py")
    try:
        proc = subprocess.run(
            [
                sys.executable,
                str(report),
                str(root),
                "-o",
                str(root / "report.md"),
                "--json",
                str(root / "report.json"),
            ],
            capture_output=True,
            text=True,
        )
    except OSError:
        return None
    # rc 1 is a FAIL verdict in the report, not a failure of the report itself
    if proc.returncode not in (0, 1):
        print(f"hw_run: hw_report failed with rc {proc.returncode}", file=sys.stderr)
    return proc.returncode


def _profile_wants_evidence(name: str | None) -> bool:
    if name is None:
        return False
    try:
        data = tomllib.loads(Path(PROFILES_TOML).read_text())
    except (OSError, ValueError):
        return False
    profile = (data.get("profile") or {}).get(name)
    return isinstance(profile, dict) and profile.get("evidence") is True


def _run_evidence(root: Path) -> int | None:
    """Write the evidence record of a preflighted profile run; output goes to run.log."""
    report = Path(__file__).resolve().with_name("hw_report.py")
    rc = None
    try:
        target = _repo_root() / "docs" / "hardware" / "evidence"
        proc = subprocess.run(
            [sys.executable, str(report), str(root), "--evidence", str(target)],
            capture_output=True,
            text=True,
        )
        text, rc = proc.stdout + proc.stderr, proc.returncode
    except Exception as ex:  # the evidence never changes the verdict of the run
        text = f"evidence step failed: {type(ex).__name__}\n"
        print(text, end="", flush=True)
    try:
        with (root / "run.log").open("ab") as log:
            log.write(text.encode())
    except Exception:
        pass
    return rc


def _evidence_step(args, root: Path) -> None:
    try:
        if not _profile_wants_evidence(_profile_name(args.child_args)):
            return
        if args.no_preflight:
            print("evidence skipped: run without preflight", flush=True)
        else:
            _run_evidence(root)
    except Exception as ex:
        print(f"evidence step failed: {type(ex).__name__}", flush=True)


def _preflight_results(args, root: Path):
    if args.resume:
        if not (root / "campaign.json").exists():
            return f"--resume needs {args.results}/campaign.json"
        return None
    present = [
        name for name in ("results.json", "campaign.json") if (root / name).exists()
    ]
    if present:
        return f"results dir not fresh: {args.results} already has {', '.join(present)}"
    return None


def _preflight_worktree(args):
    cwd = os.getcwd()
    try:
        inside = subprocess.run(
            ["git", "rev-parse", "--is-inside-work-tree"],
            capture_output=True,
            text=True,
        )
    except OSError:
        return f"not a git repository: {cwd}"
    if inside.returncode != 0 or inside.stdout.strip() != "true":
        return f"not a git repository: {cwd}"
    status = subprocess.run(
        ["git", "status", "--porcelain"], capture_output=True, text=True
    )
    if status.returncode != 0:
        return f"not a git repository: {cwd}"
    if status.stdout.strip():
        return "worktree not clean"
    if args.expect_sha is not None:
        head = subprocess.run(
            ["git", "rev-parse", "HEAD"], capture_output=True, text=True
        )
        if head.returncode != 0:
            return f"not a git repository: {cwd}"
        value = head.stdout.strip()
        if not value.startswith(args.expect_sha):
            return f"worktree HEAD {value[:8]} is not {args.expect_sha}"
    return None


def _preflight_lock(args):
    if args.board_file is None:
        return None
    path = args.board_file
    holder = args.holder
    try:
        lines = Path(path).read_text().splitlines()
    except OSError:
        return f"board file {path}: cannot read the file"
    sections = {}
    current = None
    for line in lines:
        if line.startswith("## "):
            parts = line[3:].split()
            current = parts[0] if parts else ""
            sections.setdefault(current, [])
        elif current is not None:
            sections[current].append(line)
    own = sections.get(holder, [])
    mine = re.compile(rf"^- HARDWARE: {re.escape(holder)} \|")
    if not any(mine.match(line) for line in own):
        return (
            f'board file {path}: section "## {holder}" '
            f'has no "- HARDWARE: {holder} |" line'
        )
    other = re.compile(r"^- HARDWARE: (\S+) \|")
    for name, body in sections.items():
        if name == holder:
            continue
        for line in body:
            match = other.match(line)
            if match and match.group(1) != holder:
                return (
                    f'board file {path}: section "## {name}" '
                    f"holds the hardware ({match.group(1)})"
                )
    return None


def default_port(path) -> str | None:
    try:
        data = tomllib.loads(Path(path).read_text())
    except (OSError, ValueError):
        return None
    boards = data.get("board") or []
    if not boards:
        return None
    # The shipped port is a placeholder; NFC_DK_PORT_<ID> names the real one (hw_replay.py).
    env = os.environ.get("NFC_DK_PORT_" + str(boards[0].get("id", "")).upper())
    return env or boards[0].get("port")


def _repo_root() -> Path:
    try:
        out = subprocess.run(
            ["git", "rev-parse", "--show-toplevel"],
            capture_output=True,
            text=True,
        )
    except OSError:
        return Path.cwd()
    if out.returncode != 0:
        return Path.cwd()
    return Path(out.stdout.strip())


def _profile_name(child_args) -> "str | None":
    """The profile a child runs: `--profile NAME` or `--profile=NAME`; None if none."""
    args = list(child_args)
    for i, arg in enumerate(args):
        if arg.startswith("--profile="):
            return arg.split("=", 1)[1] or None
        if arg == "--profile":
            return args[i + 1] if i + 1 < len(args) else None
    return None


def _profile_has_conformance(name: str) -> bool:
    try:
        data = tomllib.loads(Path(PROFILES_TOML).read_text())
    except (OSError, ValueError):
        return False
    profile = (data.get("profile") or {}).get(name) or {}
    return any(
        stage.get("mode") == "conformance" for stage in profile.get("stage") or []
    )


def _mode_arg(child_args) -> "str | None":
    """The value of `--mode V` or `--mode=V` in the child args; None if none."""
    args = list(child_args)
    for i, arg in enumerate(args):
        if arg.startswith("--mode="):
            return arg.split("=", 1)[1]
        if arg == "--mode":
            return args[i + 1] if i + 1 < len(args) else None
    return None


def _campaign_done(root: Path) -> set:
    """The stage ids a campaign.json in `root` records as complete."""
    try:
        data = json.loads((root / "campaign.json").read_text())
        return {s["id"] for s in data["stages"] if s.get("status") == "complete"}
    except (OSError, ValueError, KeyError, TypeError):
        return set()


def _attended_stage(name: str, skip: set) -> "str | None":
    """The id of the first cards-clone stage of profile `name` not in `skip`."""
    try:
        data = tomllib.loads(Path(PROFILES_TOML).read_text())
    except (OSError, ValueError):
        return None
    profile = (data.get("profile") or {}).get(name) or {}
    for stage in profile.get("stage") or []:
        if stage.get("mode") == "cards-clone" and stage.get("id") not in skip:
            return stage.get("id")
    return None


def _check_attended(args, root: Path):
    """Check 9: an attended run (a cards-clone stage, an operator at the bench) needs
    --attended. It also runs under --no-preflight: it protects the operator."""
    if args.attended:
        return None
    if _mode_arg(args.child_args) == "cards-clone":
        return (
            "--mode cards-clone is attended: pass --attended "
            "(an operator must be at the bench)"
        )
    name = _profile_name(args.child_args)
    if name is None:
        return None
    skip = _campaign_done(root) if args.resume else set()
    stage = _attended_stage(name, skip)
    if stage is None:
        return None
    return (
        f"stage '{stage}' of profile '{name}' is attended: pass --attended "
        "(an operator must be at the bench)"
    )


def _preflight_port(args):
    port = args.port or default_port(BOARDS_TOML)
    if not port:
        return f"no serial port: give --port or a [[board]] port in {BOARDS_TOML}"
    try:
        busy = (
            subprocess.run(["lsof", port], capture_output=True, text=True).returncode
            == 0
        )
    except OSError:
        busy = False
    if busy:
        return f"serial port busy: {port}"
    return None


def _preflight_tools(args):
    reasons = []
    if shutil.which("caffeinate") is None:
        reasons.append("caffeinate not found in PATH")
    pmset = shutil.which("pmset")
    if pmset is None:
        reasons.append("pmset not found in PATH")
    else:
        out = subprocess.run([pmset, "-g", "ps"], capture_output=True, text=True)
        if "AC Power" not in out.stdout:
            reasons.append("not on AC power")
    return reasons


def _preflight_env(args):
    reasons = []
    if shutil.which("west") is None:
        reasons.append("west not found in PATH")
    if not have_module("serial"):
        reasons.append("pyserial is not importable")
    return reasons


def _preflight_build(args):
    child = list(args.child_args)
    conformance = "--conformance" in child or "--conformance-runs" in child
    name = _profile_name(child)
    if name is not None and _profile_has_conformance(name):
        conformance = True
    if not conformance:
        return None
    reasons = []
    if not (_repo_root() / "build-hw" / "three-radio").exists():
        reasons.append(
            "build-hw/three-radio is missing "
            "(conformance needs it to restore the shell image)"
        )
    # twister runs the suites under [conformance].test_root: it must be in this tree.
    try:
        conf = tomllib.loads(Path(BOARDS_TOML).read_text()).get("conformance") or {}
    except (OSError, ValueError):
        conf = {}
    test_root = conf.get("test_root")
    if not test_root or not (_repo_root() / str(test_root)).is_dir():
        reasons.append(
            f"conformance test root {test_root or '(not set)'} is not in the repository "
            f"([conformance].test_root of {BOARDS_TOML})"
        )
    return reasons


def _preflight_disk(args):
    parent = Path(args.results)
    while not parent.exists() and parent != parent.parent:
        parent = parent.parent
    free = shutil.disk_usage(parent).free
    need = args.min_free_gb * 2**30
    if free < need:
        return (
            f"only {free / 2**30:.1f} GB free in {args.results}, "
            f"need {args.min_free_gb:.1f} GB"
        )
    return None


def preflight(args, root: Path) -> list[str]:
    reasons = []
    for check in (
        lambda: _preflight_results(args, root),
        lambda: _preflight_worktree(args),
        lambda: _preflight_lock(args),
        lambda: _preflight_port(args),
        lambda: _preflight_tools(args),
        lambda: _preflight_env(args),
        lambda: _preflight_build(args),
        lambda: _preflight_disk(args),
    ):
        text = check()
        if isinstance(text, list):
            reasons.extend(text)
        elif text:
            reasons.append(text)
    return reasons


def run(args) -> int:
    """Run one child under the watchdog and write run.<n>.json."""
    root = Path(args.results)
    if (args.board_file is None) != (args.holder is None):
        print(
            "hw_run: --board-file and --holder must be given together",
            file=sys.stderr,
        )
        raise SystemExit(2)
    argv = (shlex.split(args.child) if args.child else default_child()) + list(
        args.child_args
    )
    if args.resume:
        argv.append("--resume")
    argv += ["--results", str(root)]
    reasons = [] if args.no_preflight else preflight(args, root)
    attended = _check_attended(args, root)
    if attended:
        reasons.append(attended)
    if reasons:
        for text in reasons:
            print(f"hw_run: refused: {text}", file=sys.stderr)
        start = time.time()
        root.mkdir(parents=True, exist_ok=True)
        invocation = _next_invocation(root)
        end = time.time()
        wall_s = _wall_s(start, end)
        _write_run(
            root,
            invocation,
            {
                "verdict": "refused",
                "exit": EXIT_CODES["refused"],
                "child_rc": None,
                "argv": argv,
                "commit": _commit(),
                "start": start,
                "end": end,
                "wall_s": wall_s,
                "awake_s": wall_s,
                "slept_s": 0.0,
                "sleep_events": [],
                "events": [],
                "invocation": invocation,
                "tick_s": args.tick_s,
                "refused": reasons,
            },
        )
        return EXIT_CODES["refused"]
    root.mkdir(parents=True, exist_ok=True)
    marker = root / "preflight.ok"
    if args.no_preflight:
        marker.unlink(missing_ok=True)
    else:
        checked = _commit()
        if checked:
            marker.write_text(checked + "\n")
        else:
            marker.unlink(missing_ok=True)
    invocation = _next_invocation(root)
    log_path = root / "run.log"

    watch = Watch(
        tick_s=args.tick_s,
        drift_s=args.drift_s,
        gap_s=args.gap_s,
        stall_s=args.stall_min * 60.0,
        wall_max_s=args.wall_max_min * 60.0,
        awake_max_s=args.awake_max_min * 60.0,
    )
    watch_events = []
    sleep_events = []
    events = []
    interrupted_at = None
    term_at = None
    signals = []

    def on_signal(signum, _frame):
        signals.append(signum)

    signal.signal(signal.SIGINT, on_signal)
    signal.signal(signal.SIGTERM, on_signal)

    def reset_signals():
        signal.signal(signal.SIGINT, signal.SIG_DFL)
        signal.signal(signal.SIGTERM, signal.SIG_DFL)

    start = time.time()
    record = {
        "verdict": None,
        "exit": None,
        "child_rc": None,
        "argv": argv,
        "commit": _commit(),
        "start": start,
        "end": None,
        "wall_s": None,
        "awake_s": None,
        "slept_s": None,
        "sleep_events": sleep_events,
        "events": events,
        "invocation": invocation,
        "tick_s": args.tick_s,
    }
    _write_run(root, invocation, record)
    status = Status(
        start,
        log_path.stat().st_size if log_path.exists() else 0,
        STATUS_INTERVAL_S,
    )
    flushed = (0, 0)
    child_rc = None
    failure = None
    with log_path.open("ab") as log_file:
        child = None
        caffeinate = None
        try:
            child = subprocess.Popen(
                argv,
                cwd=os.getcwd(),
                stdout=log_file,
                stderr=subprocess.STDOUT,
                preexec_fn=reset_signals,
            )
            caffeinate = subprocess.Popen(
                ["caffeinate", "-ims", "-w", str(child.pid)],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            handled = 0
            while child.poll() is None:
                time.sleep(args.tick_s)
                now = time.time()
                while handled < len(signals):
                    signum = signals[handled]
                    handled += 1
                    events.append({"t": now, "what": signal.Signals(signum).name})
                    if handled == 1:
                        interrupted_at = now
                        child.send_signal(signal.SIGINT)
                    else:
                        child.kill()
                if child.poll() is not None:
                    break
                tick = Tick(now, time.monotonic(), log_path.stat().st_size)
                for event in watch.step(tick):
                    watch_events.append(event)
                    if event.kind == "sleep":
                        sleep_events.append(
                            {
                                "start": event.start,
                                "end": event.end,
                                "seconds": event.seconds,
                                "signal": event.signal,
                            }
                        )
                        continue
                    events.append({"t": event.start, "what": event.kind})
                    if interrupted_at is None:
                        interrupted_at = time.time()
                        child.send_signal(signal.SIGINT)
                        events.append({"t": interrupted_at, "what": "SIGINT"})
                now = time.time()
                if (
                    interrupted_at is not None
                    and term_at is None
                    and child.poll() is None
                    and now - interrupted_at >= args.term_grace_s
                ):
                    term_at = now
                    child.send_signal(signal.SIGTERM)
                    events.append({"t": term_at, "what": "SIGTERM"})
                if (
                    term_at is not None
                    and child.poll() is None
                    and now - term_at >= 5.0
                ):
                    child.kill()
                if (len(sleep_events), len(events)) != flushed:
                    flushed = (len(sleep_events), len(events))
                    _write_run(root, invocation, record)
                line = status.update(
                    now, watch.awake_s, watch.slept_s, log_path.stat().st_size
                )
                if line:
                    print(line, flush=True)
            child_rc = child.wait()
        except BaseException as exc:  # record the failure, then write run.json
            failure = exc
        finally:
            if caffeinate is not None and caffeinate.poll() is None:
                caffeinate.terminate()
                try:
                    caffeinate.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    caffeinate.kill()
                    caffeinate.wait()
            if child is not None and child.poll() is None:
                child.kill()
                child.wait()
            if child is not None:
                child_rc = child.returncode

    end = time.time()
    wall_s = _wall_s(start, end)
    message = None
    if failure is not None:
        message = f"{type(failure).__name__}: {failure}"[:200]
        events.append({"t": end, "what": message})
    if failure is not None or signals:
        name, code = "crashed", EXIT_CODES["crashed"]
    else:
        name, code = verdict(
            child_rc,
            results_ok(
                child_rc, root, profile=_profile_name(args.child_args) is not None
            ),
            watch_events,
            args.tick_s,
        )
    record.update(
        {
            "verdict": name,
            "exit": code,
            "child_rc": child_rc,
            "end": end,
            "wall_s": wall_s,
            "awake_s": max(0.0, wall_s - watch.slept_s),
            "slept_s": watch.slept_s,
        }
    )
    _write_run(root, invocation, record)
    record["report_rc"] = _run_report(root)
    _write_run(root, invocation, record)
    _evidence_step(args, root)
    if message is not None:
        print(f"hw_run: crashed: {message}", file=sys.stderr)
    elif name == "crashed" and child_rc == 2:
        # a usage error of the child: still a crash, but say what it printed
        tail = _last_log_line(log_path)
        if tail:
            print(f"hw_run: child exited with rc 2: {tail}", file=sys.stderr)
    return code


def default_child() -> list[str]:
    return [sys.executable, str(Path(__file__).resolve().with_name("hw_replay.py"))]


def parse_args(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if "--" in argv:
        split = argv.index("--")
        child_args = argv[split + 1 :]
        argv = argv[:split]
    else:
        child_args = []
    parser = argparse.ArgumentParser(prog="hw_run.py", allow_abbrev=False)
    parser.add_argument("--results", required=True)
    parser.add_argument("--child", default=None)
    parser.add_argument("--wall-max-min", type=float, default=600.0)
    parser.add_argument("--awake-max-min", type=float, default=480.0)
    parser.add_argument("--stall-min", type=float, default=10.0)
    parser.add_argument("--tick-s", type=float, default=5.0)
    parser.add_argument("--drift-s", type=float, default=2.0)
    parser.add_argument("--gap-s", type=float, default=30.0)
    parser.add_argument("--term-grace-s", type=float, default=60.0)
    parser.add_argument("--resume", action="store_true")
    parser.add_argument("--no-preflight", action="store_true")
    parser.add_argument(
        "--attended",
        action="store_true",
        help="an operator is at the bench (needed for a cards-clone stage)",
    )
    parser.add_argument("--board-file", default=None)
    parser.add_argument("--holder", default=None)
    parser.add_argument("--expect-sha", default=None)
    parser.add_argument("--port", default=None)
    parser.add_argument("--min-free-gb", type=float, default=2.0)
    args = parser.parse_args(argv)
    if args.expect_sha is not None and not args.expect_sha.strip():
        print("hw_run: --expect-sha needs a commit id", file=sys.stderr)
        raise SystemExit(2)
    args.child_args = child_args
    return args


def main(argv=None) -> int:
    return run(parse_args(argv))


if __name__ == "__main__":
    sys.exit(main())
