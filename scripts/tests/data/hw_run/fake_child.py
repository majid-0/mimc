# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later
"""A fake hw_replay child for the wrapper tests (see test_hw_run_process.py)."""

import json
import os
import signal
import sys
import time
from pathlib import Path


def _name(sig):
    handler = signal.getsignal(sig)
    if handler is signal.SIG_IGN:
        return "ignored"
    if handler in (signal.SIG_DFL, signal.default_int_handler):
        return "default"
    return "custom"


def main():
    mode = sys.argv[1]
    out = Path(sys.argv[sys.argv.index("--results") + 1])
    out.mkdir(parents=True, exist_ok=True)
    (out / "child.pid").write_text(str(os.getpid()))
    (out / "child.argv.json").write_text(json.dumps(sys.argv[1:]))
    (out / "child.sigint").write_text(_name(signal.SIGINT))
    (out / "child.sigterm").write_text(_name(signal.SIGTERM))
    print("child started", flush=True)

    def write_campaign():
        stage = out / "stage1"
        stage.mkdir(exist_ok=True)
        (stage / "results.json").write_text(
            json.dumps(
                {
                    "schema_version": 2,
                    "meta": {"partial": False, "started": "2026-11-20 10:00:00"},
                    "results": [],
                }
            )
        )
        (out / "campaign.json").write_text(
            json.dumps({"stages": [{"dir": "stage1", "status": "complete"}]})
        )

    def results(done, counts):
        if any(a == "--profile" or a.startswith("--profile=") for a in sys.argv):
            # a profile run leaves a campaign, never DIR/results.json
            write_campaign()
            print(f"report: {out}/report.md", flush=True)
            return done
        (out / "results.json").write_text(
            json.dumps(
                {
                    "schema_version": 2,
                    "meta": {"partial": False},
                    "counts": counts,
                    "results": [],
                }
            )
        )
        print(f"report: {out}/report.md", flush=True)
        return done

    if mode == "evidence":
        # copy the hand-made evidence results; FAKE_EVIDENCE_COMMIT is their commit
        src = Path(__file__).resolve().parents[1] / "hw_report" / "ev-ok"
        for name in ("clone", "replay"):
            target = out / name
            target.mkdir(exist_ok=True)
            data = json.loads((src / name / "results.json").read_text())
            data["meta"]["commit"] = os.environ["FAKE_EVIDENCE_COMMIT"]
            (target / "results.json").write_text(json.dumps(data))
        sys.exit(results(0, {"PASS": 1}))
    if mode == "pass":
        sys.exit(results(0, {"PASS": 1}))
    if mode == "fail-row":
        sys.exit(results(1, {"FAIL": 1}))
    if mode == "partial":
        (out / "results.json").write_text(
            json.dumps(
                {
                    "schema_version": 2,
                    "meta": {"partial": True},
                    "counts": {"FAIL": 1},
                    "results": [],
                }
            )
        )
        print(f"report: {out}/report.md", flush=True)
        sys.exit(1)
    if mode == "raise":
        raise RuntimeError("boom")
    if mode == "usage":
        # an argparse usage error: the message goes to stderr, the exit code is 2
        print("usage: hw_replay.py [-h]", file=sys.stderr, flush=True)
        print("hw_replay.py: error: unrecognized arguments: --bogus", file=sys.stderr, flush=True)
        sys.exit(2)
    if mode == "profile":
        write_campaign()
        print(f"report: {out}/report.md", flush=True)
        sys.exit(0)
    if mode in ("profile-soak", "profile-soak-partial"):
        # the real soak layout: loop-NNN/results.json only, a report: line per loop
        stage = out / "k1"
        for n, partial in ((1, False), (2, mode == "profile-soak-partial")):
            loop = stage / f"loop-{n:03d}"
            loop.mkdir(parents=True, exist_ok=True)
            (loop / "results.json").write_text(
                json.dumps({"schema_version": 2, "meta": {"partial": partial}})
            )
        (out / "campaign.json").write_text(
            json.dumps({"stages": [{"dir": "k1", "status": "complete"}]})
        )
        print(f"report: {stage}/loop-002/report.md", flush=True)
        sys.exit(0)
    if mode == "rc3":
        print("radio missing", flush=True)
        sys.exit(3)
    if mode == "tick":
        for i in range(8):
            print(f"tick {i}", flush=True)
            time.sleep(0.5)
        sys.exit(results(0, {"PASS": 1}))
    if mode == "ignore-int":
        signal.signal(signal.SIGINT, signal.SIG_IGN)
    deadline = time.time() + 60
    try:
        while time.time() < deadline:
            time.sleep(0.1)
    except KeyboardInterrupt:
        (out / "child.interrupted").write_text("y")
        sys.exit(130)


if __name__ == "__main__":
    main()
