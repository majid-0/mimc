# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later
"""Setup shared by the host hardware-test suites: a fake `nfc` shell, the results files and
the CLI namespace. Plain functions; no hardware, no serial port."""

import argparse
import json
import os
import re
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import hw_replay as hr  # noqa: E402
from fake_nfc_shell import FakeBoard, World  # noqa: E402
from nfchw import cards  # noqa: E402
from nfchw.cases import common  # noqa: E402

ALL = {
    p: (True, True)
    for p in (
        "NTAG/Ultralight",
        "ISO14443-4A",
        "EMV",
        "Mifare DESFire",
        "Mifare Classic",
    )
}
ST25R = {**ALL, "Mifare Classic": (True, False)}
NFCT = {p: (False, True) for p in ALL if p != "Mifare Classic"}
NFCT["Mifare Classic"] = (False, False)
PN = {**ALL, "Type 4 Tag": (True, True)}

HDR = "Filetype: Flipper NFC device\nVersion: 4\n"
UL11 = (
    HDR
    + "Device type: Mifare Ultralight 11\nUID: 04 01 02 03 04 05 06\nPages read: 20\n"
)
T4 = (
    HDR + "Device type: Type 4 Tag\nUID: 04 A1 B2 C3 D4 E5 F6\nATQA: 00 44\nSAK: 20\n"
    "NDEF Data: D1 01 0C 55 04 65 78 61 6D 70 6C 65 2E 63 6F 6D\n"
)
TAG = (
    HDR + "Device type: NTAG215\nUID: 04 51 5C FA 6F 73 81\nPages total: 135\n"
    "Counter 2: 1\nPage 4: 03 0B D1 01\n"
)
RULES = hr.Rules(hr.load_toml(hr.CFG_DIR / "rules.toml"))
BOARD_CFG = (
    "[defaults]\nput_timeout_s=2\nstep_timeout_s=1\nread_timeout_s=1\n"
    'read_grace_s=0.3\n[[board]]\nid="dk0"\nport="x"\n'
)


def cfg_file(tmp_path, cfg_text=""):
    """Write the one-board hw_replay config (plus `cfg_text`) and return its path."""
    p = tmp_path / "b.toml"
    p.write_text(BOARD_CFG + cfg_text)
    return str(p)


def mkargs(tmp_path, fx, cfgp, name="res", **kw):
    """The hw_replay CLI namespace with every default; `kw` overrides."""
    a = dict(
        config=cfgp,
        rules=str(hr.CFG_DIR / "rules.toml"),
        fixtures=str(fx),
        results=str(tmp_path / name),
        only=[],
        case=[],
        pair=[],
        board=[],
        dry_run=False,
        caps=None,
        list=False,
        read_timeout=0,
        no_dedupe=False,
        verbose=False,
        manual_reader=[],
        manual_card=[],
        repeat=1,
    )
    a.update(kw)
    return argparse.Namespace(**a)


def fake_setup(tmp_path, files, radios):
    """Write `files` into tmp_path/fix and start a fake board dk0 with `radios`
    ((index, name, protocols) tuples). Returns (fixtures dir, world, board, shells)."""
    fx = tmp_path / "fix"
    fx.mkdir(parents=True, exist_ok=True)
    for n, t in files.items():
        (fx / n).write_text(t)
    w = World()
    d0 = FakeBoard(w, "dk0", radios)
    shells = {"dk0": hr.Shell(d0, "dk0", drain_quiet_s=0, poll_s=0, line_delay_s=0)}
    return fx, w, d0, shells


def two_radio_setup(tmp_path, files, st25r=ST25R, nfct=NFCT):
    """ST25R at 0 and the NFCT at 1 on dk0."""
    return fake_setup(tmp_path, files, [(0, "nfc-st25r", st25r), (1, "nfc-ce", nfct)])


def three_radio_setup(tmp_path, files, defaults=None):
    """ST25R, NFCT and PN7160 on dk0, all of them able to take Type 4 Tag; also the config
    (`defaults` replaces its [defaults] table)."""
    fx, w, d0, shells = fake_setup(
        tmp_path,
        files,
        [
            (0, "nfc-st25r", {**ST25R, "Type 4 Tag": (True, True)}),
            (1, "nfc-ce", {**NFCT, "Type 4 Tag": (False, True)}),
            (2, "nfc-pn7160", PN),
        ],
    )
    cfg = {
        "defaults": defaults
        or {
            "put_timeout_s": 2,
            "step_timeout_s": 1,
            "read_timeout_s": 1,
            "read_grace_s": 0.3,
        },
        "board": [{"id": "dk0", "port": "x"}],
    }
    return fx, w, d0, shells, cfg


def results_json(tmp_path):
    """tmp_path/res/results.json, parsed."""
    return json.loads((tmp_path / "res" / "results.json").read_text())


def results_of(tmp_path):
    """The result rows of tmp_path/res/results.json."""
    return results_json(tmp_path)["results"]


# ---- results.json and report.json shapes


def results_meta():
    """A fresh meta dict for hr.write_reports."""
    return {
        "started": "s",
        "started_epoch": 1.0,
        "ended": "e",
        "ended_epoch": 2.0,
        "partial": False,
        "commit": "c",
        "rules_file": "r",
        "radios": {},
    }


REPORT_KEYS = {
    "verdict",
    "criteria",
    "files",
    "malformed",
    "matrix",
    "rows",
    "new_failures",
    "known_failures",
    "suspect",
    "chains",
    "conformance",
    "soak",
    "time",
    "not_run",
}
RUN_JSON_KEYS = {
    "verdict",
    "exit",
    "child_rc",
    "argv",
    "commit",
    "start",
    "end",
    "wall_s",
    "awake_s",
    "slept_s",
    "sleep_events",
    "events",
    "invocation",
    "tick_s",
    "report_rc",
}


def host_slept_run(t0, n, windows, tick=5):
    """The run.<n>.json of a wrapper invocation that saw the host sleep in `windows`
    ((start, end) pairs); `tick` None leaves tick_s out."""
    rows = [
        {"start": a, "end": b, "seconds": b - a, "signal": "drift"} for a, b in windows
    ]
    data = {
        "verdict": "host-slept",
        "exit": 68,
        "child_rc": None,
        "argv": [],
        "commit": "x",
        "start": t0 - 1,
        "end": t0 + 1,
        "wall_s": 2,
        "awake_s": 1,
        "slept_s": 1,
        "sleep_events": rows,
        "events": [],
        "invocation": n,
    }
    if tick is not None:
        data["tick_s"] = tick
    return data


# ---- hw_run as a process

HW_RUN_REPO = Path(__file__).resolve().parents[2]
HW_RUN_DATA = Path(__file__).resolve().parent / "data" / "hw_run"
HW_RUN_CHILD = HW_RUN_DATA / "fake_child.py"


def run_env(tmp_path):
    """The environment of a wrapper process: the fake caffeinate first on PATH."""
    env = os.environ.copy()
    env["PATH"] = str(HW_RUN_DATA / "bin") + os.pathsep + env["PATH"]
    env["FAKE_CAFFEINATE_ARGS"] = str(tmp_path / "caff.args")
    return env


def wrapper_argv(child, results, stall_min, term_grace, gap_s=None):
    """The hw_run.py command line up to --results; `gap_s` adds --gap-s before --stall-min."""
    cmd = [
        sys.executable,
        str(HW_RUN_REPO / "scripts" / "hw_run.py"),
        "--child",
        child,
        "--no-preflight",
        "--tick-s",
        "0.2",
    ]
    if gap_s is not None:
        cmd += ["--gap-s", gap_s]
    return cmd + [
        "--stall-min",
        stall_min,
        "--term-grace-s",
        term_grace,
        "--results",
        str(results),
    ]


# ---- card suites

PAGES = {"Mifare Ultralight 11": 20}
P4 = UL11 + "Page 4: 01 02 03 04\n"
DESFIRE = "desfire 00112233445566778899AABBCCDDEEFF app=000001 key=0 type=aes"


def full(text: str) -> str:
    """The dump completed to every page of its type; the strip must accept it."""
    lines = text.rstrip("\n").split("\n")
    m = dict(ln.split(": ", 1) for ln in lines if ": " in ln)
    if "Pages total" not in m:
        at = next(i for i, ln in enumerate(lines) if ln.startswith("UID:"))
        lines.insert(at + 1, f"Pages total: {PAGES[m['Device type']]}")
    total = int(m.get("Pages total") or PAGES[m["Device type"]])
    have = {ln.split(":")[0] for ln in lines}
    lines += [f"Page {n}: 00 00 00 00" for n in range(total) if f"Page {n}" not in have]
    # every page row, ascending (the strip requires it): the pages stay after the headers
    pg = [ln for ln in lines if re.fullmatch(r"Page [0-9]+: .*", ln)]
    pg.sort(key=lambda ln: int(ln.split(":")[0].split()[1]))
    lines = [ln for ln in lines if ln not in pg] + pg
    out = "\n".join(lines) + "\n"
    cards.strip(out, RULES)
    return out


def stamp_clock(monkeypatch):
    """Fixed commit, date and wall clock for the card rows."""
    monkeypatch.setattr(hr, "_commit", lambda: "abc1234")
    monkeypatch.setattr(hr, "_today", lambda: "2026-11-21")
    monkeypatch.setattr(common, "_wall_now", lambda: 1.0)


def init_cards_root(tmp):
    """A git root under `tmp` that ignores the key file, with an empty cards/ directory.
    Returns (root, cards dir, key file)."""
    tmp.mkdir(parents=True, exist_ok=True)
    root = tmp / "root"
    cards_dir = root / "cards"
    cards_dir.mkdir(parents=True)
    subprocess.run(["git", "init", "-q", str(root)], check=True)
    (root / ".gitignore").write_text(
        "cards/keys.local.toml\ncards/.keys.local.toml.tmp\n"
    )
    return root, cards_dir, cards_dir / "keys.local.toml"


def run_check_cards(root, **kw):
    """scripts/check_cards.py on `root`, output captured."""
    return subprocess.run(
        [
            sys.executable,
            str(hr.REPO / "scripts" / "check_cards.py"),
            "--root",
            str(root),
        ],
        capture_output=True,
        text=True,
        check=False,
        **kw,
    )


def fail_second_key_add(monkeypatch):
    """The fake board's second `keys add` fails (ENOMEM) and every `keys rm` fails (ENOENT)."""
    orig, adds = FakeBoard.c_keys, [0]

    def keys(self, a):
        if a[0] == "add":
            adds[0] += 1
            if adds[0] == 2:
                return self._p("Key add failed: -12 (ENOMEM)", True)
        if a[0] == "rm":
            return self._p("Key remove failed: -2 (ENOENT)", True)
        return orig(self, a)

    monkeypatch.setattr(FakeBoard, "c_keys", keys)


# ---- profile and conformance suites

RESTORE = ["scripts/hw_bench.sh", "--radio", "three-radio", "flash"]


def drop_radio_on_first_read(d0):
    """The first `nfc read` on `d0` makes radio 2 go not ready."""
    orig = d0.c_read
    calls = {"n": 0}

    def dropping(a):
        calls["n"] += 1
        if calls["n"] == 1:
            d0.not_ready.add(2)
        return orig(a)

    d0.c_read = dropping


def interrupt_on_second_read(d0):
    """The second `nfc read` on `d0` raises KeyboardInterrupt."""
    orig = d0.c_read
    calls = {"n": 0}

    def dying(a):
        calls["n"] += 1
        if calls["n"] == 2:
            raise KeyboardInterrupt
        return orig(a)

    d0.c_read = dying


def write_handler_log(cmd, text, scenario="sc.poll"):
    """Where a fake `west twister -O <dir>` leaves its handler.log; returns <dir>."""
    out = Path(cmd[cmd.index("-O") + 1])
    log = out / "x" / scenario / "handler.log"
    log.parent.mkdir(parents=True, exist_ok=True)
    log.write_text(text)
    return out


def conf_args(tmp, fx, cfgp, **kw):
    """mkargs for a conformance run with no fixtures selected; `kw` overrides."""
    opts = dict(
        only=["zzz"],
        conformance=True,
        generations=1,
        write=False,
        conformance_logs=None,
    )
    opts.update(kw)
    return mkargs(tmp, fx, cfgp, **opts)


def logs_mode_args(tmp, fx, cfgp, logs, events, **kw):
    """conf_args for a run that reads existing handler logs; a west or factory call would
    land in `events`."""
    return conf_args(
        tmp,
        fx,
        cfgp,
        conformance=False,
        conformance_logs=str(logs),
        conf_run=lambda *a: events.append(("conf",)),
        shell_factory=lambda *a: events.append(("factory",)),
        **kw,
    )


def count_closes(d0, monkeypatch):
    """Count the closes of `d0`; returns the counter dict."""
    close_calls = {"n": 0}
    orig_close = d0.close

    def closing():
        close_calls["n"] += 1
        return orig_close()

    monkeypatch.setattr(d0, "close", closing)
    return close_calls
