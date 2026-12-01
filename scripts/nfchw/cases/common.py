# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later
"""Shared by every case kind: result and fixture model, planning, cleanup, NDEF helpers, the heartbeat.

Moved verbatim from scripts/hw_replay.py; hw_replay re-exports every name.
"""

from __future__ import annotations

import dataclasses
import fnmatch
import hashlib
import os
import re
import subprocess
import sys
import threading
import time
from nfchw.commands import (
    CAT_FAIL_RE,
    CLEANUP_DONE_RE,
    DST_NAME,
    FILETYPE_RE,
    KEY_ADDED_RE,
    KEY_FAIL_RE,
    REF_NAME,
    SRC_NAME,
    STOPPED_RE,
    TGT_NAME,
    cmd_cat,
    cmd_info,
    cmd_keys_add,
    cmd_keys_ls,
    cmd_keys_rm,
    cmd_ls,
    cmd_radios,
    cmd_rm,
    cmd_stop,
)
from nfchw.diff import (
    Diff,
    as_map,
    base_key,
    norm,
    parse_nfc,
)
from nfchw.rules import (
    BAD,
    PASSING,
    Rules,
)
from nfchw.transport import (
    KEY_KINDS,
    Shell,
    StepFailed,
    StepTimeout,
)
from pathlib import Path

__all__ = [
    "REPO",
    "Radio",
    "parse_radios",
    "parse_info",
    "discover",
    "Coupling",
    "resolve_ref",
    "Fixture",
    "load_fixtures",
    "Case",
    "_selected",
    "plan",
    "_excluded",
    "Result",
    "merge_repeats",
    "cat",
    "keys_snapshot",
    "remove_keys",
    "remove_added_keys",
    "provision_keys",
    "reader_keys",
    "unaddable_kinds",
    "put_check",
    "_clean",
    "_quiet_cleanup",
    "_idle_others",
    "_leftovers",
    "_finish",
    "_note_left",
    "_timeouts",
    "_read_grace",
    "_add_keys",
    "_run_guarded",
    "URI_PREFIX",
    "_hexbytes",
    "ndef_message_bytes",
    "decode_ndef",
    "describe",
    "_ask",
    "_say",
    "_case_ctx",
    "_run_process",
    "_wall_now",
    "_HB_QUIET",
    "hb",
]


REPO = Path(__file__).resolve().parents[3]

# ---------------------------------------------------------------- config / model


@dataclasses.dataclass
class Radio:
    board: str
    index: int
    name: str
    ready: bool = True
    max_frame: int | None = None
    caps_text: str = ""
    protocols: dict = dataclasses.field(default_factory=dict)  # name -> (read, emulate)
    write_protocols: set = dataclasses.field(
        default_factory=set
    )  # names with write:yes
    manual: bool = (
        False  # an operator-driven party (phone, commercial reader), not a board radio
    )

    @property
    def id(self) -> str:
        return f"manual/{self.name}" if self.manual else f"{self.board}/{self.index}"

    def can(self, proto: str, role: str) -> bool:
        p = self.protocols.get(proto)
        if role == "write":
            return bool(p and p[0] and proto in self.write_protocols)
        return bool(p and (p[0] if role == "read" else p[1]))


def parse_radios(lines: list[str]) -> list[Radio]:
    out = []
    for ln in lines:
        m = re.match(r"^(\d+)\s+(\S+)\s+(ready|not-ready)\s*(.*)$", ln)
        if m:
            out.append(
                Radio(
                    "",
                    int(m.group(1)),
                    m.group(2),
                    m.group(3) == "ready",
                    None,
                    m.group(4),
                )
            )
    return out


def parse_info(lines: list[str], radio: Radio) -> None:
    for ln in lines:
        m = re.match(r"^max frame:\s*(\d+)", ln)
        if m:
            radio.max_frame = int(m.group(1))
        m = re.match(
            r"^(.+?)\s+read:(yes|no)\s+emulate:(yes|no)(?:\s+write:(yes|no))?", ln
        )
        if m:
            name = m.group(1).strip()
            radio.protocols[name] = (
                m.group(2) == "yes",
                m.group(3) == "yes",
            )
            if m.group(4) == "yes":
                radio.write_protocols.add(name)


def discover(shell: Shell, board_id: str, cfg_radios: list[dict]) -> list[Radio]:
    radios = parse_radios(shell.bracket(cmd_radios()))
    disabled = {r["index"] for r in cfg_radios if not r.get("enabled", True)}
    kept = []
    for r in radios:
        r.board = board_id
        if r.index in disabled:
            continue
        if r.ready:
            parse_info(shell.bracket(cmd_info(r.index)), r)
        kept.append(r)
    return kept


class Coupling:
    def __init__(self, cfg: dict):
        c = cfg.get("coupling", {})
        self.default = c.get("default", "same-board")
        self.groups = [set(g) for g in c.get("groups", [])]
        self.isolate = [set(g) for g in c.get("isolate", [])]

    def coupled(self, a: Radio, b: Radio) -> bool:
        pair = {a.id, b.id}
        if any(pair <= g for g in self.isolate):
            return False
        if a.manual or b.manual:
            return True  # the operator holds the phone / tag to the antenna
        if any(pair <= g for g in self.groups):
            return True
        return self.default == "same-board" and a.board == b.board


def resolve_ref(ref: str, radios: list[Radio]) -> Radio:
    hits = [
        r
        for r in radios
        if ref in (r.id, f"{r.board}/{r.name}", f"manual/{r.name}")
        and (r.manual or not ref.startswith("manual/"))
    ]
    if not hits:
        hits = [r for r in radios if ref in (r.name, str(r.index))]
    if len(hits) != 1:
        raise ValueError(
            f"radio reference {ref!r} matches {len(hits)} radios "
            f"(use board/index, e.g. dk0/1)"
        )
    return hits[0]


@dataclasses.dataclass
class Fixture:
    path: Path
    rel: str
    text: str
    pairs: list
    device_type: str | None
    uid: str | None
    digest: str


def load_fixtures(root: Path) -> list[Fixture]:
    out = []
    for p in sorted(root.rglob("*.nfc")):
        text = p.read_text(encoding="utf8", errors="replace")
        pairs = parse_nfc(text)
        m = as_map(pairs)
        norm_text = "\n".join(f"{k}:{norm(v)}" for k, v in pairs)
        out.append(
            Fixture(
                p,
                p.relative_to(root).as_posix(),
                text,
                pairs,
                m.get("Device type"),
                (m.get("UID") or "").replace(" ", "") or None,
                hashlib.sha1(norm_text.encode()).hexdigest(),
            )
        )
    return out


@dataclasses.dataclass
class Case:
    fixture: Fixture
    proto: str | None
    card: Radio | None = None
    reader: Radio | None = None
    skip: str | None = None


def _selected(fx: Fixture, only) -> bool:
    """Case-insensitive --only glob on the fixture path under the root or the file name."""
    if not only:
        return True
    rel = str(fx.rel).lower()
    name = str(fx.path.name).lower()
    return any(
        fnmatch.fnmatchcase(rel, str(g).lower())
        or fnmatch.fnmatchcase(name, str(g).lower())
        for g in only
    )


def plan(
    fixtures,
    radios,
    rules: Rules,
    coupling: Coupling,
    cfg: dict,
    only=(),
    pairs=(),
    dedupe=True,
) -> list[Case]:
    cases: list[Case] = []
    first: dict[str, str] = {}
    want = [(resolve_ref(c, radios), resolve_ref(r, radios)) for c, r in pairs]
    for fx in fixtures:
        if not _selected(fx, only):
            continue
        if not fx.device_type:
            cases.append(Case(fx, None, skip="not a card file (no Device type)"))
            continue
        if dedupe and fx.digest in first:
            cases.append(Case(fx, None, skip=f"same content as {first[fx.digest]}"))
            continue
        first.setdefault(fx.digest, fx.rel)
        proto = rules.protocol(fx.device_type, None)
        m = as_map(fx.pairs)
        if fx.device_type == "NTAG/Ultralight" or proto == "NTAG/Ultralight":
            proto = "NTAG/Ultralight"
        n_before = len(cases)
        for c in radios:
            if c.manual:
                continue  # a manual party can only be the reader of an emulated fixture
            for r in radios:
                if c is r or not coupling.coupled(c, r):
                    continue
                if want and (c, r) not in want:
                    continue
                if not (c.can(proto, "emulate") and r.can(proto, "read")):
                    continue
                if any(_excluded(e, c, r, proto) for e in cfg.get("exclude", [])):
                    continue
                cases.append(Case(fx, proto, c, r))
        if len(cases) == n_before:
            cases.append(Case(fx, proto, skip=f"no capable coupled pair for {proto}"))
        del m
    return cases


def _excluded(e: dict, c: Radio, r: Radio, proto: str) -> bool:
    if e.get("card") and e["card"] != c.id:
        return False
    if e.get("reader") and e["reader"] != r.id:
        return False
    if e.get("protocols") and proto not in e["protocols"]:
        return False
    return True


# ---------------------------------------------------------------- one case


@dataclasses.dataclass
class Result:
    fixture: str
    proto: str | None
    card: str
    reader: str
    verdict: str
    summary: str = ""
    diffs: list = dataclasses.field(default_factory=list)
    rules_used: list = dataclasses.field(default_factory=list)
    keys_added: dict = dataclasses.field(default_factory=dict)  # kind -> count
    timings: dict = dataclasses.field(default_factory=dict)
    notes: list = dataclasses.field(default_factory=list)
    repeats: dict = dataclasses.field(default_factory=dict)  # {"runs": N, "pass": k}
    bad_runs: list = dataclasses.field(default_factory=list)  # [{verdict, summary}]
    t_start: float | None = None
    t_end: float | None = None
    kind: str = "replay"  # replay | generation | real | write
    case_kind: str = ""
    card_label: str = ""
    device_verify: str = "n/a"  # card kinds only: the `nfc verify` answer, never judged
    card_changed: bool = False  # card-replay only: the device copy differs after stop

    def __post_init__(self) -> None:
        if not self.case_kind:
            self.case_kind = "read" if self.kind == "replay" else self.kind


def merge_repeats(outs: list) -> "Result":
    """One row for N runs of a case: FLAKY when some passed and some did not."""
    if len(outs) == 1:
        one = dataclasses.replace(outs[0])
        if one.verdict in BAD:
            one.bad_runs = [{"verdict": one.verdict, "summary": one.summary}]
        return one
    ok = sum(1 for o in outs if o.verdict in PASSING)
    first_bad = next((o for o in outs if o.verdict not in PASSING), None)
    expected = next((o for o in outs if o.verdict == "PASS-EXPECTED"), None)
    base = (
        (expected or outs[0])
        if first_bad is None
        else (first_bad if ok == 0 else outs[0])
    )
    base = dataclasses.replace(base)
    base.rules_used = sorted({u for o in outs for u in o.rules_used})
    base.repeats = {"runs": len(outs), "pass": ok}
    base.bad_runs = [
        {"verdict": o.verdict, "summary": o.summary} for o in outs if o.verdict in BAD
    ]
    if 0 < ok < len(outs):
        base.verdict = "FLAKY"
        base.summary = f"passed {ok}/{len(outs)}; failing run: {first_bad.verdict} {first_bad.summary}"
        base.diffs = first_bad.diffs
    elif ok == 0:
        base.summary = f"failed {len(outs)}/{len(outs)}: {base.summary}"
    return base


def cat(shell: Shell, name: str, timeout: float) -> str:
    lines = shell.bracket(cmd_cat(name), timeout)
    if any(CAT_FAIL_RE.search(ln) for ln in lines):
        raise StepFailed("cat", next(ln for ln in lines if "Cat failed" in ln))
    try:
        i = next(k for k, ln in enumerate(lines) if FILETYPE_RE.match(ln))
    except StopIteration:
        raise StepFailed("cat", "no Filetype line") from None
    return "\n".join(lines[i:])


def keys_snapshot(shell: Shell) -> list[str]:
    """The rows of the key list, every kind: an index, then a kind word (not `N keys`)."""
    return [
        ln
        for ln in shell.bracket(cmd_keys_ls())
        if re.match(r"^\d+\s+(?!keys?\b)\w+", ln)
    ]


def remove_keys(shell: Shell, n_before: int, uid: str | None) -> bool:
    """Remove the entries we added (index >= n_before, scoped to the card's UID)."""
    rows = keys_snapshot(shell)
    for row in reversed(rows):
        idx = int(row.split()[0])
        if idx >= n_before and (not uid or uid.upper() in row.upper()):
            shell.run(cmd_keys_rm(idx), r"removed", r"failed|Bad", 5.0, "keys rm")
    return len(keys_snapshot(shell)) == n_before


# Kinds the shell can add; a key of one of the first three is scoped to the card's UID.
ADDABLE_KINDS = KEY_KINDS
LABEL_RE = re.compile(r"[a-z0-9_]{1,32}")
# Kind names unaddable_kinds may return; any other word is returned as <kind>.
KNOWN_KINDS = ADDABLE_KINDS + ("mfp", "ulaes")
UID_KINDS = ("classic", "ulc", "ulpwd")


def remove_added_keys(shell: Shell, before: list[str]) -> bool:
    """Remove every row at an index >= len(before), highest first, any kind or UID.
    A refused or unanswered removal is not retried: False. True if all is as before."""
    rows = keys_snapshot(shell)
    for idx in sorted((int(r.split()[0]) for r in rows), reverse=True):
        if idx < len(before):
            break
        try:
            shell.run(cmd_keys_rm(idx), r"removed", r"failed|Bad", 5.0, "keys rm")
        except (StepFailed, StepTimeout):
            return False
    return keys_snapshot(shell) == before


def provision_keys(
    shell: Shell,
    keys: list[tuple[str, str]],
    uid: str | None,
    t_step: float,
    label: str | None = None,
) -> list[str]:
    """Add each (kind, rest) in order (the UID only on classic, ulc, ulpwd); return the key
    list before. A failed add removes what this call added, then re-raises the add's error.
    When that removal fails too, one stderr line names the board, the kinds tried and the
    label (never a key byte), and a rollback exception is the add error's __cause__."""
    if any(kind not in ADDABLE_KINDS for kind, _ in keys):
        raise ValueError("key kind not addable over the shell")
    before = keys_snapshot(shell)
    tried: list[str] = []
    try:
        for kind, rest in keys:
            if kind not in tried:
                tried.append(kind)
            cmd = cmd_keys_add(kind, rest, uid if kind in UID_KINDS else None)
            shell.run(cmd, KEY_ADDED_RE, KEY_FAIL_RE, t_step, "keys add")
    except (StepFailed, StepTimeout) as err:
        cause = None
        try:
            clean = remove_added_keys(shell, before)
        except Exception as rb:  # noqa: BLE001 - the add error stays the raised one
            clean, cause = False, rb
        if not clean:
            shown = label if LABEL_RE.fullmatch(label or "") else "<label>"
            what = ",".join(tried) + (f" for {shown}" if label is not None else "")
            print(
                f"keys may remain on {shell.name} ({what}): "
                f"remove with {cmd_keys_rm('<index>')}",
                file=sys.stderr,
            )
        if cause is not None:
            raise err from cause
        raise
    return before


def _halves(value) -> list:
    if isinstance(value, str):
        return value.split(":")
    return list(value or ())


def reader_keys(entry: dict) -> list[tuple[str, str]]:
    """The keys of one local key entry, in add order: each distinct Classic key once (blocks
    in numeric order, A before B; an empty, None or ?? half skipped), ulc, ulpwd, then each
    keys_file line as (first word, rest). PACK is never a key."""
    entry = entry or {}
    out: list[tuple[str, str]] = []
    seen: set[str] = set()
    classic = entry.get("classic") or {}
    for blk in sorted(classic, key=int):
        for half in _halves(classic[blk]):
            half = (half or "").strip()
            if not half or half == "??" or half.upper() in seen:
                continue
            seen.add(half.upper())
            out.append(("classic", half))
    for kind in ("ulc", "ulpwd"):
        if entry.get(kind):
            out.append((kind, entry[kind]))
    for line in entry.get("keys_file") or []:
        words = line.split(None, 1)
        if words:
            out.append((words[0], words[1] if len(words) > 1 else ""))
    return out


def unaddable_kinds(entry: dict) -> list[str]:
    """The sorted kinds of one entry the shell cannot add: every `unsupported` line, and any
    keys_file line whose kind is not addable. A word that is not a known kind name is
    returned as <kind>, so the result never carries a key."""
    entry = entry or {}
    kinds = {ln.split()[0] for ln in entry.get("unsupported") or [] if ln.split()}
    kinds |= {
        ln.split()[0]
        for ln in entry.get("keys_file") or []
        if ln.split() and ln.split()[0] not in ADDABLE_KINDS
    }
    return sorted({k if k in KNOWN_KINDS else "<kind>" for k in kinds})


def put_check(rules: Rules, pairs, canon: str):
    """Fields of the fixture file that `nfc put` + `nfc cat` did not keep, by field.
    Returns (strict diffs, soft keys): strict = data the library never rewrites."""
    src, dst = as_map(pairs), as_map(parse_nfc(canon))
    ver = rules._num(src.get("Version"), 10)
    for n in rules.data.get("put_check", {}).get("normalize", []):
        if (
            n["key"] in src
            and ver is not None
            and ver <= int(n.get("when_version_le", -1))
        ):
            if n["op"] == "swap_bytes":
                src[n["key"]] = " ".join(reversed(src[n["key"]].split()))
            else:
                raise ValueError(f"put_check.normalize: unknown op {n['op']!r}")
    strict_re = [
        re.compile(x)
        for x in rules.data.get("put_check", {}).get("strict_key_regex", [])
    ]
    strict, soft = [], []
    for k, v in src.items():
        d = dst.get(k)
        same = d is not None and (
            norm(v) == norm(d)
            or (v.strip().isdigit() and d.strip().isdigit() and int(v) == int(d))
        )
        if same:
            continue
        if any(rx.fullmatch(base_key(k)) for rx in strict_re):
            strict.append(Diff(k, v, d))
        else:
            soft.append(base_key(k))
    return strict, soft


def _clean(s: str) -> str:
    s = re.sub(
        r"\b(?:[0-9A-Fa-f]{2}[ :-]){2,}[0-9A-Fa-f]{2}\b", "<hex>", s
    )  # AA BB CC ...
    return re.sub(r"\b(?:0x)?[0-9A-Fa-f]{8,}\b", "<hex>", s)[:120]


def _quiet_cleanup(sh: Shell) -> None:
    for cmd in (
        cmd_stop(),
        cmd_rm(SRC_NAME),
        cmd_rm(DST_NAME),
        cmd_rm(TGT_NAME),
        cmd_rm(REF_NAME),
    ):
        try:
            sh.run(cmd, CLEANUP_DONE_RE, None, 4.0, "cleanup")
        except Exception:  # noqa: BLE001 - best effort, the leftover check reports the rest
            pass


def _idle_others(shells: dict, *used: Shell) -> None:
    """One pair at a time: `nfc stop` on every board outside the pair. Within a board `nfc stop`
    stops all its radios (the pair's own cleanup does that), so with this every radio outside the
    pair is idle. Coupled antennas (three radios stacked on one DK) must not hear a
    stale emulation or poll left from an aborted run. Best effort, never raises."""
    for sh in shells.values():
        if not any(sh is u for u in used):
            try:
                sh.run(cmd_stop(), STOPPED_RE, None, 4.0, "idle")
            except Exception:  # noqa: BLE001 - the case's own steps report a dead board
                pass


def _leftovers(shell_list) -> list:
    """Cards of ours still stored on any of the shells (never raises)."""
    left = []
    for sh in shell_list:
        try:
            names = " ".join(sh.bracket(cmd_ls()))
            if any(n in names for n in (SRC_NAME, DST_NAME, TGT_NAME, REF_NAME)):
                left.append("cards")
        except Exception:  # noqa: BLE001
            left.append("cleanup-unverified")
    return left


def _finish(res, shells, rules, case, keys_before, t0, c, r, fx, key_uids=None):
    """Always: stop, remove the cards and our keys (those of each UID in key_uids, default
    the fixture's); verify nothing is left behind."""
    rs = shells[r.board]
    both = list({id(shells[c.board]): shells[c.board], id(rs): rs}.values())
    for sh in both:
        _quiet_cleanup(sh)
    left = []
    try:
        if keys_before is not None:
            gone = False
            for uid in key_uids or [fx.uid]:
                gone = remove_keys(rs, keys_before, uid)
            if not gone:
                left.append("keys")
    except Exception:  # noqa: BLE001
        left.append("cleanup-unverified")
    left += _leftovers(both)
    return _note_left(res, left, t0)


def _note_left(res, left, t0):
    """Record what is left on the devices (a PASS becomes FAIL) and the total time."""
    if left:
        res.notes.append("LEFT ON DEVICE: " + ",".join(sorted(set(left))))
        if res.verdict.startswith("PASS"):
            res.verdict = "FAIL"
            res.summary += "; cleanup failed"
    res.timings["total"] = round(time.monotonic() - t0, 2)
    return res


def _timeouts(cfg, args):
    """(put, step, read) timeouts in seconds from the board config and the run options."""
    d = cfg.get("defaults", {})
    t_put = float(d.get("put_timeout_s", 30))
    t_step = float(d.get("step_timeout_s", 8))
    t_read = float(args.read_timeout or d.get("read_timeout_s", 10))
    return t_put, t_step, t_read


def _read_grace(cfg):
    """Seconds the read step may overrun its read timeout."""
    return float(cfg.get("defaults", {}).get("read_grace_s", 5))


def _add_keys(sh, key_list, fx, res, t_step):
    """Add each (kind, hex) key for the fixture's UID on `sh` and count it in res.keys_added."""
    for kind, hexv in key_list:
        cmd = cmd_keys_add(kind, hexv, fx.uid)
        sh.run(cmd, KEY_ADDED_RE, KEY_FAIL_RE, t_step, "keys add")
        res.keys_added[kind] = res.keys_added.get(kind, 0) + 1


def _run_guarded(body, shells, rules, case, res):
    """Run one case body. An unexpected Exception becomes an ERROR row; a BaseException
    (Ctrl-C) is re-raised after the cleanup. The cleanup (_finish) always runs. `body` gets
    the state dict whose "keys_before" it sets once it has added keys."""
    fx, c, r = case.fixture, case.card, case.reader
    state = {"keys_before": None}
    t0 = time.monotonic()
    try:
        body(state)
    except Exception as e:  # noqa: BLE001 - serial error, bug in a rule: report, keep going
        res.verdict = "ERROR"
        res.summary = f"internal error: {type(e).__name__}"
    except BaseException:
        _finish(res, shells, rules, case, state["keys_before"], t0, c, r, fx)
        raise
    return _finish(res, shells, rules, case, state["keys_before"], t0, c, r, fx)


# ---------------------------------------------------------------- manual parties

URI_PREFIX = [
    "",
    "http://www.",
    "https://www.",
    "http://",
    "https://",
    "tel:",
    "mailto:",
    "ftp://anonymous:anonymous@",
    "ftp://ftp.",
    "ftps://",
    "sftp://",
    "smb://",
    "nfs://",
    "ftp://",
    "dav://",
    "news:",
    "telnet://",
    "imap:",
    "rtsp://",
    "urn:",
    "pop:",
    "sip:",
    "sips:",
    "tftp:",
    "btspp://",
    "btl2cap://",
    "btgoep://",
    "tcpobex://",
    "irdaobex://",
    "file://",
    "urn:epc:id:",
    "urn:epc:tag:",
    "urn:epc:pat:",
    "urn:epc:raw:",
    "urn:epc:",
    "urn:nfc:",
]


def _hexbytes(v: str) -> bytes:
    try:
        return bytes(int(x, 16) for x in v.split())
    except ValueError:
        return b""


def ndef_message_bytes(pairs: list[tuple[str, str]]) -> bytes:
    """The NDEF message stored in a fixture (Type 4 `NDEF Data`, or the NTAG/UL TLV in pages)."""
    m = as_map(pairs)
    if "NDEF Data" in m:
        return _hexbytes(m["NDEF Data"])
    pages = []
    i = 4
    while f"Page {i}" in m:
        pages.append(_hexbytes(m[f"Page {i}"]))
        i += 1
    raw = b"".join(pages)
    j = 0
    while j < len(raw):
        t = raw[j]
        if t == 0x00:
            j += 1
        elif t == 0x03 and j + 1 < len(raw):
            n, j = raw[j + 1], j + 2
            if n == 0xFF and j + 2 <= len(raw):
                n, j = (raw[j] << 8) | raw[j + 1], j + 2
            return raw[j : j + n]
        else:
            break
    return b""


def decode_ndef(msg: bytes) -> list[str]:
    out, j = [], 0
    while j + 2 <= len(msg):
        fl = msg[j]
        sr, il, tnf = bool(fl & 0x10), bool(fl & 0x08), fl & 0x07
        tl = msg[j + 1]
        if sr:
            pl, k = (msg[j + 2] if j + 2 < len(msg) else 0), j + 3
        else:
            pl, k = int.from_bytes(msg[j + 2 : j + 6], "big"), j + 6
        idl = msg[k] if il and k < len(msg) else 0
        k += 1 if il else 0
        typ = msg[k : k + tl]
        k += tl + idl
        pay = msg[k : k + pl]
        j = k + pl
        if tnf == 1 and typ == b"U" and pay:
            pre = (
                URI_PREFIX[pay[0]] if pay[0] < len(URI_PREFIX) else f"<prefix {pay[0]}>"
            )
            out.append(f"URI {pre}{pay[1:].decode('utf8', 'replace')}")
        elif tnf == 1 and typ == b"T" and pay:
            ll = pay[0] & 0x3F
            out.append(
                f"Text [{pay[1 : 1 + ll].decode('ascii', 'replace')}] "
                f"{pay[1 + ll :].decode('utf8', 'replace')}"
            )
        else:
            out.append(f"Record TNF {tnf} type {typ.decode('latin1')!r} {len(pay)} B")
        if fl & 0x40:
            break
    return out


def describe(fx: Fixture) -> list[str]:
    """What the operator should see on the phone / reader. No key material."""
    m = as_map(fx.pairs)
    lines = [f"Fixture: {fx.rel}", f"Product type: {m.get('Device type', '?')}"]
    for k in ("NTAG/Ultralight type", "Mifare Classic type"):
        if k in m:
            lines.append(f"  {k}: {m[k]}")
    if "UID" in m:
        lines.append(f"UID: {m['UID']}")
    if "ATQA" in m or "SAK" in m:
        lines.append(f"ATQA: {m.get('ATQA', '-')}   SAK: {m.get('SAK', '-')}")
    recs = decode_ndef(ndef_message_bytes(fx.pairs))
    lines.append("NDEF: " + ("; ".join(recs) if recs else "none in the file"))
    return lines


def _ask(args, prompt: str) -> str:
    fn = getattr(args, "ask", None) or input
    interval = float(getattr(args, "operator_hb_s", 30.0))
    box: dict = {}

    def work() -> None:
        try:
            box["value"] = fn(prompt)
        except BaseException as exc:  # re-raised in the caller after the join
            box["exc"] = exc

    th = threading.Thread(target=work, daemon=True)
    t0 = time.monotonic()
    th.start()
    # A daemon thread keeps the wait interruptible (Ctrl-C reaches the caller)
    # and works with a stdin that is not a TTY.
    beats = 0
    while th.is_alive():
        if interval <= 0:
            th.join(1.0)
            continue
        th.join(max(0.0, t0 + (beats + 1) * interval - time.monotonic()))
        if th.is_alive() and time.monotonic() - t0 >= (beats + 1) * interval:
            beats += 1
            if beats == 1 and getattr(args, "ask", None) is None and not _HB_QUIET:
                # the real input() leaves its prompt on an open line
                print(flush=True)
            hb(f"wait operator {int(time.monotonic() - t0)}s")
    exc = box.get("exc")
    if isinstance(exc, EOFError):
        return "skip"
    if exc is not None:
        raise exc
    return box["value"]


def _say(args, text: str) -> None:
    fn = getattr(args, "say", None) or print
    fn(text)


def _case_ctx(rules: Rules, fx: Fixture, res: Result, card: Radio) -> dict:
    prot = rules.protection(fx.pairs)
    got_key = bool({"ulc", "ulpwd"} & set(res.keys_added))
    return {
        "keys_added": set(res.keys_added),
        "card_max_frame": card.max_frame,
        "protected_no_key": prot["protected"] and not got_key,
        "auth0": prot["auth0"],
        "device_type": prot["device_type"],
        "card_names": {card.name},
    }


def _run_process(
    cmd: list[str], env: dict, cwd: str | None, timeout: float, *, hb_s: float = 30
) -> tuple[int, str]:
    e = dict(os.environ)
    e.update(env)
    if cwd is None and e.get("NCS_ROOT"):
        cwd = e["NCS_ROOT"]
    t0 = time.monotonic()
    try:
        p = subprocess.Popen(
            cmd,
            env=e,
            cwd=cwd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
    except OSError as ex:
        return 127, f"{type(ex).__name__}"
    out_chunks: list[str] = []
    err_chunks: list[str] = []
    threads = [
        threading.Thread(
            target=lambda: out_chunks.append(p.stdout.read()), daemon=True
        ),
        threading.Thread(
            target=lambda: err_chunks.append(p.stderr.read()), daemon=True
        ),
    ]
    for t in threads:
        t.start()
    nxt = hb_s if hb_s and hb_s > 0 else None
    name = Path(cmd[0]).name
    try:
        while True:
            rc = p.poll()
            if rc is not None:
                break
            now = time.monotonic()
            if nxt is not None and now - t0 >= nxt:
                hb(f"wait {name} {int(now - t0)}s")
                nxt += hb_s
            if now - t0 > timeout:
                p.kill()
                p.wait()
                return 127, "TimeoutExpired"
            time.sleep(0.02)
    finally:
        for t in threads:
            t.join(timeout=5)
    return rc, "".join(out_chunks) + "".join(err_chunks)


def _wall_now() -> float:
    return time.time()


_HB_QUIET = False


def hb(msg: str) -> None:
    """One heartbeat line: `HB <hh:mm:ss> <msg>`, flushed (a wrapper watches stdout)."""
    if _HB_QUIET:
        return
    print(
        f"HB {time.strftime('%H:%M:%S', time.localtime(_wall_now()))} {msg}",
        flush=True,
    )
