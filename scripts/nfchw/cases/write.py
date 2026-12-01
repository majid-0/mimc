# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later
"""The write cases: write and read back, write modes, refusal and the write planner.

Moved verbatim from scripts/hw_replay.py; hw_replay re-exports every name.
"""

from __future__ import annotations

import re
import time
from nfchw.commands import (
    DST_NAME,
    EMULATE_FAIL_RE,
    EMULATING_RE,
    KEY_ADDED_RE,
    KEY_FAIL_RE,
    SRC_NAME,
    STOPPED_RE,
    TGT_NAME,
    WRITE_END_FAIL_OTHER_RE,
    WRITE_END_FAIL_RE,
    WRITE_UID_REFUSED_RE,
    WROTE_RE,
    cmd_emulate,
    cmd_help,
    cmd_keys_add,
    cmd_stop,
    cmd_write,
)
from nfchw.diff import (
    as_map,
    base_key,
    diff_maps,
    fmt_diff,
    parse_nfc,
)
from nfchw.rules import Rules
from nfchw.transport import (
    Shell,
    StepFailed,
    StepTimeout,
)
from nfchw.cases.common import (
    Case,
    Coupling,
    Fixture,
    Result,
    _case_ctx,
    _clean,
    _finish,
    _idle_others,
    _quiet_cleanup,
    cat,
    keys_snapshot,
    plan,
)

__all__ = [
    "WRITE_OK",
    "WRITE_FAIL",
    "has_write",
    "blank_target",
    "run_write_case",
    "ul_write_type",
    "_set_page",
    "T4_PROTO",
    "CLASSIC_PROTO",
    "BLOCK_RE",
    "classic_is_trailer",
    "classic_data_blocks",
    "classic_write_ok",
    "classic_target",
    "t4_write_ok",
    "t4_target",
    "write_target",
    "bump_uid",
    "refusal_target",
    "write_proto_ok",
    "plan_write",
    "run_write_mode_case",
]

# ---------------------------------------------------------------- write cases

WRITE_OK = r"Wr(?:ote|itten)|Write (?:ok|done|complete)"
WRITE_FAIL = (
    r"Write failed|No card found|Bad |Save failed|being emulated|Unknown|unknown"
)


def has_write(shell: Shell) -> bool:
    """Capability check: does `nfc help` list a `write` subcommand?"""
    try:
        lines = shell.bracket(cmd_help())
    except (StepTimeout, StepFailed):
        return False
    return any(re.match(r"^\s*write\b", ln) for ln in lines)


def blank_target(fx: Fixture, rules: Rules) -> tuple[str, tuple[int, int]] | None:
    """A blank copy of an NTAG21x fixture: user pages zeroed; every other page after the UID
    (lock, OTP/CC, dynamic lock, configuration, PWD/PACK) a distinct sentinel, so a write that
    touches one cannot go unnoticed. The configuration sentinel has AUTH0 = FF (no protection).
    Returns (text, (first, last) page of the user area) or None for another card type."""
    m = as_map(fx.pairs)
    ul_type = m.get("NTAG/Ultralight type", m.get("Device type", ""))
    u = rules.keys_cfg.get("ulpwd", {})
    total = rules._num(m.get("Pages total"), 10)
    if ul_type not in u.get("types", []) or not total:
        return None
    first, last = 4, total - int(u.get("user_end_from_end", 6))
    out = []
    for ln in fx.text.splitlines():
        mm = re.match(r"^Page (\d+):", ln)
        if mm:
            n = int(mm.group(1))
            if first <= n <= last:
                ln = f"Page {n}: 00 00 00 00"
            elif n > 1:
                tail = (
                    "FF" if n == total - int(u["cfg0_from_end"]) else f"{n & 0xFF:02X}"
                )
                ln = f"Page {n}: 5E {n >> 8:02X} {(n * 7) & 0xFF:02X} {tail}"
        out.append(ln)
    return "\n".join(out) + "\n", (first, last)


def run_write_case(
    case: Case, shells: dict, rules: Rules, cfg: dict, args, can_write: dict
) -> Result:
    """Card radio emulates a blank copy of the target; the reader radio `nfc write`s the fixture
    to it; `nfc stop` saves the card back; the saved card's pages are compared with the fixture
    by data page. SKIP "needs nfc write" if the reader's board has no `write` command."""
    fx, c, r = case.fixture, case.card, case.reader
    res = Result(fx.rel, case.proto, c.id, r.id, "ERROR", kind="write")
    cs, rs = shells[c.board], shells[r.board]
    if r.board not in can_write:
        can_write[r.board] = has_write(rs)
    if not can_write[r.board]:
        res.verdict, res.summary = "SKIP", "needs nfc write"
        return res
    blank = blank_target(fx, rules)
    if blank is None:
        res.verdict, res.summary = (
            "SKIP",
            "no blank target derivation for this card type",
        )
        return res
    blank_text, (first, last) = blank
    d = cfg.get("defaults", {})
    wcfg = cfg.get("write", {})
    t_put, t_step = float(d.get("put_timeout_s", 30)), float(d.get("step_timeout_s", 8))
    t_write = float(
        args.read_timeout or wcfg.get("timeout_s", d.get("read_timeout_s", 10))
    )
    ok_re, fail_re = wcfg.get("ok", WRITE_OK), wcfg.get("fail", WRITE_FAIL)
    key_list = rules.keys_for(fx.pairs)
    keys_before = None
    t0 = time.monotonic()
    step = "cleanup"
    try:
        _idle_others(shells, cs, rs)
        for sh in {id(cs): cs, id(rs): rs}.values():
            _quiet_cleanup(sh)
        step = "put"
        cs.put(SRC_NAME, blank_text, t_put)
        rs.put(DST_NAME, fx.text, t_put)
        canon_fix = cat(rs, DST_NAME, t_step)
        step = "keys"
        if key_list:
            keys_before = len(keys_snapshot(rs))
            for kind, hexv in key_list:
                cmd = cmd_keys_add(kind, hexv, fx.uid)
                rs.run(cmd, KEY_ADDED_RE, KEY_FAIL_RE, t_step, "keys add")
                res.keys_added[kind] = res.keys_added.get(kind, 0) + 1
        step = "emulate"
        cs.run(
            cmd_emulate(SRC_NAME, c.index),
            EMULATING_RE,
            EMULATE_FAIL_RE,
            t_step,
            "emulate",
        )
        step = "write"
        t = time.monotonic()
        _, wlines = rs.run(
            cmd_write(DST_NAME, r.index, t_write),
            ok_re,
            fail_re,
            t_write + float(d.get("read_grace_s", 5)),
            "write",
        )
        reported = sorted(
            {
                int(x)
                for ln in wlines
                for x in re.findall(r"[Pp]ages? (\d+)|\.\.(\d+)", ln)
                for x in x
                if x
            }
        )
        res.timings["write"] = round(time.monotonic() - t, 2)
        step = "stop"
        for sh in {id(cs): cs, id(rs): rs}.values():
            sh.run(cmd_stop(), STOPPED_RE, None, t_step, "stop")
        step = "cat"
        card_after = cat(cs, SRC_NAME, t_step)
        pages_want = {
            k: v
            for k, v in as_map(parse_nfc(canon_fix)).items()
            if base_key(k).startswith("Page ")
        }
        pages_got = {
            k: v
            for k, v in as_map(parse_nfc(card_after)).items()
            if base_key(k).startswith("Page ")
        }
        ctx = _case_ctx(rules, fx, res, c)
        ds = rules.explain(
            diff_maps(pages_want, pages_got),
            "write",
            case.proto,
            pages_want,
            pages_got,
            ctx,
        )
        sentinel = as_map(parse_nfc(blank_text))
        guard = [
            k
            for k, v in sentinel.items()
            if k.startswith("Page ")
            and not first <= int(k.split()[1]) <= last
            and pages_got.get(k) != v
        ]
        outside = [n for n in reported if not first <= n <= last]
        ds = [
            x
            for x in ds
            if not (
                base_key(x.key).startswith("Page ")
                and not first <= int(x.key.split()[1]) <= last
            )
        ]
        bad = [x for x in ds if not x.rule]
        res.diffs = [f"card vs fixture: {fmt_diff(x, rules.show)}" for x in ds]
        res.rules_used = sorted({x.rule for x in ds if x.rule})
        res.notes.append(f"user pages {first}..{last} written")
        if guard or outside:
            res.verdict = "FAIL"
            res.summary = (
                "write outside user pages: "
                + ", ".join(guard + [f"Page {n}" for n in outside])[:100]
            )
        elif bad:
            res.verdict = "FAIL"
            res.summary = f"{len(bad)} data pages differ from the fixture"
        else:
            res.verdict = "PASS-EXPECTED" if ds else "PASS"
            res.summary = (
                "card holds the fixture's pages" if not ds else "all diffs covered"
            )
    except StepFailed as e:
        res.verdict = "FAIL" if step == "write" else "ERROR"
        res.summary = f"{step} failed: {_clean(e.line)}"
    except StepTimeout:
        res.verdict = "ERROR"
        res.summary = f"{step} timed out"
    except Exception as e:  # noqa: BLE001
        res.verdict = "ERROR"
        res.summary = f"internal error: {type(e).__name__}"
    except BaseException:
        _finish(res, shells, rules, case, keys_before, t0, c, r, fx)
        raise
    return _finish(res, shells, rules, case, keys_before, t0, c, r, fx)


# ---------------------------------------------------------------- write mode (--mode write)


def ul_write_type(fx: Fixture, rules: Rules) -> tuple[str, int] | None:
    """(type name, last user page) of an Ultralight-family fixture the library can write, from
    rules.toml [write.ultralight.last_user_page]; None for any other card."""
    m = as_map(fx.pairs)
    name = m.get("NTAG/Ultralight type", m.get("Device type", "")).strip()
    table = rules.data.get("write", {}).get("ultralight", {}).get("last_user_page", {})
    return (name, int(table[name])) if name in table else None


def _set_page(text: str, n: int, fn) -> str:
    """Rewrite the bytes of `Page n:` with fn(list of hex strings) -> list."""

    def sub(m):
        return f"Page {n}: " + " ".join(fn(m.group(1).split()))

    return re.sub(rf"(?m)^Page {n}: (.*)$", sub, text)


T4_PROTO = "Type 4 Tag"
CLASSIC_PROTO = "Mifare Classic"
BLOCK_RE = re.compile(r"(?m)^Block (\d+): (.*)$")


def classic_is_trailer(n: int) -> bool:
    """Sector trailer: every 4th block below 128, every 16th from there (Classic 2K/4K)."""
    return n % 4 == 3 if n < 128 else (n - 128) % 16 == 15


def classic_data_blocks(text: str) -> list[int]:
    """The data blocks (not block 0, not a trailer) the file holds: sixteen hex bytes, no `??`.
    These are the blocks `nfc write` writes."""
    return [
        int(n)
        for n, row in BLOCK_RE.findall(text)
        if int(n) != 0
        and not classic_is_trailer(int(n))
        and re.fullmatch(r"(?:[0-9A-Fa-f]{2} ?){16}", row.strip())
    ]


def classic_write_ok(fx: Fixture, rules: Rules) -> bool:
    """A Classic fixture the write mode covers: it has data blocks to write and the fixture's
    trailers give keys to save (the library writes with saved keys only)."""
    return (
        fx.device_type == CLASSIC_PROTO
        and bool(classic_data_blocks(fx.text))
        and bool(rules.keys_for(fx.pairs))
    )


def classic_target(fx: Fixture) -> tuple[str, tuple[int, int]]:
    """The Classic card the reader writes onto: the fixture with every data block (not block 0,
    not a trailer) zeroed; block 0, the trailers (keys and access bits) and every unknown block
    are the fixture's. The range is the first to the last data block."""
    blocks = set(classic_data_blocks(fx.text))

    def sub(m):
        n = int(m.group(1))
        return f"Block {n}: " + " ".join(["00"] * 16) if n in blocks else m.group(0)

    return BLOCK_RE.sub(sub, fx.text), (min(blocks), max(blocks))


def t4_write_ok(fx: Fixture) -> bool:
    """A Type 4 fixture whose message the library can write: the whole message is in the file."""
    m = as_map(fx.pairs)
    return (
        fx.device_type == T4_PROTO
        and (m.get("NDEF Data Size", "").strip().isdigit())
        and int(m["NDEF Data Size"]) > 0
    )


def t4_target(fx: Fixture) -> tuple[str, tuple[int, int]]:
    """The Type 4 card the reader writes onto: the fixture with an empty NDEF (`NDEF Data Size:
    0`, no data line); the identity, ATS and everything else are the fixture's. The range is
    the message bytes 0..size-1."""
    n = int(as_map(fx.pairs)["NDEF Data Size"])
    out = []
    for ln in fx.text.splitlines():
        if ln.startswith("NDEF Data Size:"):
            ln = "NDEF Data Size: 0"
        elif ln.startswith("NDEF Data:"):
            continue
        out.append(ln)
    return "\n".join(out) + "\n", (0, n - 1)


def write_target(fx: Fixture, rules: Rules) -> tuple[str, tuple[int, int]] | None:
    """The card the reader writes onto: the fixture with its data pages (4..last user page)
    zeroed and its lock bytes (static, page 2 bytes 2..3; dynamic, the page after the last
    user page, bytes 0..1) cleared, because a card with lock bits set is refused and the
    library never writes lock bits. Everything else (pages 0..3, configuration, PWD, PACK,
    counters, signature) is the fixture's. Returns (text, (first, last)) or None."""
    if t4_write_ok(fx):
        return t4_target(fx)
    if classic_write_ok(fx, rules):
        return classic_target(fx)
    t = ul_write_type(fx, rules)
    if t is None:
        return None
    name, last = t
    text = fx.text
    for n in range(4, last + 1):
        text = _set_page(text, n, lambda b: ["00"] * len(b))
    text = _set_page(text, 2, lambda b: b[:2] + ["00", "00"])
    dyn = rules.data["write"]["ultralight"].get("dynamic_lock", [])
    if name in dyn:
        text = _set_page(text, last + 1, lambda b: ["00", "00"] + b[2:])
    return text, (4, last)


def bump_uid(text: str) -> str | None:
    """The same card text with the last UID byte + 1 (wrapping) and pages 0..2 recomputed:
    BCC0 = 88 ^ UID0 ^ UID1 ^ UID2 (page 0), BCC1 = UID3 ^ .. ^ UID6 (page 2 byte 0).
    None unless the UID has 7 bytes (the only length the write cases cover)."""
    m = re.search(r"(?m)^UID: (.*)$", text)
    b = [int(x, 16) for x in m.group(1).split()] if m else []
    if re.search(r"(?m)^Device type: Type 4 Tag$", text) and len(b) in (4, 7, 10):
        b[-1] = (b[-1] + 1) & 0xFF  # no BCC pages in a Type 4 file
        return re.sub(r"(?m)^UID: .*$", "UID: " + " ".join(f"{x:02X}" for x in b), text)
    if re.search(r"(?m)^Device type: Mifare Classic$", text) and len(b) in (4, 7):
        b[-1] = (b[-1] + 1) & 0xFF
        out = re.sub(r"(?m)^UID: .*$", "UID: " + " ".join(f"{x:02X}" for x in b), text)

        def block0(m):  # the UID is in block 0 (4 bytes + BCC, or 7 bytes)
            row = m.group(1).split()
            row[: len(b)] = [f"{x:02X}" for x in b]
            if len(b) == 4:
                row[4] = f"{b[0] ^ b[1] ^ b[2] ^ b[3]:02X}"
            return "Block 0: " + " ".join(row)

        return re.sub(r"(?m)^Block 0: (.*)$", block0, out)
    if len(b) != 7:
        return None
    b[6] = (b[6] + 1) & 0xFF
    bcc0 = 0x88 ^ b[0] ^ b[1] ^ b[2]
    bcc1 = b[3] ^ b[4] ^ b[5] ^ b[6]
    out = re.sub(r"(?m)^UID: .*$", "UID: " + " ".join(f"{x:02X}" for x in b), text)
    out = _set_page(
        out, 0, lambda p: [f"{b[0]:02X}", f"{b[1]:02X}", f"{b[2]:02X}", f"{bcc0:02X}"]
    )
    out = _set_page(out, 1, lambda p: [f"{x:02X}" for x in b[3:]])
    return _set_page(out, 2, lambda p: [f"{bcc1:02X}"] + p[1:])


def refusal_target(fx: Fixture, rules: Rules) -> str | None:
    """The card of the refusal case: another UID (bump_uid) holding data the file does not, so
    NW-2 refuses it for the UID (a blank card, or one that already holds the file, may be
    written whatever its UID). Ultralight: the write target (data pages zero, lock bytes clear,
    so the refusal is never for lock bits) with page 5 changed from the file's; Type 4: the
    file's message with its last byte changed (same length); Classic (same UID only): the file
    under another UID. None when bump_uid has no UID to change or the type is not writable."""
    if t4_write_ok(fx):
        out = bump_uid(fx.text)

        def other(m):
            b = m.group(1).split()
            b[-1] = f"{int(b[-1], 16) ^ 0xFF:02X}"
            return "NDEF Data: " + " ".join(b)

        return (
            None
            if out is None
            else re.sub(r"(?m)^NDEF Data: (.*)$", other, out, count=1)
        )
    if classic_write_ok(fx, rules):
        return bump_uid(fx.text)
    built = write_target(fx, rules)
    if built is None:
        return None
    text, (first, _) = built
    page = first + 1  # not page 4, where the empty NDEF TLV also counts as blank
    src = dict(re.findall(r"(?m)^Page (\d+): (.*)$", fx.text)).get(
        str(page), "00 00 00 00"
    )

    def other_page(b):
        want = [f"{int(src.split()[0], 16) ^ 0x5A:02X}"] + src.split()[1:]
        return want if want != ["00"] * 4 else ["5A"] * 4  # never zero: zero is blank

    return bump_uid(_set_page(text, page, other_page))


def write_proto_ok(fx: Fixture, proto: str | None, rules: Rules) -> bool:
    """Is the fixture a card the write mode covers (a writable Ultralight type, a Type 4 card
    whose message is in the file, or a Classic card with data blocks and keys)?"""
    if proto == "NTAG/Ultralight":
        return ul_write_type(fx, rules) is not None
    if proto == CLASSIC_PROTO:
        return classic_write_ok(fx, rules)
    return proto == T4_PROTO and t4_write_ok(fx)


def plan_write(
    fixtures,
    radios,
    rules: Rules,
    coupling: Coupling,
    cfg: dict,
    only=(),
    pairs=(),
    dedupe=True,
) -> list[Case]:
    """Write mode: every Ultralight-family fixture of a writable type, every Type 4 fixture
    with a message and every Classic fixture with data blocks and keys, every coupled pair
    (card radio emulates, reader radio writes). Other protocols are not part of this mode."""
    out: list[Case] = []
    skipped: set = set()
    planned: set = set()
    readable: dict = {}
    for c in plan(fixtures, radios, rules, coupling, cfg, only, pairs, dedupe):
        rel = c.fixture.rel
        if c.proto not in ("NTAG/Ultralight", T4_PROTO, CLASSIC_PROTO):
            continue
        if not write_proto_ok(c.fixture, c.proto, rules):
            if rel not in skipped:
                skipped.add(rel)
                why = {
                    "NTAG/Ultralight": "type not writable",
                    CLASSIC_PROTO: "no data blocks or no keys in the file",
                }.get(c.proto, "no NDEF message")
                out.append(Case(c.fixture, c.proto, skip=why))
        elif c.skip:
            if rel not in skipped:
                skipped.add(rel)
                out.append(c)
        elif c.reader.can(c.proto, "write"):
            planned.add(rel)
            out.append(c)
        else:
            readable[rel] = (c.fixture, c.proto)
    for rel, (fx, proto) in readable.items():
        if rel not in planned:
            out.append(Case(fx, proto, skip="no capable coupled pair for write"))
    return out


def run_write_mode_case(
    case: Case, shells: dict, rules: Rules, cfg: dict, args, refusal: bool = False
) -> Result:
    """The card radio emulates `hwrtgt` (the fixture's blank copy, or with refusal
    refusal_target: another UID, other data in the range); the reader radio runs `nfc write hwrsrc`; both `nfc stop`;
    the card board's `hwrtgt` is compared with what was written.
    Write: data pages equal the fixture's (PASS), every other key equal to the target's except
    the emulation rules (PASS-EXPECTED), else FAIL; FAIL-WRITE if `nfc write` itself failed.
    Refusal: `Write refused: card UID ...`, no `updated by reader`, the card equal to its
    target."""
    fx, c, r = case.fixture, case.card, case.reader
    res = Result(fx.rel, case.proto, c.id, r.id, "ERROR", kind="write")
    if refusal:
        res.case_kind = "write-refusal"
    cs, rs = shells[c.board], shells[r.board]
    built = write_target(fx, rules)
    if built is None:
        res.verdict, res.summary = "SKIP", "type not writable"
        return res
    tgt_text, (first, last) = built
    if refusal:
        # another UID with data the file does not hold: refused for the UID (NW-2)
        tgt_text = refusal_target(fx, rules)
        if tgt_text is None:
            res.verdict, res.summary = "SKIP", "no 7-byte UID to change"
            return res
        res.notes.append("refusal case: another UID, other data in the range")
    d = cfg.get("defaults", {})
    t_put, t_step = float(d.get("put_timeout_s", 30)), float(d.get("step_timeout_s", 8))
    t_write = float(
        args.read_timeout
        or cfg.get("write", {}).get("timeout_s", d.get("read_timeout_s", 10))
    )
    key_list = rules.keys_for(fx.pairs)
    key_uids = [fx.uid]
    keys_before = None
    t0 = time.monotonic()
    step = "cleanup"
    try:
        _idle_others(shells, cs, rs)
        for sh in {id(cs): cs, id(rs): rs}.values():
            _quiet_cleanup(sh)
        step = "put"
        cs.put(TGT_NAME, tgt_text, t_put)
        rs.put(SRC_NAME, fx.text, t_put)
        canon_src = cat(rs, SRC_NAME, t_step)
        canon_tgt = cat(cs, TGT_NAME, t_step)
        step = "keys"
        if key_list:
            keys_before = len(keys_snapshot(rs))
            # refusal: the Ultralight password under the card's UID, or a protected card is
            # refused for the password before its UID is looked at (h_write_auth first)
            m = re.search(r"(?m)^UID: (.*)$", tgt_text)
            card_uid = m.group(1).replace(" ", "") if (refusal and m) else fx.uid
            key_uids = list(dict.fromkeys([fx.uid, card_uid]))
            for kind, hexv in key_list:
                uid = card_uid if kind == "ulpwd" else fx.uid
                cmd = cmd_keys_add(kind, hexv, uid)
                rs.run(cmd, KEY_ADDED_RE, KEY_FAIL_RE, t_step, "keys add")
                res.keys_added[kind] = res.keys_added.get(kind, 0) + 1
        step = "emulate"
        cs.run(
            cmd_emulate(TGT_NAME, c.index),
            re.compile(rf"^Emulating {TGT_NAME} "),
            EMULATE_FAIL_RE,
            t_step,
            "emulate",
        )
        step = "write"
        t = time.monotonic()
        rs.run(
            cmd_write(SRC_NAME, r.index, t_write),
            re.compile(
                WRITE_UID_REFUSED_RE.pattern + "|" + WROTE_RE.pattern.lstrip("^")
            )
            if refusal
            else WROTE_RE,
            WRITE_END_FAIL_OTHER_RE if refusal else WRITE_END_FAIL_RE,
            t_write + float(d.get("read_grace_s", 5)),
            "write",
        )
        res.timings["write"] = round(time.monotonic() - t, 2)
        step = "stop"
        stop_lines: list[str] = []
        for sh in {id(cs): cs, id(rs): rs}.values():
            _, seen = sh.run(cmd_stop(), STOPPED_RE, None, t_step, "stop")
            stop_lines += seen
        saved_back = any("updated by reader" in ln for ln in stop_lines)
        step = "cat"
        after = cat(cs, TGT_NAME, t_step)
        got = as_map(parse_nfc(after))
        if refusal:
            # what the emulation itself changes (the NFC counter of the reader's first READ,
            # which also makes `updated by reader`) is explained by the rules, not a write
            before = as_map(parse_nfc(canon_tgt))
            same = rules.explain(
                diff_maps(before, got),
                "card",
                case.proto,
                before,
                got,
                _case_ctx(rules, fx, res, c),
            )
            bad = [x for x in same if not x.rule]
            res.diffs = [f"card vs target: {fmt_diff(x, rules.show)}" for x in same]
            res.rules_used = sorted({x.rule for x in same if x.rule})
            if bad or (saved_back and not same):
                res.verdict = "FAIL"
                res.summary = (
                    f"{len(bad)} keys of the card changed although its UID differs"
                    if bad
                    else "the card was written although its UID differs"
                )
            else:
                res.verdict = "PASS-EXPECTED" if same else "PASS"
                res.summary = "refused: card UID is not the file's"
            return _finish(
                res, shells, rules, case, keys_before, t0, c, r, fx, key_uids
            )
        want_src = as_map(parse_nfc(canon_src))
        t4 = case.proto == T4_PROTO
        classic = case.proto == CLASSIC_PROTO
        if t4:
            in_range = lambda k: base_key(k).startswith("NDEF Data")  # noqa: E731
        elif classic:
            # the data blocks only: block 0 and the trailers are never written
            in_range = lambda k: (  # noqa: E731
                base_key(k).startswith("Block ")
                and int(base_key(k).split()[1]) != 0
                and not classic_is_trailer(int(base_key(k).split()[1]))
            )
        else:
            in_range = lambda k: (  # noqa: E731
                base_key(k).startswith("Page ")
                and first <= int(base_key(k).split()[1]) <= last
            )
        data_diffs = [x for x in diff_maps(want_src, got) if in_range(x.key)]
        other = [
            x
            for x in diff_maps(as_map(parse_nfc(canon_tgt)), got)
            if not in_range(x.key)
        ]
        ctx = _case_ctx(rules, fx, res, c)
        other = rules.explain(
            other, "card", case.proto, as_map(parse_nfc(canon_tgt)), got, ctx
        )
        bad = [x for x in other if not x.rule]
        res.diffs = [
            f"card vs fixture: {fmt_diff(x, rules.show)}" for x in data_diffs
        ] + [f"card vs target: {fmt_diff(x, rules.show)}" for x in other]
        res.rules_used = sorted({x.rule for x in other if x.rule})
        res.notes.append(
            f"NDEF message {last + 1} B written"
            if t4
            else f"data blocks {first}..{last} written"
            if classic
            else f"user pages {first}..{last} written"
        )
        if data_diffs:
            res.verdict = "FAIL"
            what = "NDEF fields" if t4 else "data blocks" if classic else "data pages"
            res.summary = f"{len(data_diffs)} {what} differ from the fixture"
        elif bad:
            res.verdict = "FAIL"
            res.summary = (
                "written outside the data: "
                + ", ".join(base_key(x.key) for x in bad)[:100]
            )
        else:
            res.verdict = "PASS-EXPECTED" if other else "PASS"
            res.summary = (
                "card holds the fixture's NDEF message"
                if t4
                else "card holds the fixture's data blocks"
                if classic
                else "card holds the fixture's data pages"
            )
    except StepFailed as e:
        res.verdict = "FAIL-WRITE" if step == "write" else "ERROR"
        res.summary = f"{step} failed: {_clean(e.line)}"
    except StepTimeout:
        res.verdict = "ERROR"
        res.summary = f"{step} timed out"
    except Exception as e:  # noqa: BLE001
        res.verdict = "ERROR"
        res.summary = f"internal error: {type(e).__name__}"
    except BaseException:
        _finish(res, shells, rules, case, keys_before, t0, c, r, fx, key_uids)
        raise
    return _finish(res, shells, rules, case, keys_before, t0, c, r, fx, key_uids)
