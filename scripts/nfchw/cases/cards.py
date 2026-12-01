# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later
"""The attended card clone: protocol of a label, the cases to run, and the flow (plan 4.4).

`plan_cards_clone` lists, per label, the board radios that can read the card;
`run_card_clone` reads it on each of them, strips and masks every read, and writes
`cards/<label>.nfc`, its card.toml and the label's keys only when two good reads agree.
Fail closed: anything unexpected is a row and writes nothing. No raw dump text and no key
byte reaches a row, a message or a file outside the key file. Case modules never import
hw_replay: the caller passes the commit and the date as arguments.
"""

from __future__ import annotations

import dataclasses
import hashlib
import json
import os
import re
import stat
import time
import tomllib
from pathlib import Path

from nfchw import cards
from nfchw.cases.common import (
    Case,
    Coupling,
    Result,
    _ask,
    _clean,
    _idle_others,
    _leftovers,
    _quiet_cleanup,
    _say,
    cat,
    keys_snapshot,
    load_fixtures,
    plan,
    provision_keys,
    reader_keys,
    remove_added_keys,
    unaddable_kinds,
)
from nfchw.commands import (
    DST_NAME,
    EMULATE_FAIL_RE,
    EMULATING_RE,
    READ_FAIL_MANUAL_RE,
    READ_FAIL_RE,
    REF_NAME,
    REMOVE_FAIL_RE,
    REMOVED_RE,
    SAVED_DST_RE,
    SENTINEL_CMD,
    SRC_NAME,
    STOPPED_RE,
    VERIFIED_DIFF_RE,
    VERIFIED_EQUAL_RE,
    cmd_clone,
    cmd_read,
    cmd_replay,
    cmd_rm,
    cmd_stop,
    cmd_verify,
)
from nfchw.diff import as_map, base_key, diff_maps, fmt_diff, norm, parse_nfc
from nfchw.ids import case_id
from nfchw.rules import PASSING, load_toml
from nfchw.transport import StepFailed, StepTimeout

__all__ = [
    "CardsArgError",
    "CloneCase",
    "card_ids",
    "card_labels",
    "card_replay_ids",
    "one_byte_change",
    "plan_cards_clone",
    "plan_cards_replay",
    "planned_ids",
    "pull_card",
    "record_replays",
    "resolve_protocol",
    "run_card_clone",
    "run_card_replay",
    "run_card_replay_verify",
    "run_card_verify",
    "classic_keys_value",
    "write_card_meta",
]

PROMPT = "Press Enter when the card is in place (or type skip): "
ASK_PROVENANCE = "Provenance (where the card comes from): "
ROOT_KEYS = (
    "schema label type protocol provenance sensitivity sha256 keys commit date".split()
)
# The optional root key of a Classic card: which key type opened each sector, never a
# key byte. Written after `keys` (plan 4.2 order).
CLASSIC_KEYS = "classic_keys"
_AT = ROOT_KEYS.index("keys") + 1
META_KEYS = (*ROOT_KEYS[:_AT], CLASSIC_KEYS, *ROOT_KEYS[_AT:])
RESULT_OF = {"PASS": "PASS", "PASS-EXPECTED": "PASS", "SKIP": "SKIP"}  # else FAIL


class CardsArgError(Exception):
    """A bad card argument; the message is the stderr line (rc 2)."""


class _Refused(ValueError):
    """The update policy refuses; the message is a fixed text (no card or key byte)."""


@dataclasses.dataclass
class CloneCase:
    label: str
    proto: str | None
    reader: object  # the Radio that reads the card; None for a skip case
    skip: str | None = None


def resolve_protocol(label: str, cards_dir, cfg: dict, card_type: str | None):
    """The protocol of `label`, first hit wins: its card.toml, --card-type, the manual card."""
    path = Path(cards_dir) / f"{label}.card.toml"
    name = f"cards/{label}.card.toml"
    if path.is_file():
        try:
            known = load_toml(path).get("protocol")
        except ValueError:
            raise CardsArgError(f"{name}: not valid TOML") from None
        if known:
            if card_type and card_type != known:
                raise CardsArgError(
                    f"--card-type '{card_type}' differs from {name} protocol '{known}'"
                )
            return known
    if card_type:
        return card_type
    for mc in cfg.get("manual_card", []):
        if mc.get("id") == label:
            return mc.get("protocol")
    return None


def plan_cards_clone(labels, cards_dir, radios, cfg: dict, card_type: str | None):
    """One case per label and non-manual radio that can read its protocol."""
    board = [r for r in radios if not r.manual]
    cases = []
    for label in labels:
        proto = resolve_protocol(label, cards_dir, cfg, card_type)
        if proto is None:
            readers = [r for r in board if any(p[0] for p in r.protocols.values())]
        else:
            readers = [r for r in board if r.can(proto, "read")]
        if readers:
            cases += [CloneCase(label, proto, r) for r in readers]
        else:
            cases.append(
                CloneCase(label, proto, None, f"no board radio can read {proto}")
            )
    return cases


def planned_ids(cases) -> list[str]:
    """The case IDs of the cases that have a reader (a skip case is not planned)."""
    return [_cid(c.label, c.reader.id) for c in cases if c.reader is not None]


def _cid(label: str, ref: str) -> str:
    return case_id(
        {
            "case_kind": "card-clone",
            "fixture": f"cards/{label}.nfc",
            "card": "-",
            "reader": ref,
        }
    )


def _toml(v) -> str:
    if isinstance(v, int) and not isinstance(v, bool):
        return str(v)
    if isinstance(v, str):
        return json.dumps(v)  # a TOML basic string: JSON escapes are TOML escapes
    if isinstance(v, list):
        return "[" + ", ".join(_toml(x) for x in v) + "]"
    raise ValueError("card.toml: a value is not a string, integer or list")


def _atomic(path: Path, text: str) -> None:
    tmp = path.with_name(f".{path.name}.tmp")
    try:
        with open(tmp, "w", encoding="utf-8", newline="") as f:
            f.write(text)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    finally:
        tmp.unlink(missing_ok=True)


def classic_sectors(public: str, rules) -> int | None:
    """The sector count of a Classic dump's `Mifare Classic type`; None for another card."""
    m = as_map(parse_nfc(public))
    if m.get("Device type") != "Mifare Classic":
        return None
    want = m.get("Mifare Classic type", "").strip().lower()
    table = rules.layout("classic", "sectors")
    return next((int(n) for t, n in table.items() if t.lower() == want), None)


def classic_keys_value(secrets: dict, sectors: int, rules) -> str:
    """`classic_keys` of a Classic card from the PRODUCED secrets of a read: `<sector>:<types>`
    for each sector (ascending) whose trailer has a known key half, `A`, `B` or `AB`; no key
    byte."""
    blocks = secrets.get("classic", {}) if isinstance(secrets, dict) else {}
    out = []
    for s in range(sectors):
        a, b = _halves(blocks.get(str(rules.trailer_block(s)), ":"))
        types = ("A" if a else "") + ("B" if b else "")
        if types:
            out.append(f"{s}:{types}")
    return ",".join(out)


def _with_classic_keys(meta: dict, public: str, secrets: dict, rules) -> dict:
    """`meta` with `classic_keys` from `secrets` for a Classic dump, without it otherwise."""
    meta = {k: v for k, v in meta.items() if k != CLASSIC_KEYS}
    sectors = classic_sectors(public, rules)
    if sectors is not None:
        meta[CLASSIC_KEYS] = classic_keys_value(secrets, sectors, rules)
    return meta


def render_card_meta(meta: dict) -> str:
    """The text of a `<label>.card.toml` (plan 4.2's key order, then `[[read]]` and any
    `[[replay]]` tables), parsed back and refused (ValueError) unless it reads as written."""
    return _meta_text(meta, meta.get("read", []), meta.get("replay", []))


def write_card_meta(path, meta: dict) -> None:
    """`render_card_meta` into `path`; temp file + os.replace. A value of another type, or
    text that would not parse back to `meta`, is refused (ValueError)."""
    _atomic(Path(path), render_card_meta(meta))


def _clone_once(shell, reader, keys, uid, d: dict, t_read: float, label, left) -> str:
    """Clone the card on `reader` into DST_NAME and return its text (raw: keys in it).
    Cleanup never raises over the real error; what it cannot remove goes into `left`."""
    t_step = float(d.get("step_timeout_s", 8))
    _quiet_cleanup(shell)
    before = None
    try:
        if keys:
            before = keys_snapshot(shell)
            provision_keys(shell, keys, uid, t_step, label=label)
        shell.run(
            cmd_clone(DST_NAME, reader.index, t_read),
            SAVED_DST_RE,
            READ_FAIL_MANUAL_RE,
            t_read + float(d.get("read_grace_s", 5)),
            "read",
        )
        shell.run(cmd_stop(), STOPPED_RE, None, t_step, "stop")
        # `cat` keeps the echo of its sentinel command; any other stray line is refused
        text = cat(shell, DST_NAME, t_step).splitlines()
        return "\n".join(ln for ln in text if ln != SENTINEL_CMD)
    finally:
        _quiet_cleanup(shell)
        try:
            if before is not None and not remove_added_keys(shell, before):
                left.append("keys")
        except Exception:  # noqa: BLE001
            left.append("cleanup-unverified")
        left += _leftovers([shell])


def _read(shells, reader, keys, uid, d, t_read, label, res):
    """One clone into `res` (verdict, summary, notes): (raw text | None, cleaned why)."""
    left: list = []
    t0, text, why = time.monotonic(), None, ""
    try:
        _idle_others(shells, shells[reader.board])
        text = _clone_once(
            shells[reader.board], reader, keys, uid, d, t_read, label, left
        )
        res.verdict, res.summary = "PASS", "read ok"
    except StepFailed as e:
        why = _clean(e.line)
        res.verdict = "FAIL-READ" if e.what == "read" else "ERROR"
        res.summary = f"{e.what} failed: {why}"
    except StepTimeout as e:
        why = f"{e.what} timed out"
        res.verdict, res.summary = "ERROR", why
    if left:
        res.verdict, text = "ERROR", None
        res.summary += "; cleanup failed"
        res.notes.append("LEFT ON DEVICE: " + ",".join(sorted(set(left))))
    res.timings["total"] = round(time.monotonic() - t0, 2)
    return text, why or res.summary


def _public(text: str, rules, label: str):
    """(public, secrets) of a raw read: stripped then masked. ValueError names lines only."""
    public, secrets = cards.strip(text, rules, label)
    return cards.mask_personal(public, rules), secrets


def _lines(public: str, diffs) -> list[str]:
    """The lines of a public text but those of an excused key: two reads that agree hold
    these byte for byte (the parsed map ignores order, comments and lines without `:`)."""
    keys = {base_key(x.key) for x in diffs}
    return [ln for ln in public.split("\n") if ln.split(":", 1)[0] not in keys]


def _judge(res, base, other, who: str, rules, proto, kinds) -> None:
    """`other` (public, secrets) against the first good read `base`: cross rules only."""
    pm, m = as_map(parse_nfc(base[0])), as_map(parse_nfc(other[0]))
    ctx = {"keys_added": set(kinds), "card_max_frame": None, "protected_no_key": False}
    diffs = rules.explain(diff_maps(pm, m), "cross", proto, pm, m, ctx)
    res.diffs = [f"vs {who}: {fmt_diff(x, rules.show)}" for x in diffs]
    res.rules_used = sorted({x.rule for x in diffs if x.rule})
    bad = [x for x in diffs if not x.rule]
    if bad:
        res.verdict, res.summary = (
            "FAIL",
            f"{len(bad)} unexplained of {len(diffs)} diffs",
        )
    elif _lines(base[0], diffs) != _lines(other[0], diffs):
        res.verdict, res.summary = "FAIL", "reads differ in line order or format"
    elif other[1] != base[1]:  # compared in memory, never printed
        res.verdict, res.summary = "FAIL", "keys differ between readers"
    elif diffs:
        res.verdict, res.summary = "PASS-EXPECTED", f"{len(diffs)} diffs, all covered"
    else:
        res.verdict, res.summary = "PASS", f"matches {who}"


def run_card_clone(cases, shells, rules, cfg: dict, args, stamp: dict) -> list:
    """Every label of `cases` in turn (plan 4.4 clone row); `stamp` = {commit, date}."""
    out: list = []
    for label in dict.fromkeys(c.label for c in cases):
        lcases = [c for c in cases if c.label == label]
        out += _clone_label(label, lcases, shells, rules, cfg, args, stamp)
    return out


def _clone_label(label, lcases, shells, rules, cfg, args, stamp) -> list:
    cdir = Path(args.cards_dir)
    nfc_p, keys_p = cdir / f"{label}.nfc", cdir / "keys.local.toml"
    proto = lcases[0].proto

    def row(ref: str, verdict: str, summary: str = "") -> Result:
        return Result(
            f"cards/{label}.nfc",
            proto,
            "-",
            ref,
            verdict,
            summary,
            kind="real",
            case_kind="card-clone",
            card_label=label,
        )

    if lcases[0].reader is None:
        return [row("-", "SKIP", lcases[0].skip)]

    def every(verdict: str, why: str) -> list:
        return [row(c.reader.id, verdict, why) for c in lcases]

    try:  # a label that has a dump: the committed state is checked before any read
        committed = _committed(label, nfc_p, cdir / f"{label}.card.toml")
    except _Refused as exc:
        return every("ERROR", str(exc))
    try:
        entry = cards.load_keys(keys_p).get(label, {})
    except cards.KeysFileError as exc:
        return every("ERROR", str(exc))
    if unaddable_kinds(entry):
        return every("SKIP", "key kind not addable over the shell")
    uid = None
    d = cfg.get("defaults", {})
    t_read = float(args.read_timeout or d.get("read_timeout_s", 10))
    keys = reader_keys(entry)
    kinds = {k for k, _ in keys}
    rows: dict = {}
    good: list = []  # (index, Result, public, secrets)
    pending = list(enumerate(lcases))
    while pending:
        i, c = pending.pop(0)
        r = c.reader
        _say(args, f"=== Place card '{label}' on {r.id} ({r.name}) ===")
        if _ask(args, PROMPT).strip().lower() == "skip":
            rows[i] = row(r.id, "SKIP", "operator skipped this reader")
            continue
        res = rows[i] = row(r.id, "ERROR")
        text, _ = _read(shells, r, keys, uid, d, t_read, label, res)
        if text is None:
            continue
        if proto is None:
            dev = as_map(parse_nfc(text)).get("Device type", "")
            mapped = rules.protocol(dev) if dev else None
            if not mapped or not any(x.reader.can(mapped, "read") for x in lcases):
                return every("ERROR", "protocol unknown: pass --card-type")
            proto = mapped
            for x in rows.values():
                x.proto = proto
            for j, x in list(pending):
                if not x.reader.can(proto, "read"):
                    pending.remove((j, x))
                    rows[j] = row(x.reader.id, "SKIP", f"reader cannot read {proto}")
        try:
            public, secrets = _public(text, rules, label)
        except ValueError as exc:
            res.verdict, res.summary = "ERROR", str(exc)
            continue
        del text
        good.append((i, res, public, secrets))
    out = [rows[i] for i in range(len(lcases))]
    if not good:
        return out
    bi, base_res, public, secrets = good[0]
    name = {i: c.reader.name for i, c in enumerate(lcases)}
    agree: dict = {i: [] for i in range(len(lcases))}
    if len(good) == 1:  # one reader: it reads the card once more, without a prompt
        r = lcases[bi].reader
        again = row(r.id, "ERROR")
        text, why = _read(shells, r, keys, uid, d, t_read, label, again)
        try:
            second = _public(text, rules, label) if text is not None else None
        except ValueError as exc:
            second, why = None, str(exc)
        del text
        if second is None:
            base_res.verdict, base_res.summary = "ERROR", f"second read failed: {why}"
            base_res.notes += again.notes
            return out
        _judge(
            base_res,
            (public, secrets),
            second,
            "the previous read",
            rules,
            proto,
            kinds,
        )
    else:
        base_res.summary = "baseline read"
        for i, res, pub, sec in good[1:]:
            _judge(
                res,
                (public, secrets),
                (pub, sec),
                lcases[bi].reader.id,
                rules,
                proto,
                kinds,
            )
            if res.verdict in PASSING:
                agree[i].append(name[bi])
                agree[bi].append(name[i])
    if any(g[1].verdict not in PASSING for g in good):
        base_res.notes.append("not written: readers disagree")
        return out
    if committed is not None:
        return _update(
            (label, lcases, out, agree),
            (public, secrets, entry),
            committed,
            rules,
            args,
            stamp,
        )
    return _save(label, lcases, out, agree, public, secrets, entry, args, stamp, rules)


def _reads(label, lcases, out, agree) -> list:
    """The `[[read]]` tables of this run: one per reader."""
    reads = []
    for i, c in enumerate(lcases):
        t = {"radio": c.reader.name, "result": RESULT_OF.get(out[i].verdict, "FAIL")}
        if t["result"] == "SKIP":
            t["reason"] = out[i].summary
        reads.append(
            {**t, "case_id": _cid(label, c.reader.id), "agrees_with": agree[i]}
        )
    return reads


def _save(
    label, lcases, out, agree, public, secrets, entry, args, stamp, rules
) -> list:
    """Write the key file entry, the dump, then the card.toml; any refusal: ERROR rows."""
    cdir = Path(args.cards_dir)
    nfc_p, meta_p = cdir / f"{label}.nfc", cdir / f"{label}.card.toml"
    reads = _reads(label, lcases, out, agree)
    update = bool(getattr(args, "cards_update", False))
    keys_p = cdir / "keys.local.toml"
    wrote = False
    old_keys = None
    try:
        if entry and not update and not _same_secrets(entry, secrets, missing_ok=True):
            # a produced field whose stored value differs: a key difference, as on a re-clone
            return _fail(out, "FAIL", "keys differ from keys.local.toml")
        provenance = (
            getattr(args, "provenance", None) or _ask(args, ASK_PROVENANCE).strip()
        )
        if provenance.lower() in ("", "skip"):  # `_ask` answers EOF with skip
            raise ValueError("no provenance given")
        cdir.mkdir(parents=True, exist_ok=True)
        old_keys = keys_p.read_bytes() if os.path.lexists(keys_p) else None
        wrote = True
        if update and entry:
            # a first clone of a label that already has an entry: the entry is replaced
            new = _new_entry(entry, secrets, public, rules, label)
            _replace_keys(keys_p, label, entry, new)
            entry = new
        elif secrets:  # a produced field that is not stored is added, stored ones stay
            cards.save_keys(keys_p, label, secrets)
        _atomic(nfc_p, public.rstrip("\n") + "\n")
        meta = {
            "schema": 1,
            "label": label,
            "type": as_map(parse_nfc(public)).get("Device type", ""),
            "protocol": out[0].proto,
            "provenance": provenance,
            "sensitivity": "personal",
            "sha256": cards.sha256_of(nfc_p),
            "keys": "stripped" if (secrets or entry) else "none",
            "commit": stamp["commit"],
            "date": stamp["date"],
            "read": reads,
        }
        write_card_meta(meta_p, _with_classic_keys(meta, public, secrets, rules))
    except Exception as exc:  # noqa: BLE001 - fail closed: anything unexpected is a row
        left = []
        if wrote:  # the keys as they were, and neither file this save created
            try:
                if (
                    keys_p.read_bytes() if os.path.lexists(keys_p) else None
                ) != old_keys:
                    _restore_keys(keys_p, old_keys)
            except Exception:  # noqa: BLE001
                left.append("keys")
            for path in (nfc_p, meta_p):
                try:
                    path.unlink(missing_ok=True)
                except OSError:
                    left.append(path.name)
        safe = (ValueError, OSError)
        why = str(exc) if isinstance(exc, safe) else f"unexpected {type(exc).__name__}"
        if left:
            out[0].notes.append("ROLLBACK INCOMPLETE: " + ",".join(left))
        _fail(out, "ERROR", f"not written: {why}")
    return out


# ------------------------------------------------------------ the update policy

_META_MAX = 1 << 20  # bytes: far above any card.toml
_DUMP_MAX = 8 << 20  # bytes: far above any dump
_BARE = re.compile(r"[A-Za-z0-9_-]+")
_SHA = re.compile(r"[0-9a-f]{64}")
_FIELDS = ("ulc", "ulpwd", "pack")  # the hex secrets next to `classic`
_KEPT_LINES = ("keys_file", "unsupported")  # never read from a card, kept as stored


def _regular(path: Path) -> int | None:
    """The size of a regular file; None for a link (never followed) or anything else."""
    st = path.lstat()
    return st.st_size if stat.S_ISREG(st.st_mode) else None


def _rv(v) -> str:
    """A TOML value of a hand-kept table: `_toml`'s types plus booleans."""
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, list):
        return "[" + ", ".join(_rv(x) for x in v) + "]"
    return _toml(v)


def _replay_lines(rows: list) -> list[str]:
    out: list[str] = []
    for row in rows:
        out += ["", "[[replay]]"]
        for k, v in row.items():
            if not _BARE.fullmatch(k):
                raise ValueError("a replay key is not a bare key")
            out.append(f"{k} = {_rv(v)}")
    return out


def _meta_text(meta: dict, reads: list, replay: list) -> str:
    """`write_card_meta`'s layout plus the `[[replay]]` tables kept as they were; the text
    is parsed back and must equal what was meant (ValueError otherwise, nothing written)."""
    lines = [f"{k} = {_toml(meta[k])}" for k in META_KEYS if k in meta]
    for row in reads:
        lines += ["", "[[read]]"] + [f"{k} = {_toml(v)}" for k, v in row.items()]
    text = "\n".join(lines + _replay_lines(replay)) + "\n"
    want = {k: meta[k] for k in META_KEYS if k in meta}
    want |= {"read": reads} if reads else {}
    want |= {"replay": replay} if replay else {}
    try:
        got = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        got = None
    if got != want:
        raise _Refused("the card.toml would not read back as written")
    return text


def _committed(label: str, nfc_p: Path, meta_p: Path):
    """None when the label has no dump; else {meta, replay, dump, raw} of the committed
    state. Refuses (_Refused) anything that is not exactly what a clone writes."""
    nfc, toml = f"cards/{label}.nfc", f"cards/{label}.card.toml"
    has_nfc, has_meta = os.path.lexists(nfc_p), os.path.lexists(meta_p)
    if not has_nfc:
        if has_meta:
            raise _Refused(f"{toml} exists without {nfc}")
        return None
    size = _regular(nfc_p)
    if size is None:
        raise _Refused(f"{nfc} is not a regular file")
    if size > _DUMP_MAX:
        raise _Refused(f"{nfc} is larger than 8 MiB")
    if not has_meta:
        raise _Refused(f"{toml} is missing")
    bad = _Refused(f"{toml} is not valid")
    if (_regular(meta_p) or _META_MAX + 1) > _META_MAX:
        raise bad
    dump, raw = nfc_p.read_bytes(), meta_p.read_bytes()
    try:
        dump.decode("utf-8")  # a rollback writes it back as text
    except UnicodeDecodeError:
        raise _Refused(f"{nfc} is not valid text") from None
    try:
        meta = tomllib.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError):
        meta = None
    if not isinstance(meta, dict) or not set(ROOT_KEYS) <= set(meta):
        raise bad
    if not set(meta) <= set(META_KEYS) | {"read", "replay"}:
        raise bad
    if not isinstance(meta.get(CLASSIC_KEYS, ""), str):
        raise bad
    schema = meta["schema"]
    if not (isinstance(schema, int) and not isinstance(schema, bool) and schema == 1):
        raise bad
    if meta["label"] != label:
        raise bad
    if not all(isinstance(meta[k], str) for k in ROOT_KEYS if k != "schema"):
        raise bad
    if not _SHA.fullmatch(meta["sha256"]):
        raise bad
    for table in ("read", "replay"):
        rows = meta.get(table, [])
        if not isinstance(rows, list) or not all(isinstance(r, dict) for r in rows):
            raise bad
    if hashlib.sha256(dump).hexdigest() != meta["sha256"]:
        raise _Refused(f"{nfc} does not match its sha256")
    replay = meta.get("replay", [])
    try:
        _meta_text({k: meta[k] for k in META_KEYS if k in meta}, [], replay)
    except ValueError:
        raise _Refused(f"{toml} has a replay table that cannot be rewritten") from None
    return {"meta": meta, "replay": replay, "dump": dump, "raw": raw}


def _halves(pair) -> list[str]:
    parts = pair.upper().split(":") if isinstance(pair, str) else []
    if len(parts) != 2:
        raise _Refused("a Classic entry is malformed")
    return parts


def _same_secrets(entry: dict, secrets: dict, missing_ok: bool = False) -> bool:
    """True when every field (a Classic block half by half) that the read produced is stored
    with the same value; stored fields the read did not produce are not a difference. With
    `missing_ok` a produced field that is not stored at all is not a difference either."""
    stored = entry.get("classic", {})
    for name, v in secrets.items():
        if name == "classic":
            for blk, pair in v.items():
                have = _halves(stored[blk]) if blk in stored else ["", ""]
                if any(
                    m and m != h and (h or not missing_ok)
                    for m, h in zip(_halves(pair), have)
                ):
                    return False
        elif entry.get(name, "").upper() != v.upper() and (
            name in entry or not missing_ok
        ):
            return False
    return True


def _fits(public: str, field: dict, rules, label: str) -> bool:
    """Whether `cards.join` takes this one stored secret into the dump; it must decide."""
    try:
        cards.join(public, field, rules)
    except ValueError as exc:
        if str(exc).endswith("does not fit this card"):
            return False
        raise _Refused(
            f"cannot tell whether a stored key fits cards/{label}.nfc"
        ) from None
    return True


def _new_entry(entry: dict, secrets: dict, public: str, rules, label: str) -> dict:
    """The label's whole entry after a read: every produced field, plus each stored field
    the read did not produce that still fits `public`, plus the stored key-file lines."""
    new: dict = {}
    stored = entry.get("classic", {})
    blocks = {}
    for blk in set(stored) | set(secrets.get("classic", {})):
        mine = (
            _halves(secrets["classic"][blk])
            if blk in secrets.get("classic", {})
            else ["", ""]
        )
        have = _halves(stored[blk]) if blk in stored else ["", ""]
        pair = []
        for h in (0, 1):
            keep = ""
            if mine[h]:
                keep = mine[h]
            elif have[h]:
                one = ["", ""]
                one[h] = have[h]
                if _fits(public, {"classic": {blk: ":".join(one)}}, rules, label):
                    keep = have[h]
            pair.append(keep)
        if any(pair):
            blocks[blk] = ":".join(pair)
    if blocks:
        new["classic"] = blocks
    for name in _FIELDS:
        if name in secrets:
            new[name] = secrets[name].upper()
        elif name in entry and _fits(public, {name: entry[name]}, rules, label):
            new[name] = entry[name]
    new |= {k: entry[k] for k in _KEPT_LINES if k in entry}
    return new


def _replace_keys(keys_p: Path, label: str, entry: dict, new: dict) -> bool:
    """Replace the label's entry by `new` when it differs; refuses when the file's entry is
    no longer the one this run compared with. True when the file was written."""
    if new == entry:
        return False
    if cards.load_keys(keys_p).get(label, {}) != entry:
        raise _Refused("keys.local.toml changed during the run")
    cards.save_keys(keys_p, label, new, replace=True)
    return True


def _restore_keys(path: Path, data: bytes | None) -> None:
    """Put the key file back byte for byte (mode 0600), or remove it when it was absent."""
    if data is None:
        path.unlink(missing_ok=True)
        return
    tmp = path.with_name(f".{path.name}.tmp")
    try:
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    finally:
        tmp.unlink(missing_ok=True)


def _fail(out: list, verdict: str, why: str) -> list:
    for res in out:
        if res.verdict in PASSING:
            res.verdict, res.summary = verdict, why
    return out


def _update(rows, got, old, rules, args, stamp) -> list:
    """A label that has a dump (plan 4.4): the same dump and keys refresh the `[[read]]`
    tables; anything else is a FAIL that writes nothing, unless `--cards-update` replaces
    the dump (and drops the replays) or, for keys only, the key file entry."""
    label, lcases, out, agree = rows
    public, secrets, entry = got
    cdir = Path(args.cards_dir)
    nfc_p, meta_p, keys_p = (
        cdir / f"{label}.nfc",
        cdir / f"{label}.card.toml",
        cdir / "keys.local.toml",
    )
    body = public.rstrip("\n") + "\n"
    new_sha = hashlib.sha256(body.encode("utf-8")).hexdigest()
    update = bool(getattr(args, "cards_update", False))
    same_text = new_sha == old["meta"]["sha256"]
    writing = False  # set once the first byte may be written: a failure then rolls back
    try:
        same_keys = _same_secrets(entry, secrets)
        if not same_text and not update:
            return _fail(out, "FAIL", "differs from the committed dump")
        if not same_keys and not update:
            return _fail(out, "FAIL", "keys differ from keys.local.toml")
        meta = {k: old["meta"][k] for k in META_KEYS if k in old["meta"]}
        new = entry
        if not (same_text and same_keys):
            new = _new_entry(entry, secrets, public, rules, label)
            meta["keys"] = "stripped" if (secrets or new) else "none"
        if not same_text:
            flag = (getattr(args, "provenance", None) or "").strip()
            if flag.lower() == "skip":
                raise _Refused("no provenance given")
            meta.update(
                provenance=flag or meta["provenance"],
                type=as_map(parse_nfc(public)).get("Device type", ""),
                protocol=out[0].proto,
                sha256=new_sha,
                commit=stamp["commit"],
                date=stamp["date"],
            )
        if update or CLASSIC_KEYS not in meta or not same_text:
            # an update records this read's key types; a refresh keeps the record, and adds
            # it to a card file written before it existed
            meta = _with_classic_keys(meta, public, secrets, rules)
        text = _meta_text(
            meta, _reads(label, lcases, out, agree), old["replay"] if same_text else []
        )
        if (nfc_p.read_bytes(), meta_p.read_bytes()) != (old["dump"], old["raw"]):
            raise _Refused(f"cards/{label} changed during the run")
        old["keys"] = keys_p.read_bytes() if os.path.lexists(keys_p) else None
        writing = True
        _replace_keys(keys_p, label, entry, new)
        if not same_text:
            _atomic(nfc_p, body)
        _atomic(meta_p, text)
    except Exception as exc:  # noqa: BLE001 - fail closed: anything unexpected is a row
        left = _rollback((nfc_p, meta_p, keys_p), old) if writing else []
        safe = (_Refused, cards.KeysFileError, OSError)
        why = str(exc) if isinstance(exc, safe) else f"unexpected {type(exc).__name__}"
        if left:
            out[0].notes.append("ROLLBACK INCOMPLETE: " + ",".join(left))
        return _fail(out, "ERROR", f"not written: {why}")
    return out


def _rollback(paths, old: dict) -> list:
    """Put back, byte for byte, every file of a failed update that is not as it was; the
    names it could not restore."""
    nfc_p, meta_p, keys_p = paths
    now = {"keys": keys_p, "dump": nfc_p, "meta": meta_p}
    left = []
    for what in ("meta", "dump", "keys"):
        try:
            path = now[what]
            cur = path.read_bytes() if os.path.lexists(path) else None
            want = {"keys": old["keys"], "dump": old["dump"], "meta": old["raw"]}[what]
            if cur == want:
                continue
            if what == "keys":
                _restore_keys(path, want)
            else:
                _atomic(path, want.decode("utf-8"))
        except Exception:  # noqa: BLE001
            left.append(what)
    return left


# ---------------------------------------------------------------- the card replay (plan 4.4)

SKIP_NO_KEYS = "keys not available"
SKIP_KIND = "key kind not addable over the shell"
KEYS_DIFFER = "keys differ from keys.local.toml"
RECORDED = ("PASS", "PASS-EXPECTED", "FAIL", "FAIL-READ")  # verdicts of a pair that ran
VERIFIED_RE = re.compile(f"{VERIFIED_EQUAL_RE.pattern}|{VERIFIED_DIFF_RE.pattern}")
VERIFY_FAIL_RE = re.compile(
    r"No card found|failed|Keys file bad|Bad |pending|[Uu]nknown|not found|wrong"
)


def card_labels(cards_dir) -> list[str]:
    """Every label of `cards_dir` with both `<label>.nfc` and `<label>.card.toml`."""
    d = Path(cards_dir)
    return sorted(
        p.stem
        for p in d.glob("*.nfc")
        if cards.LABEL.fullmatch(p.stem) and (d / f"{p.stem}.card.toml").is_file()
    )


def plan_cards_replay(labels, cards_dir, radios, rules, cfg: dict, pairs) -> list:
    """`plan()` over the card fixtures of `labels`: one Case per capable coupled pair, one
    skip Case for a label without one. A label without its two files: CardsArgError.
    No label: no case (an empty --only would select every file)."""
    d = Path(cards_dir)
    if not labels:
        return []
    for label in labels:
        for name in (f"{label}.nfc", f"{label}.card.toml"):
            if not (d / name).is_file():
                raise CardsArgError(f"cards/{name} not found")
    fixtures = load_fixtures(d)
    for fx in fixtures:
        fx.rel = f"cards/{fx.path.name}"
    only = [f"cards/{label}.nfc" for label in labels]
    return plan(fixtures, radios, rules, Coupling(cfg), cfg, only, pairs, dedupe=False)


def card_replay_ids(cases) -> list[str]:
    """The `card-replay` IDs of the cases that have a card and a reader."""
    return [
        _rid(c.fixture.rel, c.card.id, c.reader.id)
        for c in cases
        if c.card is not None and c.reader is not None
    ]


def _rid(rel: str, card: str, reader: str) -> str:
    return case_id(
        {"case_kind": "card-replay", "fixture": rel, "card": card, "reader": reader}
    )


def _label(case: Case) -> str:
    return Path(case.fixture.rel).stem


def run_card_replay(cases, shells, rules, cfg: dict, args) -> list:
    """Every case in turn (plan 4.4 replay row). Before any board command: a key file git
    tracks, does not ignore or cannot load is ERROR for every pair; a card file that fails
    its checks is ERROR for every pair of its label."""
    cdir = Path(args.cards_dir)
    kpath = cdir / "keys.local.toml"
    try:
        bad = cards.key_file_git_error(kpath)  # also absent: as save_keys checks
        keys = cards.KeysFileError(bad) if bad else cards.load_keys(kpath)
    except cards.KeysFileError as exc:
        keys = exc
    refused = {
        label: _card_refusal(cdir, label, rules)
        for label in dict.fromkeys(_label(c) for c in cases if c.card is not None)
    }
    out = []
    for case in cases:
        res = Result(
            case.fixture.rel,
            case.proto,
            case.card.id if case.card else "-",
            case.reader.id if case.reader else "-",
            "ERROR",
            kind="replay",
            case_kind="card-replay",
            card_label=_label(case),
        )
        if case.card is None or case.reader is None:
            res.verdict, res.summary = "SKIP", case.skip or "not planned"
        elif isinstance(keys, Exception):
            res.summary = str(keys)
        elif refused.get(_label(case)):
            res.summary = refused[_label(case)]
        else:
            _replay_case(case, shells, rules, cfg, args, keys, res)
        out.append(res)
    return out


def _card_refusal(cdir: Path, label: str, rules) -> str | None:
    """check_cards CD1 (schema) and CD3 (sha256) of the card file, then a stripped dump."""
    name = f"cards/{label}.card.toml"
    try:
        meta = load_toml(cdir / f"{label}.card.toml")
    except (OSError, ValueError):
        return f"{name}: CD1 not valid TOML"
    schema = meta.get("schema")
    if "schema" not in meta:
        return f"{name}: CD1 missing key 'schema'"
    if not (isinstance(schema, int) and not isinstance(schema, bool) and schema == 1):
        return f"{name}: CD1 bad value for 'schema'"
    dump = cdir / f"{label}.nfc"
    if meta.get("sha256") != cards.sha256_of(dump):
        return f"{name}: CD3 sha256 mismatch for {label}"
    if not cards.is_stripped(dump.read_text(encoding="utf-8", errors="replace"), rules):
        return f"cards/{label}.nfc is not a stripped dump"
    return None


def _replay_case(case, shells, rules, cfg, args, keys, res) -> None:
    label, cdir = _label(case), Path(args.cards_dir)
    try:  # checked by _card_refusal; the file may change while the stage runs
        stripped = load_toml(cdir / f"{label}.card.toml").get("keys")
    except (OSError, ValueError):
        res.summary = f"cards/{label}.card.toml: CD1 not valid TOML"
        return
    entry = keys.get(label)
    if entry is None and stripped != "none":
        res.verdict, res.summary = "SKIP", SKIP_NO_KEYS
        return
    entry = entry or {}
    if unaddable_kinds(entry):
        res.verdict, res.summary = "SKIP", SKIP_KIND
        return
    t0 = time.monotonic()
    state: dict = {"before": None}
    try:
        _replay_body(case, shells, rules, cfg, args, entry, res, state)
    except Exception as e:  # noqa: BLE001 - never a message: it may carry dump text
        res.verdict, res.summary = "ERROR", f"internal error: {type(e).__name__}"
    finally:
        _replay_cleanup(case, shells, res, state["before"])
        res.timings["total"] = round(time.monotonic() - t0, 2)


def _replay_cleanup(case, shells, res, before) -> None:
    """Always: stop, remove the cards and the keys this case added; never raises."""
    cs, rs = shells[case.card.board], shells[case.reader.board]
    both = list({id(cs): cs, id(rs): rs}.values())
    for sh in both:
        _quiet_cleanup(sh)
    left = []
    try:
        if before is not None and not remove_added_keys(rs, before):
            left.append("keys")
    except Exception:  # noqa: BLE001
        left.append("cleanup-unverified")
    left += _leftovers(both)
    if left:
        res.verdict = "ERROR"
        res.summary += "; cleanup failed"
        res.notes.append("LEFT ON DEVICE: " + ",".join(sorted(set(left))))


def _cat(shell, name: str, t: float) -> str:
    """`nfc cat` without the echo of its sentinel command (raw: keys in it)."""
    return "\n".join(
        ln for ln in cat(shell, name, t).splitlines() if ln != SENTINEL_CMD
    )


def _keys_match(got: dict, want: dict) -> str:
    """`yes` when every secret of the read-back equals the key file's (in memory)."""
    if not got and not want:
        return "n/a"
    for name, v in got.items():
        if name != "classic":
            if str(want.get(name) or "").upper() != v.upper():
                return "no"
            continue
        stored = want.get("classic") or {}
        for blk, pair in v.items():
            have = (str(stored.get(blk) or ":").split(":") + ["", ""])[:2]
            for half, hexs in zip(have, pair.split(":")):
                if hexs and half.upper() != hexs.upper():
                    return "no"
    return "yes"


def _verify(rs, r, t_read: float, grace: float, res) -> None:
    """The firmware's answer while the emulation runs: recorded, never judged."""
    try:
        line, _ = rs.run(
            cmd_verify(SRC_NAME, r.index, t_read),
            VERIFIED_RE,
            VERIFY_FAIL_RE,
            t_read + grace,
            "verify",
        )
        res.device_verify = "equal" if VERIFIED_EQUAL_RE.match(line) else "different"
    except StepFailed as e:
        res.notes.append(f"verify: {_clean(e.line)}")
    except StepTimeout:
        res.notes.append("verify: timed out")


def _replay_body(case, shells, rules, cfg, args, entry, res, state) -> None:
    fx, c, r, label = case.fixture, case.card, case.reader, _label(case)
    cs, rs = shells[c.board], shells[r.board]
    d = cfg.get("defaults", {})
    t_put = float(d.get("put_timeout_s", 30))
    t_step = float(d.get("step_timeout_s", 8))
    t_read = float(args.read_timeout or d.get("read_timeout_s", 10))
    grace = float(d.get("read_grace_s", 5))
    secrets = {k: v for k, v in entry.items() if k in cards.NAMES}
    public = cards.strip(fx.text, rules)[0]  # a stripped dump: _card_refusal
    try:
        text = cards.join(public, secrets, rules)
    except ValueError as exc:  # the messages name a block or a kind, never a value
        res.summary = f"join failed: {exc}"
        return
    _idle_others(shells, cs, rs)
    for sh in {id(cs): cs, id(rs): rs}.values():
        _quiet_cleanup(sh)
    step = "put"
    try:
        if rs is not cs:
            rs.put(SRC_NAME, text, t_put)
        cs.put(SRC_NAME, text, t_put)
        del text
        step = "keys"
        state["before"] = keys_snapshot(rs)
        provision_keys(rs, reader_keys(entry), None, t_step, label=label)
        step = "replay"
        cs.run(
            cmd_replay(SRC_NAME, c.index), EMULATING_RE, EMULATE_FAIL_RE, t_step, step
        )
        step = "read"
        rs.run(
            cmd_read(DST_NAME, r.index, t_read),
            SAVED_DST_RE,
            READ_FAIL_RE,
            t_read + grace,
            step,
        )
        _verify(rs, r, t_read, grace, res)
        step = "stop"
        for sh in {id(cs): cs, id(rs): rs}.values():
            sh.run(cmd_stop(), STOPPED_RE, None, t_step, step)
        step = "cat"
        dst, after = _cat(rs, DST_NAME, t_step), _cat(cs, SRC_NAME, t_step)
    except StepFailed as e:
        res.verdict = "FAIL-READ" if step == "read" else "ERROR"
        res.summary = f"{e.what} failed: {_clean(e.line)}"
        return
    except StepTimeout:  # its lines may hold dump text: never kept
        res.summary = f"{step} timed out"
        return
    try:
        got, got_secrets = cards.strip(dst, rules)
    except ValueError:
        res.summary = "read-back refused by the strip"
        return
    del dst
    try:
        copy = cards.mask_personal(cards.strip(after, rules)[0], rules)
    except ValueError:
        res.summary = "device copy refused by the strip"
        return
    del after
    match = _keys_match(got_secrets, secrets)
    del got_secrets
    _judge_replay(res, rules, case, public, got, entry)
    res.notes.append(f"keys match: {match}")
    if match == "no":
        res.verdict, res.summary = "FAIL", KEYS_DIFFER
    base_m = as_map(parse_nfc(public))
    res.card_changed = bool(diff_maps(base_m, as_map(parse_nfc(copy))))
    base = hashlib.sha256(fx.text.encode("utf-8")).hexdigest()  # the dump that was put
    changed = copy if res.card_changed else None
    _keep(args, label, c.id, r.id, changed, match == "no", base)


def _judge_replay(res, rules, case, public: str, got: str, entry) -> None:
    """The stripped read-back against the committed dump, reader-side rules only."""
    src_m, dst_m = as_map(parse_nfc(public)), as_map(parse_nfc(got))
    kinds = {k for k, _ in reader_keys(entry)}
    prot = rules.protection(parse_nfc(public))
    ctx = {
        "keys_added": kinds,
        "card_max_frame": case.card.max_frame,
        "protected_no_key": prot["protected"] and not ({"ulc", "ulpwd"} & kinds),
        "auth0": prot["auth0"],
        "device_type": prot["device_type"],
        "card_names": {case.card.name},
    }
    diffs = rules.explain(
        diff_maps(src_m, dst_m), "reader", case.proto, src_m, dst_m, ctx
    )
    res.diffs = [f"read-back: {fmt_diff(x, rules.show)}" for x in diffs]
    res.rules_used = sorted({x.rule for x in diffs if x.rule})
    bad = [x for x in diffs if not x.rule]
    if bad:
        res.verdict = "FAIL"
        res.summary = f"{len(bad)} unexplained of {len(diffs)} diffs"
    elif diffs:
        res.verdict = "PASS-EXPECTED"
        res.summary = f"{len(diffs)} diffs, all covered: " + ", ".join(res.rules_used)
    else:
        res.verdict, res.summary = "PASS", "identical"


def _keep(args, label, card, reader, copy, keys_changed: bool, base: str) -> None:
    """The stripped, masked device copy (when changed) with its `.base` sidecar (the sha256
    of the committed dump that was put), and the `.keys-changed` marker."""
    if copy is None and not keys_changed:
        return
    d = Path(args.results) / "cards-changed"
    d.mkdir(parents=True, exist_ok=True)
    name = f"{label}@{card},{reader}.nfc".replace("/", "_")
    if copy is not None:
        _atomic(d / name, copy.rstrip("\n") + "\n")
        _atomic(d / f"{name}.base", base + "\n")
    if keys_changed:
        _atomic(d / f"{name}.keys-changed", "")


def record_replays(results, radios, cards_dir, stamp: dict) -> list[str]:
    """`[[replay]]` tables of the run into each label's card.toml: one per pair, a pair's
    old table replaced, other pairs kept, sorted by (card_radio, reader_radio). A card.toml
    it cannot read or write is left as it is: one line each in the returned list."""
    errors: list[str] = []
    names = {r.id: r.name for r in radios}
    by_label: dict = {}
    for res in results:
        if (
            res.case_kind == "card-replay"
            and res.card != "-"
            and res.reader != "-"
            and (res.verdict in RECORDED or res.summary in (SKIP_NO_KEYS, SKIP_KIND))
        ):
            by_label.setdefault(res.card_label, []).append(res)
    for label, rows in by_label.items():
        path = Path(cards_dir) / f"{label}.card.toml"
        try:
            meta = load_toml(path)
        except (OSError, ValueError):
            errors.append(f"cards/{label}.card.toml: not recorded: not valid TOML")
            continue
        tables = {
            (t["card_radio"], t["reader_radio"]): t for t in meta.get("replay", [])
        }
        for res in rows:
            t = {
                "card_radio": names[res.card],
                "reader_radio": names[res.reader],
                "result": RESULT_OF.get(res.verdict, "FAIL"),
            }
            if t["result"] == "SKIP":
                t["reason"] = res.summary
            t.update(
                rules=list(res.rules_used),
                device_verify=res.device_verify,
                card_changed=bool(res.card_changed),
                case_id=_rid(res.fixture, res.card, res.reader),
                date=stamp["date"],
                commit=stamp["commit"],
            )
            tables[(t["card_radio"], t["reader_radio"])] = t
        meta["replay"] = [tables[k] for k in sorted(tables)]
        try:
            write_card_meta(path, meta)
        except (OSError, ValueError) as exc:
            errors.append(f"cards/{label}.card.toml: not recorded: {exc}")
    return errors


# ---------------------------------------------------------------- the card verify (plan 4.4)

SKIP_UNSTABLE = "not byte-faithful"
VERIFY_PASS = "equal for the card, different for a one-byte change"
PAGE_RE = re.compile(r"(?m)^Page (\d+): (.*)$")
BLOCK_RE = re.compile(r"(?m)^Block (\d+): (.*)$")
HEX4_RE = re.compile(r"(?:[0-9A-Fa-f]{2} ){3}[0-9A-Fa-f]{2}")


def card_ids(cases) -> list[str]:
    """Per case with a card and a reader, in plan order: its card-replay ID, then its
    card-verify ID."""
    out: list[str] = []
    for c in cases:
        if c.card is not None and c.reader is not None:
            out.append(_rid(c.fixture.rel, c.card.id, c.reader.id))
            out.append(_vid(c.fixture.rel, c.card.id, c.reader.id))
    return out


def _vid(rel: str, card: str, reader: str) -> str:
    return case_id(
        {"case_kind": "card-verify", "fixture": rel, "card": card, "reader": reader}
    )


def _ul_write_type(pairs, rules) -> tuple[str, int] | None:
    """Private copy of write.ul_write_type over the parsed pairs (HL1: no sibling import);
    a test pins the two equal."""
    m = as_map(pairs)
    name = m.get("NTAG/Ultralight type", m.get("Device type", "")).strip()
    table = rules.data.get("write", {}).get("ultralight", {}).get("last_user_page", {})
    return (name, int(table[name])) if name in table else None


def _classic_data_blocks(text: str) -> list[int]:
    """Private copy of write.classic_data_blocks: not block 0, not a trailer, sixteen hex
    bytes; a test pins the two equal."""

    def trailer(n: int) -> bool:
        return n % 4 == 3 if n < 128 else (n - 128) % 16 == 15

    return [
        int(n)
        for n, row in BLOCK_RE.findall(text)
        if int(n) != 0
        and not trailer(int(n))
        and re.fullmatch(r"(?:[0-9A-Fa-f]{2} ?){16}", row.strip())
    ]


def _flip(text: str, key: str, row: str, at: int) -> str:
    """`text` with byte `at` of the `key:` line XOR 0x01; every other line kept."""
    b = row.split()
    b[at] = f"{int(b[at], 16) ^ 0x01:02X}"
    new = f"{key}: " + " ".join(b)
    return re.sub(rf"(?m)^{re.escape(key)}: .*$", lambda _: new, text, count=1)


def one_byte_change(text: str, rules) -> str | None:
    """The dump with one user-data byte changed, or None when the protocol has none defined:
    Ultralight/NTAG the highest user page (4..last_user_page) of four hex bytes, byte 0;
    Classic the highest data block, byte 0; Type 4 with a message the last NDEF byte. UID,
    lock, configuration, password, counter and trailer bytes are never touched."""
    pairs = parse_nfc(text)
    m = as_map(pairs)
    ul = _ul_write_type(pairs, rules)
    if ul is not None:
        rows = {
            int(n): row.strip()
            for n, row in PAGE_RE.findall(text)
            if 4 <= int(n) <= ul[1] and HEX4_RE.fullmatch(row.strip())
        }
        if rows:
            n = max(rows)
            return _flip(text, f"Page {n}", rows[n], 0)
        return None
    dev = m.get("Device type", "").strip()
    if dev == "Mifare Classic":
        blocks = _classic_data_blocks(text)
        if blocks:
            n = max(blocks)
            row = next(r for k, r in BLOCK_RE.findall(text) if int(k) == n)
            return _flip(text, f"Block {n}", row.strip(), 0)
        return None
    size, data = m.get("NDEF Data Size", "").strip(), m.get("NDEF Data", "").split()
    if dev == "Type 4 Tag" and size.isdigit() and int(size) > 0 and data:
        return _flip(text, "NDEF Data", " ".join(data), len(data) - 1)
    return None


def run_card_replay_verify(cases, shells, rules, cfg: dict, args) -> list:
    """Each case's card-replay row, then (a case with a card and a reader) its card-verify."""
    out = []
    for case in cases:
        rows = run_card_replay([case], shells, rules, cfg, args)
        out += rows
        if case.card is not None and case.reader is not None:
            out.append(run_card_verify(case, rows[0], shells, rules, cfg, args))
    return out


def run_card_verify(case, replay, shells, rules, cfg: dict, args):
    """The device's `nfc verify` judged (plan 4.4): equal for the unchanged card, different
    for a copy changed by one user-data byte. Only after a plain PASS replay of the pair."""
    res = Result(
        case.fixture.rel,
        case.proto,
        case.card.id,
        case.reader.id,
        "ERROR",
        kind="replay",
        case_kind="card-verify",
        card_label=_label(case),
    )
    if replay.verdict == "SKIP":
        res.verdict, res.summary = "SKIP", replay.summary
        return res
    if replay.verdict != "PASS" or replay.rules_used:
        res.verdict, res.summary = "SKIP", SKIP_UNSTABLE
        return res
    t0 = time.monotonic()
    state: dict = {"before": None, "touched": False}
    try:
        _verify_body(case, shells, rules, cfg, args, res, state)
    except Exception as e:  # noqa: BLE001 - never a message: it may carry dump text
        res.verdict, res.summary = "ERROR", f"internal error: {type(e).__name__}"
    finally:
        if state["touched"]:
            _replay_cleanup(case, shells, res, state["before"])
        res.timings["total"] = round(time.monotonic() - t0, 2)
    return res


def _answer(rs, r, t_read: float, grace: float) -> str:
    """`equal` or `different`: the word of the `Verified` line only (the rest names the card)."""
    line, _ = rs.run(
        cmd_verify(REF_NAME, r.index, t_read),
        VERIFIED_RE,
        VERIFY_FAIL_RE,
        t_read + grace,
        "verify",
    )
    return "equal" if VERIFIED_EQUAL_RE.match(line) else "different"


def _verify_body(case, shells, rules, cfg, args, res, state) -> None:
    fx, c, r, label = case.fixture, case.card, case.reader, _label(case)
    cs, rs = shells[c.board], shells[r.board]
    both = list({id(cs): cs, id(rs): rs}.values())
    d = cfg.get("defaults", {})
    t_put = float(d.get("put_timeout_s", 30))
    t_step = float(d.get("step_timeout_s", 8))
    t_read = float(args.read_timeout or d.get("read_timeout_s", 10))
    grace = float(d.get("read_grace_s", 5))
    entry = cards.load_keys(Path(args.cards_dir) / "keys.local.toml").get(label) or {}
    public = cards.strip(fx.text, rules)[0]
    text = cards.join(
        public, {k: v for k, v in entry.items() if k in cards.NAMES}, rules
    )
    changed = one_byte_change(text, rules)
    if changed is None:
        dev = as_map(parse_nfc(public)).get("Device type", "?")
        res.verdict, res.summary = "SKIP", f"no one-byte change defined for {dev}"
        return
    _idle_others(shells, cs, rs)
    for sh in both:
        _quiet_cleanup(sh)
    state["touched"] = True
    step = "put"
    try:
        rs.put(REF_NAME, text, t_put)
        cs.put(SRC_NAME, text, t_put)
        del text
        step = "keys"
        state["before"] = keys_snapshot(rs)
        provision_keys(rs, reader_keys(entry), None, t_step, label=label)
        for n, src in enumerate((None, changed)):
            if src is not None:
                step = "put"
                cs.put(SRC_NAME, src, t_put)
            step = "replay"
            cs.run(
                cmd_replay(SRC_NAME, c.index),
                EMULATING_RE,
                EMULATE_FAIL_RE,
                t_step,
                step,
            )
            if n:
                step = "read"
                rs.run(
                    cmd_read(DST_NAME, r.index, t_read),
                    SAVED_DST_RE,
                    READ_FAIL_RE,
                    t_read + grace,
                    step,
                )
            step = "verify"
            got = _answer(rs, r, t_read, grace)
            step = "stop"
            for sh in both:
                sh.run(cmd_stop(), STOPPED_RE, None, t_step, step)
            if not n and got != "equal":
                res.verdict = "FAIL"
                res.summary = f"device verify said {got} for an unchanged card"
                return
            if not n:
                step = "rm"
                cs.run(cmd_rm(SRC_NAME), REMOVED_RE, REMOVE_FAIL_RE, t_step, step)
        del changed
    except StepFailed as e:
        res.verdict = "FAIL-READ" if step == "read" else "ERROR"
        res.summary = f"{e.what} failed: {_clean(e.line)}"
        return
    except StepTimeout:  # its lines may hold dump text: never kept
        res.summary = (
            "verify failed: no answer" if step == "verify" else f"{step} timed out"
        )
        return
    res.device_verify = got
    if got == "equal":
        res.verdict, res.summary = "FAIL", "device verify said equal for a changed copy"
    else:
        res.verdict, res.summary = "PASS", VERIFY_PASS


# ---------------------------------------------------------------- the pull (plan 4.4)

CHANGED_DIR = "cards-changed"
_REF = re.compile(r"[A-Za-z0-9_.-]+/[0-9]{1,3}")
_PLAIN = re.compile(r"[ -~\n]*")
_KEY_NAME = re.compile(r"[A-Za-z0-9 ().]{1,40}")
_HEXY = re.compile(
    r"[0-9A-Fa-f]{8}|(?<![0-9A-Za-z])[0-9A-Fa-f]{2}(?: [0-9A-Fa-f]{2}){3}"
)
_MAX_FILE = 1 << 20


class _PullRefused(Exception):
    """A pull refused: the message is the stderr line (rc 2); nothing was written."""


def _read_regular(path: Path, what: str) -> bytes:
    """The bytes of a regular, non-linked file of at most _MAX_FILE bytes."""
    try:
        st = os.lstat(path)
        if not stat.S_ISREG(st.st_mode):
            raise _PullRefused(f"refused: {what} is not a regular file") from None
        if st.st_size > _MAX_FILE:
            raise _PullRefused(f"refused: {what} is too large") from None
        return path.read_bytes()
    except OSError:
        raise _PullRefused(f"refused: {what} cannot be read") from None


def _find_copies(from_dir: Path, name: str) -> list[Path]:
    """Every kept copy `name` under `from_dir/cards-changed` or `from_dir/*/cards-changed`;
    a `.keys-changed` marker of it anywhere refuses."""
    dirs = [from_dir / CHANGED_DIR]
    dirs += sorted(p / CHANGED_DIR for p in from_dir.iterdir() if p.is_dir())
    dirs = [d for d in dirs if d.is_dir()]
    if any(os.path.lexists(d / f"{name}.keys-changed") for d in dirs):
        raise _PullRefused("refused: key bytes changed") from None
    return [d / name for d in dirs if os.path.lexists(d / name)]


def _checked_copy(path: Path, rules) -> str:
    """The text of the kept copy: plain, stripped and masked, or _PullRefused."""
    raw = _read_regular(path, "the changed copy")
    try:
        text = raw.decode("ascii")
    except UnicodeDecodeError:
        raise _PullRefused("refused: the changed copy is not plain text") from None
    if not _PLAIN.fullmatch(text):
        raise _PullRefused("refused: the changed copy is not plain text")
    if not cards.is_stripped(text, rules):
        raise _PullRefused("refused: the changed copy holds key bytes")
    try:
        masked = cards.mask_personal(text, rules)
    except ValueError:
        masked = None
    if masked != text:
        raise _PullRefused("refused: the changed copy holds personal digits")
    return text


def _card_files(cards_dir: Path, label: str, rules) -> tuple[str, dict, str]:
    """(dump text, card.toml dict, dump sha256) of the committed card, or _PullRefused: the
    card file passes the CD1 checks of check_cards.py, its `type` is the dump's, and the
    dump is stripped."""
    nfc_p, meta_p = cards_dir / f"{label}.nfc", cards_dir / f"{label}.card.toml"
    for p in (nfc_p, meta_p):
        tmp = p.with_name(f".{p.name}.tmp")
        if os.path.lexists(tmp):
            raise _PullRefused(
                f"refused: a previous write did not finish: {tmp.name}"
            ) from None
    raw = _read_regular(nfc_p, f"cards/{label}.nfc")
    mraw = _read_regular(meta_p, f"cards/{label}.card.toml")
    try:
        text = raw.decode("utf-8")
        mtext = mraw.decode("utf-8")
        meta = tomllib.loads(mtext)
        from check_cards import check_card_file  # lazy: a top-level script

        problems, _ = check_card_file(mtext, label)
    except (UnicodeDecodeError, ValueError):
        raise _PullRefused(
            f"refused: cards/{label}.card.toml cannot be rewritten"
        ) from None
    if problems or as_map(parse_nfc(text)).get("Device type") != meta.get("type"):
        raise _PullRefused(
            f"refused: cards/{label}.card.toml cannot be rewritten"
        ) from None
    sha = hashlib.sha256(raw).hexdigest()
    if meta.get("sha256") != sha:
        raise _PullRefused(
            f"refused: cards/{label}.nfc does not match its sha256"
        ) from None
    known = set(META_KEYS) | {"read", "replay"}
    tables_ok = all(
        isinstance(meta.get(t, []), list)
        and all(isinstance(r, dict) for r in meta.get(t, []))
        for t in ("read", "replay")
    )
    if not tables_ok or set(meta) - known:
        raise _PullRefused(
            f"refused: cards/{label}.card.toml cannot be rewritten"
        ) from None
    if not cards.is_stripped(text, rules):
        raise _PullRefused(f"refused: cards/{label}.nfc holds key bytes") from None
    return text, meta, sha


_BASE = re.compile(r"[0-9a-f]{64}\n?")


def _check_base(copy: Path, dump_sha: str, label: str) -> None:
    """The sidecar `<copy>.base` holds the sha256 of the dump the replay put; it
    must exist, be well formed and equal the dump's now, or _PullRefused."""
    try:
        raw = _read_regular(copy.with_name(copy.name + ".base"), "the base")
        text = raw.decode("ascii")
    except (_PullRefused, UnicodeDecodeError):
        raise _PullRefused(f"{copy.name}: no base recorded") from None
    if not _BASE.fullmatch(text):
        raise _PullRefused(f"{copy.name}: no base recorded") from None
    if text.strip() != dump_sha:
        raise _PullRefused(
            f"cards/{label}.nfc changed since this copy was made: replay again"
        ) from None


def _put(path: Path, data: bytes, mode: int) -> None:
    _atomic(path, data.decode("utf-8"))
    os.chmod(path, stat.S_IMODE(mode))


def pull_card(cards_dir, label: str, card: str, reader: str, from_dir, rules):
    """(rc, stdout, stderr): the kept device copy of `label` for the pair into cards/.
    Everything is checked before the first write; a failed write puts both files back
    byte for byte. The key file is never opened and no value is ever returned."""
    d, src = Path(cards_dir), Path(from_dir)
    nfc_p, meta_p = d / f"{label}.nfc", d / f"{label}.card.toml"
    try:
        if not src.is_dir():
            return 2, "", f"--from {from_dir}: not a directory\n"
        name = f"{label}@{card},{reader}.nfc".replace("/", "_")
        try:
            found = _find_copies(src, name)
        except OSError:
            raise _PullRefused(f"refused: {from_dir} cannot be read") from None
        if not found:
            return (
                0,
                f"nothing to pull: {label} {card},{reader} has no changed copy\n",
                "",
            )
        if len(found) > 1:
            raise _PullRefused(
                f"several changed copies of {label} {card},{reader} under {from_dir}"
            )
        text = _checked_copy(found[0], rules)
        old_text, meta, dump_sha = _card_files(d, label, rules)
        _check_base(found[0], dump_sha, label)
        old_map, new_map = as_map(parse_nfc(old_text)), as_map(parse_nfc(text))
        for head in ("Device type", "UID"):
            if norm(old_map.get(head, "")) != norm(new_map.get(head, "")):
                raise _PullRefused("refused: the changed copy is of another card")
        names = sorted({base_key(x.key) for x in diff_maps(old_map, new_map)})
        if not names:
            raise _PullRefused("refused: the changed copy equals the dump")
        if not all(_KEY_NAME.fullmatch(n) and not _HEXY.search(n) for n in names):
            raise _PullRefused("refused: the changed copy holds key bytes")
        new_nfc = (text.rstrip("\n") + "\n").encode("ascii")
        new_meta = {k: v for k, v in meta.items() if k != "replay"}
        new_meta["sha256"] = hashlib.sha256(new_nfc).hexdigest()
        try:
            rendered = render_card_meta(new_meta)
            if tomllib.loads(rendered) != new_meta:
                raise ValueError("round trip")
        except ValueError:
            raise _PullRefused(
                f"refused: cards/{label}.card.toml cannot be rewritten"
            ) from None
        old = {nfc_p: nfc_p.read_bytes(), meta_p: meta_p.read_bytes()}
        modes = {p: os.lstat(p).st_mode for p in old}
    except _PullRefused as exc:
        return 2, "", f"{exc}\n"
    except OSError:
        return 2, "", f"refused: cards/{label} cannot be read\n"
    new = {nfc_p: new_nfc, meta_p: rendered.encode("utf-8")}
    try:
        for p in (nfc_p, meta_p):
            _put(p, new[p], modes[p])
        if any(p.read_bytes() != new[p] for p in new):
            raise OSError("write check")
    except BaseException as exc:
        try:
            for p in (nfc_p, meta_p):
                if not p.exists() or p.read_bytes() != old[p]:
                    _put(p, old[p], modes[p])
        except BaseException:
            return (
                1,
                "",
                f"cards-pull failed: cards/{label}.nfc may be damaged, restore it from git\n",
            )
        if not isinstance(exc, Exception):
            raise
        return 1, "", f"cards-pull failed: cards/{label} left unchanged\n"
    out = f"cards-pull {label} {card},{reader}: {len(names)} keys changed\n"
    return 0, out + "".join(f"  {n}\n" for n in names), ""
