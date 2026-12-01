# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later
"""Strip the secret bytes (Classic keys, UL-C key, NTAG password and PACK) out of a card dump
and join them back.

The layout comes from `rules.toml [keys.*]`, the same tables `Rules.keys_for` reads. A stripped
Classic key byte becomes `??` (the format's own "not read" marker), a stripped UL-C key, NTAG
password or PACK byte becomes `00` (what a real card returns). The secrets dict is
`{"classic": {"<block>": "<A>:<B>"}, "ulc": "<32 hex>", "ulpwd": "<8 hex>", "pack": "<4 hex>"}`,
hex upper case, an unknown Classic half empty.

No message of this module carries a byte of a dump or of a secret: errors name block, page and
field names only, and are raised outside any `except` block with `from None`.

Comments: `strip` keeps a comment line only when the whole line (trailing spaces trimmed) is
one this stack's serializers write (`rules.toml [keys.comments]`); every other comment line is
dropped from the public text, never refused and never brought back by `join` (a note is not a
secret), and `is_stripped` is False for a text that still holds one. A FeliCa `Directory Tree:`
block (free text this stack never writes and its loader skips) is dropped the same way.

The local key file (`load_keys`, `save_keys`, plan 4.3) holds those secrets per card label, in
the same `"<A>:<B>"` / hex shape, plus whole keys-file lines (`keys_file`). `mask_personal`
(AQ8) masks personal numbers permanently: the masked dump is what is committed and replayed.
"""

import hashlib
import os
import re
import stat
import subprocess
from collections import namedtuple
from pathlib import Path

from nfchw.diff import as_map, parse_nfc
from nfchw.rules import Rules, load_toml

__all__ = [
    "strip",
    "join",
    "is_stripped",
    "sha256_of",
    "KeysFileError",
    "load_keys",
    "save_keys",
    "key_file_git_error",
    "mask_personal",
]

SHIPPED_RULES = Path(__file__).resolve().parents[1] / "hw_replay" / "rules.toml"
NAMES = ("classic", "ulc", "ulpwd", "pack")
_HEX = re.compile(r"[0-9A-Fa-f]{2}")
_NUM = re.compile(r"[0-9]{1,5}")
_HEADERS = ("Device type", "NTAG/Ultralight type", "Mifare Classic type", "Pages total")
_ROWISH = re.compile(r"(?i)\s*(block|page)\s*[0-9]+\s*")
_ROW = re.compile(r"(Block|Page) (0|[1-9][0-9]*)")

# name: secrets entry; block: Classic trailer block (else None); half: 0 key A, 1 key B;
# cells: [(line key, [token index])]; marker: the stripped token; width: tokens per line.
_Slot = namedtuple("_Slot", "name block half cells marker width")


def _span(r) -> list[int]:
    return list(range(int(r[0]), int(r[1]) + 1))


_BLOCK = re.compile(r"Block (0|[1-9][0-9]*)")
_PAGE = re.compile(r"Page (0|[1-9][0-9]*)")
_LITE = re.compile(r"Block (0|[1-9][0-9]{0,2})")
_FELICA_STD = re.compile(
    r"\| Service code [0-9A-Fa-f]{4} \| Block index [0-9A-Fa-f]{2} \| Data: "
    r"(?:[0-9A-Fa-f]{2} ){16}\|"
)


def _known_comments(rules: Rules):
    """(exact lines, device-type list pattern) of `[keys.comments]`."""
    exact = {"# " + c for c in rules.layout("comments", "exact")}
    names = "|".join(
        re.escape(n) for n in rules.layout("comments", "device_type_names")
    )
    return exact, re.compile(rf"# Device type can be (?:{names})(?:, (?:{names}))*")


def _blockish(key: str) -> bool:
    """A name the eye or a lax parser could take for a `Block` row."""
    return re.sub(r"\s", "", key).lower().startswith("block")


def _rows(idx: dict, lines: list[str], word: str, width: int, unknown: bool, pre: str):
    """Every `<word> N` row has exactly `width` tokens, each a hex pair (or `??` when
    `unknown`): a longer row could carry a second row's bytes past the slots."""
    for key, at in idx.items():
        hit = re.fullmatch(rf"{word} ([0-9]+)", key)
        for i in at if hit else ():
            row = _split(lines[i])[1][0::2]
            if len(row) != width or not all(
                _HEX.fullmatch(t) or (unknown and t == "??") for t in row
            ):
                raise ValueError(
                    f"{pre}{word.lower()} {int(hit.group(1))} is malformed"
                ) from None


def _no_stray_lines(lines: list[str], pre: str, keys=None, rows=None) -> None:
    """A keyed dump holds only `key: value` lines (and, with `keys`, only those keys or
    `Block N`): any other line could carry key bytes past the slots. Named by number only.
    """
    for i, ln in enumerate(lines):
        s = ln.strip()
        if not s or s.startswith("#"):
            continue
        key = s.split(":", 1)[0].strip() if ":" in s else None
        if key is None or (
            keys is not None and key not in keys and not (rows or _BLOCK).fullmatch(key)
        ):
            raise ValueError(f"{pre}line {i + 1} is not in the dump format") from None


def _keyless(m: dict, idx: dict, lines: list[str], rules: Rules, pre: str) -> None:
    """Refuse a keyless-type dump that carries a keyed layout line or a secret it does not
    strip (a non-zero SLIX password, a non-zero FeliCa Lite card key)."""
    dev = m["Device type"]
    for key in idx:
        row = _ROWISH.fullmatch(key)
        if key in _HEADERS[1:] or (
            row and not (dev == "FeliCa" and row.group(1).lower() == "block")
        ):
            raise ValueError(f"{pre}line '{key}' is not in the dump format") from None

    def values(key: str):  # every occurrence: a repeated line is checked too
        return [lines[i].split(":", 1)[1].split() for i in idx.get(key, [])]

    for key in idx:
        if key.startswith("Password ") and any(
            t != "00" for v in values(key) for t in v
        ):
            raise ValueError(
                f"{pre}SLIX passwords are not supported for stripping"
            ) from None
    if dev == "FeliCa":
        # A Lite dump is told from a Standard one by its rows: the serializer writes Lite
        # blocks as decimal `Block <n>` (felica_file.c:664), Standard ones as `Block XXXX`.
        lite = any(_LITE.fullmatch(key) for key in idx)
        # No colon-less line (the Directory Tree block is already blanked out by `_scan`).
        for i, ln in enumerate(lines):
            s = ln.strip()
            if not s or s.startswith("#"):
                continue
            if ":" not in s:
                raise ValueError(
                    f"{pre}line {i + 1} is not in the dump format"
                ) from None
        # The firmware takes `Block` + 1..3 decimal digits as a Lite index (felica_file.c
        # key_block_dec), so the card key row is matched by number, then every block-like
        # name must be canonical decimal or the Standard 4-digit upper-case hex form.
        n = int(rules.layout("felica", "lite_data_from"))
        ck = int(rules.layout("felica", "lite_ck_row").split()[1])
        for key in idx:
            dec = re.fullmatch(r"Block ([0-9]{1,3})", key)
            if (
                dec
                and int(dec.group(1)) == ck
                and any(t != "00" for v in values(key) for t in v[n:])
            ):
                raise ValueError(
                    f"{pre}FeliCa card key is not supported for stripping"
                ) from None
        for key, at in idx.items():
            if (
                _blockish(key)
                and key not in ("Blocks read", "Blocks total")
                and not re.fullmatch(r"Block (0|[1-9][0-9]{0,2})", key)
                and not re.fullmatch(r"Block [0-9A-F]{4}", key)
            ):
                raise ValueError(
                    f"{pre}line {at[0] + 1} is not in the dump format"
                ) from None
        # A Lite dump holds its card key row, as an Ultralight dump its PWD page (once: a
        # doubled row name is refused by `_scan`).
        rows = [
            i
            for key, at in idx.items()
            if re.fullmatch(r"Block ([0-9]{1,3})", key) and int(key.split()[1]) == ck
            for i in at
        ]
        if lite and not rows:
            raise ValueError(f"{pre}missing line 'Block {ck}'") from None


def _layout(
    m: dict, idx: dict, lines: list[str], rules: Rules, pre: str
) -> list[_Slot]:
    """The secret-bearing slots of a dump whose header map is `m`. Fails closed: a dump
    whose key layout the rules cannot confirm is refused, never passed through."""
    kc = rules.keys_cfg
    if "Device type" not in m:
        raise ValueError(f"{pre}missing line 'Device type'") from None
    dev = m["Device type"]
    slots: list[_Slot] = []
    keyless = kc.get("keyless")
    if not isinstance(keyless, dict):
        raise ValueError("rules.toml has no [keys.keyless] table") from None
    if dev in keyless:
        _keyless(m, idx, lines, rules, pre)
        return slots
    if dev == "Mifare Classic":
        _no_stray_lines(lines, pre, set(rules.layout("classic", "headers")))
        want = m.get("Mifare Classic type", "").strip().lower()
        table = rules.layout("classic", "sectors")
        sectors = next((n for t, n in table.items() if t.lower() == want), None)
        if sectors is None:
            raise ValueError(f"{pre}unknown Mifare Classic type") from None
        width = int(rules.layout("classic", "trailer_len"))
        _rows(idx, lines, "Block", width, True, pre)
        halves = (rules.layout("classic", "key_a"), rules.layout("classic", "key_b"))
        for s in range(int(sectors)):
            blk = rules.trailer_block(s)
            for half, rng in enumerate(halves):
                cells = [(f"Block {blk}", _span(rng))]
                slots.append(_Slot("classic", blk, half, cells, "??", width))
        end = rules.trailer_block(int(sectors) - 1)
        for key in idx:
            hit = re.fullmatch(r"Block ([0-9]+)", key)
            if hit and int(hit.group(1)) > end:
                raise ValueError(f"{pre}line '{key}' is outside this card") from None
        # mf_classic_file.c writes every block of the type, in ascending order (unread bytes
        # as ??), and its loader requires exactly that: a missing or moved row is refused,
        # so a damaged row number can never land on a gap and pass a trailer off as data.
        order = sorted(
            (at[0], int(k.split()[1])) for k, at in idx.items() if _BLOCK.fullmatch(k)
        )
        have = {n for _, n in order}
        gap = next((n for n in range(end + 1) if n not in have), None)
        if gap is not None:
            raise ValueError(f"{pre}missing line 'Block {gap}'") from None
        if [n for _, n in order] != sorted(have):
            raise ValueError(f"{pre}block rows are not in ascending order") from None
    ulc = kc.get("ulc", {}).get("types", [])
    # The read-case list plus the strip-only one (UL EV1, NTAG21xF, NTAG I2C Plus).
    ulpwd = list(kc.get("ulpwd", {}).get("types", []))
    ulpwd += list(rules.layout("ulpwd", "strip_types"))
    family = rules.protocol(dev) == "NTAG/Ultralight" or dev in ulc or dev in ulpwd
    if dev != "Mifare Classic" and not family:
        raise ValueError(f"{pre}device type not supported for stripping") from None
    if not family:
        return slots
    _no_stray_lines(lines, pre)
    # No Classic row or header in an Ultralight-family dump (it would pass unstripped).
    for key in idx:
        if key == "Mifare Classic type" or (_ROWISH.fullmatch(key) and _blockish(key)):
            raise ValueError(f"{pre}line '{key}' is not in the dump format") from None
    # As in a Classic dump: only the format's headers and exact `Page N` rows.
    _no_stray_lines(lines, pre, set(rules.layout("ultralight", "headers")), _PAGE)
    if dev == "NTAG/Ultralight" and "NTAG/Ultralight type" not in m:
        raise ValueError(f"{pre}missing line 'NTAG/Ultralight type'") from None
    ul_type = m.get("NTAG/Ultralight type", dev)
    if ul_type not in set(ulc) | set(ulpwd) | set(
        rules.layout("ulpwd", "no_pwd_types")
    ):
        raise ValueError(f"{pre}unknown NTAG/Ultralight type") from None
    # `Pages total` is canonical decimal and the declared type's page count: a damaged type
    # line (NTAG213 -> NTAG203) or count can neither drop nor move the key pages.
    if "Pages total" not in m:
        raise ValueError(f"{pre}missing line 'Pages total'") from None
    total = m["Pages total"].strip()
    if not re.fullmatch(r"0|[1-9][0-9]*", total):
        raise ValueError(f"{pre}line 'Pages total' is malformed") from None
    pages = rules.layout("ultralight", "pages")
    if ul_type not in pages:
        raise ValueError(f"{pre}card type has no page count in rules.toml") from None
    if not _pages_total_ok(m, ul_type, int(total), pages, rules):
        raise ValueError(
            f"{pre}line 'Pages total' does not match the card type"
        ) from None
    _rows(idx, lines, "Page", 4, False, pre)
    for key in idx:
        hit = re.fullmatch(r"Page ([0-9]+)", key)
        if hit and int(hit.group(1)) >= int(total):
            raise ValueError(f"{pre}line '{key}' is outside this card") from None
    # mf_ultralight_file.c writes (and its loader requires) a `Page n` row for every n below
    # `Pages total`, ascending. The generic size is a range, so without this a keyed card
    # relabelled generic with a larger total would pass with its key page unstripped.
    order = sorted(
        (at[0], int(k.split()[1])) for k, at in idx.items() if _PAGE.fullmatch(k)
    )
    have = {n for _, n in order}
    gap = next((n for n in range(int(total)) if n not in have), None)
    if gap is not None:
        raise ValueError(f"{pre}missing line 'Page {gap}'") from None
    if [n for _, n in order] != sorted(have):
        raise ValueError(f"{pre}page rows are not in ascending order") from None
    if ul_type in ulc:
        p0 = int(kc["ulc"]["key_page"])
        cells = [(f"Page {p0 + i}", [0, 1, 2, 3]) for i in range(4)]
        slots.append(_Slot("ulc", None, None, cells, "00", 4))
    elif ul_type in ulpwd:
        for name in ("ulpwd", "pack"):
            page = rules.ul_page(m, "pwd" if name == "ulpwd" else "pack")
            rng = rules.layout(
                "ulpwd", "pwd_bytes" if name == "ulpwd" else "pack_bytes"
            )
            cells = [(f"Page {page}", _span(rng))]
            slots.append(_Slot(name, None, None, cells, "00", 4))
    return slots


def _pages_total_ok(m: dict, ul_type: str, total: int, pages: dict, rules) -> bool:
    """`Pages total` is the declared type's count. The generic type (no GET_VERSION, no
    3DES: no key pages) may instead carry the size the poller found (P6-T2SIZE): page 3
    is a valid CC (E1, major version 1, n != 0), the count is at least the CC's 4 + 2n
    (the poller reads on to the real end) and at most `generic_max_pages`, and it is not
    the page count of any keyed type, so a damaged type line on a keyed card (which keeps
    that card's count) cannot hide its key pages."""
    if total == int(pages[ul_type]):
        return True
    generic = rules.layout("ultralight", "generic_type")
    if ul_type != generic or generic not in set(rules.layout("ulpwd", "no_pwd_types")):
        return False
    kc = rules.keys_cfg
    keyed = set(kc.get("ulc", {}).get("types", [])) | set(
        kc.get("ulpwd", {}).get("types", [])
    )
    keyed |= set(rules.layout("ulpwd", "strip_types"))
    if total in {int(pages[t]) for t in keyed if t in pages}:
        return False
    cc = m.get("Page 3", "").split()
    if len(cc) != 4 or not all(re.fullmatch(r"[0-9A-F]{2}", b) for b in cc):
        return False
    magic, version, size = int(cc[0], 16), int(cc[1], 16), int(cc[2], 16)
    if magic != 0xE1 or (version >> 4) != 1 or size == 0:
        return False
    hi = int(rules.layout("ultralight", "generic_max_pages"))
    return max(4 + 2 * size, int(pages[ul_type])) <= total <= hi


def _split(ln: str):
    """(head, parts, tail) of a `Key: AA BB ..` line; parts alternate token, separator."""
    head, _, body = ln.partition(":")
    lead = body[: len(body) - len(body.lstrip())]
    core = body.strip()
    tail = body[len(lead) + len(core) :]
    parts = re.split(r"(\s+)", core) if core else []
    return f"{head}:{lead}", parts, tail


def _scan(text: str, rules: Rules, pre: str = ""):
    """(lines, {line key: line indexes}, slots, line indexes strip drops); LF-normalised
    lines, raw except for that."""
    # str.splitlines() (parse_nfc, keys_for) also breaks at \x0b, \x0c, \x1c..\x1e, \x85,
    # U+2028, U+2029: a row hidden behind one would pass the slots. Printable ASCII only.
    if any(not (" " <= ch <= "~" or ch in "\t\r\n") for ch in text):
        raise ValueError(f"{pre}character not allowed in a dump") from None
    lines = re.split(r"\r\n|\r|\n", text)
    m = as_map(parse_nfc(text))
    exact, devlist = _known_comments(rules)
    idx: dict[str, list[int]] = {}
    # A FeliCa `Directory Tree:` block (that line and the colon-less lines after it, up to a
    # blank or `key: value` line) is free text this stack never writes and its loader skips
    # (felica_file.c:9-10): it is dropped like an unknown comment, never checked as rows.
    tree: set[int] = set()
    inside = False
    for i, ln in enumerate(lines if m.get("Device type") == "FeliCa" else ()):
        s = ln.strip()
        if s.startswith("#"):
            continue
        if not s:
            inside = False
        elif ":" in s:
            inside = s.split(":", 1)[0].strip() == "Directory Tree"
        if inside:
            tree.add(i)
    drop: list[int] = sorted(tree)
    for i, ln in enumerate(lines):
        s = ln.strip()
        if i in tree:
            continue
        if s.startswith("#"):
            # Only a whole line a serializer writes is kept; any other comment is dropped.
            if not (ln.rstrip() in exact or devlist.fullmatch(ln.rstrip())):
                drop.append(i)
            continue
        if not s or ":" not in s:
            continue
        key, value = (x.strip() for x in s.split(":", 1))
        # No format this stack writes has a second `:` in a value, except the FeliCa
        # Standard row: a row joined into a value would pass the slots unseen.
        if ":" in value and not (
            m.get("Device type") == "FeliCa"
            and re.fullmatch(r"Block [0-9A-F]{4}", key)
            and _FELICA_STD.fullmatch(value)
        ):
            raise ValueError(f"{pre}line {i + 1} is not in the dump format") from None
        idx.setdefault(key, []).append(i)
    felica = m.get("Device type") == "FeliCa"
    for key, at in idx.items():
        # A header the layout depends on must be unique, and so must every row name: a
        # doubled digit (`Block 3` -> `Block 33`) would carry a key past a missing slot.
        # FeliCa: only its decimal Lite rows (Standard `Block XXXX` restarts per system).
        row = _LITE.fullmatch(key) if felica else _ROW.fullmatch(key)
        if (key in _HEADERS or row) and len(at) > 1:
            raise ValueError(f"{pre}line '{key}' appears twice") from None
    view = ["" if i in tree else ln for i, ln in enumerate(lines)]
    slots = _layout(m, idx, view, rules, pre)
    for slot in slots:
        for key, _ in slot.cells:
            if len(idx.get(key, [])) > 1:
                raise ValueError(f"{pre}line '{key}' appears twice") from None
        # A Classic trailer row is all there or absent (a part would leave its other bytes
        # unstripped); an Ultralight key / PWD / PACK page is always in a whole dump, so a
        # missing one means the layout does not match the card (`Pages total` wrong, cut file).
        gone = [key for key, _ in slot.cells if key not in idx]
        if gone and (slot.name != "classic" or len(gone) < len(slot.cells)):
            raise ValueError(f"{pre}missing line '{gone[0]}'") from None
    return lines, idx, slots, drop


def _read(lines: list[str], idx: dict, slot: _Slot, pre: str = "") -> str | None:
    """None: a line of the slot is missing; "": the slot holds its marker; else upper hex."""
    toks = []
    for key, pos in slot.cells:
        if key not in idx:
            return None
        parts = _split(lines[idx[key][0]])[1]
        row = parts[0::2]
        if len(row) != slot.width:
            raise ValueError(f"{pre}{key.lower()} is malformed") from None
        toks += [row[p] for p in pos]
    if all(t == slot.marker for t in toks):
        return ""
    if all(_HEX.fullmatch(t) for t in toks):
        return "".join(toks).upper()
    bad = slot.cells[0][0].lower()
    raise ValueError(f"{pre}{bad} is malformed") from None


def _write(lines: list[str], idx: dict, slot: _Slot, hexs: str | None) -> None:
    """Write `hexs` (None: the marker) into the slot's token positions."""
    k = 0
    for key, pos in slot.cells:
        i = idx[key][0]
        head, parts, tail = _split(lines[i])
        for p in pos:
            parts[2 * p] = slot.marker if hexs is None else hexs[2 * k : 2 * k + 2]
            k += 1
        lines[i] = head + "".join(parts) + tail


def strip(text: str, rules: Rules, label: str | None = None) -> tuple[str, dict]:
    """(public text, secrets): every key, password and PACK byte moved out of the dump.
    Refuses (ValueError naming `label` and the line) a dump whose layout it cannot confirm.
    """
    pre = f"{label}: " if label else ""
    lines, idx, slots, drop = _scan(text, rules, pre)
    found = [(slot, _read(lines, idx, slot, pre)) for slot in slots]
    secrets: dict = {}
    for slot, v in found:
        if not v:
            continue
        _write(lines, idx, slot, None)
        if slot.name == "classic":
            halves = secrets.setdefault("classic", {}).setdefault(
                str(slot.block), ["", ""]
            )
            halves[slot.half] = v
        else:
            secrets[slot.name] = v
    if "classic" in secrets:
        secrets["classic"] = {b: ":".join(h) for b, h in secrets["classic"].items()}
    gone = set(drop)
    return "\n".join(ln for i, ln in enumerate(lines) if i not in gone), secrets


def _shape(secrets, rules: Rules) -> dict:
    """{(name, block, half): hex} of a well-formed secrets dict."""
    if not isinstance(secrets, dict):
        raise ValueError("bad secrets") from None
    kc = rules.keys_cfg
    out = {}
    for name in secrets:
        if name not in NAMES:
            raise ValueError("unknown secrets entry") from None
    for name, v in secrets.items():
        bad = f"bad secrets entry '{name}'"
        if name == "classic":
            na = 2 * len(_span(kc["classic"]["key_a"]))
            nb = 2 * len(_span(kc["classic"]["key_b"]))
            pat = re.compile(rf"([0-9A-Fa-f]{{{na}}})?:([0-9A-Fa-f]{{{nb}}})?")
            if not isinstance(v, dict):
                raise ValueError(bad) from None
            for blk, keys in v.items():
                ok = (
                    isinstance(blk, str)
                    and _NUM.fullmatch(blk)
                    and isinstance(keys, str)
                )
                hit = pat.fullmatch(keys) if ok else None
                if not hit or keys == ":":
                    raise ValueError(bad) from None
                for half in (0, 1):
                    if hit.group(half + 1):
                        out[("classic", int(blk), half)] = hit.group(half + 1).upper()
        else:
            if name == "ulc":
                n = 32
            elif name == "ulpwd":
                n = 2 * len(_span(kc["ulpwd"]["pwd_bytes"]))
            else:
                n = 2 * len(_span(kc["ulpwd"]["pack_bytes"]))
            if not isinstance(v, str) or not re.fullmatch(rf"[0-9A-Fa-f]{{{n}}}", v):
                raise ValueError(bad) from None
            out[(name, None, None)] = v.upper()
    return out


def join(public_text: str, secrets: dict, rules: Rules) -> str:
    """The full dump: every secret written back into its stripped place."""
    want = _shape(secrets, rules)
    lines, idx, slots, _ = _scan(public_text, rules)
    by_id = {(s.name, s.block, s.half): s for s in slots}
    for sid, hexs in want.items():
        slot = by_id.get(sid)
        if slot is None or _read(lines, idx, slot) != "":
            if sid[0] == "classic":
                raise ValueError(
                    f"secret for block {sid[1]} does not fit this card"
                ) from None
            raise ValueError(f"secret '{sid[0]}' does not fit this card") from None
        _write(lines, idx, slot, hexs)
    return "\n".join(lines)


def is_stripped(text: str, rules: Rules | None = None) -> bool:
    """True when no Classic trailer key byte is hex and the UL-C key, NTAG PWD and PACK bytes
    are zero. A dump this module cannot read (malformed, unknown type) is not stripped.
    """
    if rules is None:
        rules = Rules(load_toml(SHIPPED_RULES))
    try:
        lines, idx, slots, drop = _scan(text, rules)
        return not drop and all(_read(lines, idx, slot) in (None, "") for slot in slots)
    except ValueError:
        return False


def sha256_of(path) -> str:
    """Hex SHA-256 of the file's bytes as stored."""
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


# ---------------------------------------------------------------- the local key file

LABEL = re.compile(r"[a-z0-9_]{1,32}")
# Hex digits per secret (mimc_keys.c kinds[]: ulpwd 8, ulc 32, classic 12; PACK is 2 bytes).
_HEXLEN = {"ulc": 32, "ulpwd": 8, "pack": 4}
_HALVES = re.compile(r"([0-9A-Fa-f]{12})?:([0-9A-Fa-f]{12})?")
# A whole keys-file line: printable, no `"` or `\` (the file is written without escapes), at
# most MIMC_KEYS_LINE_MAX - 1 characters. `nfc keys add` takes desfire lines; mfp and ulaes
# lines are kept but never sent (plan 4.3); classic, ulc and ulpwd have their own fields.
_KF_LINE = re.compile(r"[ !#-\[\]-~]{1,127}")
_KF_SENT = ("desfire",)
_KF_KEPT = ("mfp", "ulaes")
_KF_MAX = 64 * 1024  # bytes: far above any real key file, bounds what is read


class KeysFileError(ValueError):
    """A key file refused: the message names the path, a label and a field only."""


def _entry(raw, pre: str, fields: tuple) -> dict:
    """The checked fields of one label; `pre` names the file and label."""
    if not isinstance(raw, dict):
        raise KeysFileError(f"{pre}not a table") from None
    for f in raw:
        if f not in fields:
            raise KeysFileError(f"{pre}unknown field") from None
    for f, v in raw.items():
        if f in _HEXLEN:
            ok = isinstance(v, str) and re.fullmatch(rf"[0-9A-Fa-f]{{{_HEXLEN[f]}}}", v)
        elif f == "classic":
            ok = isinstance(v, dict) and all(
                isinstance(b, str)
                and _NUM.fullmatch(b)
                and isinstance(k, str)
                and _HALVES.fullmatch(k)
                and k != ":"
                for b, k in v.items()
            )
        else:  # keys_file, unsupported: whole lines of a kind the file may keep
            ok = isinstance(v, list) and all(
                isinstance(ln, str)
                and _KF_LINE.fullmatch(ln)
                and len(ln.split()) > 1
                and ln.split()[0] in _KF_SENT + _KF_KEPT
                for ln in v
            )
        if not ok:
            raise KeysFileError(f"{pre}bad value for '{f}'") from None
    out = dict(raw)
    for f in _HEXLEN:  # hex upper case, as strip writes it (plan 4.3)
        if f in out:
            out[f] = out[f].upper()
    if "classic" in out:
        out["classic"] = {b: k.upper() for b, k in out["classic"].items()}
    return out


def _load_raw(path) -> dict:
    """{label: checked entry} as stored (`keys_file` holds every line); {} if absent."""
    import tomllib  # Python 3.11+, as load_toml

    pre = f"keys file {path}"
    p = Path(path)
    if not os.path.lexists(p):
        return {}
    st = p.lstat()  # a symlink is refused, never followed
    if not stat.S_ISREG(st.st_mode):
        raise KeysFileError(f"{pre}: not a regular file") from None
    if st.st_size > _KF_MAX:
        raise KeysFileError(f"{pre}: larger than 64 KiB") from None
    if st.st_mode & 0o077:
        raise KeysFileError(f"{pre}: mode must be 0600") from None
    data = None
    try:
        data = tomllib.loads(p.read_text(encoding="utf-8"))
    except (tomllib.TOMLDecodeError, UnicodeDecodeError):
        pass
    if data is None:  # raised here, outside the except: no parser text in the context
        raise KeysFileError(f"{pre}: not valid TOML") from None
    out = {}
    for label, raw in data.items():
        if not LABEL.fullmatch(label):
            raise KeysFileError(f"{pre}: bad label") from None
        out[label] = _entry(raw, f"{pre}: label '{label}': ", NAMES + ("keys_file",))
    return out


def load_keys(path) -> dict:
    """{label: {classic, ulc, ulpwd, pack, keys_file, unsupported}} of the local key file;
    {} when it is absent. Hex upper case; Classic entries are `"<A>:<B>"` with an unknown
    half empty (never `??`); `keys_file` holds the lines `nfc keys add` takes, `unsupported`
    the mfp / ulaes lines. Refuses (KeysFileError) anything but a regular file of at most
    64 KiB and mode 0600, and a file of any other shape."""
    out = {}
    for label, entry in _load_raw(path).items():
        lines = entry.pop("keys_file", [])
        sent = [ln for ln in lines if ln.split()[0] in _KF_SENT]
        kept = [ln for ln in lines if ln.split()[0] not in _KF_SENT]
        out[label] = {
            **entry,
            **({"keys_file": sent} if sent else {}),
            **({"unsupported": kept} if kept else {}),
        }
    return out


def _git(p: Path, *args: str) -> int:
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    cmd = ["git", "-C", str(p.parent), *args, "--", p.name]
    return subprocess.run(cmd, env=env, capture_output=True, check=False).returncode


def key_file_git_error(path) -> str | None:
    """The refusal of a key file git tracks or does not ignore (the checks `save_keys`
    runs before it writes), else None."""
    p, pre = Path(path), f"keys file {path}"
    if _git(p, "ls-files", "--error-unmatch") == 0:
        return f"{pre} is tracked by git"
    if _git(p, "check-ignore", "-q") != 0:
        return f"{pre} is not ignored by git"
    return None


def save_keys(path, label: str, secrets: dict, replace: bool = False) -> None:
    """Merge `secrets` (the `strip` shape, plus `keys_file` / `unsupported` lines) into the
    label's entry: a Classic block, a field or the line list given replaces the stored one,
    other fields and labels are kept. With `replace=True` the label's table becomes exactly
    `secrets` (an entry with no content removes the label); other labels are kept.
    Written 0600 via `.<name>.tmp` and `os.replace`.
    Refuses (KeysFileError) a path git tracks or does not ignore, a temporary name git does
    not ignore (a crash before the rename must not leave keys git would add), a temporary
    file left by an earlier save; a bad label (ValueError)."""
    if not (isinstance(label, str) and LABEL.fullmatch(label)):
        raise ValueError("bad label") from None
    p = Path(path)
    pre = f"keys file {path}"
    new = _entry(
        secrets, f"{pre}: label '{label}': ", NAMES + ("keys_file", "unsupported")
    )
    if _git(p, "ls-files", "--error-unmatch") == 0:
        raise KeysFileError(f"{pre} is tracked by git") from None
    if _git(p, "check-ignore", "-q") != 0:
        raise KeysFileError(f"{pre} is not ignored by git") from None
    tmp = p.with_name(f".{p.name}.tmp")
    if os.path.lexists(tmp):
        raise KeysFileError(f"a previous save did not finish: {tmp}") from None
    if _git(tmp, "check-ignore", "-q") != 0:
        raise KeysFileError(f"temporary file {tmp} is not ignored by git") from None
    data = _load_raw(p)
    if replace:
        entry = {f: v for f, v in new.items() if f in _HEXLEN or (f == "classic" and v)}
        lines = new.get("keys_file", []) + new.get("unsupported", [])
        if lines:
            entry["keys_file"] = lines
        if not entry:
            if label not in data:
                return  # nothing stored, nothing to remove: no file is created or touched
            del data[label]
        else:
            data[label] = entry
    else:
        entry = data.setdefault(label, {})
        for f, v in new.items():
            if f == "classic":
                entry["classic"] = {**entry.get("classic", {}), **v}
            elif f in _HEXLEN:
                entry[f] = v
        if "keys_file" in new or "unsupported" in new:
            entry["keys_file"] = new.get("keys_file", []) + new.get("unsupported", [])
    text = ["# Local card keys (plan 4.3): git-ignored, mode 0600, never committed."]
    for name in sorted(data):
        e = data[name]
        text += ["", f"[{name}]"]
        if "classic" in e:
            cells = sorted(e["classic"].items(), key=lambda bk: int(bk[0]))
            text.append(
                "classic = { " + ", ".join(f'"{b}" = "{k}"' for b, k in cells) + " }"
            )
        text += [f'{f} = "{e[f]}"' for f in _HEXLEN if f in e]
        if e.get("keys_file"):
            text.append(
                "keys_file = [" + ", ".join(f'"{ln}"' for ln in e["keys_file"]) + "]"
            )
    fd = None
    try:
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:  # created since the check above
        pass
    if fd is None:
        raise KeysFileError(f"a previous save did not finish: {tmp}") from None
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write("\n".join(text) + "\n")
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, 0o600)
        os.replace(tmp, p)
    finally:
        tmp.unlink(missing_ok=True)


# ---------------------------------------------------------------- personal data

# The fields of a `[mask.<name>]` table (rules.toml carries the meaning of each).
_MASK_LISTS = ("device_types", "lines", "line_regex", "tlv_lines", "key_regex")
_MASK_TAGS = ("tags", "refuse", "keep", "text")
_MASK_INTS = ("keep_last", "text_digits_max", "probe_digits")
_TLV_DEPTH = 16  # constructed tags nested deeper are refused
# Track 2 shape (ISO/IEC 7813): a PAN, the D separator, an expiry YYMM. Refused at the
# start of a value other than a 57 and anywhere in a line that is not walked as TLV, at
# either nibble alignment (a damaged 57 tag byte would hide a whole PAN).
_TRACK2 = re.compile(r"[0-9]{12,19}D[0-9]{4}")


def _mask_tables(rules: Rules) -> list:
    tables = rules.data.get("mask")
    if not isinstance(tables, dict) or not tables:
        raise ValueError("rules.toml has no [mask] table") from None
    for name, t in tables.items():
        ok = (
            isinstance(t, dict)
            and set(t) == set(_MASK_LISTS + _MASK_TAGS + _MASK_INTS)
            and all(
                isinstance(t[f], list) and all(isinstance(x, str) for x in t[f])
                for f in _MASK_LISTS + _MASK_TAGS
            )
            and all(
                re.fullmatch(r"[0-9A-F]{2}|[0-9A-F]{4}", x)
                for f in _MASK_TAGS
                for x in t[f]
            )
            and set(t["tags"]) <= {"5A", "57"}
            and not set(t["tags"]) & set(t["refuse"])
            and not (set(t["tags"]) | set(t["refuse"])) & set(t["keep"])
            and set(t["text"]) <= set(t["keep"])
            and all(
                isinstance(t[f], int) and not isinstance(t[f], bool) and t[f] >= 0
                for f in _MASK_INTS
            )
        )
        if ok:
            try:
                for rx in t["line_regex"] + t["key_regex"]:
                    re.compile(rx)
            except re.error:
                ok = False
        if not ok:
            raise ValueError(f"rules.toml [mask.{name}] is malformed") from None
    return list(tables.values())


def _walk(b: bytes, at: int, end: int, out: list, depth: int = 0) -> bool:
    """Append (tag, value start, value end) of every BER-TLV in b[at:end], constructed
    ones too, their content walked; False when the bytes are not exactly a TLV list or nest
    deeper than _TLV_DEPTH."""
    while at < end:
        t = at
        at += 1
        if b[t] & 0x1F == 0x1F:  # multi-byte tag
            while at < end and b[at] & 0x80:
                at += 1
            at += 1
        tag = b[t:at].hex().upper()
        if at >= end:
            return False
        n = b[at]
        at += 1
        if n & 0x80:  # long form; 0x80 (indefinite) and over 3 length bytes refused
            k = n & 0x7F
            if not 1 <= k <= 3 or at + k > end:
                return False
            n = int.from_bytes(b[at : at + k], "big")
            at += k
        if at + n > end:
            return False
        out.append((tag, at, at + n))
        if b[t] & 0x20 and (
            depth >= _TLV_DEPTH or not _walk(b, at, at + n, out, depth + 1)
        ):
            return False
        at += n
    return True


def _tlv_line(ln: str, key: str):
    """(head, parts, tail, every TLV) of a hex `key: ..` line; ValueError when not TLV."""
    head, parts, tail = _split(ln)
    toks = parts[0::2]
    found: list = []
    ok = bool(toks) and all(_HEX.fullmatch(x) for x in toks)
    if not (ok and _walk(bytes.fromhex("".join(toks)), 0, len(toks), found)):
        raise ValueError(f"{key}: bad TLV") from None
    return head, parts, tail, found


def _mask_line(ln: str, key: str, t: dict, masked: bool):
    """(line with its PAN digits masked, probe, [(tag, PAN)]). `masked`: a `key_regex`
    line; else a `tlv_lines` line, where a PAN tag is refused. Every tag must be in the
    table. The probe is the line without spaces, each masked nibble an `X`."""
    head, parts, tail, found = _tlv_line(ln, key)
    chars = list("".join(parts[0::2]))
    probe = list(chars)
    pans = []
    run = re.compile(rf"[0-9]{{{t['text_digits_max'] + 1}}}")
    for tag, s, e in found:
        if tag in t["refuse"] or (tag in t["tags"] and not masked):
            raise ValueError(f"{key}: tag {tag} is not masked") from None
        if tag not in t["tags"] and tag not in t["keep"]:
            raise ValueError(f"{key}: tag {tag} not supported for masking") from None
        if tag in t["text"]:
            raw = bytes.fromhex("".join(chars[2 * s : 2 * e]))
            if run.search(raw.decode("latin-1")):
                raise ValueError(f"{key}: tag {tag} holds a long digit run") from None
        nib = "".join(chars[2 * s : 2 * e]).upper()
        # A value that starts with a track 2 (either nibble alignment): a 57 whose tag
        # byte was damaged. Not searched inside: a random certificate holds the shape at
        # some offset in about 3 % of cards.
        if (
            tag != "57"
            and not int(tag[:2], 16) & 0x20
            and (_TRACK2.match(nib) or _TRACK2.match(nib, 1))
        ):
            raise ValueError(f"{key}: track 2 data outside tag 57") from None
        if tag not in t["tags"]:
            continue
        # 5A: BCD digits, one trailing F pad (so 12..19 digits are 6..10 bytes); 57: the
        # digits before the first D separator. Either way 12..19 digits (ISO/IEC 7812).
        if tag == "57":
            pan = nib.split("D", 1)[0] if "D" in nib else ""
        else:
            pan = nib.removesuffix("F")
        if not re.fullmatch(r"[0-9]{12,19}", pan):
            raise ValueError(f"{key}: tag {tag} is not a valid PAN") from None
        # After the D: an expiry YYMM and a three-digit service code, all decimal.
        if tag == "57" and not re.match(r"[0-9]{7}", nib[len(pan) + 1 :]):
            raise ValueError(f"{key}: tag 57 is not a valid track 2") from None
        pans.append((tag, pan))
        for k in range(len(pan) - t["keep_last"]):
            chars[2 * s + k] = "0"
            probe[2 * s + k] = "X"
    for j in range(len(parts[0::2])):
        parts[2 * j] = "".join(chars[2 * j : 2 * j + 2])
    return head + "".join(parts) + tail, re.sub(r"\s", "", head) + "".join(probe), pans


def _leaks(probes: list, pans: list, t: dict):
    """The index of the first probe holding `probe_digits` consecutive digits of a PAN
    that was masked: as BCD or hex digits at any alignment, as ASCII, or as ASCII in hex.
    A PAN already masked (all zeros but the kept digits) has nothing left to find."""
    n = t["probe_digits"]
    for pan in {p for _, p in pans}:
        if not pan[: len(pan) - t["keep_last"]].strip("0"):
            continue
        runs = {pan[k : k + n] for k in range(len(pan) - n + 1)}
        runs |= {"".join("3" + d for d in r) for r in list(runs)}
        for i, probe in enumerate(probes):
            if any(r in probe for r in runs):
                return i
    return None


def mask_personal(text: str, rules: Rules) -> str:
    """`text` with the personal digits named by `rules.toml [mask.*]` replaced by `0`
    (every byte, length and line ending else unchanged); permanent and idempotent. A dump
    of a type no table lists is returned unchanged. In a dump of a listed type only the
    line names the table lists pass, and every tag of a TLV line must be in the table:
    masked, refused or kept. Comment lines are left as they are: the clone flow strips
    first, and `strip` drops every comment this stack does not write. Refuses
    (ValueError, no value in the message) a dump it cannot judge: bad TLV, a tag not in
    the table or one it refuses, a kept text tag holding a long digit run, a 5A / 57 that
    is not a PAN, a 57 PAN other than the 5A one, records without a PAN, PAN digits left
    anywhere after the mask, a 57 without an expiry and service code after its D, track 2
    data outside a 57 (in another value or line), a line it does not know, a missing or
    doubled `Device type` or one that only looks like a listed type. Accepted fail-closed
    cost: a PAN with eight equal digits in a row can
    meet the same run elsewhere and is refused, e.g. the test number 4000000000000002
    beside the zeros of an `A0 00 00 00 0x` AID.
    """
    if any(not (" " <= ch <= "~" or ch in "\t\r\n") for ch in text):
        raise ValueError("character not allowed in a dump") from None
    tables = _mask_tables(rules)
    parts = re.split(r"(\r\n|\r|\n)", text)
    lines = parts[0::2]
    keys = [
        None
        if ln.strip().startswith("#") or ":" not in ln
        else ln.split(":", 1)[0].strip()
        for ln in lines
    ]
    at = [i for i, k in enumerate(keys) if k == "Device type"]
    if not at:
        raise ValueError("missing line 'Device type'") from None
    if len(at) > 1:
        raise ValueError("line 'Device type' appears twice") from None
    dev = lines[at[0]].split(":", 1)[1].strip()
    near = re.sub(r"\s", "", dev).upper()
    for d in (d for t in tables for d in t["device_types"]):
        if dev != d and (near == d.upper() or near.startswith(d.upper())):
            raise ValueError("line 'Device type' is not in the dump format") from None
    for t in (t for t in tables if dev in t["device_types"]):
        rows = [re.compile(rx) for rx in t["line_regex"] + t["key_regex"]]
        probes = [re.sub(r"\s", "", ln) for ln in lines]
        pans: list = []
        records = False
        walked = [
            keys[i] is not None
            and (
                k in t["tlv_lines"] or any(re.fullmatch(rx, k) for rx in t["key_regex"])
            )
            for i, k in enumerate(keys)
        ]
        for i, ln in enumerate(lines):
            s = ln.strip()
            loose = not walked[i] and _TRACK2.search(re.sub(r"\s", "", ln).upper())
            if not s or s.startswith("#"):
                if loose:
                    raise ValueError(
                        f"line {i + 1}: track 2 data outside tag 57"
                    ) from None
                continue
            k = keys[i]
            known = k is not None and (
                k in t["lines"]
                or k in t["tlv_lines"]
                or any(r.fullmatch(k) for r in rows)
            )
            # No line this serializer writes has a second `:`: a row joined into a value
            # would pass unseen.
            if not known or ":" in ln.split(":", 1)[1]:
                raise ValueError(f"line {i + 1} is not in the dump format") from None
            if loose:
                raise ValueError(f"line {i + 1}: track 2 data outside tag 57") from None
            if any(re.fullmatch(rx, k) for rx in t["key_regex"]):
                lines[i], probes[i], found = _mask_line(lines[i], k, t, True)
                pans += found
                records = True
            elif k in t["tlv_lines"]:
                probes[i] = _mask_line(lines[i], k, t, False)[1]
        # A damaged capture can leave the PAN where no 5A / 57 shows it: refuse a dump
        # whose records hold no valid PAN, whose 57 and 5A PANs differ, or that still
        # holds digits of a PAN after the mask.
        if records and not pans:
            raise ValueError("no PAN found to mask") from None
        first = {p for tag, p in pans if tag == "5A"}
        if first and any(p not in first for tag, p in pans if tag == "57"):
            raise ValueError("tag 57 does not match tag 5A") from None
        hit = _leaks(probes, pans, t)
        if hit is not None:
            raise ValueError(
                f"line {hit + 1}: PAN digits remain after masking"
            ) from None
    parts[0::2] = lines
    return "".join(parts)
