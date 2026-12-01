# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later
"""The .nfc text parser and the read-back diff (stdlib only)."""

import dataclasses

__all__ = [
    "parse_nfc",
    "as_map",
    "norm",
    "Diff",
    "diff_maps",
    "base_key",
    "fmt_diff",
]

# ---------------------------------------------------------------- .nfc text


def parse_nfc(text: str) -> list[tuple[str, str]]:
    out = []
    for ln in text.splitlines():
        s = ln.strip()
        if not s or s.startswith("#") or ":" not in s:
            continue
        k, v = s.split(":", 1)
        out.append((k.strip(), v.strip()))
    return out


def as_map(pairs):
    """Ordered map; a repeated key becomes `key#2`."""
    m: dict[str, str] = {}
    n: dict[str, int] = {}
    for k, v in pairs:
        n[k] = n.get(k, 0) + 1
        m[k if n[k] == 1 else f"{k}#{n[k]}"] = v
    return m


def norm(v: str) -> str:
    v = " ".join(v.split()).upper()
    return v


@dataclasses.dataclass
class Diff:
    key: str
    src: str | None
    dst: str | None
    rule: str | None = None


def diff_maps(a: dict, b: dict) -> list[Diff]:
    out = []
    for k, v in a.items():
        if k not in b:
            out.append(Diff(k, v, None))
        elif norm(v) != norm(b[k]):
            out.append(Diff(k, v, b[k]))
    for k, v in b.items():
        if k not in a:
            out.append(Diff(k, None, v))
    return out


def base_key(k: str) -> str:
    return k.split("#")[0]


def fmt_diff(d: Diff, show: set) -> str:
    b = base_key(d.key)
    tag = f" [{d.rule}]" if d.rule else ""
    if d.src is None:
        return f"{d.key} extra in read-back{tag}"
    if d.dst is None:
        return f"{d.key} missing in read-back{tag}"
    if b in show:
        return f"{d.key}: {d.src} -> {d.dst}{tag}"
    return f"{d.key} differs{tag}"
