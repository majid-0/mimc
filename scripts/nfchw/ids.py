# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later
"""Case IDs: the stable ID of a result row and its inverse (stdlib only)."""

__all__ = [
    "REFUSAL_NOTE",
    "_pair_parts",
    "_case_kind_of",
    "case_id",
    "chain_case_kind",
    "parse_case_id",
]


REFUSAL_NOTE = "refusal case"


def _pair_parts(pair) -> tuple[str, str]:
    """'dk0/0->dk0/1' -> ('dk0/0', 'dk0/1'); '-' or '?->?' -> ('-', '-')."""
    if not pair or pair in ("-", "?->?"):
        return "-", "-"
    a, _, b = str(pair).partition("->")
    a, b = a.strip(), b.strip()
    if a in ("", "?", "-") or b in ("", "?", "-"):
        return "-", "-"
    return a, b


def _case_kind_of(row: dict) -> str:
    ck = row.get("case_kind")
    if ck:
        return ck
    if "fixture" not in row and "id" in row and "pair" in row:
        return "conformance"
    kind = row.get("kind")
    if kind == "replay":
        return "read"
    if kind == "write" and any(
        str(n).startswith(REFUSAL_NOTE) for n in row.get("notes") or []
    ):
        return "write-refusal"
    return kind or "read"


def case_id(row) -> str:
    """The stable ID of a result or conformance row (or of a parsed tuple)."""
    if isinstance(row, (tuple, list)):
        ck, name, card, reader = row
    else:
        ck = _case_kind_of(row)
        if ck == "conformance":
            name = row.get("id") or "-"
            card, reader = _pair_parts(row.get("pair"))
        else:
            name = row.get("fixture") or row.get("id") or "-"
            card = row.get("card") or "-"
            reader = row.get("reader") or "-"
    if ck == "card-clone" and reader and reader != "-":
        return f"{ck}:{name}@-,{reader}"
    if not card or not reader or card == "-" or reader == "-":
        return f"{ck}:{name}@-"
    return f"{ck}:{name}@{card},{reader}"


def chain_case_kind(s: str) -> str | None:
    """'pingpong' / 'generation' when the ID names a chain row, else None."""
    kind = parse_case_id(s)[0]
    return kind if kind in ("pingpong", "generation") else None


def parse_case_id(s: str) -> tuple[str, str, str, str]:
    """Inverse of case_id: (case_kind, name, card, reader), '-' when absent."""
    kind, _, rest = str(s).partition(":")
    name, _, pair = rest.rpartition("@")
    if not pair or pair == "-":
        return kind, name, "-", "-"
    card, _, reader = pair.partition(",")
    return kind, name, card or "-", reader or "-"
