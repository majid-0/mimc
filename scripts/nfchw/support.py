# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later
"""The feature list and the mock evidence record (support matrix, mock level).

`features_from_readme` derives the feature rows of scripts/hw_replay/features.toml from the
`<!-- nfc-info:<radio> -->` blocks of the README; `parse_suites_log` turns a saved
run_suites.sh / run_all_suites.sh log into suite -> PASS|FAIL.
"""

import json
import re

from nfchw.ids import parse_case_id

RADIOS = {"st25r": "nfc-st25r", "nfct": "nfc-ce", "pn7160": "nfc-pn7160"}
# The suites of mimc/tests that prove a radio, a family and a service without a board, all on the
# stack's emulated chips (docs/NFC_STACK_MAPPING.md names the suite per family).
RADIO_SUITES = {
    "nfc-st25r": ("nfcs_families",),
    "nfc-ce": ("nfcs_families",),
    "nfc-pn7160": ("nfcs_families",),
}
PROTOCOL_SUITES = {
    "ISO14443-3A": ("nfcs_families",),
    "NTAG/Ultralight": ("nfcs_ultralight",),
    "ISO14443-4A": ("nfcs_families",),
    "Type 4 Tag": ("nfcs_families",),
    "Mifare DESFire": ("nfcs_desfire",),
    "EMV": ("nfcs_apps",),
    "Aliro": ("nfcs_apps",),
    "Mifare Classic": ("nfcs_classic",),
    "ISO14443-3B": ("nfcs_nfcbf",),
    "ISO14443-4B": ("nfcs_nfcbf",),
    "FeliCa": ("nfcs_nfcbf",),
    "ISO15693-3": ("nfcs_nfcv",),
    "SLIX": ("nfcs_nfcv",),
}
SERVICES = ("clone", "replay", "verify")
SERVICE_SUITES = ("mimc/tests/svc",)
OPERATIONS = ("read", "emulate", "write")

_BLOCK = re.compile(r"<!-- nfc-info:(\S+) -->\n```\n([^`]*)```")
_ROW = re.compile(r"^(.+?)\s{2}read:(yes|no)\s+emulate:(yes|no)\s+write:(yes|no)")
_SUITE = re.compile(r"^(FAIL )?(mimc/tests/\S+) \[[^\]]+\] \| ?(.*)$")
_COUNT = re.compile(r"(\d+) of (\d+)")


def features_from_readme(text: str) -> list[dict]:
    """Every `yes` of every nfc-info block, then the service rows of the radio (README order):
    `clone` and `verify` when it reads something, `replay` when it emulates something."""
    rows = []
    for key, body in _BLOCK.findall(text):
        radio = RADIOS.get(key)
        if radio is None:
            continue
        ops = set()
        for line in body.splitlines():
            m = _ROW.match(line)
            if m is None:
                continue
            protocol = m.group(1)
            if protocol not in PROTOCOL_SUITES:
                raise ValueError(f"no mock suites known for protocol {protocol!r}")
            suites = set(RADIO_SUITES[radio]) | set(PROTOCOL_SUITES[protocol])
            for op, flag in zip(OPERATIONS, m.groups()[1:]):
                if flag == "yes":
                    ops.add(op)
                    rows.append(
                        {
                            "id": f"{radio}:{protocol}:{op}",
                            "radio": radio,
                            "protocol": protocol,
                            "operation": op,
                            "mock_suites": sorted(f"mimc/tests/{s}" for s in suites),
                        }
                    )
        rows += [
            {
                "id": f"{radio}:-:{op}",
                "radio": radio,
                "protocol": "-",
                "operation": op,
                "mock_suites": list(SERVICE_SUITES),
            }
            for op in SERVICES
            if ("emulate" if op == "replay" else "read") in ops
        ]
    return rows


def render_features_toml(rows: list[dict]) -> str:
    """The text of features.toml for `rows`, sorted by id."""
    # REUSE-IgnoreStart
    out = [
        "# Copyright 2026 Majid Ahmed",
        "# SPDX-License-Identifier: GPL-3.0-or-later",
        "",
    ]
    # REUSE-IgnoreEnd
    for r in sorted(rows, key=lambda r: r["id"]):
        suites = ", ".join(f'"{s}"' for s in r["mock_suites"])
        out += [
            "[[feature]]",
            f'id = "{r["id"]}"',
            f'radio = "{r["radio"]}"',
            f'protocol = "{r["protocol"]}"',
            f'operation = "{r["operation"]}"',
            f"mock_suites = [{suites}]",
            "",
        ]
    return "\n".join(out)


def parse_suites_log(text: str) -> dict:
    """Suite dir -> "PASS" | "FAIL"; PASS needs no `FAIL ` prefix and `<n> of <m>` with n == m > 0."""
    suites = {}
    for line in text.splitlines():
        m = _SUITE.match(line)
        if m is None:
            continue
        count = _COUNT.fullmatch(m.group(3).strip())
        ok = (
            m.group(1) is None
            and count is not None
            and count.group(1) == count.group(2)
            and int(count.group(1)) > 0
        )
        suites[m.group(2)] = "PASS" if ok else "FAIL"
    return suites


REAL, R2R, MOCK = "real-card", "radio-to-radio", "mock"
KINDS = (REAL, R2R)
GOOD = ("PASS", "PASS-EXPECTED")
BAD = ("ERROR", "FAIL", "FAIL-WRITE", "FAIL-READ", "FLAKY")
CONFIG_NOTES = {"three_radio_lm20": "three-radio DK image only"}


def row_grants(cid: str, case: dict, radios: dict, card_reads: dict) -> list:
    """(feature id, kind) pairs a row grants when it passes (section 3.1 of the plan)."""
    ck, _, card, reader = parse_case_id(cid)
    r, c, p = radios.get(reader), radios.get(card), case.get("protocol")
    out = []

    def add(radio, op, kind, proto=p):
        if radio and proto:
            out.append((f"{radio}:{proto}:{op}", kind))
            if op == "read":
                out.append((f"{radio}:-:clone", kind))

    if ck == "read" and reader.startswith("manual/"):
        add(c, "emulate", REAL)
    elif ck in ("read", "card-replay"):
        add(r, "read", R2R)
        add(c, "emulate", R2R)
        if ck == "card-replay":
            add(c, "replay", R2R, "-")
    elif ck == "real":
        add(r, "read", REAL)
    elif ck == "card-clone" and r in card_reads.get(case.get("card_label"), ()):
        add(r, "read", REAL)
    elif ck == "write":
        add(r, "write", R2R)
    elif ck == "card-verify":
        add(r, "verify", R2R, "-")
    return out


def file_results(record: dict, card_reads: dict, scoped=frozenset()) -> dict:
    """(feature id, kind) -> {"grant", "fail": [ids], "known": [(id, tag)], "except": [(id, tag)],
    "stats": {id: (pass, runs)}} of one file.

    A known row whose tag is in `scoped` (its `[[known]]` block has `fixtures`) limits one
    fixture, not the feature: it is listed under "except" and neither grants nor fails."""
    res: dict = {}
    radios = record.get("radios") or {}
    for cid, case in sorted((record.get("cases") or {}).items()):
        verdict, known = case.get("verdict"), case.get("known")
        if case.get("suspect") or verdict == "SKIP":
            continue
        full = case.get("pass") == case.get("runs")
        good = verdict in GOOD and full and not known
        bad = verdict in BAD or (verdict in GOOD and not full)
        for key in row_grants(cid, case, radios, card_reads):
            entry = res.setdefault(
                key,
                {"grant": [], "fail": [], "known": [], "except": [], "stats": {}},
            )
            entry["stats"][cid] = (case.get("pass"), case.get("runs"))
            if good:
                entry["grant"].append(cid)
            elif known in scoped and ":-:" not in key[0]:
                entry["except"].append((cid, known))
            elif known and ":-:" not in key[0]:
                entry["fail"].append(cid)
                entry["known"].append((cid, known))
            elif bad and not known:
                entry["fail"].append(cid)
    return res


def _note(decided):
    failing = [(k, h) for k, h in decided.items() if h[-1][1]["fail"]]
    known = sorted(x for _, h in failing for x in h[-1][1]["known"])
    if known:
        return f"known {known[0][1]}: {known[0][0]}"
    for _, h in failing:
        if any(not e["fail"] for _, e in h[:-1]):
            return f"regressed in {h[-1][0]}: {h[-1][1]['fail'][0]}"
    if failing:
        name, entry = failing[0][1][-1]
        return f"failed in {name}: {entry['fail'][0]}"
    return ""


def _unconfirmed(hist):
    """True when the newest file of `hist` is a single intermittent failure after a pass (R2)."""
    last = hist[-1][1]
    if len(hist) < 2 or not last["fail"] or last["known"] or hist[-2][1]["fail"]:
        return False
    return all(
        0 < (last["stats"][c][0] or 0) < (last["stats"][c][1] or 0)
        for c in last["fail"]
    )


def support_matrix(
    features, records, card_reads, mock, scoped=frozenset()
) -> list[dict]:
    """The matrix rows: `records` [(file name, record)] oldest first, `mock` (name, record)|None.

    `scoped`: tag ids of the known blocks that carry `fixtures` (R1)."""
    results = [(name, file_results(rec, card_reads, scoped)) for name, rec in records]
    by_name = dict(records)
    rows = []
    for f in sorted(features, key=lambda f: f["id"]):
        decided, unconfirmed, excepted = {}, [], set()
        for kind in KINDS:
            raw = [(n, r[(f["id"], kind)]) for n, r in results if (f["id"], kind) in r]
            if raw:
                excepted.update(raw[-1][1]["except"])
            hist = [(n, e) for n, e in raw if e["grant"] or e["fail"]]
            if hist and _unconfirmed(hist):
                unconfirmed.append((hist[-1][0], hist[-1][1]["fail"][0]))
                hist = hist[:-1]
            if hist:
                decided[kind] = hist
        evidence = [
            {
                "file": h[-1][0],
                "kind": k,
                "result": "fail" if h[-1][1]["fail"] else "pass",
                "cases": sorted(set(h[-1][1]["grant"] + h[-1][1]["fail"])),
            }
            for k, h in decided.items()
        ]
        level, source = "none", {}
        win = next((e for e in evidence if e["result"] == "pass"), None)
        suites = f.get("mock_suites") or []
        if win is not None:
            level, source = win["kind"], by_name[win["file"]]
        elif (
            mock
            and suites
            and all((mock[1].get("suites") or {}).get(s) == "PASS" for s in suites)
        ):
            level, source = MOCK, mock[1]
            evidence.append(
                {
                    "file": mock[0],
                    "kind": MOCK,
                    "result": "pass",
                    "cases": sorted(suites),
                }
            )
        row = {
            "id": f["id"],
            "radio": f["radio"],
            "protocol": f["protocol"],
            "operation": f["operation"],
            "level": level,
            "supported": level in KINDS,
            "commit": source.get("commit", ""),
            "date": source.get("date", ""),
            "note": "; ".join(
                n
                for n in (
                    _note(decided),
                    *(f"regression unconfirmed in {n}: {c}" for n, c in unconfirmed),
                    *(f"except {c} (known {t})" for c, t in sorted(excepted)),
                )
                if n
            ),
            **({"config": f["config"]} if f.get("config") else {}),
            "evidence": evidence,
        }
        rows.append(row)
    return rows


def render_matrix_toml(rows: list[dict]) -> str:
    """The text of support-matrix.toml (strings by json.dumps, rows in the given order)."""
    # REUSE-IgnoreStart
    out = [
        "# Copyright 2026 Majid Ahmed",
        "# SPDX-License-Identifier: GPL-3.0-or-later",
        "# Written by scripts/hw_report.py --support from committed files; do not edit.",
        "",
        "schema = 1",
    ]
    # REUSE-IgnoreEnd
    for r in rows:
        out += ["", "[[feature]]"]
        out += [f"{k} = {json.dumps(r[k])}" for k in r if k != "evidence"]
        if not r["evidence"]:
            out.append("evidence = []")
        for e in r["evidence"]:
            out += ["", "[[feature.evidence]]"]
            out += [
                f"{k} = {json.dumps(e[k])}" for k in ("file", "kind", "result", "cases")
            ]
    return "\n".join(out) + "\n"


RADIO_ORDER = ("nfc-st25r", "nfc-ce", "nfc-pn7160")
RADIO_TITLES = {"nfc-st25r": "ST25R3916B", "nfc-ce": "NFCT", "nfc-pn7160": "PN7160"}
LEVEL_WORDS = {
    REAL: "supported (real card)",
    R2R: "supported (radio to radio)",
    MOCK: "not supported (mock only)",
}
NOTE_TAGS = (("known ", "known"), ("regressed", "regressed"), ("failed", "failed"))
_EXCEPT_TAG = re.compile(r"\(known ([^)]+)\)")
MARK_OPEN, MARK_CLOSE = "<!-- support-matrix -->", "<!-- /support-matrix -->"
OP_LETTERS = (("read", "R"), ("emulate", "E"), ("write", "W"))
SUPPORT_INTRO = (
    "A feature is supported only when a real card or a second radio proved it on "
    "silicon; mock tests alone do not make it supported."
)
NOTE_LEGEND = (
    "- `except <case> (known <tag>)`: that row is a limit of one fixture, not of the "
    "feature; it is left out of the decision.",
    "- `regression unconfirmed in <file>: <case>`: one intermittent failure after a pass; "
    "the earlier proof stands until a second run confirms it.",
)
README_LEGEND = (
    "R = read, E = emulate, W = write. Only operations proved on silicon are listed; "
    "the full table with the evidence is in "
    "[docs/hardware/SUPPORT.md](docs/hardware/SUPPORT.md)."
)


def _tag(note: str) -> str:
    """The short tag of a failure note: `known K-F1`, `regressed` or `failed`; "" otherwise."""
    if note.startswith("known "):
        return note.split(":", 1)[0]
    for head, tag in NOTE_TAGS[1:]:
        if note.startswith(head):
            return tag
    return ""


def _soft_tag(note: str) -> str:
    """The tag of an `except` or `regression unconfirmed` part of a note; "" otherwise."""
    tags = []
    for part in note.split("; "):
        if part.startswith("regression unconfirmed"):
            tags.append("regression unconfirmed")
        elif part.startswith("except "):
            tags.append(f"except known {_EXCEPT_TAG.search(part).group(1)}")
    return "; ".join(dict.fromkeys(tags))


def cell(level: str, note: str, config: str = "") -> str:
    """The reader's word for one feature: its level, a note tag, the config suffix."""
    word = LEVEL_WORDS.get(level, "not supported")
    tag = (_tag(note) if level not in KINDS else "") or _soft_tag(note)
    if tag:
        word = f"{word[:-1]}; {tag})" if word.endswith(")") else f"{word} ({tag})"
    return f"{word} ({CONFIG_NOTES[config]})" if config in CONFIG_NOTES else word


def _radios(rows: list[dict]) -> list[str]:
    names = {r["radio"] for r in rows}
    known = [n for n in RADIO_ORDER if n in names]
    return known + sorted(names - set(RADIO_ORDER))


def _protocols(rows: list[dict]) -> list[str]:
    names = {r["protocol"] for r in rows} - {"-"}
    known = [n for n in PROTOCOL_SUITES if n in names]
    return known + sorted(names - set(PROTOCOL_SUITES))


def render_support_md(rows: list[dict]) -> str:
    """SUPPORT.md from the matrix rows."""
    by_id = {r["id"]: r for r in rows}
    radios, protocols = _radios(rows), _protocols(rows)
    out = [
        "# Hardware support",
        "",
        "<!-- Generated by scripts/hw_report.py --support --render from the support "
        "matrix. Do not edit. -->",
        "",
        SUPPORT_INTRO,
    ]
    for radio in radios:
        out += [
            "",
            f"## {radio} ({RADIO_TITLES.get(radio, radio)})",
            "",
            "| Protocol | Read | Emulate | Write |",
            "|---|---|---|---|",
        ]
        for proto in protocols:
            cells = []
            for op, _ in OP_LETTERS:
                row = by_id.get(f"{radio}:{proto}:{op}")
                cells.append(
                    cell(row["level"], row["note"], row.get("config", ""))
                    if row
                    else cell("", "")
                )
            out.append(f"| {proto} | " + " | ".join(cells) + " |")
    out += [
        "",
        "## Services",
        "",
        "| Radio | Clone | Replay | Verify |",
        "|---|---|---|---|",
    ]
    for radio in radios:
        found = [by_id.get(f"{radio}:-:{op}") for op in SERVICES]
        if any(found):
            cells = [
                cell(r["level"], r["note"], r.get("config", "")) if r else "-"
                for r in found
            ]
            out.append(f"| {radio} | " + " | ".join(cells) + " |")
    for radio in radios:
        if not any(r["radio"] == radio and r["operation"] == "read" for r in rows):
            out += ["", f"{radio} is listen-only: it cannot clone or verify."]
    out += ["", "## Regressions and known failures", "", *NOTE_LEGEND, ""]
    notes = sorted((r["id"], r["note"]) for r in rows if r["note"])
    out += [f"- {fid}: {note}" for fid, note in notes] or ["none"]
    mocks = {
        c for r in rows for e in r["evidence"] if e["kind"] == MOCK for c in e["cases"]
    }
    mock_files = {e["file"] for r in rows for e in r["evidence"] if e["kind"] == MOCK}
    files = {e["file"] for r in rows for e in r["evidence"] if e["kind"] != MOCK}
    commit = (
        max(mock_files)[: -len(".json")].rsplit("-", 1)[-1] if mock_files else "none"
    )
    out += [
        "",
        "## Evidence",
        "",
        f"Mock suites: {len(mocks)} passed (commit {commit}).",
        "",
        f"Evidence files: {len(files)}, newest {max(files) if files else 'none'}.",
    ]
    return "\n".join(out) + "\n"


def render_readme_block(rows: list[dict]) -> str:
    """The lines between the support-matrix markers of README.md."""
    by_id = {r["id"]: r for r in rows}
    radios = _radios(rows)
    out = [
        "| Protocol | " + " | ".join(radios) + " |",
        "|---" * (len(radios) + 1) + "|",
    ]
    for proto in _protocols(rows):
        cells = []
        for radio in radios:
            ops = [
                letter
                for op, letter in OP_LETTERS
                if by_id.get(f"{radio}:{proto}:{op}", {}).get("supported")
            ]
            cells.append(" ".join(ops) or "-")
        out.append(f"| {proto} | " + " | ".join(cells) + " |")
    return "\n".join(out + ["", README_LEGEND]) + "\n"


def replace_readme_block(text: str, block: str) -> str | None:
    """`text` with the marked block replaced; None unless both markers occur once, in order."""
    if text.count(MARK_OPEN) != 1 or text.count(MARK_CLOSE) != 1:
        return None
    if text.index(MARK_OPEN) > text.index(MARK_CLOSE):
        return None
    head, rest = text.split(MARK_OPEN)
    _, tail = rest.split(MARK_CLOSE)
    return f"{head}{MARK_OPEN}\n\n{block}{MARK_CLOSE}{tail}"


_CLAIM = re.compile(r"\b(supported|verified)\b", re.I)
_DENIAL = re.compile(r"not supported|unsupported|not verified|unverified", re.I)


def _word(name: str, line: str) -> bool:
    return re.search(rf"(?<![\w-]){re.escape(name)}(?![\w-])", line) is not None


def claim_hits(lines: list[str], features: list[dict]) -> list[tuple[int, str]]:
    """(line no, feature id) of lines that call an unsupported feature supported or verified.

    A line names the feature's radio and protocol as whole words and says `supported` or
    `verified` without `not supported`, `unsupported`, `not verified` or `unverified`. Code
    fences are skipped; one hit per line and radio/protocol pair."""
    hits, fenced = [], False
    for no, line in enumerate(lines, 1):
        if line.lstrip().startswith("```"):
            fenced = not fenced
            continue
        if fenced or _DENIAL.search(line) or not _CLAIM.search(line):
            continue
        seen = set()
        for f in features:
            pair = (f["radio"], f["protocol"])
            if f["supported"] or f["protocol"] == "-" or pair in seen:
                continue
            if _word(f["radio"], line) and _word(f["protocol"], line):
                seen.add(pair)
                hits.append((no, f["id"]))
    return hits
