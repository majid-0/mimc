#!/usr/bin/env python3
# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later
"""Check the host layers of the bench scripts: HL1 imports, HL2 command strings.

HL1 The modules of `nfchw/`, `hw_run.py` and `hw_report.py` import only what their layer
allows (IMPORT_RULES); `serial` only in `nfchw/transport.py`. Every import at any depth
counts, relative ones resolved against the file's package.
HL2 A shell command string (`nfc read ...`) appears only in `nfchw/commands.py`; the
other host modules build commands through it. Docstrings are not scanned.

Output: `<path relative to the root's parent>:<line>: HL<n> <message>`, sorted; exit 0
clean, 1 violations, 2 bad root. `--root` is the scripts directory (default: scripts).
"""

import argparse
import ast
import re
import sys
from pathlib import Path

CASES = "nfchw.cases"
LOW = (
    "nfchw.transport",
    "serial",
    CASES + "*",
    "hw_replay",
    "hw_run",
    "hw_report",
)
# module name -> forbidden names; a trailing `*` also forbids the submodules' prefix.
IMPORT_RULES = {
    "nfchw.transport": (
        CASES + "*",
        "nfchw.ids",
        "nfchw.rules",
        "nfchw.diff",
        "hw_replay",
        "hw_run",
        "hw_report",
    ),
    "nfchw.ids": LOW,
    "nfchw.diff": LOW,
    "nfchw.rules": LOW,
    "nfchw.cards": LOW,
    "nfchw.support": LOW,
    "hw_report": ("nfchw.transport", CASES + "*", "hw_replay", "serial"),
    "hw_run": (CASES + "*", "nfchw.transport", "serial"),
}
CASES_FORBIDDEN = ("hw_replay", "hw_run", "hw_report", "serial")
CASES_ALLOWED = CASES + ".common"
PACKAGES = ("nfchw", CASES)  # `from <pkg> import x` names the module <pkg>.x
TOP = ("hw_replay.py", "hw_run.py", "hw_report.py")
COMMANDS = "nfchw/commands.py"
COMMAND_RE = re.compile(
    r"^nfc (radios|info|scan|read|clone|write|admin|emulate|replay|verify|stop|ls|cat"
    r"|rm|put|ndef|tap|keys|version|help)\b"
)
HL2_MESSAGE = "shell command string outside nfchw/commands.py"


def module_name(rel):
    """`nfchw/cases/read.py` -> `nfchw.cases.read`; `nfchw/__init__.py` -> `nfchw`."""
    parts = list(Path(rel).with_suffix("").parts)
    if parts[-1] == "__init__":
        parts.pop()
    return ".".join(parts)


def package_of(rel):
    parts = list(Path(rel).parts[:-1])
    return ".".join(parts)


def imported_names(tree, package):
    """Yield (line, dotted name) for every import at any depth."""
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                yield node.lineno, alias.name
        elif isinstance(node, ast.ImportFrom):
            base = node.module or ""
            if node.level:
                up = package.split(".") if package else []
                if node.level - 1 > len(up):
                    continue
                up = up[: len(up) - (node.level - 1)]
                base = ".".join(up + ([base] if base else []))
            for alias in node.names:
                if base in PACKAGES:
                    yield node.lineno, f"{base}.{alias.name}"
                else:
                    yield node.lineno, base


def matches(name, pattern):
    if pattern.endswith("*"):
        stem = pattern[:-1]
        return name == stem or name.startswith(stem + ".")
    return name == pattern or name.startswith(pattern + ".")


def forbidden(module, name):
    if module.startswith(CASES + "."):
        if any(matches(name, p) for p in CASES_FORBIDDEN):
            return True
        if name.startswith(CASES + "."):
            return not matches(name, CASES_ALLOWED)
        return False
    return any(matches(name, p) for p in IMPORT_RULES.get(module, ()))


def docstring_ids(tree):
    """ids of bare string-expression statements (docstrings)."""
    return {
        id(n.value)
        for n in ast.walk(tree)
        if isinstance(n, ast.Expr)
        and isinstance(n.value, ast.Constant)
        and isinstance(n.value.value, str)
    }


def command_strings(tree):
    """Yield the line of every shell command string that is not a docstring."""
    skip = docstring_ids(tree)
    for node in ast.walk(tree):
        if isinstance(node, ast.JoinedStr):
            first = node.values[0] if node.values else None
            skip.update(id(v) for v in node.values)
            if (
                isinstance(first, ast.Constant)
                and isinstance(first.value, str)
                and COMMAND_RE.match(first.value)
            ):
                yield node.lineno
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Constant)
            and isinstance(node.value, str)
            and id(node) not in skip
            and COMMAND_RE.match(node.value)
        ):
            yield node.lineno


def scanned(root):
    files = [t for t in TOP if (root / t).is_file()]
    files += sorted(
        p.relative_to(root).as_posix() for p in (root / "nfchw").rglob("*.py")
    )
    return files


def check(root):
    shown = root.parent
    found = []
    for rel in scanned(root):
        path = root / rel
        shown_path = path.relative_to(shown).as_posix()
        try:
            tree = ast.parse(path.read_text(), filename=shown_path)
        except SyntaxError as exc:
            found.append(
                (shown_path, exc.lineno or 1, "HL1", f"syntax error: {exc.msg}")
            )
            continue
        module = module_name(rel)
        for line, name in imported_names(tree, package_of(rel)):
            if forbidden(module, name):
                found.append(
                    (shown_path, line, "HL1", f"{module} must not import {name}")
                )
        if rel != COMMANDS:
            found.extend(
                (shown_path, line, "HL2", HL2_MESSAGE) for line in command_strings(tree)
            )
    return sorted(set(found))


def main(argv=None):
    ap = argparse.ArgumentParser(
        description=__doc__.splitlines()[0], allow_abbrev=False
    )
    ap.add_argument(
        "--root", default="scripts", help="scripts directory (default: scripts)"
    )
    args = ap.parse_args(argv)
    root = Path(args.root).resolve()
    if not (root / "nfchw").is_dir():
        print(
            f"check_host_layers: '{args.root}/nfchw' is not a directory",
            file=sys.stderr,
        )
        return 2
    found = check(root)
    for path, line, rule, msg in found:
        print(f"{path}:{line}: {rule} {msg}")
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
