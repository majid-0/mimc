#!/usr/bin/env python3
# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later
"""Health checks for one cppcheck run of scripts/misra-check.sh.

A MISRA result is only "Required 0" if the analysis really happened. A run is
unhealthy, and misra-check.sh fails loudly, when:
- cppcheck or an addon reported an internal error (a crashing or failing
  addon is an internalError in cppcheck's XML), or a file was not analysed
  (syntaxError, unknownMacro, preprocessorErrorDirective, ...);
- an addon reported an id that is not a rule (anything starting with "misra"
  but not "misra-c2012-", e.g. misra-config: checking was incomplete);
- the addons did not run on a source: the 13.5 addon
  (cppcheck_misra_13_5_calls.py), which cppcheck runs on the same dump as
  the misra addon, left no run marker for it.
A fully clean run (no finding at all) is healthy. Nothing here depends on a
finding's message text, so --rule-texts does not change the verdict.
"""

import os
import xml.etree.ElementTree as ET

# cppcheck ids that mean "this file (or part of it) was not analysed".
FATAL_IDS = {
    "internalError",
    "internalAstError",
    "syntaxError",
    "unknownMacro",
    "preprocessorErrorDirective",
    "cppcheckError",
    "instantiationError",
}
RULE_PREFIXES = ("misra-c2012-", "dir-")


def marker_name(src):
    """The marker the 13.5 addon leaves for @p src (see _mark_ran there)."""
    return os.path.abspath(src).replace(os.sep, "_")


def check_run(xml_path, sources, ran_dir):
    """@return a list of problems (empty: healthy)."""
    problems = []
    try:
        root = ET.parse(xml_path).getroot()
    except (OSError, ET.ParseError) as err:
        return [f"{xml_path}: no cppcheck XML ({err})"]
    for e in root.iter("error"):
        i = e.get("id", "")
        msg = e.get("msg", "")
        locs = list(e.iter("location"))
        where = f"{locs[-1].get('file')}:{locs[-1].get('line')}" if locs else "?"
        if i in FATAL_IDS:
            problems.append(f"{xml_path}: {i} at {where}: {msg[:120]}")
        elif i.startswith("misra") and not i.startswith(RULE_PREFIXES):
            problems.append(f"{xml_path}: addon id {i} at {where}: {msg[:120]}")
    for src in sources:
        if not os.path.exists(os.path.join(ran_dir, marker_name(src))):
            problems.append(
                f"{xml_path}: the addons did not run on {src} (no 13.5 marker)"
            )
    return problems
