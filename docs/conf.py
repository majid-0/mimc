# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Sphinx configuration of the documentation site (Read the Docs and scripts/build_docs.sh).
#
# The API reference is the Doxygen XML of mimc/Doxyfile, read through Breathe. The XML is made here,
# at configuration time, so that Read the Docs and the local script run the same step. The
# narrative pages are the repository's Markdown, read through MyST.

import os
import pathlib
import re
import shutil
import subprocess

ROOT = pathlib.Path(__file__).resolve().parent.parent

project = "mimc: an NFC card library for Zephyr"
author = "NFC stack contributors"
copyright = "2026, " + author

extensions = ["breathe", "myst_parser"]
source_suffix = {".rst": "restructuredtext", ".md": "markdown"}
root_doc = "index"
nitpicky = True
html_theme = "sphinx_rtd_theme"
html_title = project

# Every Markdown file that is not a page of the toctree stays out of the site (it would be an
# orphan, which is a warning). The pages are listed in index.rst.
exclude_patterns = [
    "_build/**",
    "refactor/**",
    "specs/**",
    "datasheets/**",
    "contracts/**",
    "hardware/evidence/**",
    "hardware/evidence-schema.md",
    "hardware/results-schema.md",
    "MISRA.md",
    "PROVENANCE.md",
    "THIRD_PARTY_LICENCES.md",
]

myst_heading_anchors = 3

# The Doxygen XML: mimc/Doxyfile as it is (GENERATE_XML = YES, warnings are errors), run from the
# repository root. NFC_DOXYGEN_OUT is Doxygen's output directory; the XML is in its xml/ directory.
_doxygen_out = pathlib.Path(
    os.environ.get("NFC_DOXYGEN_OUT") or ROOT / "docs" / "_build" / "doxygen"
)
_doxygen_xml = _doxygen_out / "xml"


def _run_doxygen():
    doxygen = shutil.which("doxygen")
    if doxygen is None:
        raise RuntimeError(
            "doxygen not found; install it (brew install doxygen, apt install doxygen)"
        )
    shutil.rmtree(_doxygen_out, ignore_errors=True)
    _doxygen_out.mkdir(parents=True)
    # mimc/Doxyfile as it is, plus one line: no automatic links from a word to a file or a type (the
    # headers name each other's files in prose; Breathe has no page for a file to link to).
    config = _doxygen_out / "Doxyfile"
    config.write_text(
        "@INCLUDE = " + str(ROOT / "mimc" / "Doxyfile") + "\nAUTOLINK_SUPPORT = NO\n"
    )
    env = dict(os.environ, NFC_DOXYGEN_OUT=str(_doxygen_out))
    subprocess.run([doxygen, str(config)], cwd=ROOT, env=env, check=True)
    if not (_doxygen_xml / "index.xml").is_file():
        raise RuntimeError("doxygen made no XML in " + str(_doxygen_xml))
    # A group lists its files; Breathe turns each into a link to a file page the site does not have.
    for group_xml in _doxygen_xml.glob("group__*.xml"):
        text = group_xml.read_text(encoding="utf-8")
        group_xml.write_text(
            re.sub(r"[ \t]*<innerfile [^>]*>[^<]*</innerfile>\n?", "", text),
            encoding="utf-8",
        )


_run_doxygen()

breathe_projects = {"nfc": str(_doxygen_xml)}
breathe_default_project = "nfc"
breathe_domain_by_extension = {"h": "c"}

# Names the C domain cannot resolve and that are not ours to document here: C and Zephyr types,
# types of private headers named in a public comment, and macros that size a documented array.
nitpick_ignore_regex = [
    (
        "c:identifier",
        r"u?int\d+_t|size_t|ssize_t|bool|device|k_timeout_t|mimc_buf|[A-Z][A-Z0-9_]+",
    ),
]

# No "#include" line under a class: it links to a file page the site does not have.
breathe_show_include = False

# The narrative pages link to repository files that are not pages of the site (a module's API.md,
# another README, the source tree). Those links stay as written; scripts/check_stale.py (S10)
# checks that every one of them resolves in the repository. C keeps struct tags apart from
# function names, so `struct mimc_radio_caps` and the function mimc_radio_caps() are both valid;
# Sphinx's C domain puts them in one namespace and calls the second a duplicate declaration.
# Every other warning fails the build.
suppress_warnings = ["myst.xref_missing", "duplicate_declaration.c"]
