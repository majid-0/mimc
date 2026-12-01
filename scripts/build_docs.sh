#!/usr/bin/env bash
# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later
#
# build_docs.sh [OUT_DIR]: build the documentation site (docs/conf.py) as HTML.
#
# Sphinx with Breathe over the Doxygen XML of mimc/Doxyfile, and MyST for the Markdown pages.
# docs/conf.py runs doxygen itself, so Read the Docs and this script run the same step. Warnings
# are errors (sphinx -W). Nothing is installed: the Python is the one in NFC_DOCS_PYTHON (default
# python3), with the packages of docs/requirements.txt, e.g. a venv made with
#   python3 -m venv ~/.venvs/nfc-docs && ~/.venvs/nfc-docs/bin/pip install -r docs/requirements.txt
# The site goes to OUT_DIR (default: ${TMPDIR:-/tmp}/nfc-docs-site, outside the repository). The
# Doxygen output goes to NFC_DOXYGEN_OUT (default docs/_build/doxygen, ignored by git).
# Exit codes are sphinx's.
set -eu

root=$(cd "$(dirname "$0")/.." && pwd)
py=${NFC_DOCS_PYTHON:-python3}
out=${1:-${TMPDIR:-/tmp}/nfc-docs-site}

echo "build_docs: python $(command -v "$py")"
"$py" - <<'PY' ||
import sphinx, breathe, myst_parser, sphinx_rtd_theme as t
print("build_docs: sphinx", sphinx.__version__, "breathe", breathe.__version__,
      "myst-parser", myst_parser.__version__, "sphinx-rtd-theme", t.__version__)
PY
    { echo "build_docs: missing packages for $py (docs/requirements.txt)" >&2; exit 2; }
command -v doxygen >/dev/null 2>&1 || { echo "build_docs: doxygen not found" >&2; exit 2; }
echo "build_docs: doxygen $(doxygen --version)"

cd "$root"
exec "$py" -m sphinx -W --keep-going -b html docs "$out"
