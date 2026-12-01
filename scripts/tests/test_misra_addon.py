# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later
"""Probes for scripts/cppcheck_misra_13_5_calls.py (MISRA 13.5 for calls)
and scripts/misra_health.py (misra-check.sh fails loudly on a broken run)."""

import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from xml.sax.saxutils import quoteattr

import pytest

SCRIPTS = Path(__file__).resolve().parents[1]
ADDON = SCRIPTS / "cppcheck_misra_13_5_calls.py"
sys.path.insert(0, str(SCRIPTS))
import misra_health  # noqa: E402  pylint: disable=wrong-import-position

needs_cppcheck = pytest.mark.skipif(
    shutil.which("cppcheck") is None, reason="cppcheck not installed"
)

PROBE = r"""
#include <stdbool.h>
#include <stdint.h>
struct ops { bool (*fn)(int x); };
extern int k_spin_lock(int *l);
static int g;
static bool pure_ok(int x) { int s = x; s++; return s > 1; }
static bool fill(uint8_t out[4]) { out[0] = 1U; return true; }
static bool bump(int x) { g = x; return true; }

int probe(int a, const struct ops *o, bool (*fp)(int x), int *lock)
{
	uint8_t buf[4] = {0};
	int r = 0;

	if (a && pure_ok(a)) { r = 1; }                 /* line 16: pure, not reported */
	if (a && fill(buf)) { r = 2; }                  /* 17: array parameter written */
	if (a && o->fn(a)) { r = 3; }                   /* 18: through a member pointer */
	if (a && (*o->fn)(a)) { r = 4; }                /* 19: explicit dereference */
	if (a || fp(a)) { r = 5; }                      /* 20: pointer parameter */
	if (a && (k_spin_lock(lock) == 0)) { r = 6; }   /* 21: not pure as an operand */
	if (a && bump(a)) { r = 7; }                    /* 22: writes a global */
	return r;
}
"""


def run_addon(tmp_path, env_extra=None):
    src = tmp_path / "probe.c"
    src.write_text(PROBE)
    env = dict(os.environ)
    env.update(env_extra or {})
    out = subprocess.run(
        [
            "cppcheck",
            "--enable=style",
            f"--addon={ADDON}",
            "--template={line} {id} {message}",
            src.name,
        ],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    lines = [ln for ln in out.stderr.splitlines() if "misra-c2012-13.5" in ln]
    return {int(ln.split()[0]) for ln in lines}, out.stderr


@needs_cppcheck
def test_side_effect_calls_reported_pure_not(tmp_path):
    lines, err = run_addon(tmp_path)
    assert 16 not in lines, err
    for want in (17, 18, 19, 20, 21, 22):
        assert want in lines, f"line {want} not reported:\n{err}"


@needs_cppcheck
def test_addon_leaves_a_marker(tmp_path):
    ran = tmp_path / "ran"
    run_addon(tmp_path, {"NFC_MISRA_RAN_DIR": str(ran)})
    os.chdir(tmp_path)
    assert (ran / misra_health.marker_name("probe.c")).exists()


def _xml(tmp_path, errors):
    body = "".join(
        f'<error id="{i}" severity="style" msg={quoteattr(m)}>'
        '<location file="a.c" line="1"/></error>'
        for i, m in errors
    )
    p = tmp_path / "run.xml"
    p.write_text(
        f'<?xml version="1.0"?><results version="2"><errors>{body}</errors></results>'
    )
    return str(p)


def _marked(tmp_path, src="a.c"):
    ran = tmp_path / "ran"
    ran.mkdir(exist_ok=True)
    os.chdir(tmp_path)
    (ran / misra_health.marker_name(src)).write_text("ran\n")
    return str(ran)


OK = (
    "misra-c2012-8.4",
    "misra violation (use --rule-texts=<file> to get proper output)",
)


def test_health_ok(tmp_path):
    assert (
        misra_health.check_run(_xml(tmp_path, [OK]), ["a.c"], _marked(tmp_path)) == []
    )


@pytest.mark.parametrize(
    "bad",
    ["internalError", "unknownMacro", "syntaxError", "preprocessorErrorDirective"],
)
def test_health_fails_on_unanalysed_file(tmp_path, bad):
    probs = misra_health.check_run(
        _xml(tmp_path, [OK, (bad, "x")]), ["a.c"], _marked(tmp_path)
    )
    assert any(bad in p for p in probs)


def test_health_fails_on_non_rule_addon_id(tmp_path):
    probs = misra_health.check_run(
        _xml(tmp_path, [OK, ("misra-config", "incomplete")]), ["a.c"], _marked(tmp_path)
    )
    assert any("misra-config" in p for p in probs)


def test_health_clean_run_passes(tmp_path):
    """A run with no findings at all (a fully MISRA-clean file) is healthy:
    "the addon ran" comes from its marker, not from it reporting something."""
    assert misra_health.check_run(_xml(tmp_path, []), ["a.c"], _marked(tmp_path)) == []


def test_health_independent_of_rule_texts(tmp_path):
    """--rule-texts changes the message prefix; the verdict must not change."""
    texted = (
        "misra-c2012-8.4",
        "[misra-c2012-8.4] A compatible declaration shall be visible",
    )
    assert (
        misra_health.check_run(_xml(tmp_path, [texted]), ["a.c"], _marked(tmp_path))
        == []
    )


@needs_cppcheck
def test_health_fails_on_crashing_addon(tmp_path):
    """A crashing addon is an internal error in cppcheck's XML: unhealthy."""
    bad = tmp_path / "crash_addon.py"
    bad.write_text("import sys\nraise SystemExit('addon crashed')\n")
    src = tmp_path / "probe.c"
    src.write_text("int f(int a) { return a; }\n")
    xml = tmp_path / "run.xml"
    with open(xml, "w", encoding="utf-8") as err:
        subprocess.run(
            [
                "cppcheck",
                "--enable=style",
                f"--addon={bad}",
                "--xml",
                "--xml-version=2",
                src.name,
            ],
            cwd=tmp_path,
            stderr=err,
            stdout=subprocess.DEVNULL,
            check=False,
        )
    probs = misra_health.check_run(str(xml), ["probe.c"], _marked(tmp_path, "probe.c"))
    assert any("internalError" in p for p in probs), probs


def test_health_fails_when_13_5_addon_did_not_run(tmp_path):
    probs = misra_health.check_run(
        _xml(tmp_path, [OK]), ["a.c", "b.c"], _marked(tmp_path)
    )
    assert any("did not run on b.c" in p for p in probs)


def _classify():
    """classify() as scripts/misra-check.sh holds it: the definitions of its Python part, from
    the rule lists up to the runs."""
    text = (SCRIPTS / "misra-check.sh").read_text(encoding="utf-8")
    body = text.split("<<'PY'\n", 1)[1]
    defs = body[body.index("\nMAND = {") : body.index("\nRUNS = (")]
    names = {"re": re}
    exec(defs, names)  # pylint: disable=exec-used
    return names["classify"]


@pytest.mark.parametrize(
    "src",
    [
        "const struct iso14443_4a_data identity = d->iso14443_4a;",
        "const struct iso14443_3a_data id = data->iso14443_3a;",
    ],
)
def test_classify_struct_copy_9_3_is_a_tool_limitation(src):
    assert _classify()("9.3", src) == "b"


@pytest.mark.parametrize(
    "rule, src",
    [
        ("9.3", "uint8_t hdr[HDR_MAX] = {f->id};"),
        ("9.3", "const struct iso14443_3a_data id = {data->iso14443_3a.sak};"),
        ("9.3", "const struct iso14443_3a_data id = data->iso14443_4a;"),
        ("9.3", "uint8_t id[10] = d->iso14443_3a;"),
        ("9.2", "const struct iso14443_3a_data id = data->iso14443_3a;"),
        # the whole line is the copy: nothing before it, nothing after it
        ("9.3", "static const struct iso14443_3a_data id = data->iso14443_3a;"),
        ("9.3", "const struct iso14443_3a_data id = data->iso14443_3a; int a[2] = {1};"),
    ],
)
def test_classify_struct_copy_takes_nothing_else(rule, src):
    assert _classify()(rule, src) == "a?"
