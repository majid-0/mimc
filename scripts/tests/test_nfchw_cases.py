# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later
"""each case kind lives in its own module under scripts/nfchw/cases."""

import ast
import importlib
import subprocess
import sys
import time
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SCRIPTS))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import hw_replay as hr  # noqa: E402
import test_hw_heartbeat as hbt  # noqa: E402
import test_hw_profiles_plan as pp  # noqa: E402
import test_hw_soak as sk  # noqa: E402

REPO = SCRIPTS.parent
CASES = SCRIPTS / "nfchw" / "cases"
MODULES = ["common", "read", "write", "chains", "manual", "conformance"]

# every name moved out of hw_replay.py, by owning module (the commit-body map)
MOVED = {
    "chains": [
        "_gen_body",
        "_pingpong_body",
        "handover_text",
        "run_generation_case",
        "run_pingpong_case",
    ],
    "common": [
        "Case",
        "Coupling",
        "Fixture",
        "Radio",
        "Result",
        "URI_PREFIX",
        "_ask",
        "_case_ctx",
        "_clean",
        "_excluded",
        "_finish",
        "_hexbytes",
        "_idle_others",
        "_leftovers",
        "_quiet_cleanup",
        "_run_process",
        "_say",
        "_selected",
        "_wall_now",
        "cat",
        "decode_ndef",
        "describe",
        "discover",
        "hb",
        "keys_snapshot",
        "load_fixtures",
        "merge_repeats",
        "ndef_message_bytes",
        "parse_info",
        "parse_radios",
        "plan",
        "put_check",
        "remove_keys",
        "resolve_ref",
    ],
    "conformance": [
        "HIST_RE",
        "TWISTER_RE",
        "ZT_CASE_RE",
        "ZT_START_RE",
        "ZT_SUITE_RE",
        "ZT_SUM_RE",
        "_conf_error",
        "_pair",
        "conformance_bad",
        "conformance_expected",
        "find_handler_logs",
        "judge_conformance",
        "parse_handler_log",
        "restore_warning",
        "run_conformance",
        "twister_cmd",
    ],
    "manual": [
        "_read_once",
        "manual_parties",
        "operator_verdict",
        "run_manual_card",
        "run_manual_reader_case",
    ],
    "read": ["_case_body", "run_case"],
    "write": [
        "BLOCK_RE",
        "CLASSIC_PROTO",
        "T4_PROTO",
        "WRITE_FAIL",
        "WRITE_OK",
        "_set_page",
        "blank_target",
        "bump_uid",
        "classic_data_blocks",
        "classic_is_trailer",
        "classic_target",
        "classic_write_ok",
        "has_write",
        "plan_write",
        "refusal_target",
        "run_write_case",
        "run_write_mode_case",
        "t4_target",
        "t4_write_ok",
        "ul_write_type",
        "write_proto_ok",
        "write_target",
    ],
}


def _mod(name):
    return importlib.import_module(f"nfchw.cases.{name}")


def test_cases_names_reexported_identically():
    missing, copies = [], []
    for module, names in MOVED.items():
        m = _mod(module)
        missing += [n for n in names if n not in vars(m)]
        copies += [n for n in names if getattr(hr, n) is not getattr(m, n)]
    assert (missing, copies) == ([], [])
    assert _mod("common").REPO == hr.REPO


def test_patched_wall_now_and_refusal_target_take_effect(tmp_path, capsys, monkeypatch):
    cc, cw = _mod("common"), _mod("write")
    monkeypatch.setenv("TZ", "UTC")
    time.tzset()
    monkeypatch.setattr(cc, "_wall_now", lambda: 1_700_000_000.0)
    (tmp_path / "hb").mkdir()
    fx, _, _, shells, _ = hbt.three(tmp_path / "hb", {"a.nfc": hbt.P4})
    args = hbt.A(tmp_path / "hb", fx, pair=["dk0/0:dk0/2"], generations=2)
    assert hr.run(args, shells) == 0
    lines = hbt.hb(capsys)
    time.tzset()
    assert lines and all(ln.startswith("HB 22:13:20 ") for ln in lines)

    stage = {
        "id": "w",
        "mode": "write",
        "only": ["n.nfc"],
        "pair": ["dk0/1:dk0/0"],
        "write_refusal": True,
    }
    monkeypatch.setattr(cw, "refusal_target", lambda fx, rules: None)
    fx, caps, cfgp = pp.world(tmp_path / "a")
    p = pp.prof(tmp_path / "a", [stage])
    assert hr.run(pp.A(tmp_path / "a", fx, cfgp, caps, p)) == 0
    blocks = pp.out_blocks(capsys.readouterr().out)
    assert blocks[0]["ids"] == ["write:n.nfc@dk0/1,dk0/0"]


def _top_names(path):
    out = set()
    for n in ast.parse(path.read_text()).body:
        if isinstance(n, (ast.FunctionDef, ast.ClassDef)):
            out.add(n.name)
        elif isinstance(n, ast.Assign):
            out |= {t.id for t in n.targets if isinstance(t, ast.Name)}
        elif isinstance(n, ast.AnnAssign) and isinstance(n.target, ast.Name):
            out.add(n.target.id)
    return out


def _fn_reads(path):
    reads = set()
    for n in ast.parse(path.read_text()).body:
        if isinstance(n, ast.FunctionDef):
            reads |= {
                x.id
                for x in ast.walk(n)
                if isinstance(x, ast.Name) and isinstance(x.ctx, ast.Load)
            }
    return reads


def _dotted(node):
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
        return ".".join(reversed(parts))
    return None


def _aliases(tree):
    """alias -> module path ('hw_replay' or 'nfchw...') for imports in one test file."""
    al = {}
    for n in ast.walk(tree):
        if isinstance(n, ast.Import):
            for a in n.names:
                if a.name == "hw_replay" or a.name.startswith("nfchw"):
                    al[a.asname or a.name] = a.name
        elif isinstance(n, ast.ImportFrom) and n.module:
            if n.module.startswith("nfchw"):
                for a in n.names:
                    al[a.asname or a.name] = f"{n.module}.{a.name}"
    return al


def _patches(tree):
    """(target-expr, name) of every setattr(<mod>, "<name>", ...) / <mod>.<name> = ..."""
    for n in ast.walk(tree):
        if (
            isinstance(n, ast.Call)
            and isinstance(n.func, ast.Attribute)
            and n.func.attr == "setattr"
            and len(n.args) >= 2
            and isinstance(n.args[1], ast.Constant)
            and isinstance(n.args[1].value, str)
        ):
            yield _dotted(n.args[0]), n.args[1].value
        elif isinstance(n, ast.Assign):
            for t in n.targets:
                if isinstance(t, ast.Attribute):
                    yield _dotted(t.value), t.attr


def test_every_patched_name_resolves_to_its_reader():
    hr_path = SCRIPTS / "hw_replay.py"
    hr_defs, hr_reads = _top_names(hr_path), _fn_reads(hr_path)
    seen = 0
    bad = []
    for tf in sorted((SCRIPTS / "tests").glob("*.py")):
        tree = ast.parse(tf.read_text())
        al = _aliases(tree)
        for target, name in _patches(tree):
            mod = al.get(target)
            if mod is None and target and target.startswith("nfchw"):
                mod = target
            if mod is None:
                continue
            seen += 1
            if mod == "hw_replay":
                ok = name in hr_defs or name in hr_reads
            else:
                p = SCRIPTS.joinpath(*mod.split(".")).with_suffix(".py")
                ok = p.exists() and name in _top_names(p)
            if not ok:
                bad.append((tf.name, mod, name))
    assert seen > 20
    assert bad == []


def test_case_modules_import_rules():
    forbidden = {"hw_replay", "hw_run", "hw_report"}
    bad = []
    for name in MODULES:
        tree = ast.parse((CASES / f"{name}.py").read_text())
        for n in ast.walk(tree):
            mods = []
            if isinstance(n, ast.Import):
                mods = [a.name for a in n.names]
            elif isinstance(n, ast.ImportFrom):
                base = n.module or ""
                mods = [base] + [f"{base}.{a.name}" for a in n.names]
            for m in mods:
                if m.split(".")[0] in forbidden:
                    bad.append((name, m))
                if m.startswith("nfchw.cases.") and not (
                    m == "nfchw.cases.common" or m.startswith("nfchw.cases.common.")
                ):
                    bad.append((name, m))
                if name == "common" and m.startswith("nfchw.cases"):
                    bad.append((name, m))
    assert bad == []


def test_run_main_argparse_stay():
    keep = {"run", "main", "write_reports"}
    tops = {
        n.name
        for n in ast.parse((SCRIPTS / "hw_replay.py").read_text()).body
        if isinstance(n, ast.FunctionDef)
    }
    assert keep <= tops
    files = sorted(CASES.glob("*.py"))
    assert len(files) >= len(MODULES)
    moved = set()
    for p in files:
        moved |= _top_names(p)
    assert keep & moved == set()
    assert not [p for p in files if "ArgumentParser" in p.read_text()]


def test_cases_import_without_pyserial():
    code = (
        "import sys; sys.path.insert(0, 'scripts'); "
        + "; ".join(f"import nfchw.cases.{m}" for m in MODULES)
        + "; print('serial' in sys.modules)"
    )
    r = subprocess.run(
        [sys.executable, "-I", "-c", code],
        cwd=REPO,
        capture_output=True,
        text=True,
    )
    assert (r.returncode, r.stdout.strip(), r.stderr) == (0, "False", "")


def test_soak_keeps_heartbeats_quiet_through_the_real_soak_path(
    tmp_path, capsys, monkeypatch
):
    cc = _mod("common")
    monkeypatch.setenv("TZ", "UTC")
    time.tzset()
    clock = {"t": sk.T0}
    monkeypatch.setattr(cc, "_wall_now", lambda: clock["t"])
    _, _, _, shells, _, args = sk.rig(tmp_path, clock, soak_minutes=2, repeat=2)
    assert hr.run(args, shells) == 0
    lines = hbt.hb(capsys)
    time.tzset()
    # the loop's reads run with repeat 2 (their `read ... rep` HB lines are quiet); only the
    # soak driver's own line comes through, and the flag is restored afterwards
    assert lines == ["HB 22:13:20 soak loop 1"]
    assert cc._HB_QUIET is False
