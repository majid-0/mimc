# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later
"""Tests for scripts/hw_bench.sh: argument handling, `list`, flash refusal.

No hardware, no west and no network: build uses --dry-run, flash is only run
against an empty build root.
"""

import os
import re
import subprocess
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "hw_bench.sh"


def run(*args, env=None):
    return subprocess.run(
        ["bash", str(SCRIPT), *args],
        capture_output=True,
        text=True,
        env=env,
        timeout=60,
    )


def test_no_command_is_an_error():
    r = run()
    assert r.returncode == 2
    assert "no command" in r.stderr


def test_unknown_argument():
    r = run("--bogus", "list")
    assert r.returncode == 2
    assert "unknown argument" in r.stderr


def test_unknown_radio():
    r = run("--radio", "cc1101", "build")
    assert r.returncode == 2
    assert "unknown --radio" in r.stderr


@pytest.mark.parametrize("cmd", ["build", "flash"])
def test_build_and_flash_need_a_radio(cmd):
    r = run(cmd)
    assert r.returncode == 2
    assert "needs --radio" in r.stderr


def test_two_commands_rejected():
    r = run("--radio", "st25r", "build", "flash")
    assert r.returncode == 2


def test_unknown_image():
    r = run("--radio", "st25r", "--image", "nope", "--dry-run", "build")
    assert r.returncode == 2
    assert "no image" in r.stderr


def test_list_all_radios():
    r = run("list")
    assert r.returncode == 0
    for radio in (
        "--radio st25r",
        "--radio pn7160",
        "--radio pn7160-stack",
    ):
        assert radio in r.stdout


def test_list_st25r_serves_hw0_to_hw17():
    out = run("--radio", "st25r", "list").stdout
    assert "HW-0..HW-5, HW-7..HW-17" in out
    assert "HW-21" in out


def test_list_pn7160_serves_no_hw_tests():
    out = run("--radio", "pn7160", "list").stdout
    assert "none of HW-0..HW-22" in out
    assert "pn7160_i2c.overlay" in out
    assert "PROPOSAL" not in out


def test_flash_refuses_without_a_build(tmp_path):
    r = run("--radio", "st25r", "--build-root", str(tmp_path), "flash")
    assert r.returncode == 3
    assert "no build for image 'shell'" in r.stderr
    assert "hw_bench.sh --radio st25r build" in r.stderr


def test_flash_refuses_named_image_without_a_build(tmp_path):
    (tmp_path / "shell").mkdir()
    (tmp_path / "shell" / "build.ninja").write_text("")
    r = run(
        "--radio",
        "st25r",
        "--image",
        "shell",
        "--build-root",
        str(tmp_path),
        "flash",
    )
    assert r.returncode == 3
    r = run(
        "--radio",
        "st25r",
        "--image",
        "conformance-nfct",
        "--build-root",
        str(tmp_path),
        "flash",
    )
    assert r.returncode == 2 and "no image" in r.stderr


def _identity():
    return run("identity").stdout.strip()


def test_identity_does_not_depend_on_the_locale():
    """The stamp is written in one shell and checked in another: a locale-sorted file list
    gave two identities for one tree (C.UTF-8 vs en_US.UTF-8) and flash refused a good build."""
    import os

    ids = set()
    for loc in ("C", "C.UTF-8", "en_US.UTF-8"):
        env = {**os.environ, "LC_ALL": loc, "LANG": loc}
        r = run("identity", env=env)
        assert r.returncode == 0, r.stderr
        ids.add(r.stdout.strip())
    assert len(ids) == 1, ids


def test_flash_dry_run_with_a_build(tmp_path):
    (tmp_path / "shell").mkdir()
    (tmp_path / "shell" / "build.ninja").write_text("")
    (tmp_path / "shell" / ".hw_bench_build").write_text(
        f"src={_identity()}\ncommit=x\ndirty=no\n"
    )
    r = run("--radio", "st25r", "--build-root", str(tmp_path), "--dry-run", "flash")
    assert r.returncode == 0
    assert f"west flash -d {tmp_path / 'shell'}" in r.stdout


def _west_yml_stack_pin():
    text = (SCRIPT.parents[1] / "west.yml").read_text()
    return re.search(r"name: zephyr-nfc-stack\n(?:.*\n)*?\s+revision: (\w+)", text).group(1)


def test_st25r_dry_run_names_the_stack_and_pin():
    r = run("--radio", "st25r", "--dry-run", "build")
    assert r.returncode == 0
    assert "STACK module path" in r.stdout
    assert f"west.yml pin        : {_west_yml_stack_pin()}" in r.stdout
    # the two former driver modules are left out of the module list
    assert "-DZEPHYR_MODULES=" in r.stdout
    assert "build-hw/shell" in r.stdout or "/shell" in r.stdout
    # no conformance image is built
    assert "conformance" not in r.stdout
    assert "HAL_DK_DUT" not in r.stdout


def test_st25r_pristine_flag(tmp_path):
    r = run(
        "--radio",
        "st25r",
        "--pristine",
        "--image",
        "shell",
        "--build-root",
        str(tmp_path),
        "--dry-run",
        "build",
    )
    assert "-p always" in r.stdout
    # the default is pristine too (a second build in one directory fails on the Kconfig fragments)
    r = run(
        "--radio",
        "st25r",
        "--image",
        "shell",
        "--build-root",
        str(tmp_path),
        "--dry-run",
        "build",
    )
    assert "-p always" in r.stdout
    assert "-p auto" not in r.stdout
    r = run(
        "--radio",
        "st25r",
        "--incremental",
        "--image",
        "shell",
        "--build-root",
        str(tmp_path),
        "--dry-run",
        "build",
    )
    assert "-p auto" in r.stdout


def test_flash_refuses_a_build_without_a_stamp_or_of_other_sources(tmp_path):
    (tmp_path / "shell").mkdir()
    (tmp_path / "shell" / "build.ninja").write_text("")
    # no stamp: the last build failed or never finished
    r = run("--radio", "st25r", "--build-root", str(tmp_path), "flash")
    assert r.returncode == 3
    assert "no successful-build stamp" in r.stderr
    # a stamp of other sources (or an old stamp that only names a commit)
    (tmp_path / "shell" / ".hw_bench_build").write_text(
        "commit=0000000000000000000000000000000000000000\ndirty=no\n"
    )
    r = run("--radio", "st25r", "--build-root", str(tmp_path), "flash")
    assert r.returncode == 3
    assert "build again" in r.stderr
    # --force overrides
    r = run(
        "--radio",
        "st25r",
        "--build-root",
        str(tmp_path),
        "--dry-run",
        "--force",
        "flash",
    )
    assert r.returncode == 0


def _git(repo, *args):
    subprocess.run(
        ["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@t", *args],
        check=True,
        capture_output=True,
    )


def test_flash_checks_the_content_of_the_sources(tmp_path):
    # A private repo with a copy of the script: the real tree is never touched.
    repo = tmp_path / "repo"
    (repo / "scripts").mkdir(parents=True)
    (repo / "src").mkdir()
    (repo / "docs").mkdir()
    (repo / "mimc" / "tests").mkdir(parents=True)
    script = repo / "scripts" / "hw_bench.sh"
    script.write_text(SCRIPT.read_text())
    (repo / "src" / "main.c").write_text("int main(void) { return 0; }\n")
    (repo / "prj.conf").write_text("CONFIG_X=y\n")
    (repo / "docs" / "a.md").write_text("one\n")
    (repo / "mimc" / "tests" / "t.c").write_text("t\n")
    _git(repo, "init", "-q")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "first")

    def sh(*args):
        return subprocess.run(
            ["bash", str(script), *args], capture_output=True, text=True, timeout=60
        )

    bld = tmp_path / "bld"
    (bld / "shell").mkdir(parents=True)
    (bld / "shell" / "build.ninja").write_text("")
    ident = sh("identity").stdout.strip()
    assert len(ident) == 64
    (bld / "shell" / ".hw_bench_build").write_text(f"src={ident}\ncommit=x\ndirty=no\n")

    def flash():
        return sh("--radio", "st25r", "--build-root", str(bld), "--dry-run", "flash")

    # a matching stamp is accepted
    assert flash().returncode == 0
    # a commit that only changes docs and tests: same sources, still accepted
    (repo / "docs" / "a.md").write_text("two\n")
    (repo / "mimc" / "tests" / "t.c").write_text("t2\n")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "docs and tests only")
    assert sh("identity").stdout.strip() == ident
    assert flash().returncode == 0
    # an edit after the build (not committed): refused
    (repo / "src" / "main.c").write_text("int main(void) { return 1; }\n")
    r = flash()
    assert r.returncode == 3
    assert "other sources" in r.stderr
    # the same edit committed: still refused (the stamp is of the content, not of a commit)
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "code")
    assert flash().returncode == 3
    # a new untracked source file: refused too
    (repo / "src" / "main.c").write_text("int main(void) { return 0; }\n")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "back")
    assert flash().returncode == 0
    (repo / "src" / "new.c").write_text("x\n")
    assert flash().returncode == 3


def test_driver_override_not_the_pin_warns(tmp_path):
    # An empty directory is not a git checkout of the pin.
    r = run(
        "--radio",
        "st25r",
        "--driver",
        str(tmp_path),
        "--image",
        "shell",
        "--build-root",
        str(tmp_path / "b"),
        "--dry-run",
        "build",
    )
    assert r.returncode == 0
    assert str(tmp_path) in r.stdout
    assert "WARNING" in r.stdout
    assert f"-DZEPHYR_EXTRA_MODULES={tmp_path}" in r.stdout


def test_pn7160_dry_run_says_samples_not_hw_tests(tmp_path):
    r = run("--radio", "pn7160", "--driver", str(tmp_path), "--dry-run", "build")
    assert r.returncode == 0
    assert "not our HW-x tests" in r.stdout
    assert "pn7160_i2c.overlay" in r.stdout
    assert "pn7160_lm20_spi21" not in r.stdout
    assert "samples/pn7160_shell" in r.stdout


def test_nfct_radio_is_gone():
    """There is no NFCT-only image: the NFCT is a radio of the shell image."""
    r = run("--radio", "nfct", "--dry-run", "build")
    assert r.returncode == 2
    assert "unknown --radio" in r.stderr


def test_pn7160_driver_sample_needs_a_driver_checkout(tmp_path):
    # west.yml has no pin for the PN7160 driver any more: no default clone
    r = run("--radio", "pn7160", "--dry-run", "build")
    assert r.returncode == 2
    assert "needs --driver" in r.stderr
    r = run("--radio", "pn7160", "--driver", str(tmp_path), "--dry-run", "build")
    assert r.returncode == 0
    assert "pn7160_i2c.overlay" in r.stdout
    assert "pn7160_lm20_spi21" not in r.stdout
    assert f"-DZEPHYR_EXTRA_MODULES={tmp_path}" in r.stdout


def test_pn7160_stack_image_command():
    r = run("--radio", "pn7160-stack", "--dry-run", "build")
    assert r.returncode == 0
    assert "apps/nfc_shell" in r.stdout
    assert "-DDTC_OVERLAY_FILE=" in r.stdout and "pn7160_lm20.overlay" in r.stdout
    assert "boards/pn7160_lm20.conf" in r.stdout
    assert "nrf54lm20dk/nrf54lm20b/cpuapp" in r.stdout
    assert "-DZEPHYR_EXTRA_MODULES=" in r.stdout


def test_list_pn7160_stack_serves_hw22_and_names_the_wiring():
    out = run("--radio", "pn7160-stack", "list").stdout
    assert "HW-22" in out
    for pin in ("P1.08", "P1.09", "P1.10", "P1.11"):
        assert pin in out


def test_pn7160_stack_has_one_image():
    r = run("--radio", "pn7160-stack", "--image", "shell", "--dry-run", "build")
    assert r.returncode == 2
    assert "no image" in r.stderr


def test_three_radio_image_command_uses_the_stack_pin():
    r = run("--radio", "three-radio", "--dry-run", "build")
    assert r.returncode == 0, r.stderr
    assert "apps/nfc_shell" in r.stdout
    assert "-DDTC_OVERLAY_FILE=" in r.stdout and "three_radio_lm20.overlay" in r.stdout
    assert "boards/three_radio_lm20.conf" in r.stdout
    assert "nrf54lm20dk/nrf54lm20b/cpuapp" in r.stdout
    mods = re.findall(r"-DZEPHYR_EXTRA_MODULES=(\S+)", r.stdout)
    # one module, the stack at the west.yml pin; the two former drivers are not extra modules
    assert mods and f"zephyr-nfc-stack-{_west_yml_stack_pin()}" in mods[-1]
    assert ";" not in mods[-1]
    assert "-DZEPHYR_MODULES=" in r.stdout


def test_list_three_radio_names_the_radios_and_the_bus():
    r = run("list")
    assert "--radio three-radio" in r.stdout
    out = run("--radio", "three-radio", "list").stdout
    for s in (
        "HW-22",
        "i2c22",
        "nfc-radio2",
        "P1.08",
        "P1.09",
        "P1.10",
        "P1.11",
        "P1.12",
    ):
        assert s in out


REPO = SCRIPT.parents[1]
# The hardware images of the shell and the sample: every nfc-radioN is the stack's
# own chip node, none a mimc wrapper node.
HW_CONFS = (
    "apps/nfc_shell/boards/three_radio_lm20.conf",
    "apps/nfc_shell/boards/pn7160_lm20.conf",
    "apps/nfc_shell/boards/nrf54lm20dk_nrf54lm20b_cpuapp.conf",
    "apps/nfc_shell/boards/nrf54l15dk_nrf54l15_cpuapp.conf",
    "samples/clone_replay/boards/three_radio_lm20.conf",
)
HW_OVERLAYS = (
    "apps/nfc_shell/boards/three_radio_lm20.overlay",
    "apps/nfc_shell/boards/pn7160_lm20.overlay",
    "apps/nfc_shell/boards/nrf54lm20dk_nrf54lm20b_cpuapp.overlay",
    "apps/nfc_shell/boards/nrf54l15dk_nrf54l15_cpuapp.overlay",
    "samples/clone_replay/boards/three_radio_lm20.overlay",
)


def test_hw_images_select_and_bind_the_stack_not_the_old_backends():
    for conf in HW_CONFS:
        lines = (REPO / conf).read_text().splitlines()
        assert "CONFIG_NFC_STACK=y" in lines, conf
        assert "CONFIG_NFC_STACK_NFCT=y" in lines, conf
    for overlay in HW_OVERLAYS:
        text = (REPO / overlay).read_text()
        assert "mimc,nfc-" not in text, overlay
        assert "mimc_lm20_dk" not in text, overlay
        assert "nfc-radio" in text, overlay


def test_list_names_no_old_backend():
    out = run("list").stdout
    assert "mimc/src/hal" not in out


def test_three_radio_has_one_image_and_no_driver_override():
    r = run("--radio", "three-radio", "--image", "shell", "--dry-run", "build")
    assert r.returncode == 2 and "no image" in r.stderr
    r = run("--radio", "three-radio", "--driver", "/tmp", "--dry-run", "build")
    assert r.returncode == 2 and "--driver" in r.stderr


def test_log_flag_adds_the_diagnostics_conf_to_the_shell_images():
    # --log: the console diagnostics (docs/hardware/HOWTO.md) as an
    # extra conf; without it the bench image has no logging (its timing is the
    # tested one)
    r = run("--radio", "three-radio", "--log", "--dry-run", "build")
    assert r.returncode == 0, r.stderr
    builds = [
        ln for ln in r.stdout.splitlines() if ln.startswith("DRY-RUN: west build")
    ]
    assert builds and all("-DEXTRA_CONF_FILE=" in b for b in builds), builds
    assert "apps/nfc_shell/diag_log.conf" in builds[-1]
    r = run("--radio", "three-radio", "--dry-run", "build")
    assert "EXTRA_CONF_FILE" not in r.stdout
    assert (SCRIPT.parents[1] / "apps" / "nfc_shell" / "diag_log.conf").is_file()


STACK_SHA = "c75d1713a9da9f783f33abe8b5ffc2fa0df13bd8"


def _suites_tree(tmp_path, west_yml):
    # A private tree with a copy of the runner: the real tree and the real west are never used.
    script = tmp_path / "scripts" / "run_suites.sh"
    script.parent.mkdir(parents=True)
    script.write_text((SCRIPT.parent / "run_suites.sh").read_text())
    (script.parent / "ncs-env.sh").write_text("return 0\n")
    (script.parent / "suites").mkdir()
    (script.parent / "suites" / "mps2.txt").write_text("")
    (script.parent / "check_nfc_layers.py").write_text("import sys\nsys.exit(0)\n")
    west = tmp_path / "bin" / "west"
    west.parent.mkdir()
    # `west list` names the NCS modules (two of them are the former drivers); anything else is a
    # twister run that passes. Every call is logged.
    west.write_text(
        "#!/usr/bin/env bash\n"
        'echo "$@" >> "$(dirname "$0")/west.log"\n'
        'if [ "$1" = list ]; then\n'
        "  printf 'zephyr /z\\nnrf /n\\nnfc-st25r3916 /d1\\nzephyr-pn7160 /d2\\n'\n"
        "  exit 0\n"
        "fi\n"
        "echo 'INFO    - 1 of 1 executed test cases passed'\n"
    )
    west.chmod(0o755)
    (tmp_path / "stack").mkdir()
    (tmp_path / "west.yml").write_text(west_yml)
    return tmp_path


def _run_suites(tree, stack=True):
    env = {
        "PATH": f"{tree / 'bin'}:/usr/bin:/bin",
        "HOME": str(tree / "home"),
        "NCS_ROOT": str(tree),
        "NFC_SUITE_OUT": str(tree / "out"),
    }
    if stack:
        env["NFC_STACK_MODULE"] = str(tree / "stack")
    return subprocess.run(
        ["bash", str(tree / "scripts" / "run_suites.sh"), "t", "some/suite"],
        capture_output=True, text=True, env=env, timeout=60, cwd=tree,
    )


def test_run_suites_accepts_the_stack_pin(tmp_path):
    tree = _suites_tree(
        tmp_path,
        f"""manifest:
  projects:
    - name: nrf
      revision: v3.4.1
    - name: zephyr-nfc-stack
      url: file:///nowhere
      revision: {STACK_SHA}
      path: modules/zephyr-nfc-stack
""",
    )
    r = _run_suites(tree)
    assert r.returncode == 0
    assert "FAIL=0" in r.stdout
    # the two former driver modules are left out of the module list twister gets
    log = (tree / "bin" / "west.log").read_text()
    assert "-x=ZEPHYR_MODULES=/n" in log
    assert "/d1" not in log and "/d2" not in log


def test_run_suites_makes_the_stack_worktree_at_the_pin(tmp_path):
    src = tmp_path / "src"
    src.mkdir()
    _git(src, "init", "-q")
    for text in ("x\n", "y\n"):
        (src / "f").write_text(text)
        _git(src, "add", "-A")
        _git(src, "commit", "-q", "-m", text)
        if text == "x\n":
            sha = subprocess.run(
                ["git", "-C", str(src), "rev-parse", "HEAD"],
                capture_output=True, text=True, check=True,
            ).stdout.strip()

    def west_yml(url):
        return (
            "manifest:\n  projects:\n    - name: zephyr-nfc-stack\n"
            f"      url: {url}\n      revision: {sha}\n"
        )

    (tmp_path / "a").mkdir()
    tree = _suites_tree(tmp_path / "a", west_yml(f"file://{src}"))
    r = _run_suites(tree, stack=False)
    assert r.returncode == 0, r.stderr
    wt = tree / "home" / ".cache" / "nfc-hw-bench" / f"zephyr-nfc-stack-{sha}"
    assert (wt / "f").read_text() == "x\n"  # the pin, not the newer HEAD
    # a url that cannot make the worktree: exit 2, the path is named
    (tmp_path / "b").mkdir()
    tree = _suites_tree(tmp_path / "b", west_yml("file:///nowhere"))
    r = _run_suites(tree, stack=False)
    assert r.returncode == 2
    assert f"zephyr-nfc-stack-{sha}" in r.stderr


def test_run_suites_rejects_a_missing_or_malformed_stack_pin(tmp_path):
    (tmp_path / "a").mkdir()
    (tmp_path / "b").mkdir()
    tree = _suites_tree(
        tmp_path / "a",
        """manifest:
  projects:
    - name: nrf
      revision: v3.4.1
""",
    )
    r = _run_suites(tree)
    assert r.returncode == 2
    assert "no zephyr-nfc-stack project" in r.stderr
    tree = _suites_tree(
        tmp_path / "b",
        """manifest:
  projects:
    - name: zephyr-nfc-stack
      url: file:///nowhere
      revision: main
      path: modules/zephyr-nfc-stack
""",
    )
    r = _run_suites(tree)
    assert r.returncode == 2
    assert "west.yml line" in r.stderr
    assert "'main'" in r.stderr


# ---------------------------------------- the suite runners: run_suites.sh, run_all_suites.sh
# They run in a fake checkout: a stub ncs-env.sh, a `west` on PATH that logs its twister calls
# and passes them, stub checkers with chosen exit codes, and a stack repository of two commits
# whose first is the west.yml pin.

CHECKERS = ("nfc_layers", "cards", "release_tree", "host_layers", "licence")


def _git(cwd, *args):
    subprocess.run(
        ["git", "-c", "user.name=t", "-c", "user.email=t@t", *args],
        cwd=cwd,
        check=True,
        capture_output=True,
    )


def _runner_tree(tmp_path, unit="", mps2=""):
    root = tmp_path / "repo"
    (root / "scripts" / "suites").mkdir(parents=True)
    here = SCRIPT.parent
    for name in ("run_suites.sh", "run_all_suites.sh"):
        (root / "scripts" / name).write_text((here / name).read_text())
    (root / "scripts" / "ncs-env.sh").write_text(f'export NCS_ROOT="{tmp_path}"\n')
    (root / "scripts" / "suites" / "unit.txt").write_text(unit + "\n")
    (root / "scripts" / "suites" / "mps2.txt").write_text(mps2 + "\n")
    for c in CHECKERS:
        (root / "scripts" / f"check_{c}.py").write_text(
            f"import os, sys\nsys.exit(int(os.environ.get('RC_{c}', '0')))\n"
        )
    stack = tmp_path / "stack"
    stack.mkdir()
    _git(stack, "init", "-q")
    (stack / "a").write_text("1\n")
    _git(stack, "add", "a")
    _git(stack, "commit", "-q", "-m", "pin")
    pin = subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=stack, capture_output=True, text=True
    ).stdout.strip()
    (root / "west.yml").write_text(
        "manifest:\n  projects:\n    - name: zephyr-nfc-stack\n"
        f"      url: file://{stack}\n      revision: {pin}\n"
    )
    bindir = tmp_path / "bin"
    bindir.mkdir()
    log = tmp_path / "twister.log"
    west = bindir / "west"
    west.write_text(
        "#!/bin/sh\n"
        'if [ "$1" = list ]; then echo "zephyr /z"; echo "other /o"; exit 0; fi\n'
        f'echo "$@" >> "{log}"\n'
        'echo "INFO    - 1 of 1 executed test cases passed (100.00%), 0 failed, 0 errored"\n'
    )
    west.chmod(0o755)
    env = dict(os.environ)
    env["PATH"] = f"{bindir}:{env['PATH']}"
    env["NFC_STACK_MODULE"] = str(stack)
    env["NFC_SUITE_OUT"] = str(tmp_path / "out")
    env.pop("NFC_SUITE_JOBS", None)
    return root, stack, env, log


def _run_runner(root, name, env, *args):
    return subprocess.run(
        ["bash", str(root / "scripts" / name), *args],
        cwd=root,
        capture_output=True,
        text=True,
        env=env,
        timeout=120,
    )


@pytest.mark.parametrize("checker", CHECKERS)
def test_run_all_suites_fails_on_any_checker(tmp_path, checker):
    # Fails if a checker's exit code is only printed and never sets FAIL.
    root, _, env, _ = _runner_tree(tmp_path, unit="mimc/tests/a")
    r = _run_runner(root, "run_all_suites.sh", env, str(root))
    assert r.returncode == 0 and r.stdout.splitlines()[-1] == "FAIL=0", r.stdout + r.stderr
    env[f"RC_{checker}"] = "1"
    r = _run_runner(root, "run_all_suites.sh", env, str(root))
    assert r.returncode == 1
    assert r.stdout.splitlines()[-1] == "FAIL=1"


@pytest.mark.parametrize("name", ["run_suites.sh", "run_all_suites.sh"])
def test_suite_runners_name_the_stack_tree_and_warn_off_the_pin(tmp_path, name):
    # Fails if a runner builds against a stack tree that is not the pin, or has changes,
    # without saying so, or ignores NFC_HW_BENCH_CACHE.
    root, stack, env, _ = _runner_tree(tmp_path, unit="mimc/tests/a")
    args = ["t", "mimc/tests/a"] if name == "run_suites.sh" else [str(root)]
    pin = subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=stack, capture_output=True, text=True
    ).stdout.strip()
    r = _run_runner(root, name, env, *args)
    assert r.returncode == 0, r.stdout + r.stderr
    assert f"stack module {stack} at {pin}" in r.stderr
    assert "WARNING" not in r.stderr
    (stack / "a").write_text("2\n")
    r = _run_runner(root, name, env, *args)
    assert "WARNING: the stack module has uncommitted changes" in r.stderr
    _git(stack, "commit", "-q", "-am", "later")
    r = _run_runner(root, name, env, *args)
    assert f"WARNING: the stack module is not at the west.yml pin {pin}" in r.stderr
    cache = tmp_path / "cache"
    _git(stack, "worktree", "add", "-q", "--detach", str(cache / f"zephyr-nfc-stack-{pin}"), pin)
    del env["NFC_STACK_MODULE"]
    env["NFC_HW_BENCH_CACHE"] = str(cache)
    r = _run_runner(root, name, env, *args)
    assert r.returncode == 0, r.stdout + r.stderr
    assert f"stack module {cache / f'zephyr-nfc-stack-{pin}'} at {pin}" in r.stderr


def test_run_suites_runs_a_suite_on_every_platform_it_is_listed_for(tmp_path):
    # Fails if a targeted run picks one platform for a suite that both lists name.
    root, _, env, log = _runner_tree(
        tmp_path, unit="mimc/tests/k\nmimc/tests/u", mps2="mimc/tests/k\nmimc/tests/m"
    )
    r = _run_runner(
        root, "run_suites.sh", env, "t", "mimc/tests/k", "mimc/tests/u", "mimc/tests/m", "x/y"
    )
    assert r.returncode == 0, r.stdout + r.stderr
    runs = [
        (a.split()[a.split().index("-T") + 1], a.split()[a.split().index("-p") + 1])
        for a in log.read_text().splitlines()
    ]
    assert runs == [
        ("mimc/tests/k", "qemu_cortex_m3"),
        ("mimc/tests/k", "mps2/an385"),
        ("mimc/tests/u", "qemu_cortex_m3"),
        ("mimc/tests/m", "mps2/an385"),
        ("x/y", "qemu_cortex_m3"),
    ]
    assert len({a.split()[a.split().index("-O") + 1] for a in log.read_text().splitlines()}) == 5
