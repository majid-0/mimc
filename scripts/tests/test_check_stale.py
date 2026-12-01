# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later
"""Tests for scripts/check_stale.py (the staleness rules S1-S14)."""

import re
import subprocess
import sys
import tomllib
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "check_stale.py"
CUR_SHA = "974b8a9df424bb4ff18faf3293195eeb0baee06c"
WEST = f"manifest:\n  projects:\n    - name: nfc-st25r3916\n      revision: {CUR_SHA}\n"


def write(root, files):
    for rel, text in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)


def run(root, *args, config=None):
    cmd = [sys.executable, str(SCRIPT), "--root", str(root)]
    if config is not None:
        cmd += ["--config", str(config)]
    return subprocess.run(cmd + list(args), capture_output=True, text=True, check=False)


def hits(root, rule, files):
    """Write files, run `--report --rule <rule>`, return the hit lines."""
    write(root, files)
    res = run(root, "--report", "--rule", rule)
    assert res.returncode == 0, res.stderr
    return [
        ln
        for ln in res.stdout.splitlines()
        if re.match(r"^\S+:\d+: " + rule + r"\b", ln)
    ]


def flagged(lines, path, line=None):
    pre = f"{path}:" if line is None else f"{path}:{line}:"
    return any(ln.startswith(pre) for ln in lines)


def test_s1_flags_old_names(tmp_path):
    out = hits(
        tmp_path,
        "S1",
        {
            "a.md": "Ntag215.card.bin\n",
            "b.md": "see src/nfc/router\n",
            "c.c": "nfc_transport_send();\n",
            "d.c": "x = S.card.sak;\niso14443_3a_reset(&S.card);\n"
            '#include "mimc/src/nfc_config.h"\n',
        },
    )
    assert flagged(out, "a.md", 1)
    assert flagged(out, "b.md", 1)
    assert flagged(out, "c.c", 1)
    assert not flagged(out, "d.c")


def test_s1f_fixture_root(tmp_path):
    out = hits(
        tmp_path,
        "S1F",
        {
            "a.md": "tests/fixtures/x.nfc\n",
            "b.md": "mimc/tests/fixtures/x.nfc\n",
        },
    )
    assert flagged(out, "a.md", 1)
    assert not flagged(out, "b.md")


def test_s2_task_numbers(tmp_path):
    out = hits(
        tmp_path,
        "S2",
        {
            "mimc/src/a.c": "/* Task 13 */\n/* (T13 fix round 2) */\n"
            "/* Phase 3 Task 11 */\n/* PT6 */\n/* step S2b-5 */\n",
            "mimc/src/b.c": "/* ATS T0 TA(1) T1...Tk */\n/* TIMER24 NFCT_TIMER */\n"
            "int Task 13;\n",
        },
    )
    for n in range(1, 6):
        assert flagged(out, "mimc/src/a.c", n)
    assert not flagged(out, "mimc/src/b.c", 1)
    assert not flagged(out, "mimc/src/b.c", 2)
    # S2 reads comments only: code text on line 3 is not flagged
    assert not flagged(out, "mimc/src/b.c", 3)


def test_s3_pins(tmp_path):
    out = hits(
        tmp_path,
        "S3",
        {
            "west.yml": WEST,
            "a.md": "pinned a957e84 once\n",
            "b.md": "current 974b8a9 now\n",
            "c.md": "<!-- history:begin -->\nold a957e84\n<!-- history:end -->\n",
        },
    )
    assert flagged(out, "a.md", 1)
    assert not flagged(out, "b.md")
    assert not flagged(out, "c.md")


def test_s4_ids_in_product_only(tmp_path):
    out = hits(
        tmp_path,
        "S4",
        {
            "mimc/src/x.c": "/* P6-4 */\n",
            "mimc/tests/x/src/a.c": "/* P6-4 */\n",
            "mimc/src/y.c": "/* DEV-ZEP-008 ISO/IEC 14443-3 OD-4 */\n",
            "API.md": "# API\nAbove P6-4\n## Rulings\n- P6-4 below\n",
        },
    )
    assert flagged(out, "mimc/src/x.c", 1)
    assert not flagged(out, "mimc/tests/x/src/a.c")
    assert not flagged(out, "mimc/src/y.c")
    assert flagged(out, "API.md", 2)
    assert not flagged(out, "API.md", 4)


def test_s5_kconfig_word_match(tmp_path):
    out = hits(
        tmp_path,
        "S5",
        {
            "a.conf": "CONFIG_NFC_STACK_WORKQ_PRIORITY=5\n",
            "b.conf": "CONFIG_MIMC_FELICA_BLOCKS_MAX=4\n",
        },
    )
    assert flagged(out, "a.conf", 1)
    assert not flagged(out, "b.conf")


def test_s6_banner(tmp_path):
    cfg = tmp_path / "cfg.toml"
    cfg.write_text(
        '[history]\nfiles = ["h/*.md"]\n'
        '[[rule]]\nid = "S6"\nwhy = "w"\nkind = "banner"\n'
        "enforce = false\n"
    )
    write(
        tmp_path,
        {
            "h/a.md": "# t\n\nno banner\n",
            "h/b.md": "> **History.** old; current reference: x.\n",
        },
    )
    res = run(tmp_path, "--report", config=cfg)
    assert "h/a.md:1: S6" in res.stdout
    assert "h/b.md" not in res.stdout


UNIT = "# a comment\nmimc/tests/ok\nmimc/tests/nofile  # trailing comment\n"
MPS2 = "# a comment\n"


def test_s7_unlisted_suite(tmp_path):
    out = hits(
        tmp_path,
        "S7",
        {
            "scripts/suites/unit.txt": UNIT,
            "scripts/suites/mps2.txt": MPS2,
            "mimc/tests/ok/testcase.yaml": "tests: {}\n",
            "mimc/tests/extra/testcase.yaml": "tests: {}\n",
            "apps/nfc_shell/tests/testcase.yaml": "tests: {}\n",
        },
    )
    text = "\n".join(out)
    assert "mimc/tests/nofile" in text  # listed, no testcase.yaml
    assert "mimc/tests/extra" in text  # has testcase.yaml, not listed
    assert "apps/nfc_shell/tests" in text
    assert "mimc/tests/ok" not in text
    assert len(out) == 3
    assert [h for h in out if "nofile" in h] == [
        h for h in out if h.startswith("scripts/suites/unit.txt:3:")
    ]


def test_s7_clean(tmp_path):
    out = hits(
        tmp_path,
        "S7",
        {
            "scripts/suites/unit.txt": "mimc/tests/ok\n",
            "scripts/suites/mps2.txt": "apps/shell\n",
            "mimc/tests/ok/testcase.yaml": "tests: {}\n",
            "apps/shell/sample.yaml": "sample: {}\n",
        },
    )
    assert out == []


def test_s8_orphan_fixture(tmp_path):
    out = hits(
        tmp_path,
        "S8",
        {
            "mimc/tests/fixtures/README.md": "x\n",
            "mimc/tests/fixtures/p/used.nfc": "d\n",
            "mimc/tests/fixtures/p/orphan.nfc": "d\n",
            "mimc/tests/fixtures/dirref/a.nfc": "d\n",
            "mimc/tests/s/CMakeLists.txt": "nfc_fixture(p/used.nfc)\n"
            "add(${F}/fixtures/dirref)\n",
        },
    )
    assert flagged(out, "mimc/tests/fixtures/p/orphan.nfc")
    assert not flagged(out, "mimc/tests/fixtures/p/used.nfc")
    assert not flagged(out, "mimc/tests/fixtures/dirref/a.nfc")
    assert not flagged(out, "mimc/tests/fixtures/README.md")


def test_s9_unlisted_script(tmp_path):
    out = hits(
        tmp_path,
        "S9",
        {
            "scripts/README.md": "| `known.py` | x |\n",
            "scripts/known.py": "pass\n",
            "scripts/unknown.py": "pass\n",
            "scripts/tests/t.py": "pass\n",
        },
    )
    assert flagged(out, "scripts/unknown.py")
    assert not flagged(out, "scripts/known.py")
    assert not flagged(out, "scripts/tests/t.py")


def test_s10_dead_link(tmp_path):
    out = hits(
        tmp_path,
        "S10",
        {
            "docs/a.md": "[ok](b.md) [bad](nope.md) [web](https://x.y/z) [a](#h)\n"
            "see `mimc/src/gone.c` and `mimc/src/here.c:12`\n",
            "docs/b.md": "x\n",
            "mimc/src/here.c": "int x;\n",
        },
    )
    assert flagged(out, "docs/a.md", 1)
    text = "\n".join(out)
    assert "nope.md" in text and "b.md" not in text.replace("nope.md", "")
    assert "mimc/src/gone.c" in text
    assert "here.c" not in text


def test_s10_clean(tmp_path):
    out = hits(
        tmp_path,
        "S10",
        {
            "docs/a.md": "[ok](b.md) `scripts/` and `docs/b.md`\n```\n`nfc/x/y.c`\n```\n",
            "docs/b.md": "x\n",
            "scripts/README.md": "x\n",
        },
    )
    assert out == []


def git(root, *args):
    subprocess.run(
        ["git", "-c", "user.name=t", "-c", "user.email=t@t", "-C", str(root), *args],
        check=True,
        capture_output=True,
    )


def comment_only(tmp_path, old, new, name):
    git(tmp_path, "init", "-q")
    write(tmp_path, {name: old})
    git(tmp_path, "add", "-A")
    git(tmp_path, "commit", "-qm", "base")
    write(tmp_path, {name: new})
    return run(tmp_path, "--comment-only-since", "HEAD")


def test_comment_only_accepts_comment_edit(tmp_path):
    res = comment_only(
        tmp_path,
        "/* old */\nint x = 1; // note\n",
        "/* a new\n   reason */\nint x = 1; // other note\n",
        "a.c",
    )
    assert res.returncode == 0, res.stdout + res.stderr


def test_comment_only_accepts_kconfig_help_edit(tmp_path):
    old = 'config A\n\tbool "A"\n\tdefault y\n\thelp\n\t  Old text.\n'
    new = 'config A\n\tbool "A"\n\tdefault y\n\thelp\n\t  New\n\t  text.\n'
    res = comment_only(tmp_path, old, new, "Kconfig")
    assert res.returncode == 0, res.stdout + res.stderr


def test_comment_only_flags_code_change(tmp_path):
    old = '/* c */\nconst char *s = "abc";\n#if X\nint a;\n#endif\n'
    for i, new in enumerate(
        (
            '/* c */\nconst char *s = "abd";\n#if X\nint a;\n#endif\n',
            '/* c */\nconst char *s = "abc";\n#if Y\nint a;\n#endif\n',
            '/* c \nconst char *s = "abc";\n#if X\nint a;\n#endif\n',
        )
    ):
        d = tmp_path / f"r{i}"
        d.mkdir()
        res = comment_only(d, old, new, "a.c")
        assert res.returncode == 1, (i, res.stdout)
        assert "a.c" in res.stdout


def test_comment_only_flags_kconfig_default_edit(tmp_path):
    old = 'config A\n\tbool "A"\n\tdefault y\n\thelp\n\t  Text.\n'
    new = 'config A\n\tbool "A"\n\tdefault n\n\thelp\n\t  Text.\n'
    res = comment_only(tmp_path, old, new, "Kconfig")
    assert res.returncode == 1


def test_enforce_flag_controls_exit(tmp_path):
    write(tmp_path, {"a.md": "src/nfc/x\n"})
    for enforce, code in (("false", 0), ("true", 1)):
        cfg = tmp_path / f"{enforce}.toml"
        cfg.write_text(
            '[[rule]]\nid = "S1"\nwhy = "w"\nkind = "regex"\n'
            "pattern = 'src/nfc'\n"
            f"enforce = {enforce}\n"
        )
        assert run(tmp_path, config=cfg).returncode == code


def test_scope_enforced_partial(tmp_path):
    cfg = tmp_path / "c.toml"
    cfg.write_text(
        '[[rule]]\nid = "S1"\nwhy = "w"\nkind = "regex"\n'
        "pattern = 'stale'\nenforce = false\n"
        'scope_enforced = ["mimc/src/hal/**"]\n'
    )
    write(tmp_path, {"mimc/src/core/a.c": "stale\n"})
    assert run(tmp_path, config=cfg).returncode == 0
    write(tmp_path, {"mimc/src/hal/a.c": "stale\n"})
    assert run(tmp_path, config=cfg).returncode == 1


def test_report_prints_table(tmp_path):
    write(tmp_path, {"a.md": "src/nfc/x\n"})
    res = run(tmp_path, "--report")
    assert res.returncode == 0
    cfg = tomllib.loads(
        (Path(__file__).resolve().parents[1] / "stale_rules.toml").read_text()
    )
    s1 = next(r for r in cfg["rule"] if r["id"] == "S1")
    state = "true" if s1["enforce"] else "false"
    assert re.search(rf"^S1\s+1\s+{state}$", res.stdout, re.M)


def test_s4_ids_with_letter_suffix_and_words(tmp_path):
    out = hits(
        tmp_path,
        "S4",
        {
            "mimc/src/a.c": "/* P6-D1a */\n/* P3-10b */\n/* P6-FSD */\n"
            "/* P6-WUPA P6-CLASSIC-ON */\n",
        },
    )
    for n in range(1, 5):
        assert flagged(out, "mimc/src/a.c", n)


def test_comment_only_kconfig_help_with_hash(tmp_path):
    old = (
        'config A\n\tbool "A"\n\thelp\n\t  Text # one\n\t  more\nconfig B\n\tbool "B"\n'
    )
    new = (
        'config A\n\tbool "A"\n\thelp\n\t  Text # one\n\t  other\n'
        'config B\n\tbool "B"\n'
    )
    res = comment_only(tmp_path, old, new, "Kconfig")
    assert res.returncode == 0, res.stdout + res.stderr


def test_s10_link_resolves_from_file_dir_only(tmp_path):
    out = hits(
        tmp_path,
        "S10",
        {
            "docs/a.md": "[wrong](docs/b.md) [right](b.md)\n",
            "docs/b.md": "x\n",
        },
    )
    assert len(out) == 1 and "docs/b.md" in out[0]


def test_s9_name_match_on_boundary(tmp_path):
    out = hits(
        tmp_path,
        "S9",
        {
            "scripts/README.md": "| `suite_lock.sh` | x |\n",
            "scripts/lock.sh": "x\n",
            "scripts/suite_lock.sh": "x\n",
        },
    )
    assert flagged(out, "scripts/lock.sh")
    assert not flagged(out, "scripts/suite_lock.sh")


def test_comment_only_flags_untracked_new_c_file(tmp_path):
    git(tmp_path, "init", "-q")
    write(tmp_path, {"a.c": "int a;\n"})
    git(tmp_path, "add", "-A")
    git(tmp_path, "commit", "-qm", "base")
    write(tmp_path, {"new.c": "int b;\n"})
    res = run(tmp_path, "--comment-only-since", "HEAD")
    assert res.returncode == 1 and "new.c" in res.stdout


def test_comment_only_flags_conf_edit(tmp_path):
    res = comment_only(tmp_path, "CONFIG_A=y\n", "CONFIG_A=n\n", "prj.conf")
    assert res.returncode == 1 and "prj.conf" in res.stdout


def test_comment_only_flags_rename(tmp_path):
    git(tmp_path, "init", "-q")
    write(tmp_path, {"a.c": "int a;\n"})
    git(tmp_path, "add", "-A")
    git(tmp_path, "commit", "-qm", "base")
    git(tmp_path, "mv", "a.c", "b.c")
    res = run(tmp_path, "--comment-only-since", "HEAD")
    assert res.returncode == 1


def test_active_plans_exempt_from_s2_s4_s6_not_s1(tmp_path):
    cfg = tmp_path / "cfg.toml"
    cfg.write_text(
        '[history]\nfiles = ["plans/**"]\n'
        '[active_plans]\nfiles = ["plans/mifare-*.md", "plans/none-*.md"]\n'
        '[[rule]]\nid = "S1"\nwhy = "w"\nkind = "regex"\npattern = "src/nfc"\nenforce = true\n'
        '[[rule]]\nid = "S2"\nwhy = "w"\nkind = "regex"\npattern = "Task \\\\d+"\n'
        "active_exempt = true\nenforce = true\n"
        '[[rule]]\nid = "S6"\nwhy = "w"\nkind = "banner"\nenforce = true\n'
    )
    write(
        tmp_path,
        {
            "plans/mifare-w1.md": "# plan\n\nTask 3 and src/nfc\n",
            "plans/old.md": "# old\n",
        },
    )
    res = run(tmp_path, "--report", config=cfg)
    assert "plans/mifare-w1.md:3: S1" in res.stdout
    assert "plans/mifare-w1.md:3: S2" not in res.stdout
    assert "plans/mifare-w1.md:1: S6" not in res.stdout
    assert "plans/old.md:1: S6" in res.stdout


def test_active_plans_exempt_from_s10_current_docs_not(tmp_path):
    cfg = tmp_path / "cfg.toml"
    cfg.write_text(
        '[history]\nfiles = ["plans/**"]\n'
        '[active_plans]\nfiles = ["docs/plans/mifare-*.md"]\n'
        '[[rule]]\nid = "S10"\nwhy = "w"\nkind = "links"\nscope = ["**/*.md"]\n'
        "active_exempt = true\nenforce = true\n"
    )
    write(
        tmp_path,
        {
            "docs/plans/mifare-w1.md": "creates `mimc/tests/l3/src/test_writer.c`\n",
            "docs/current.md": "names `mimc/tests/l3/src/test_writer.c`\n",
        },
    )
    res = run(tmp_path, "--report", config=cfg)
    assert "docs/current.md:1: S10" in res.stdout
    assert "docs/plans/mifare-w1.md" not in res.stdout


S11_NAMES = [
    "nfc-stress",
    "run" + ".sh",
    "run" + ".meta",
    "agg" + ".py",
    "shell1" + ".py",
    "K-RESTORE",
    "time-exclude",
    "docs/HW_TEST" + ".md",
]


def test_stale_s11_bites_on_old_names(tmp_path):
    files = {f"f{i}.txt": f"{name}\n" for i, name in enumerate(S11_NAMES)}
    write(tmp_path, files)
    res = run(tmp_path)
    assert res.returncode == 1, res.stdout
    s11 = sorted(ln.split(":")[0:2] for ln in res.stdout.splitlines() if " S11" in ln)
    assert s11 == [[f"f{i}.txt", "1"] for i in range(len(S11_NAMES))]


def test_stale_s11_anchored(tmp_path):
    out = hits(
        tmp_path,
        "S11",
        {
            "ok.txt": "pre" + "run.sh flagg" + ".py my-nfc-stressed\n",
            "bad.txt": "~/nfc-stress/x\n/Users/a/nfc-stress\nx."
            + "run.meta\nscripts/"
            + "run.sh\n",
        },
    )
    assert not flagged(out, "ok.txt")
    assert [ln.split(":")[0:2] for ln in out if flagged([ln], "bad.txt")] == [
        ["bad.txt", "1"],
        ["bad.txt", "2"],
        ["bad.txt", "3"],
        ["bad.txt", "4"],
    ]


def test_stale_s11_history_excluded(tmp_path):
    out = hits(
        tmp_path,
        "S11",
        {
            "docs/refactor/plans/x.md": "docs/HW_TEST" + ".md\n",
            "docs/datasheets/y.md": "nfc-stress\n",
        },
    )
    assert out == []


def test_stale_s11_clean_on_repo():
    repo = Path(__file__).resolve().parents[2]
    res = run(repo)
    assert res.returncode == 0, res.stdout
    assert " S11" not in res.stdout


def test_s12_hits_process_word_in_comment(tmp_path):
    out = hits(
        tmp_path,
        "S12",
        {
            "mimc/src/x.c": "/* owner ruling */\nint a;\n",
            "mimc/src/y.h": "int b; /* the owner's driver */\n",
            "mimc/src/z.c": "/* see research-phase3 */\n/* docs/refactor/DESIGN.md */\n"
            "/* DRV \u00a75.5 */\n/* T19's fix */\n/* the brief */\n",
            "apps/nfc_shell/src/a.c": "/* the owner chose it */\n",
            "mimc/Kconfig": 'config X\n\tbool "x"\n\thelp\n\t  The owner\'s choice.\n',
        },
    )
    assert [ln.split(":")[0:2] for ln in out if flagged([ln], "mimc/src/z.c")] == [
        ["mimc/src/z.c", "1"],
        ["mimc/src/z.c", "2"],
        ["mimc/src/z.c", "3"],
        ["mimc/src/z.c", "4"],
        ["mimc/src/z.c", "5"],
    ]
    assert flagged(out, "mimc/src/x.c", 1)
    assert flagged(out, "mimc/src/y.h", 1)
    assert flagged(out, "apps/nfc_shell/src/a.c", 1)
    assert flagged(out, "mimc/Kconfig", 4)


def test_s12_allows_mutex_owner(tmp_path):
    out = hits(
        tmp_path,
        "S12",
        {
            "mimc/src/x.c": "/* the role's owner */\n/* the claim's owner */\n"
            "/* set the owner and radio */\n/* owner: cannot fail */\n"
            "/* @param owner  the id */\n/* the owner is tracked */\n"
            "/* @brief a thing */\n/* T0's FSCI */\n/* the ownership rule */\n"
            "int owner_id;\nint a = 1; /* -EALREADY another owner */\n",
            "mimc/src/y.c": 'int owner = 1;\nconst char *s = "the owner";\n',
            "mimc/tests/t.c": "/* the owner chose it */\n",
        },
    )
    assert out == []


def test_s13_hits_ztest_name(tmp_path):
    out = hits(
        tmp_path,
        "S13",
        {
            "mimc/tests/a/src/t.c": "ZTEST(e2e_p5, test_ok)\nZTEST(e2e, test_p5_x)\n"
            "ZTEST_SUITE(phase3_suite, NULL, NULL, NULL, NULL, NULL)\n"
            "SHELL_TEST(x_p3, case)\nZTEST(e2e, test_fine)\n"
            "int p5_count;\n",
            "apps/nfc_shell/tests/b.c": "ZTEST(shell, test_p7)\n",
        },
    )
    assert [
        ln.split(":")[0:2] for ln in out if flagged([ln], "mimc/tests/a/src/t.c")
    ] == [
        ["mimc/tests/a/src/t.c", "1"],
        ["mimc/tests/a/src/t.c", "2"],
        ["mimc/tests/a/src/t.c", "3"],
        ["mimc/tests/a/src/t.c", "4"],
    ]
    assert flagged(out, "apps/nfc_shell/tests/b.c", 1)


def test_s13_clean_names(tmp_path):
    out = hits(
        tmp_path,
        "S13",
        {
            "mimc/tests/a/src/t.c": "ZTEST(e2e, test_ok)\nZTEST(sha256, test_digest)\n"
            "ZTEST_SUITE(mf_plus, NULL, NULL, NULL, NULL, NULL)\n",
        },
    )
    assert out == []


def test_s13p_hits_p5_test_file(tmp_path):
    out = hits(
        tmp_path,
        "S13P",
        {
            "mimc/tests/x/src/test_p5.c": "int a;\n",
            "mimc/tests/phase3/src/a.c": "int a;\n",
            "mimc/tests/phase3/src/b.c": "int b;\n",
            "apps/nfc_shell/tests/p7_cases.c": "int c;\n",
        },
    )
    assert sorted(ln.split(": ")[0] for ln in out) == [
        "apps/nfc_shell/tests/p7_cases.c:0",
        "mimc/tests/phase3:0",
        "mimc/tests/x/src/test_p5.c:0",
    ]


def test_s13p_clean_names(tmp_path):
    out = hits(
        tmp_path,
        "S13P",
        {
            "mimc/tests/x/src/test_ok.c": "int a;\n",
            "mimc/tests/pair_st25r_bfv/src/a.c": "int a;\n",
            "mimc/src/p5_outside_scope.c": "int a;\n",
        },
    )
    assert out == []


def test_s14_hits_link_to_dropped_doc(tmp_path):
    out = hits(
        tmp_path,
        "S14",
        {
            "scripts/README.md": "See [d](../docs/refactor/DESIGN.md) and "
            "`docs/specs/st25r-driver-gap.md`.\n",
            "mimc/src/core/API.md": "Evidence: `st25r-reqs-report.md`.\n"
            "The UM11495.pdf manual.\n",
        },
    )
    assert flagged(out, "scripts/README.md", 1)
    assert flagged(out, "mimc/src/core/API.md", 1)
    assert flagged(out, "mimc/src/core/API.md", 2)


def test_s14_clean_links(tmp_path):
    out = hits(
        tmp_path,
        "S14",
        {
            "scripts/README.md": "See [d](../docs/ARCHITECTURE.md), "
            "`docs/specs/st25r3916-driver-contract.md`, UM11495 and `my-st25r-driver-gap.md`.\n",
            "docs/refactor/DESIGN.md": "docs/refactor/PLAN.md\n",
            "mimc/src/core/mimc_core.c": "/* docs/refactor/x.md */\n",
        },
    )
    assert out == []


def test_s14_ratchet_fails_only_in_enforced_docs(tmp_path):
    write(tmp_path, {"README.md": "`docs/refactor/DESIGN.md`\n"})
    res = run(tmp_path, "--rule", "S14")
    assert res.returncode == 0, res.stdout
    write(tmp_path, {"scripts/README.md": "`docs/refactor/DESIGN.md`\n"})
    res = run(tmp_path, "--rule", "S14")
    assert res.returncode == 1
    assert "scripts/README.md:1: S14" in res.stdout
    assert "README.md:1: S14" not in res.stdout.replace("scripts/README.md", "")
