# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later
"""Tests for scripts/check_nfc_layers.py (layer rules R1-R17)."""

import importlib.util
import re
import subprocess
import sys
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "check_nfc_layers.py"


def run_checker(root):
    return subprocess.run(
        [sys.executable, str(SCRIPT), "--root", str(root)],
        capture_output=True,
        text=True,
        check=False,
    )


def make_module(
    root, layer, src_text, api=True, defaults=True, kconfig=None, name="x.c"
):
    d = root / "src" / layer
    d.mkdir(parents=True, exist_ok=True)
    (d / name).write_text(src_text)
    if api:
        (d / "API.md").write_text("# API\n")
    if defaults:
        (d / "DEFAULTS.md").write_text("# Defaults\n")
    if kconfig is not None:
        (d / "Kconfig").write_text(kconfig)
    return d


def test_upward_include_flagged(tmp_path):
    root = tmp_path / "mimc"
    make_module(root, "util", '#include "l3/mimc_l3.h"\n')
    res = run_checker(root)
    assert res.returncode == 1
    assert "R1" in res.stdout
    assert "x.c:1:" in res.stdout


def test_same_and_lower_ok(tmp_path):
    root = tmp_path / "mimc"
    make_module(
        root,
        "l3",
        '#include "l3/a.h"\n#include "protocols/mimc_protocols.h"\n#include "util/b.h"\n'
        "#include <mimc/mimc_types.h>\n#include <zephyr/kernel.h>\n"
        "#include <stdint.h>\n",
    )
    res = run_checker(root)
    assert res.returncode == 0, res.stdout
    assert res.stdout == ""


def test_missing_api_md_flagged(tmp_path):
    root = tmp_path / "mimc"
    make_module(root, "util", "int x;\n", api=False)
    res = run_checker(root)
    assert res.returncode == 1
    assert "R2" in res.stdout
    assert "API.md" in res.stdout


def test_kconfig_symbol_not_in_defaults_flagged(tmp_path):
    root = tmp_path / "mimc"
    d = make_module(
        root,
        "l3",
        "int x;\n",
        kconfig="config MIMC_FOO\n\tbool\n\nconfig MIMC_BAR\n\tbool\n",
    )
    (d / "DEFAULTS.md").write_text("MIMC_FOO: default n\n")
    res = run_checker(root)
    assert res.returncode == 1
    assert "R3" in res.stdout
    assert "MIMC_BAR" in res.stdout
    assert "MIMC_FOO" not in res.stdout


def test_shell_include_flagged(tmp_path):
    root = tmp_path / "mimc"
    make_module(root, "device", "#include <zephyr/shell/shell.h>\n")
    res = run_checker(root)
    assert res.returncode == 1
    assert "R4" in res.stdout


def test_relative_upward_include_flagged(tmp_path):
    root = tmp_path / "mimc"
    make_module(root, "util", '#include "../l3/mimc_l3.h"\n')
    res = run_checker(root)
    assert res.returncode == 1
    assert "R1" in res.stdout


def test_peer_layer_include_ok(tmp_path):
    root = tmp_path / "mimc"
    make_module(root, "l3", '#include "l3/other.h"\n#include "../l3/b.h"\n')
    res = run_checker(root)
    assert res.returncode == 0, res.stdout


def test_missing_defaults_md_flagged(tmp_path):
    root = tmp_path / "mimc"
    make_module(root, "l3", "int x;\n")
    assert run_checker(root).returncode == 0
    (root / "src" / "l3" / "DEFAULTS.md").unlink()
    res = run_checker(root)
    assert res.returncode == 1
    assert "l3:1: R2 missing DEFAULTS.md" in res.stdout


def test_kconfig_symbol_with_config_prefix_ok(tmp_path):
    root = tmp_path / "mimc"
    d = make_module(root, "l3", "int x;\n", kconfig="config MIMC_FOO\n\tbool\n")
    (d / "DEFAULTS.md").write_text("| `CONFIG_MIMC_FOO` | n |\n")
    res = run_checker(root)
    assert res.returncode == 0, res.stdout
    assert res.stdout == ""


def test_missing_root_or_src_exits_2(tmp_path):
    res = run_checker(tmp_path / "does_not_exist")
    assert res.returncode == 2
    assert "src" in res.stderr
    root = tmp_path / "mimc"
    root.mkdir()
    res = run_checker(root)
    assert res.returncode == 2
    assert "src" in res.stderr


def test_public_header_private_include_flagged(tmp_path):
    root = tmp_path / "mimc"
    make_module(root, "util", "int x;\n")
    inc = root / "include" / "mimc"
    inc.mkdir(parents=True)
    (inc / "ok.h").write_text(
        "#include <mimc/mimc_types.h>\n#include <zephyr/kernel.h>\n#include <stdint.h>\n"
    )
    (inc / "bad.h").write_text('#include <stdint.h>\n#include "util/mimc_buf.h"\n')
    res = run_checker(root)
    assert res.returncode == 1
    assert "bad.h:2:" in res.stdout
    assert "ok.h" not in res.stdout


# R6: a protocol may include only its own dir and its declared parent's dir
# (iso14443_3a: no parent; mf_ultralight: iso14443_3a).


def test_r6_child_includes_parent_and_own_ok(tmp_path):
    root = tmp_path / "mimc"
    make_module(
        root,
        "protocols/mf_ultralight",
        '#include "protocols/mf_ultralight/mf_ultralight.h"\n'
        '#include "mf_ultralight_i.h"\n'
        '#include "protocols/iso14443_3a/iso14443_3a.h"\n'
        '#include "../iso14443_3a/iso14443_3a_poller.h"\n'
        '#include "util/mimc_buf.h"\n',
    )
    res = run_checker(root)
    assert res.returncode == 0, res.stdout
    assert res.stdout == ""


def test_r6_phase4_isodep_family_parents(tmp_path):
    root = tmp_path / "mimc"
    make_module(
        root,
        "protocols/type4",
        '#include "protocols/type4/type4.h"\n'
        '#include "protocols/iso14443_4a/iso14443_4a.h"\n'
        '#include "util/mimc_apdu.h"\n',
    )
    res = run_checker(root)
    assert res.returncode == 0, res.stdout
    assert res.stdout == ""


def test_r6_type4_includes_ultralight_flagged(tmp_path):
    root = tmp_path / "mimc"
    make_module(
        root, "protocols/type4", '#include "protocols/mf_ultralight/mf_ultralight.h"\n'
    )
    res = run_checker(root)
    assert res.returncode != 0
    assert "R6" in res.stdout


def test_r6_parent_includes_child_flagged(tmp_path):
    root = tmp_path / "mimc"
    make_module(
        root,
        "protocols/iso14443_3a",
        '#include <stdint.h>\n#include "protocols/mf_ultralight/mf_ultralight.h"\n',
    )
    res = run_checker(root)
    assert res.returncode == 1
    assert "R6" in res.stdout
    assert "x.c:2:" in res.stdout


def test_r6_relative_include_of_non_parent_flagged(tmp_path):
    root = tmp_path / "mimc"
    make_module(
        root, "protocols/iso14443_3a", '#include "../mf_ultralight/mf_ultralight.h"\n'
    )
    res = run_checker(root)
    assert res.returncode == 1
    assert "R6" in res.stdout


def test_r6_undeclared_protocol_may_not_include_others(tmp_path):
    root = tmp_path / "mimc"
    make_module(
        root,
        "protocols/felica",
        '#include "protocols/felica/felica.h"\n'
        '#include "protocols/iso14443_3a/iso14443_3a.h"\n',
    )
    res = run_checker(root)
    assert res.returncode == 1
    assert "R6" in res.stdout
    assert "x.c:2:" in res.stdout
    assert "x.c:1:" not in res.stdout


# R6 also covers the public protocol models <mimc/protocols/<p>.h> :
# protocol <p> may include its own and its parent's public model, from
# src/protocols/<p>/ and from include/mimc/protocols/<p>.h.


def test_r6_public_model_of_parent_ok(tmp_path):
    root = tmp_path / "mimc"
    make_module(
        root,
        "protocols/mf_ultralight",
        "#include <mimc/protocols/iso14443_3a.h>\n"
        "#include <mimc/protocols/mf_ultralight.h>\n"
        "#include <mimc/mimc_types.h>\n",
    )
    res = run_checker(root)
    assert res.returncode == 0, res.stdout
    assert res.stdout == ""


def test_r6_public_model_of_child_flagged(tmp_path):
    root = tmp_path / "mimc"
    make_module(
        root,
        "protocols/iso14443_3a",
        "#include <mimc/protocols/iso14443_3a.h>\n"
        "#include <mimc/protocols/mf_ultralight.h>\n",
    )
    res = run_checker(root)
    assert res.returncode == 1
    assert "R6" in res.stdout
    assert "x.c:2:" in res.stdout
    assert "x.c:1:" not in res.stdout


def test_r6_public_model_header_includes_child_flagged(tmp_path):
    root = tmp_path / "mimc"
    make_module(root, "util", "int x;\n")
    inc = root / "include" / "mimc" / "protocols"
    inc.mkdir(parents=True)
    (inc / "mf_ultralight.h").write_text("#include <mimc/protocols/iso14443_3a.h>\n")
    (inc / "iso14443_3a.h").write_text(
        "#include <stdint.h>\n#include <mimc/protocols/mf_ultralight.h>\n"
    )
    res = run_checker(root)
    assert res.returncode == 1
    assert "R6" in res.stdout
    assert "iso14443_3a.h:2:" in res.stdout
    assert "mf_ultralight.h:1:" not in res.stdout


def test_r6_admin_header_is_protocol_mf_desfire(tmp_path):
    root = tmp_path / "mimc"
    make_module(
        root,
        "protocols/mf_desfire",
        "#include <mimc/protocols/mf_desfire_admin.h>\n"
        "#include <mimc/protocols/mf_desfire.h>\n"
        "#include <mimc/protocols/iso14443_4a.h>\n",
    )
    res = run_checker(root)
    assert res.returncode == 0, res.stdout
    assert res.stdout == ""


def test_r6_admin_header_of_other_protocol_flagged(tmp_path):
    root = tmp_path / "mimc"
    make_module(
        root, "protocols/type4", "#include <mimc/protocols/mf_desfire_admin.h>\n"
    )
    res = run_checker(root)
    assert res.returncode == 1
    assert "x.c:1: R6" in res.stdout
    assert "mf_desfire_admin" in res.stdout


def test_r5_public_admin_header_includes(tmp_path):
    root = tmp_path / "mimc"
    make_module(root, "util", "int x;\n")
    inc = root / "include" / "mimc" / "protocols"
    inc.mkdir(parents=True)
    hdr = inc / "mf_desfire_admin.h"
    hdr.write_text(
        "#include <mimc/protocols/mf_desfire.h>\n#include <mimc/mimc_auth.h>\n"
    )
    res = run_checker(root)
    assert res.returncode == 0, res.stdout
    hdr.write_text(
        "#include <mimc/protocols/mf_desfire.h>\n#include <mimc/mimc_auth.h>\n"
        "#include <mimc/protocols/type4.h>\n"
    )
    res = run_checker(root)
    assert res.returncode == 1
    assert "mf_desfire_admin.h:3: R6" in res.stdout


def test_header_protocol_unknown_stem_unchanged(tmp_path):
    root = tmp_path / "mimc"
    make_module(root, "util", "int x;\n")
    inc = root / "include" / "mimc" / "protocols"
    inc.mkdir(parents=True)
    (inc / "foo_bar.h").write_text("#include <mimc/protocols/mf_desfire.h>\n")
    res = run_checker(root)
    assert res.returncode == 1
    assert "foo_bar.h:1: R6" in res.stdout


def test_l3_layer_ranked_between_protocols_and_device(tmp_path):
    root = tmp_path / "mimc"
    make_module(
        root,
        "l3",
        '#include "util/mimc_buf.h"\n#include "protocols/mimc_protocols.h"\n',
    )
    make_module(root, "device", '#include "l3/mimc_l3.h"\n')
    assert run_checker(root).returncode == 0
    make_module(root, "l3", '#include "device/mimc_device_file.h"\n', name="y.c")
    make_module(root, "protocols", '#include "l3/mimc_l3.h"\n', name="z.c")
    res = run_checker(root)
    assert res.returncode == 1
    assert "y.c:1: R1" in res.stdout
    assert "z.c:1: R1" in res.stdout


def test_keys_is_peer_of_device_and_storage(tmp_path):
    """keys/ (L3b, rank 5) uses storage and util; L3 must not use keys."""
    root = tmp_path / "mimc"
    make_module(
        root,
        "keys",
        '#include "storage/mimc_storage.h"\n#include "util/mimc_kv.h"\n'
        '#include "device/mimc_device_x.h"\n',
    )
    assert run_checker(root).returncode == 0
    make_module(root, "l3", '#include "keys/mimc_keys_priv.h"\n', name="y.c")
    res = run_checker(root)
    assert res.returncode == 1
    assert "y.c:1: R1" in res.stdout


def make_app_file(tmp_path, rel, text):
    """A file under <tmp>/apps/ (the default apps dir is <root>/../apps)."""
    p = tmp_path / "apps" / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text)
    return p


def test_r7_app_public_zephyr_libc_and_local_ok(tmp_path):
    root = tmp_path / "mimc"
    make_module(root, "util", "int x;\n")
    (root / "include" / "mimc").mkdir(parents=True)
    (root / "include" / "mimc" / "mimc_device.h").write_text("\n")
    make_app_file(
        tmp_path,
        "nfc_shell/src/shell_nfc.c",
        "#include <errno.h>\n#include <string.h>\n#include <stdint.h>\n"
        "#include <zephyr/shell/shell.h>\n#include <mimc/mimc_device.h>\n"
        '#include "shell_nfc_priv.h"\n',
    )
    make_app_file(
        tmp_path,
        "nfc_shell/tests/src/main.c",
        '#include <zephyr/ztest.h>\n#include "Ntag215_nfc.inc"\n',
    )
    res = run_checker(root)
    assert res.returncode == 0, res.stdout
    assert res.stdout == ""


def test_r7_app_private_layer_include_flagged(tmp_path):
    """apps/** may include only <mimc/...>, Zephyr and libc."""
    root = tmp_path / "mimc"
    make_module(root, "util", "int x;\n")
    make_app_file(
        tmp_path,
        "nfc_shell/src/a.c",
        '#include <stdint.h>\n#include "util/mimc_buf.h"\n',
    )
    make_app_file(tmp_path, "nfc_shell/tests/src/b.c", "#include <protocols/x/y.h>\n")
    make_app_file(
        tmp_path, "nfc_shell/src/c.c", '#include "../../../mimc/src/l3/mimc_l3.h"\n'
    )
    res = run_checker(root)
    assert res.returncode == 1
    assert "a.c:2: R7" in res.stdout
    assert "a.c:1:" not in res.stdout
    assert "b.c:1: R7" in res.stdout
    assert "c.c:1: R7" in res.stdout


def test_r7_app_bare_private_header_name_flagged(tmp_path):
    """A bare quoted name that is a private mimc/src header (reached through an
    extra include path) is still private."""
    root = tmp_path / "mimc"
    d = make_module(root, "keys", "int x;\n")
    (d / "mimc_keys_priv.h").write_text("\n")
    make_app_file(tmp_path, "x/src/main.c", '#include "mimc_keys_priv.h"\n')
    res = run_checker(root)
    assert res.returncode == 1
    assert "main.c:1: R7" in res.stdout


def test_r7_app_unknown_angle_include_flagged(tmp_path):
    root = tmp_path / "mimc"
    make_module(root, "util", "int x;\n")
    make_app_file(
        tmp_path, "x/src/main.c", "#include <mbedtls/aes.h>\n#include <pthread.h>\n"
    )
    res = run_checker(root)
    assert res.returncode == 1
    assert "main.c:1: R7" in res.stdout
    assert "main.c:2: R7" in res.stdout


def test_r7_apps_option_and_missing_apps_dir_ok(tmp_path):
    root = tmp_path / "mimc"
    make_module(root, "util", "int x;\n")
    assert run_checker(root).returncode == 0  # no apps/ dir: nothing to check
    bad = tmp_path / "elsewhere" / "a" / "m.c"
    bad.parent.mkdir(parents=True)
    bad.write_text('#include "util/mimc_buf.h"\n')
    res = subprocess.run(
        [
            sys.executable,
            str(SCRIPT),
            "--root",
            str(root),
            "--apps",
            str(tmp_path / "elsewhere"),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert res.returncode == 1
    assert "m.c:1: R7" in res.stdout


def test_r7_app_nonexistent_public_header_flagged(tmp_path):
    """<mimc/...> from an app must name a real header under <root>/include/."""
    root = tmp_path / "mimc"
    make_module(root, "util", "int x;\n")
    pub = root / "include" / "mimc"
    pub.mkdir(parents=True)
    (pub / "mimc_device.h").write_text("\n")
    make_app_file(
        tmp_path,
        "x/src/main.c",
        '#include <mimc/mimc_device.h>\n#include <mimc/bogus.h>\n#include "mimc/bogus2.h"\n',
    )
    res = run_checker(root)
    assert res.returncode == 1
    assert "main.c:1:" not in res.stdout
    assert "main.c:2: R7" in res.stdout
    assert "main.c:3: R7" in res.stdout


def test_r7_app_build_dirs_skipped(tmp_path):
    root = tmp_path / "mimc"
    make_module(root, "util", "int x;\n")
    for d in ("build", "build-qemu", "twister-out", "twister-out.1"):
        make_app_file(tmp_path, f"x/{d}/gen.c", '#include "util/mimc_buf.h"\n')
    res = run_checker(root)
    assert res.returncode == 0, res.stdout


def test_crypto_in_replay_only_protocol_flagged(tmp_path):
    root = tmp_path / "mimc"
    make_module(root, "protocols/emv", "int x;\nint y = aes_gcm_encrypt(1);\n")
    res = run_checker(root)
    assert res.returncode == 1
    assert "R8" in res.stdout
    assert "x.c:2:" in res.stdout


def test_crypto_include_and_kconfig_select_flagged(tmp_path):
    root = tmp_path / "mimc"
    d = make_module(
        root,
        "protocols/aliro",
        "#include <psa/crypto.h>\n",
        kconfig="config MIMC_ALIRO\n\tbool\n\tselect MBEDTLS\n",
    )
    (d / "DEFAULTS.md").write_text("MIMC_ALIRO\n")
    res = run_checker(root)
    assert res.returncode == 1
    assert "x.c:1: R8" in res.stdout
    assert "Kconfig:3: R8" in res.stdout


def test_crypto_in_comment_cryptogram_and_other_protocol_ok(tmp_path):
    root = tmp_path / "mimc"
    make_module(
        root,
        "protocols/emv",
        "/* no AES, no ECDH:\n * replay only */\n"
        "bool emv_tlv_has_cryptogram(void); // not mbedtls\n",
    )
    make_module(root, "protocols/type4", "int aes_key;\n")
    res = run_checker(root)
    assert res.returncode == 0, res.stdout


def test_crypto_after_double_slash_in_string_flagged(tmp_path):
    # Review F6: a "//" inside a string literal is not a comment, so a crypto
    # name after it on the same line is still seen; a real comment after a
    # string still hides its text.
    root = tmp_path / "mimc"
    make_module(
        root,
        "protocols/aliro",
        'const char *u = "https://x"; int k = hmac_sha256(u);\n'
        'const char *v = "a/*b"; /* aes in a comment */ int ok;\n',
    )
    res = run_checker(root)
    assert res.returncode == 1
    assert "x.c:1: R8" in res.stdout
    assert "x.c:2:" not in res.stdout


# R6 for the added protocols: SLIX is a child of ISO 15693-3.


def test_r6_slix_may_include_iso15693_3(tmp_path):
    root = tmp_path / "mimc"
    make_module(
        root,
        "protocols/slix",
        '#include "protocols/slix/slix.h"\n'
        '#include "protocols/iso15693_3/iso15693_3.h"\n'
        '#include "util/mimc_buf.h"\n',
    )
    res = run_checker(root)
    assert res.returncode == 0, res.stdout
    assert res.stdout == ""


def test_r6_slix_may_not_include_felica(tmp_path):
    root = tmp_path / "mimc"
    make_module(root, "protocols/slix", '#include "protocols/felica/felica.h"\n')
    res = run_checker(root)
    assert res.returncode == 1
    assert "R6" in res.stdout
    assert "x.c:1:" in res.stdout


# R8 for the replay-only protocols.


def test_r8_felica_crypto_fails(tmp_path):
    root = tmp_path / "mimc"
    make_module(root, "protocols/felica", '#include "util/mimc_des.h"\n')
    res = run_checker(root)
    assert res.returncode == 1
    assert "x.c:1: R8" in res.stdout


def test_r8_covers_all_phase5_replay_only_protocols(tmp_path):
    root = tmp_path / "mimc"
    for p in ("iso15693_3", "slix", "iso14443_3b", "iso14443_4b"):
        make_module(root, f"protocols/{p}", "int k = aes_encrypt(1);\n")
    res = run_checker(root)
    assert res.returncode == 1
    for p in ("iso15693_3", "slix", "iso14443_3b", "iso14443_4b"):
        assert f"protocols/{p}/x.c:1: R8" in res.stdout


# R9: Crypto1 stays in mf_classic and util/mimc_crypto1.c.


def test_r9_crypto1_outside_classic_fails(tmp_path):
    root = tmp_path / "mimc"
    make_module(root, "protocols/slix", '#include "util/mimc_crypto1.h"\n')
    make_module(root, "protocols/mf_classic", '#include "util/mimc_crypto1.h"\n')
    make_module(root, "l3", '#include "util/mimc_crypto1.h"\n')
    res = run_checker(root)
    assert res.returncode == 1
    assert "protocols/slix/x.c:1: R9" in res.stdout
    assert "l3/x.c:1: R9" in res.stdout
    assert "protocols/mf_classic/x.c" not in res.stdout


def test_r9_crypto1_allowed_places_ok(tmp_path):
    root = tmp_path / "mimc"
    make_module(root, "protocols/mf_classic", '#include "util/mimc_crypto1.h"\n')
    d = make_module(root, "util", '#include "mimc_crypto1.h"\n', name="mimc_crypto1.c")
    (d / "mimc_crypto1.h").write_text("int mimc_crypto1_x;\n")
    res = run_checker(root)
    assert res.returncode == 0, res.stdout


def test_r9_classic_other_crypto_fails(tmp_path):
    root = tmp_path / "mimc"
    make_module(
        root,
        "protocols/mf_classic",
        '#include "util/mimc_crypto1.h"\nint a = mimc_crypto1_bit(1);\n'
        "#include <mbedtls/aes.h>\n",
    )
    res = run_checker(root)
    assert res.returncode == 1
    assert "x.c:3: R9" in res.stdout
    assert "x.c:1:" not in res.stdout and "x.c:2:" not in res.stdout


# R10: no key-recovery names under src/.


def test_r10_key_recovery_names_fail(tmp_path):
    root = tmp_path / "mimc"
    make_module(root, "protocols/mf_classic", "static void nested_attack(void) {}\n")
    make_module(root, "util", "int mfkey_x;\n", name="y.c")
    make_module(root, "l3", "int darkside_x, hardnested_y, crapto1_z;\n", name="z.c")
    res = run_checker(root)
    assert res.returncode == 1
    assert "mf_classic/x.c:1: R10" in res.stdout
    assert "util/y.c:1: R10" in res.stdout
    assert "l3/z.c:1: R10" in res.stdout


def test_r10_name_in_comment_ok(tmp_path):
    root = tmp_path / "mimc"
    make_module(
        root,
        "protocols/mf_classic",
        "/* no nested or darkside attack here */\n"
        "int x; // no rollback, no dictionary_sweep\n",
    )
    res = run_checker(root)
    assert res.returncode == 0, res.stdout


def test_r10_fires_on_kconfig_only_dir(tmp_path):
    root = tmp_path / "mimc"
    d = root / "src" / "protocols" / "mf_classic"
    d.mkdir(parents=True)
    (d / "Kconfig").write_text("config MIMC_X\n\thelp\n\t  nested attack\n")
    (d / "DEFAULTS.md").write_text("MIMC_X\n")
    res = run_checker(root)
    assert res.returncode == 1
    assert "Kconfig:3: R10" in res.stdout


def test_r10_fires_on_cmakelists_only_dir(tmp_path):
    root = tmp_path / "mimc"
    d = root / "src" / "protocols" / "mf_classic"
    d.mkdir(parents=True)
    (d / "CMakeLists.txt").write_text("add_definitions(-DDARKSIDE)\n")
    res = run_checker(root)
    assert res.returncode == 1
    assert "CMakeLists.txt:1: R10" in res.stdout


def test_r10_fires_on_public_header(tmp_path):
    root = tmp_path / "mimc"
    make_module(root, "util", "int x;\n")
    inc = root / "include" / "mimc"
    inc.mkdir(parents=True)
    (inc / "a.h").write_text("int mfkey_x;\n")
    res = run_checker(root)
    assert res.returncode == 1
    assert "a.h:1: R10" in res.stdout


def test_r10_fires_on_tests_tree_and_comment_ok(tmp_path):
    root = tmp_path / "mimc"
    make_module(root, "util", "int x;\n")
    t = root / "tests" / "t" / "src"
    t.mkdir(parents=True)
    (t / "a.c").write_text("/* mfkey is banned */\nint hardnested_y;\n")
    res = run_checker(root)
    assert res.returncode == 1
    assert "a.c:2: R10" in res.stdout
    assert "a.c:1:" not in res.stdout


def test_r10_dict_anchored(tmp_path):
    root = tmp_path / "mimc"
    make_module(root, "util", "int predict_x; int dict_sweep;\n")
    res = run_checker(root)
    assert res.returncode == 1
    assert "x.c:1: R10 key-recovery name 'dict_'" in res.stdout
    make_module(root, "util", "int predict_x;\n")
    assert run_checker(root).returncode == 0


def test_r9_crypto1_include_from_util_other_fails(tmp_path):
    root = tmp_path / "mimc"
    make_module(root, "util", '#include "util/mimc_crypto1.h"\n', name="other.c")
    res = run_checker(root)
    assert res.returncode == 1
    assert "other.c:1: R9" in res.stdout


def make_proto(root, proto, text, name="p.c"):
    return make_module(root, f"protocols/{proto}", text, name=name)


# R12: the public surface of include/mimc/ is listed in include/mimc/API.md, and
# each function has a caller under apps/ or is library-only with a named test.
API_HEAD = (
    "| Signature | Thread | Ownership | Errors | Caller |\n|---|---|---|---|---|\n"
)


def make_public(root, name, text, api_rows=None):
    pub = root / "include" / "mimc"
    pub.mkdir(parents=True, exist_ok=True)
    (pub / name).write_text(text)
    if api_rows is not None:
        (pub / "API.md").write_text("# API\n\n" + API_HEAD + api_rows)
    return pub


PUB_H = (
    '#ifdef __cplusplus\nextern "C" {\n#endif\n'
    "struct mimc_x { int (*cb)(int a); };\n"
    "typedef int (*mimc_x_cb)(void *ctx);\n"
    "int mimc_foo(struct mimc_x *x,\n\tint b);\n"
    "static inline bool mimc_bar(void)\n{\n\treturn mimc_foo(NULL, 0) == 0;\n}\n"
    "#ifdef __cplusplus\n}\n#endif\n"
)


def test_r12_undocumented_public_function(tmp_path):
    root = tmp_path / "mimc"
    make_module(root, "util", "int x;\n")
    make_public(
        root,
        "a.h",
        PUB_H,
        api_rows="| `int mimc_foo(struct mimc_x *x, int b)` | any | - | - | `nfc info` |\n",
    )
    make_app_file(
        tmp_path, "x/src/main.c", "void m(void) { mimc_foo(0, 0); (void)mimc_bar(); }\n"
    )
    res = run_checker(root)
    assert res.returncode == 1
    assert "a.h:8: R12" in res.stdout and "mimc_bar" in res.stdout
    assert "mimc_foo" not in res.stdout
    assert "mimc_x_cb" not in res.stdout and "'cb'" not in res.stdout


def test_r12_public_function_without_caller(tmp_path):
    root = tmp_path / "mimc"
    make_module(root, "util", "int x;\n")
    tdir = root / "tests" / "suite_a" / "src"
    tdir.mkdir(parents=True)
    (tdir / "t.c").write_text("void t(void) { (void)mimc_bar(); }\n")
    make_public(
        root,
        "a.h",
        PUB_H,
        api_rows=(
            "| `int mimc_foo(struct mimc_x *x, int b)` | any | - | - | `nfc info` |\n"
            "| `bool mimc_bar(void)` | any | - | - | library-only: `mimc/tests/suite_a` |\n"
        ),
    )
    # Only an app test calls mimc_foo: that is not a product caller.
    make_app_file(tmp_path, "x/tests/src/main.c", "void m(void) { mimc_foo(0, 0); }\n")
    res = run_checker(root)
    assert res.returncode == 1
    assert "a.h:6: R12" in res.stdout and "mimc_foo" in res.stdout
    assert "mimc_bar" not in res.stdout
    make_app_file(tmp_path, "x/src/main.c", "void m(void) { mimc_foo(0, 0); }\n")
    assert run_checker(root).returncode == 0
    # library-only must name a test that exists and uses the function.
    make_public(
        root,
        "a.h",
        PUB_H,
        api_rows=(
            "| `int mimc_foo(struct mimc_x *x, int b)` | any | - | - | `nfc info` |\n"
            "| `bool mimc_bar(void)` | any | - | - | library-only: `mimc/tests/nowhere` |\n"
        ),
    )
    res = run_checker(root)
    assert res.returncode == 1
    assert "R12" in res.stdout and "mimc_bar" in res.stdout


def test_r12_row_names_undeclared_function(tmp_path):
    root = tmp_path / "mimc"
    make_module(root, "util", "int x;\n")
    make_public(
        root,
        "a.h",
        "int mimc_foo(void);\nenum mimc_e mimc_e_get(void);\n",
        api_rows=(
            "| `int mimc_foo(void)` | any | - | - | `nfc info` |\n"
            "| `int mimc_gone(void)` | any | - | - | `nfc info` |\n"
            "| `struct mimc_x` | - | - | - | - |\n"
            "| `enum mimc_e mimc_e_get(void)` | any | - | - | `nfc info` |\n"
            "| `typedef int (*mimc_cb)(void *ctx)` | - | - | - | - |\n"
        ),
    )
    make_app_file(
        tmp_path, "x/src/main.c", "void m(void) { mimc_foo(); (void)mimc_e_get(); }\n"
    )
    res = run_checker(root)
    assert res.returncode == 1
    assert "API.md:6: R12" in res.stdout and "mimc_gone" in res.stdout
    assert "mimc_foo" not in res.stdout and "mimc_x" not in res.stdout
    assert "mimc_e_get" not in res.stdout and "'int'" not in res.stdout


# R13: no test seam in a public header; test Kconfig depends on ZTEST.
def test_r13_test_seam_in_public_header(tmp_path):
    root = tmp_path / "mimc"
    make_module(root, "util", "int x;\n")
    make_public(root, "ok.h", "/* not for ZTEST or MOCK use */\nstruct mimc_y;\n")
    make_public(root, "a.h", "#if defined(CONFIG_ZTEST)\nstruct mimc_z;\n#endif\n")
    make_public(
        root,
        "b.h",
        '#ifndef B_H\n#define MIMC_DEVICE_TEST_STREAM_KEY "k"\n'
        "struct mimc_MOCK_state;\nint FAKE_x;\n#endif\n",
    )
    res = run_checker(root)
    assert res.returncode == 1
    assert "a.h:1: R13" in res.stdout
    assert "b.h:2: R13" in res.stdout
    assert "b.h:3: R13" in res.stdout
    assert "b.h:4: R13" in res.stdout
    assert "ok.h" not in res.stdout


def test_r13_test_kconfig_without_ztest(tmp_path):
    root = tmp_path / "mimc"
    make_module(
        root,
        "util",
        "int x;\n",
        kconfig=(
            'config MIMC_A_TEST_HOOKS\n\tbool "a"\n\tdepends on ZTEST && MIMC_A\n\n'
            'config MIMC_B_TEST_STREAM\n\tbool "b"\n\tdepends on MIMC_A\n\n'
            'config MIMC_FAKE_RADIO\n\tbool "c"\n\n'
            'config MIMC_D_FAKE\n\tbool "d"\n\tdepends on ZTEST\n\n'
            'config MIMC_E_TEST\n\tbool "e"\n\thelp\n\t  depends on ZTEST in a test.\n'
        ),
    )
    (root / "src" / "util" / "DEFAULTS.md").write_text(
        "MIMC_A_TEST_HOOKS MIMC_B_TEST_STREAM MIMC_FAKE_RADIO MIMC_D_FAKE MIMC_E_TEST\n"
    )
    res = run_checker(root)
    assert res.returncode == 1
    assert "Kconfig:5: R13" in res.stdout and "MIMC_B_TEST_STREAM" in res.stdout
    assert "Kconfig:9: R13" in res.stdout and "MIMC_FAKE_RADIO" in res.stdout
    assert "MIMC_A_TEST_HOOKS" not in res.stdout
    assert "MIMC_D_FAKE" not in res.stdout
    assert "Kconfig:16: R13" in res.stdout and "MIMC_E_TEST" in res.stdout


# R14: a backticked name( in a module's API.md is declared in the module's
# headers or include/mimc.
def test_r14_stale_api_md_name(tmp_path):
    root = tmp_path / "mimc"
    d = make_module(root, "util", "int x;\n")
    (d / "u.h").write_text("int mimc_here(void);\n#define MIMC_MAC(x) (x)\n")
    make_public(
        root,
        "a.h",
        "int mimc_pub(void);\n",
        api_rows=("| `int mimc_pub(void)` | any | - | - | `nfc info` |\n"),
    )
    make_app_file(tmp_path, "x/src/main.c", "void m(void) { mimc_pub(); }\n")
    (d / "API.md").write_text(
        "# util\n\n`mimc_here()` and `mimc_pub(void)` and `MIMC_MAC(1)` and `mimc_here`.\n"
        "Gone: `int mimc_gone(int a)`.\n\n```c\nk_sleep(K_MSEC(1));\n```\n"
    )
    res = run_checker(root)
    assert res.returncode == 1
    assert "API.md:4: R14" in res.stdout and "mimc_gone" in res.stdout
    assert "mimc_here" not in res.stdout and "mimc_pub" not in res.stdout
    assert "MIMC_MAC" not in res.stdout and "k_sleep" not in res.stdout


def test_r14_names_resolve_through_visible_layers_only(tmp_path):
    root = tmp_path / "mimc"
    u = make_module(root, "util", "int x;\n")
    (u / "u.h").write_text("int mimc_util_x(void);\n")
    c = make_module(root, "l3", "int x;\n")
    (c / "c.h").write_text("int mimc_l3_x(void);\n")
    (c / "API.md").write_text("`mimc_util_x()` from a lower layer.\n")
    (u / "API.md").write_text("`mimc_l3_x()` is a higher layer.\n")
    res = run_checker(root)
    assert "util/API.md:1: R14" in res.stdout and "mimc_l3_x" in res.stdout
    assert "l3/API.md" not in res.stdout


def test_r7_app_test_may_include_private_test_seam(tmp_path):
    root = tmp_path / "mimc"
    make_module(root, "util", "int x;\n")
    make_module(root, "device", "int x;\n", name="mimc_device_test.h")
    make_app_file(
        tmp_path, "x/tests/src/main.c", '#include "device/mimc_device_test.h"\n'
    )
    make_app_file(tmp_path, "x/src/main.c", '#include "device/mimc_device_test.h"\n')
    res = run_checker(root)
    assert res.returncode == 1
    assert "src/main.c:1: R7" in res.stdout
    assert "tests/src/main.c" not in res.stdout


# R17: every public header has an owner rank; a file under src/<layer>/ does not
# include a public header ranked above its layer; a public function of rank 4-6
# is not defined in a lower directory.
REPO_ROOT = Path(__file__).resolve().parents[2]
REPO_NFC = REPO_ROOT / "mimc"
TAP_ROW = "| `bool mimc_tap_get(void)` | any | - | - | `nfc info` |\n"


def r17_line(root, rel, lineno, text):
    return f"{root / 'src' / rel}:{lineno}: R17 {text}\n"


def test_r17_util_includes_l3_header_flagged(tmp_path):
    root = tmp_path / "mimc"
    make_public(root, "mimc_radio.h", "struct mimc_radio_x;\n")
    make_module(root, "util", "#include <mimc/mimc_radio.h>\n")
    res = run_checker(root)
    assert res.returncode == 1
    assert res.stdout == r17_line(
        root,
        "util/x.c",
        1,
        "<mimc/mimc_radio.h> belongs to rank 4 (l3), above util",
    )


def test_r17_protocols_lower_headers_ok(tmp_path):
    root = tmp_path / "mimc"
    for name in ("mimc_write_types.h", "mimc_auth.h", "mimc_types.h", "mimc_device.h"):
        make_public(root, name, "struct mimc_t;\n")
    (root / "include" / "mimc" / "protocols").mkdir()
    (root / "include" / "mimc" / "protocols" / "mf_classic.h").write_text(
        "struct mimc_mfc;\n"
    )
    make_module(
        root,
        "protocols/mf_classic",
        "#include <mimc/mimc_write_types.h>\n#include <mimc/mimc_auth.h>\n"
        "#include <mimc/mimc_types.h>\n#include <mimc/mimc_device.h>\n"
        "#include <mimc/protocols/mf_classic.h>\n",
    )
    make_module(root, "util", "#include <mimc/mimc_types.h>\n")
    res = run_checker(root)
    assert res.returncode == 0, res.stdout
    assert res.stdout == ""


def test_r17_protocols_include_writer_flagged(tmp_path):
    root = tmp_path / "mimc"
    make_public(root, "mimc_types.h", "struct mimc_t;\n")
    make_public(root, "mimc_writer.h", "struct mimc_writer_x;\n")
    make_module(
        root,
        "protocols/mf_classic",
        "#include <mimc/mimc_types.h>\n#include <mimc/mimc_writer.h>\n",
    )
    res = run_checker(root)
    assert res.returncode == 1
    assert res.stdout == r17_line(
        root,
        "protocols/mf_classic/x.c",
        2,
        "<mimc/mimc_writer.h> belongs to rank 4 (l3), above protocols",
    )
    assert "x.c:1" not in res.stdout


def test_r17_device_may_include_keys_l3_may_not(tmp_path):
    root = tmp_path / "mimc"
    make_public(root, "mimc_keys.h", "struct mimc_keys_x;\n")
    make_module(root, "device", "#include <mimc/mimc_keys.h>\n")
    make_module(root, "l3", "#include <mimc/mimc_keys.h>\n")
    res = run_checker(root)
    assert res.returncode == 1
    assert res.stdout == r17_line(
        root,
        "l3/x.c",
        1,
        "<mimc/mimc_keys.h> belongs to rank 5 (device/storage/keys), above l3",
    )


def test_r17_public_header_without_rank(tmp_path):
    root = tmp_path / "mimc"
    make_module(root, "util", "int x;\n")
    make_public(root, "mimc_newthing.h", "struct mimc_n;\n")
    make_public(root, "a.h", "struct a;\n")
    res = run_checker(root)
    assert res.returncode == 1
    assert res.stdout == (
        f"{root / 'include' / 'mimc' / 'mimc_newthing.h'}:1: R17 "
        "<mimc/mimc_newthing.h> has no owner rank\n"
    )
    assert "a.h" not in res.stdout


def test_r17_home_rule_flags_util_definition(tmp_path):
    root = tmp_path / "mimc"
    make_public(root, "mimc_radio.h", "bool mimc_tap_get(void);\n", api_rows=TAP_ROW)
    make_app_file(tmp_path, "x/src/main.c", "void m(void) { (void)mimc_tap_get(); }\n")
    low = make_module(root, "util", "bool mimc_tap_get(void)\n{\n\treturn false;\n}\n")
    res = run_checker(root)
    assert res.returncode == 1
    assert res.stdout == r17_line(
        root,
        "util/x.c",
        1,
        "mimc_tap_get is declared in <mimc/mimc_radio.h> (rank 4) but defined in util",
    )
    (low / "x.c").unlink()
    make_module(root, "l3", "bool mimc_tap_get(void)\n{\n\treturn false;\n}\n")
    res = run_checker(root)
    assert res.returncode == 0, res.stdout
    assert res.stdout == ""


def test_r17_home_rule_ignores_calls_and_declarations(tmp_path):
    root = tmp_path / "mimc"
    make_public(root, "mimc_radio.h", "bool mimc_tap_get(void);\n", api_rows=TAP_ROW)
    make_app_file(tmp_path, "x/src/main.c", "void m(void) { (void)mimc_tap_get(); }\n")
    make_module(
        root,
        "util",
        "int g(void)\n{\n\treturn mimc_tap_get();\n}\nbool mimc_tap_get(void);\n"
        "/* bool mimc_tap_get(void) { } */\n"
        "/*\nbool mimc_tap_get(void) { }\n*/\n"
        "int h(void)\n{\n\tbool mimc_tap_get(void) {\n\t}\n}\n",
    )
    res = run_checker(root)
    assert res.returncode == 0, res.stdout
    assert res.stdout == ""


def test_r17_protocols_header_has_rank_three(tmp_path):
    root = tmp_path / "mimc"
    make_public(root, "mimc_types.h", "struct mimc_t;\n")
    (root / "include" / "mimc" / "protocols").mkdir()
    (root / "include" / "mimc" / "protocols" / "mf_classic.h").write_text(
        "struct mimc_mfc;\n"
    )
    make_module(root, "util", "#include <mimc/protocols/mf_classic.h>\n")
    res = run_checker(root)
    assert res.returncode == 1
    assert res.stdout == r17_line(
        root,
        "util/x.c",
        1,
        "<mimc/protocols/mf_classic.h> belongs to rank 3 (protocols), above util",
    )


def test_r17_quoted_include_is_not_r17s(tmp_path):
    root = tmp_path / "mimc"
    make_public(root, "mimc_radio.h", "struct mimc_radio_x;\n")
    make_module(root, "util", '#include "mimc/mimc_radio.h"\n')
    res = run_checker(root)
    assert res.returncode == 0, res.stdout
    assert res.stdout == ""


def test_r17_real_tree_clean():
    res = run_checker(REPO_NFC)
    assert res.returncode == 0, res.stdout
    assert res.stdout == ""


# R16: L4 (src/svc/) sees public headers only. R12 extended: a
# call under src/svc/ is a caller. R17: mimc_svc.h is rank 6.
R16_TAIL = (
    "(only <mimc/...> without protocols, Zephyr, libc and this directory's headers)"
)


def r16_public(root, *names):
    """Empty public headers (and protocols/mf_classic.h) for the R16 fixtures."""
    for name in names:
        make_public(root, name, "struct mimc_t;\n")
    (root / "include" / "mimc" / "protocols").mkdir(parents=True, exist_ok=True)
    (root / "include" / "mimc" / "protocols" / "mf_classic.h").write_text(
        "struct mimc_mfc;\n"
    )


def test_r16_svc_private_and_protocol_includes_flagged(tmp_path):
    root = tmp_path / "mimc"
    r16_public(root, "mimc_poller.h")
    make_module(
        root,
        "svc",
        "#include <mimc/mimc_poller.h>\n#include <mimc/protocols/mf_classic.h>\n"
        '#include "util/mimc_buf.h"\n#include "device/mimc_device_x.h"\n'
        '#include "../l3/x.h"\n',
    )
    res = run_checker(root)
    f = root / "src" / "svc" / "x.c"
    assert res.returncode == 1
    assert res.stdout == "".join(
        f"{f}:{n}: R16 svc includes '{inc}' {R16_TAIL}\n"
        for n, inc in (
            (2, "mimc/protocols/mf_classic.h"),
            (3, "util/mimc_buf.h"),
            (4, "device/mimc_device_x.h"),
            (5, "../l3/x.h"),
        )
    )
    assert "x.c:1:" not in res.stdout


def test_r16_svc_allowed_includes_ok(tmp_path):
    root = tmp_path / "mimc"
    r16_public(root, "mimc_poller.h", "mimc_keys.h", "mimc_svc.h")
    make_module(
        root,
        "svc",
        "#include <mimc/mimc_poller.h>\n#include <mimc/mimc_keys.h>\n"
        "#include <mimc/mimc_svc.h>\n#include <zephyr/kernel.h>\n"
        '#include <errno.h>\n#include <stdint.h>\n#include "svc_priv.h"\n',
    )
    res = run_checker(root)
    assert res.returncode == 0, res.stdout
    assert res.stdout == ""


def test_r16_svc_unknown_nfc_header_flagged(tmp_path):
    root = tmp_path / "mimc"
    r16_public(root, "mimc_poller.h")
    make_module(root, "svc", "#include <mimc/bogus.h>\n#include <mbedtls/sha256.h>\n")
    res = run_checker(root)
    f = root / "src" / "svc" / "x.c"
    assert res.returncode == 1
    assert res.stdout == (
        f"{f}:1: R16 svc includes 'mimc/bogus.h' {R16_TAIL}\n"
        f"{f}:2: R16 svc includes 'mbedtls/sha256.h' {R16_TAIL}\n"
    )


def test_r16_only_applies_to_svc(tmp_path):
    root = tmp_path / "mimc"
    r16_public(root, "mimc_poller.h")
    make_module(
        root,
        "l3",
        "#include <mimc/mimc_poller.h>\n#include <mimc/protocols/mf_classic.h>\n"
        '#include "util/mimc_buf.h"\n#include "protocols/mimc_protocols.h"\n'
        '#include "../l3/x.h"\n',
    )
    res = run_checker(root)
    assert res.returncode == 0, res.stdout
    assert res.stdout == ""
    make_module(root, "l3", '#include "svc/svc_priv.h"\n')
    res = run_checker(root)
    assert res.returncode == 1
    assert res.stdout == (
        f"{root / 'src' / 'l3' / 'x.c'}:1: R1 upward include 'svc/svc_priv.h' "
        "from layer 'l3'\n"
    )


def test_r17_svc_header_rank_six(tmp_path):
    root = tmp_path / "mimc"
    r16_public(root, "mimc_svc.h", "mimc_keys.h")
    make_module(root, "l3", "#include <mimc/mimc_svc.h>\n")
    make_module(root, "svc", "#include <mimc/mimc_keys.h>\n")
    res = run_checker(root)
    assert res.returncode == 1
    assert res.stdout == r17_line(
        root, "l3/x.c", 1, "<mimc/mimc_svc.h> belongs to rank 6 (svc), above l3"
    )
    assert "svc/x.c" not in res.stdout


R12_SVC_ROWS = (
    "| `int mimc_foo(struct mimc_x *x, int b)` | any | - | - | `nfc info` |\n"
    "| `bool mimc_bar(void)` | any | - | - | `nfc info` |\n"
)


def r12_line(root, lineno, name):
    return (
        f"{root / 'include' / 'mimc' / 'a.h'}:{lineno}: R12 public '{name}' has no "
        "caller under apps/ or src/svc/ and no library-only row naming its test\n"
    )


def test_r12_svc_caller_counts(tmp_path):
    root = tmp_path / "mimc"
    make_public(root, "a.h", PUB_H, api_rows=R12_SVC_ROWS)
    make_module(root, "svc", "void s(void) { (void)mimc_foo(0, 0); }\n")
    res = run_checker(root)
    assert res.returncode == 1
    assert res.stdout == r12_line(root, 8, "mimc_bar")
    # The call only in a comment of the svc file: not a caller.
    make_module(root, "svc", "/* mimc_foo(0, 0) */\nvoid s(void) { }\n")
    res = run_checker(root)
    assert res.returncode == 1
    assert res.stdout == r12_line(root, 6, "mimc_foo") + r12_line(root, 8, "mimc_bar")
    # The call only in a lower layer: not a caller either.
    make_module(root, "l3", "void y(void) { (void)mimc_foo(0, 0); }\n", name="y.c")
    res = run_checker(root)
    assert res.returncode == 1
    assert res.stdout == r12_line(root, 6, "mimc_foo") + r12_line(root, 8, "mimc_bar")


def test_r12_message_names_svc(tmp_path):
    root = tmp_path / "mimc"
    make_module(root, "util", "int x;\n")
    make_public(
        root,
        "a.h",
        "int mimc_foo(void);\n",
        api_rows="| `int mimc_foo(void)` | any | - | - | `nfc info` |\n",
    )
    res = run_checker(root)
    assert res.returncode == 1
    assert res.stdout == (
        f"{root / 'include' / 'mimc' / 'a.h'}:1: R12 public 'mimc_foo' has no caller "
        "under apps/ or src/svc/ and no library-only row naming its test\n"
    )


def test_real_tree_clean_with_svc():
    svc = REPO_NFC / "src" / "svc"
    assert re.search(r"^config MIMC_SVC$", (svc / "Kconfig").read_text(), flags=re.M), (
        f"{REPO_NFC.name}/src/svc/Kconfig must declare MIMC_SVC"
    )
    res = run_checker(REPO_NFC)
    assert res.returncode == 0, res.stdout
    assert res.stdout == ""


# Follow-ups of the review of the layer rules. The expected table is pinned here, not read
# from the checker, so a rank changed in the checker fails the test.
EXPECTED_HEADER_RANK = {
    "mimc_types.h": 0,
    "mimc_ndef_build.h": 0,
    "mimc_protocol.h": 3,
    "mimc_protocol_list.h": 3,
    "mimc_auth.h": 3,
    "mimc_file.h": 3,
    "mimc_device.h": 3,
    "mimc_write_types.h": 3,
    "mimc_radio.h": 4,
    "mimc_detect.h": 4,
    "mimc_poller.h": 4,
    "mimc_listener.h": 4,
    "mimc_writer.h": 4,
    "mimc_desfire_admin.h": 4,
    "mimc_keys.h": 5,
    "mimc_svc.h": 6,
}
# One module directory per rank, and the name R17 prints for the owner of a rank.
LAYER_OF_RANK = {
    0: "util",
    3: "protocols/mf_desfire",
    4: "l3",
    5: "device",
    6: "svc",
}
OWNER_OF_RANK = {0: "util", 3: "protocols", 4: "l3", 5: "device/storage/keys", 6: "svc"}


@pytest.mark.parametrize("header", sorted(EXPECTED_HEADER_RANK))
def test_r17_every_table_rank_is_pinned(tmp_path, header):
    rank = EXPECTED_HEADER_RANK[header]
    root = tmp_path / "mimc"
    make_public(root, header, "struct mimc_t;\n")
    equal = LAYER_OF_RANK[rank]
    make_module(root, equal, f"#include <mimc/{header}>\n")
    expected = ""
    if rank > 0:
        lower = LAYER_OF_RANK[max(r for r in LAYER_OF_RANK if r < rank)]
        make_module(root, lower, f"#include <mimc/{header}>\n")
        expected = r17_line(
            root,
            f"{lower}/x.c",
            1,
            f"<mimc/{header}> belongs to rank {rank} ({OWNER_OF_RANK[rank]}), "
            f"above {lower.split('/')[0]}",
        )
    res = run_checker(root)
    assert res.stdout == expected
    assert res.returncode == (1 if expected else 0)


def test_r17_home_rule_exclusions(tmp_path):
    root = tmp_path / "mimc"
    make_public(root, "a.h", "struct a;\n")
    make_public(root, "ok.h", "struct ok;\n")
    make_public(
        root,
        "mimc_device.h",
        "int mimc_device_save(const struct mimc_device *dev, const char *name);\n",
    )
    make_public(
        root,
        "mimc_radio.h",
        "bool mimc_tap_get(void);\n",
        api_rows=(
            "| `int mimc_device_save(const struct mimc_device *dev, const char *name)` "
            "| any | - | - | `nfc save` |\n" + TAP_ROW
        ),
    )
    (root / "include" / "mimc" / "extra").mkdir(parents=True)
    (root / "include" / "mimc" / "extra" / "e.h").write_text("struct e;\n")
    make_app_file(
        tmp_path,
        "x/src/main.c",
        "void m(void) { (void)mimc_device_save(0, 0); (void)mimc_tap_get(); }\n",
    )
    # (a) a rank 3 header's function may be defined in its own or a lower layer.
    make_module(
        root,
        "protocols/mf_classic",
        "int mimc_device_save(const struct mimc_device *dev, const char *name)\n"
        "{\n\treturn 0;\n}\n",
    )
    make_module(
        root,
        "util",
        "int mimc_device_save(const struct mimc_device *dev, const char *name)\n"
        "{\n\treturn 0;\n}\n",
        name="dev.c",
    )
    # (b) a .h holding a static inline definition is not a home definition.
    make_module(
        root,
        "util",
        "static inline bool mimc_tap_get(void)\n{\n\treturn false;\n}\n",
        name="x.h",
    )
    res = run_checker(root)
    e_h = root / "include" / "mimc" / "extra" / "e.h"
    assert res.returncode == 1
    assert res.stdout == f"{e_h}:1: R17 <mimc/extra/e.h> has no owner rank\n"


def test_r12_svc_function_needs_an_app_caller(tmp_path):
    root = tmp_path / "mimc"
    row = "| `int mimc_svc_foo(int a)` | any | - | - | `nfc info` |\n"
    make_public(root, "mimc_svc.h", "int mimc_svc_foo(int a);\n", api_rows=row)
    make_module(root, "svc", "int mimc_svc_foo(int a) { return a; }\n")
    make_module(root, "svc", "int g(void) { return mimc_svc_foo(1); }\n", name="y.c")
    no_caller = (
        f"{root / 'include' / 'mimc' / 'mimc_svc.h'}:1: R12 public 'mimc_svc_foo' has "
        "no caller under apps/ or src/svc/ and no library-only row naming its test\n"
    )
    # A service is not its own caller: its definition and a call from a second
    # svc file do not count.
    res = run_checker(root)
    assert res.returncode == 1
    assert res.stdout == no_caller
    # An app caller does.
    app = make_app_file(
        tmp_path, "x/src/main.c", "void m(void) { (void)mimc_svc_foo(0); }\n"
    )
    res = run_checker(root)
    assert res.returncode == 0, res.stdout
    assert res.stdout == ""
    # So does a library-only row naming a test directory that uses it.
    app.unlink()
    tdir = root / "tests" / "suite_a" / "src"
    tdir.mkdir(parents=True)
    (tdir / "t.c").write_text("void t(void) { (void)mimc_svc_foo(0); }\n")
    make_public(
        root,
        "mimc_svc.h",
        "int mimc_svc_foo(int a);\n",
        api_rows=(
            "| `int mimc_svc_foo(int a)` | any | - | - | library-only: "
            "`mimc/tests/suite_a` |\n"
        ),
    )
    res = run_checker(root)
    assert res.returncode == 0, res.stdout
    assert res.stdout == ""


def test_r17_pinned_table_has_the_checkers_headers():
    spec = importlib.util.spec_from_file_location("check_nfc_layers", SCRIPT)
    checker = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(checker)
    assert set(EXPECTED_HEADER_RANK) == set(checker.PUBLIC_HEADER_RANK)


# ---- R15: a protocol's Kconfig symbol and model members stay out of the layers above ----


def r15_line(path, lineno, how, text):
    return (
        f"{path}:{lineno}: R15 {how} protocol '{text}' outside the protocol layer and the "
        f"list headers (mimc_protocol_list*.h)\n"
    )


def test_r15_protocol_symbol_outside_dir(tmp_path):
    root = tmp_path / "mimc"
    make_module(
        root, "l3", "int a;\n#if defined(CONFIG_MIMC_MF_PLUS)\nint b;\n#endif\n"
    )
    res = run_checker(root)
    assert res.returncode == 1
    assert res.stdout == r15_line(
        root / "src" / "l3" / "x.c", 2, "names", "CONFIG_MIMC_MF_PLUS"
    )


def test_r15_app_data_member(tmp_path):
    root = tmp_path / "mimc"
    make_module(root, "util", "int x;\n")
    app = make_app_file(
        tmp_path,
        "x/src/a.c",
        "int f(const struct mimc_card *dev)\n{\n\treturn dev.data.mf_ultralight.type;\n}\n",
    )
    res = run_checker(root)
    assert res.returncode == 1
    assert res.stdout == r15_line(app, 3, "reads", ".data.mf_ultralight")


def test_r15_svc_data_member_and_arrow(tmp_path):
    root = tmp_path / "mimc"
    make_module(
        root, "svc", "int f(struct mimc_card *d) { return d->data.mf_classic.type; }\n"
    )
    res = run_checker(root)
    assert res.returncode == 1
    assert res.stdout == r15_line(
        root / "src" / "svc" / "x.c", 1, "reads", "->data.mf_classic"
    )


def test_r15_app_symbol_flagged_and_app_tests_exempt(tmp_path):
    root = tmp_path / "mimc"
    make_module(root, "util", "int x;\n")
    app = make_app_file(
        tmp_path, "x/src/a.c", "#ifdef CONFIG_MIMC_TYPE4\nint t4;\n#endif\n"
    )
    make_app_file(
        tmp_path,
        "x/tests/src/t.c",
        "#ifdef CONFIG_MIMC_TYPE4\nint d = a.data.type4.x;\n#endif\n",
    )
    res = run_checker(root)
    assert res.returncode == 1
    assert res.stdout == r15_line(app, 1, "names", "CONFIG_MIMC_TYPE4")


def test_r15_clean_twins(tmp_path):
    root = tmp_path / "mimc"
    sym = "#if defined(CONFIG_MIMC_MF_PLUS)\nint a;\n#endif\n"
    # in the protocol's own directory, and in any file of the protocol layer
    make_module(root, "protocols/mf_plus", sym)
    make_module(root, "protocols", sym, name="mimc_protocols.c")
    # a symbol that only starts with a protocol's (a ceiling, a feature), a comment, a string
    make_module(
        root,
        "l3",
        "/* CONFIG_MIMC_MF_PLUS is named here */\n"
        "int a = CONFIG_MIMC_MF_PLUS_KEYS_MAX;\n"
        '// CONFIG_MIMC_TYPE4 too\nconst char *s = "x";\n',
    )
    # the model members are read freely below the apps and svc layers
    make_module(
        root,
        "device",
        "int f(struct mimc_card *d) { return d->data.mf_classic.type; }\n",
    )
    inc = root / "include" / "mimc"
    (inc / "protocols").mkdir(parents=True)
    (inc / "mimc_protocol_list.h").write_text(sym)
    (inc / "protocols" / "mf_plus.h").write_text(sym)
    res = run_checker(root)
    assert res.returncode == 0, res.stdout
    assert "R15" not in res.stdout


def test_r15_symbol_in_a_public_header_outside_the_list_flagged(tmp_path):
    root = tmp_path / "mimc"
    make_module(root, "util", "int x;\n")
    inc = root / "include" / "mimc"
    inc.mkdir(parents=True)
    (inc / "mimc_other.h").write_text(
        "#if defined(CONFIG_MIMC_MF_CLASSIC)\nint k;\n#endif\n"
    )
    res = run_checker(root)
    assert (
        r15_line(inc / "mimc_other.h", 1, "names", "CONFIG_MIMC_MF_CLASSIC")
        in res.stdout
    )


def test_r15_exceptions_are_matched_by_path_end(tmp_path, monkeypatch):
    spec = importlib.util.spec_from_file_location("check_nfc_layers_r15", SCRIPT)
    checker = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(checker)
    root = tmp_path / "mimc"
    make_module(root, "l3", "#if defined(CONFIG_MIMC_SLIX)\nint a;\n#endif\n")
    found = []
    checker.check_protocol_symbols(root, tmp_path / "apps", found)
    assert len(found) == 1
    monkeypatch.setitem(checker.R15_EXCEPTIONS, "src/l3/x.c", "the reason")
    found = []
    checker.check_protocol_symbols(root, tmp_path / "apps", found)
    assert found == []


# ---- the library's own names: dir, include dir, identifier prefix, file stems and
# Kconfig prefix are all mimc ----

LIBS = ("mimc",)
KCONFIG_OF = {"mimc": "MIMC"}


def lib_public(root, lib, name, text, api_rows=None):
    """A public header include/<lib>/<name> (and its API.md rows)."""
    pub = root / "include" / lib
    pub.mkdir(parents=True, exist_ok=True)
    (pub / name).write_text(text)
    if api_rows is not None:
        (pub / "API.md").write_text("# API\n\n" + API_HEAD + api_rows)
    return pub


@pytest.mark.parametrize("lib", LIBS)
def test_rename_r17_unranked_public_header_flagged(tmp_path, lib):
    root = tmp_path / lib
    make_module(root, "util", "int x;\n")
    lib_public(root, lib, f"{lib}_x.h", "struct t;\n")
    lib_public(root, lib, f"{lib}_types.h", "struct t2;\n")
    res = run_checker(root)
    assert res.returncode == 1
    assert res.stdout == (
        f"{root / 'include' / lib / (lib + '_x.h')}:1: R17 "
        f"<{lib}/{lib}_x.h> has no owner rank\n"
    )


@pytest.mark.parametrize("lib", LIBS)
def test_rename_r17_util_includes_l3_header_flagged(tmp_path, lib):
    root = tmp_path / lib
    lib_public(root, lib, f"{lib}_radio.h", "struct t;\n")
    make_module(root, "util", f"#include <{lib}/{lib}_radio.h>\n")
    res = run_checker(root)
    assert res.returncode == 1
    assert res.stdout == r17_line(
        root,
        "util/x.c",
        1,
        f"<{lib}/{lib}_radio.h> belongs to rank 4 (l3), above util",
    )


@pytest.mark.parametrize("lib", LIBS)
def test_rename_r17_home_rule_flags_util_definition(tmp_path, lib):
    root = tmp_path / lib
    lib_public(
        root,
        lib,
        f"{lib}_keys.h",
        f"int {lib}_keys_x(void);\n",
        api_rows=f"| `int {lib}_keys_x(void)` | any | - | - | `nfc info` |\n",
    )
    make_module(root, "util", f"int {lib}_keys_x(void)\n{{\n\treturn 0;\n}}\n")
    res = run_checker(root)
    assert f"x.c:1: R17 {lib}_keys_x is declared in <{lib}/{lib}_keys.h> (rank 5)" in (
        res.stdout
    )


@pytest.mark.parametrize("lib", LIBS)
def test_rename_r16_svc_protocol_include_flagged_public_ok(tmp_path, lib):
    root = tmp_path / lib
    lib_public(root, lib, f"{lib}_poller.h", "struct t;\n")
    (root / "include" / lib / "protocols").mkdir()
    (root / "include" / lib / "protocols" / "x.h").write_text("struct u;\n")
    make_module(
        root,
        "svc",
        f"#include <{lib}/{lib}_poller.h>\n#include <{lib}/protocols/x.h>\n",
    )
    res = run_checker(root)
    f = root / "src" / "svc" / "x.c"
    assert res.returncode == 1
    assert res.stdout == (
        f"{f}:2: R16 svc includes '{lib}/protocols/x.h' (only <{lib}/...> without "
        f"protocols, Zephyr, libc and this directory's headers)\n"
    )


@pytest.mark.parametrize("lib", LIBS)
def test_rename_r14_api_md_name_without_declaration_flagged(tmp_path, lib):
    root = tmp_path / lib
    d = make_module(root, "util", "int x;\n")
    (d / "u.h").write_text(f"int {lib}_here(void);\n")
    (d / "API.md").write_text(
        f"# util\n\n`{lib}_here()` and `int {lib}_gone(int a)`.\n"
    )
    res = run_checker(root)
    assert res.returncode == 1
    assert res.stdout == (
        f"{d / 'API.md'}:3: R14 '{lib}_gone(' is not declared in this module's "
        f"headers or include/{lib}\n"
    )


@pytest.mark.parametrize("lib", LIBS)
def test_rename_r12_row_without_function_flagged(tmp_path, lib):
    root = tmp_path / lib
    make_module(root, "util", "int x;\n")
    lib_public(
        root,
        lib,
        "a.h",
        f"int {lib}_foo(void);\n",
        api_rows=f"| `int {lib}_foo(void)` | any | - | - | `nfc info` |\n",
    )
    res = run_checker(root)
    assert res.returncode == 1
    assert res.stdout == (
        f"{root / 'include' / lib / 'a.h'}:1: R12 public '{lib}_foo' has no caller "
        f"under apps/ or src/svc/ and no library-only row naming its test\n"
    )
    (root / "include" / lib / "API.md").write_text(
        "# API\n\n"
        + API_HEAD
        + f"| `int {lib}_bar(void)` | any | - | - | `nfc info` |\n"
    )
    res = run_checker(root)
    assert f"include/{lib}/API.md" in res.stdout
    assert f"R12 row names '{lib}_bar', not a function of include/{lib}\n" in res.stdout


@pytest.mark.parametrize("lib", LIBS)
def test_rename_r12_svc_header_functions_need_an_app_caller(tmp_path, lib):
    root = tmp_path / lib
    make_module(root, "svc", f"int {lib}_a(void) {{ return {lib}_b(); }}\n")
    lib_public(
        root,
        lib,
        f"{lib}_svc.h",
        f"int {lib}_a(void);\nint {lib}_b(void);\n",
        api_rows=(
            f"| `int {lib}_a(void)` | any | - | - | `nfc info` |\n"
            f"| `int {lib}_b(void)` | any | - | - | `nfc info` |\n"
        ),
    )
    res = run_checker(root)
    assert res.returncode == 1
    out = res.stdout
    assert f"R12 public '{lib}_a' has no caller" in out
    assert f"R12 public '{lib}_b' has no caller" in out


@pytest.mark.parametrize("lib", LIBS)
def test_rename_r3_kconfig_prefix_flagged(tmp_path, lib):
    root = tmp_path / lib
    k = KCONFIG_OF[lib]
    d = make_module(
        root,
        "l3",
        "int x;\n",
        kconfig=f"config {k}_FOO\n\tbool\n\nconfig {k}_BAR\n\tbool\n",
    )
    (d / "DEFAULTS.md").write_text(f"CONFIG_{k}_FOO: default n\n")
    res = run_checker(root)
    assert res.returncode == 1
    assert res.stdout == f"{d / 'Kconfig'}:4: R3 {k}_BAR not listed in DEFAULTS.md\n"


@pytest.mark.parametrize("lib", LIBS)
def test_rename_r13_test_kconfig_without_ztest_flagged(tmp_path, lib):
    root = tmp_path / lib
    k = KCONFIG_OF[lib]
    make_module(
        root,
        "l3",
        "int x;\n",
        kconfig=f"config {k}_FAKE_X\n\tbool\n",
    )
    (root / "src" / "l3" / "DEFAULTS.md").write_text(f"{k}_FAKE_X\n")
    res = run_checker(root)
    assert res.returncode == 1
    assert res.stdout == (
        f"{root / 'src' / 'l3' / 'Kconfig'}:1: R13 {k}_FAKE_X does not depend on ZTEST\n"
    )


@pytest.mark.parametrize("lib", LIBS)
def test_rename_r15_protocol_symbol_outside_dir_flagged(tmp_path, lib):
    root = tmp_path / lib
    k = KCONFIG_OF[lib]
    make_module(
        root, "l3", f"int a;\n#if defined(CONFIG_{k}_MF_PLUS)\nint b;\n#endif\n"
    )
    res = run_checker(root)
    assert res.returncode == 1
    assert res.stdout == (
        f"{root / 'src' / 'l3' / 'x.c'}:2: R15 names protocol 'CONFIG_{k}_MF_PLUS' "
        f"outside the protocol layer and the list headers ({lib}_protocol_list*.h)\n"
    )


@pytest.mark.parametrize("lib", LIBS)
def test_rename_r15_list_header_and_protocol_headers_exempt(tmp_path, lib):
    root = tmp_path / lib
    k = KCONFIG_OF[lib]
    sym = f"#if defined(CONFIG_{k}_MF_PLUS)\nint a;\n#endif\n"
    make_module(root, "util", "int x;\n")
    inc = lib_public(root, lib, f"{lib}_protocol_list.h", sym)
    (inc / "protocols").mkdir()
    (inc / "protocols" / "mf_plus.h").write_text(sym)
    res = run_checker(root)
    assert "R15" not in res.stdout


@pytest.mark.parametrize("lib", LIBS)
def test_rename_r15_exceptions_match_both_spellings(tmp_path, lib):
    spec = importlib.util.spec_from_file_location("check_nfc_layers_ren", SCRIPT)
    checker = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(checker)
    k = KCONFIG_OF[lib]
    root = tmp_path / lib
    sym = f"#if defined(CONFIG_{k}_SLIX)\nint a;\n#endif\n"
    make_module(root, "l3", sym, name=f"{lib}_l3.c")
    make_module(root, "keys", sym, name=f"{lib}_keys.c")
    lib_public(root, lib, f"{lib}_keys.h", sym)
    make_module(root, "device", sym)
    found = []
    checker.check_protocol_symbols(root, tmp_path / "apps", found)
    assert [Path(v.split(":")[0]).relative_to(root).as_posix() for v in found] == [
        "src/device/x.c"
    ]


@pytest.mark.parametrize("lib", LIBS)
def test_rename_r9_crypto1_stem(tmp_path, lib):
    root = tmp_path / lib
    make_module(root, "protocols/type4", f'#include "util/{lib}_crypto1.h"\n')
    make_module(root, "protocols/mf_classic", f'#include "util/{lib}_crypto1.h"\n')
    d = make_module(
        root, "util", f'#include "{lib}_crypto1.h"\n', name=f"{lib}_crypto1.c"
    )
    (d / f"{lib}_crypto1.h").write_text("int x;\n")
    res = run_checker(root)
    assert res.returncode == 1
    assert res.stdout == (
        f"{root / 'src' / 'protocols' / 'type4' / 'x.c'}:1: R9 "
        f"'util/{lib}_crypto1.h' included outside mf_classic and "
        f"util/{lib}_crypto1.c (P5-12)\n"
    )


@pytest.mark.parametrize("lib", LIBS)
def test_rename_r8_des_name_in_replay_only_protocol_flagged(tmp_path, lib):
    root = tmp_path / lib
    make_proto(root, "felica", f"int f(void) {{ return {lib}_des_x(); }}\n")
    res = run_checker(root)
    assert res.returncode == 1
    assert f"R8 crypto reference '{lib}_des' in replay-only protocol felica" in (
        res.stdout
    )


@pytest.mark.parametrize("lib", LIBS)
def test_rename_r7_app_includes(tmp_path, lib):
    root = tmp_path / lib
    make_module(root, "util", "int x;\n")
    make_module(root, "util", "int x;\n", name=f"{lib}_x_test.h")
    lib_public(root, lib, f"{lib}_device.h", "\n")
    make_app_file(
        tmp_path,
        "x/src/main.c",
        f"#include <{lib}/{lib}_device.h>\n#include <{lib}/bogus.h>\n"
        f'#include "util/{lib}_x_test.h"\n',
    )
    make_app_file(
        tmp_path, "x/tests/src/main.c", f'#include "util/{lib}_x_test.h"\n'
    )
    res = run_checker(root)
    assert res.returncode == 1
    out = res.stdout.splitlines()
    assert [ln.split(" R7 ")[0].rpartition("/")[2] for ln in out] == [
        "main.c:2:",
        "main.c:3:",
    ]


@pytest.mark.parametrize("lib", LIBS)
def test_rename_r6_public_model_include_names_protocol(tmp_path, lib):
    root = tmp_path / lib
    make_module(root, "protocols/type4", f"#include <{lib}/protocols/mf_desfire.h>\n")
    make_module(root, "protocols/mf_desfire", "int x;\n")
    res = run_checker(root)
    assert res.returncode == 1
    assert res.stdout == (
        f"{root / 'src' / 'protocols' / 'type4' / 'x.c'}:1: R6 protocol 'type4' "
        f"includes '{lib}/protocols/mf_desfire.h' (only its own dir or its parent's)\n"
    )


@pytest.mark.parametrize("lib", LIBS)
def test_rename_default_root_is_the_first_existing_dir(tmp_path, lib):
    make_module(tmp_path / lib, "util", "int x;\n")
    res = subprocess.run(
        [sys.executable, str(SCRIPT)],
        capture_output=True,
        text=True,
        check=False,
        cwd=tmp_path,
    )
    assert res.returncode == 0, res.stdout + res.stderr
    assert res.stdout == ""
    (tmp_path / lib / "src" / "util" / "API.md").unlink()
    res = subprocess.run(
        [sys.executable, str(SCRIPT)],
        capture_output=True,
        text=True,
        check=False,
        cwd=tmp_path,
    )
    assert res.returncode == 1
    assert res.stdout == f"{lib}/src/util:1: R2 missing API.md\n"


def test_ncs_nfc_name_in_api_md_is_not_a_library_name(tmp_path):
    root = tmp_path / "mimc"
    d = make_module(root, "util", "int x;\n")
    (d / "API.md").write_text(
        "# util\n\n`nfc_t2t_x()` is the NCS's; `mimc_gone()` is ours.\n"
    )
    res = run_checker(root)
    assert res.returncode == 1
    assert res.stdout == (
        f"{d / 'API.md'}:3: R14 'mimc_gone(' is not declared in this module's "
        f"headers or include/mimc\n"
    )
