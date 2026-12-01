#!/usr/bin/env python3
# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later
"""Check the mimc/ module against the layer rules R1-R18 (the table in docs/ARCHITECTURE.md).

R1  A file under <root>/src/<layer>/ may include only its own or lower layers,
    <mimc/...> public headers, Zephyr and libc. Never a higher layer.
R2  Every directory directly containing a .c file under <root>/src/ has
    API.md and DEFAULTS.md.
R3  Every `config MIMC_*` in a directory's Kconfig appears in that
    directory's DEFAULTS.md, bare or as CONFIG_MIMC_*.
R4  No `#include <zephyr/shell/` under <root>/src/.
R5  A public header under <root>/include/mimc/ includes only <mimc/...> public
    headers, Zephyr and libc; never a private <layer>/... header.
R6  A file under <root>/src/protocols/<p>/ may include headers from another
    protocol directory only if it is <p>'s declared parent (PROTOCOL_PARENT).
    A protocol missing from the table has no parent. A protocol
    knows its parent, never its children or siblings. The public model
    <mimc/protocols/<q>.h> counts as protocol <q>'s, and the same rule holds
    for a public model header <root>/include/mimc/protocols/<p>.h.
R7  A file under the apps directory (--apps, default <root>/../apps) includes
    only <mimc/...> public headers, <zephyr/...>, libc (LIBC_HEADERS), and
    bare quoted names local to the app or generated (no '/', no '..', not the
    name of a private header under <root>/src/). An app uses
    only include/mimc/.
R8  No cryptographic code in the replay-only protocols (NO_CRYPTO):
    their sources, headers, public model header, Kconfig and CMakeLists.txt,
    comments removed, must not name a crypto library or primitive
    (CRYPTO_RE: the Aliro suite's pattern, with "cryptogram", the EMV data
    element, allowed). The EMV suite keeps its link-time symbol check.

R9  Crypto1 scope. `util/mimc_crypto1.h` may be included only from
    <root>/src/protocols/mf_classic/ and <root>/src/util/mimc_crypto1.c. A mf_classic source, header,
    Kconfig or CMakeLists.txt, comments removed and the token "crypto1"
    deleted, must not match CRYPTO_RE: no other crypto library or primitive.
R10 No key recovery. No .c, .h, Kconfig or CMakeLists.txt
    under <root>/src/, <root>/include/mimc/ or <root>/tests/, comments removed, may match KEY_RECOVERY_RE (nested,
    darkside, hardnested, mfkey, rollback, recover_key, keystream_recover,
    dict_/dictionary_, nonce_dist, crapto; case-insensitive). The rule is on
    names: it keeps the Classic code read-only with the user's saved keys.
    An app's tests/ may also include a private test seam, "<layer>/<x>_test.h".
R8 also covers the replay-only protocols: felica, iso15693_3, slix,
iso14443_3b, iso14443_4b (no FeliCa MAC/3DES, no SLIX signature check).
R12 Every function and static inline function declared in
    <root>/include/mimc/**/*.h has a row in <root>/include/mimc/API.md (a table
    row whose first cell's first `span` is its signature) and is named in the
    code of the apps directory outside tests/ (or, for a function declared in
    another header than mimc_svc.h, of <root>/src/svc/), or its row says `library-only`
    and names a test directory (path relative to the repo) whose code uses it.
    Every such row names a function declared there.
R13 No test seam in <root>/include/**: no symbol containing ZTEST, _TEST_,
    FAKE or MOCK and no #if on CONFIG_ZTEST (comments removed). Every
    MIMC_*TEST* / MIMC_*FAKE* Kconfig symbol under <root> has a
    `depends on` naming ZTEST (no '||').
R14 A backticked name( of this library (mimc_* or <protocol>_*) in a
    <root>/src/**/API.md is a function or function-like macro declared in a
    header the module may include (its own directory, lower and peer layers,
    a protocol's parent; R1, R6) or in <root>/include/. Zephyr, libc, driver
    and Flipper names and pseudo-code are not checked.

R15 A protocol's Kconfig symbol (CONFIG_MIMC_<P>, the exact symbol of one of the
    15 protocols) is named only by a file under <root>/src/protocols/, a public
    protocol header (<root>/include/mimc/protocols/) and a list header
    (<root>/include/mimc/mimc_protocol_list*.h); everywhere else under <root>/src,
    <root>/include and the apps directory (tests aside) it is a violation.
    Under the apps directory and <root>/src/svc/ the model members
    (.data.<member>) are not read either. R15_EXCEPTIONS lists the files that
    still do, each with its owner.
R16 A file under <root>/src/svc/ (L4, rank 6) includes only <zephyr/...>, libc
    (LIBC_HEADERS), <mimc/X.h> where include/mimc/X.h exists and X is not under
    protocols/, and bare quoted names (its own directory's headers).
R17 Every public header under <root>/include/mimc/ outside protocols/ (the top
    level mimc_*.h, and the headers of any other subdirectory) has an owner rank
    (PUBLIC_HEADER_RANK; <mimc/protocols/*.h> is rank 3). A file under
    <root>/src/<layer>/ may not include <mimc/X.h> when X's rank is above its
    layer's (LAYER_RANK); a header that does not exist under include/mimc/ (the
    external driver headers) is skipped. A function declared in a rank 4, 5 or 6
    header is not defined in a .c file of a lower layer (a definition at column
    0 with its return type on the same line; calls, declarations and comments
    are not definitions).

R18 mimc uses only nfc-stack's public API. A .c/.h file under <root>, the apps directory
    or samples/ includes from nfc-stack only the top-level public headers <nfc_stack/X.h>,
    X in NFCS_PUBLIC_HEADERS: never <nfc_stack/drivers/...> or any other nfc_stack/ path,
    never a path into nfc-stack's subsys/ or drivers/, never a chip driver header
    (<nfc/pn7160*.h>, <zephyr/drivers/nfc/st25r3916*.h>), never an nrfx NFCT header
    (nrfx_nfct.h, nrf_nfct.h). Test code (a file under a tests/ directory) may also
    include nfc-stack's public test-support header <nfc_stack/test/card_model.h>
    (NFCS_TEST_HEADERS), which product code never does.

Output: one line per violation, `path:line: <rule> <message>`.
Exit status: 0 clean, 1 violations, 2 usage error (no <root>/src/).
"""

import argparse
import os
import re
import sys
from pathlib import Path

# The library's name as it prefixes identifiers and file stems (mimc_x.h), names the
# include dir (<mimc/...>) and the module dir (mimc/). A tuple so a rename can accept
# both spellings while the old one is still in a tree; the first is the one messages use.
LIB = ("mimc",)
# The library's Kconfig prefix (CONFIG_MIMC_*), same order.
KCONFIG_LIB = ("MIMC",)
LIB_RE = "(?:" + "|".join(LIB) + ")"
KCONFIG_RE_ALT = "(?:" + "|".join(KCONFIG_LIB) + ")"


def lib_paths(template):
    """template ({m} module dir, {i} include dir, {p} identifier prefix) set to every
    spelling of every part: the tree is renamed part by part, so they may differ."""
    return tuple(template.format(m=m, i=i, p=p) for m in LIB for i in LIB for p in LIB)


def pub_dir(root):
    """<root>/include/<lib>: the include dir of the spelling the tree has."""
    for name in LIB:
        if (root / "include" / name).is_dir():
            return root / "include" / name
    return root / "include" / LIB[0]


def lib_name(root):
    """The spelling messages use for this tree: its include dir, else its root dir."""
    name = pub_dir(root).name
    if (root / "include" / name).is_dir():
        return name
    return root.name if root.name in LIB else LIB[0]


def default_root():
    """The first of the library's dirs under the working directory."""
    for name in LIB:
        if (Path(name) / "src").is_dir():
            return name
    return LIB[0]


def canonical_header(name):
    """A top-level public header name in the first spelling of LIB."""
    for prefix in LIB:
        if "/" not in name and name.startswith(prefix + "_"):
            return LIB[0] + name[len(prefix) :]
    return name


# Layer rank, low to high. Equal rank means peers (may include each other).
LAYER_RANK = {
    "util": 0,
    "protocols": 3,
    "l3": 4,
    "scanner": 4,
    "poller": 4,
    "listener": 4,
    "device": 5,
    "storage": 5,
    "keys": 5,
    "svc": 6,
}

# R17: owner rank of each top-level public header, keyed relative to
# include/mimc/ by its first-spelling name (canonical_header). Every protocols/<x>.h is
# rank 3 (PROTOCOLS_HEADER_RANK).
# One accepted wrinkle: mimc_device.h is rank 3 for its type (the union of the
# protocol models), while its file functions are homed in device/ (plan 6).
PUBLIC_HEADER_RANK = {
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
PROTOCOLS_HEADER_RANK = 3
# Names the owner of a rank in R17 messages.
RANK_OWNER = {0: "util", 3: "protocols", 4: "l3", 5: "device/storage/keys", 6: "svc"}

# Protocol parent table for R6. None = a root protocol.
PROTOCOL_PARENT = {
    "iso14443_3a": None,
    "mf_ultralight": "iso14443_3a",
    # The ISO-DEP family
    "iso14443_4a": "iso14443_3a",
    "type4": "iso14443_4a",
    "mf_desfire": "iso14443_4a",
    "emv": "iso14443_4a",
    "aliro": "iso14443_4a",
    "mf_plus": "iso14443_4a",
    "ntag424": "iso14443_4a",
    # Classic over 3A; 3B/4B; FeliCa; 15693 and its SLIX child
    "mf_classic": "iso14443_3a",
    "iso14443_3b": None,
    "iso14443_4b": "iso14443_3b",
    "felica": None,
    "iso15693_3": None,
    "slix": "iso15693_3",
}

# R15: the 15 protocols' Kconfig symbols and union member names (PROTOCOL_PARENT keys).
R15_CONFIG_RE = re.compile(
    r"\bCONFIG_"
    + KCONFIG_RE_ALT
    + "_("
    + "|".join(k.upper() for k in PROTOCOL_PARENT)
    + r")\b"
)
R15_DATA_RE = re.compile(
    r"(?:\.|->)\s*data\s*\.\s*(" + "|".join(PROTOCOL_PARENT) + r")\b"
)
# R15 exceptions: files that still name a protocol, each with the open ticket or
# decision that removes it. A listed path is matched at the end of the file's path.
# Kept short on purpose: an entry is debt, not a design.
R15_EXCEPTIONS = {
    **{
        k: "public API needed (owner decision): build-time entropy check"
        for k in lib_paths("{m}/src/l3/{p}_l3.c")
    },
    **{
        k: "public API needed (owner decision): struct sizing"
        for k in lib_paths("{m}/src/keys/{p}_keys.c")
        + lib_paths("{m}/include/{i}/{p}_keys.h")
    },
    "apps/nfc_shell/src/shell_nfc.c": "public API needed (owner decision): the shell's per-protocol commands",
}

# R8: protocols that replay or model data only and never hold crypto.
NO_CRYPTO = (
    "emv",
    "aliro",
    "felica",
    "iso15693_3",
    "slix",
    "iso14443_3b",
    "iso14443_4b",
)
# A crypto library name anywhere, or a primitive at the start of a word ("_"
# does not end the match: ecdh_compute( and aes_gcm_encrypt hit); matched on
# lower-cased text. From mimc/tests/aliro/CMakeLists.txt.
CRYPTO_RE = re.compile(
    r"crypto(?!gram)|ocrypto|cc3xx|cc31[0-9]|cipher_|psa_[a-z]|mbedtls|tinycrypt|"
    r"(?:" + "|".join(LIB) + r")_des|sha[0-9]|25519|secp|"
    r"(?:^|[^a-z0-9])(?:ecdsa|ecdh|hkdf|aes|hmac|cmac|gcm|ccm|uecc|p256|ecc|kdf|"
    r"chacha|poly1305)"
)


def strip_comments(text, hash_comments):
    """Blank C (or, for Kconfig/CMake, '#') comments; keep line numbers."""
    if hash_comments:
        return re.sub(r"#[^\n]*", "", text)

    def blank(m):
        tok = m.group(0)
        if tok.startswith(('"', "'")):
            return tok  # a string or char literal is code: kept, "//" in it too
        return "\n" * tok.count("\n")

    # One pass, leftmost token first, so a "//" or "/*" inside a literal never
    # starts a comment, and a quote inside a comment never starts a literal.
    return re.sub(
        r'"(?:\\.|[^"\\\n])*"|\'(?:\\.|[^\'\\\n])*\'|/\*.*?\*/|//[^\n]*',
        blank,
        text,
        flags=re.S,
    )


def check_no_crypto(root, violations):
    for proto in NO_CRYPTO:
        d = root / "src" / "protocols" / proto
        files = sorted(d.glob("*.[ch]")) + [
            d / "Kconfig",
            d / "CMakeLists.txt",
            pub_dir(root) / "protocols" / f"{proto}.h",
        ]
        for path in files:
            if not path.is_file():
                continue
            hashc = path.suffix not in (".c", ".h")
            text = strip_comments(path.read_text(errors="replace"), hashc)
            for lineno, line in enumerate(text.splitlines(), 1):
                m = CRYPTO_RE.search(line.lower())
                if m:
                    violations.append(
                        f"{path}:{lineno}: R8 crypto reference '{m.group(0).strip()}' "
                        f"in replay-only protocol {proto} (P4-19)"
                    )


# R9: the only places that may include util/mimc_crypto1.h.
CRYPTO1_HEADERS = tuple(f"{p}_crypto1.h" for p in LIB)
CRYPTO1_ALLOWED_DIRS = (("protocols", "mf_classic"),)
CRYPTO1_ALLOWED_FILES = tuple(("util", f"{p}_crypto1.c") for p in LIB)
# R10: names of key-recovery attacks, matched on lower-cased text.
KEY_RECOVERY_RE = re.compile(
    r"nested|darkside|hardnested|mfkey|rollback|recover_key|keystream_recover|"
    r"(?<![a-z0-9])dict(?:ionary)?_|nonce_dist|crapto"
)


def source_files(d):
    """The code files of a directory: .c, .h, Kconfig, CMakeLists.txt."""
    return sorted(d.glob("*.[ch]")) + [d / "Kconfig", d / "CMakeLists.txt"]


def stripped_text(path):
    hashc = path.suffix not in (".c", ".h")
    return strip_comments(path.read_text(errors="replace"), hashc)


def check_crypto1_scope(root, violations):
    """R9: mimc_crypto1.h only from mf_classic and util/mimc_crypto1.c;
    mf_classic holds no crypto other than Crypto1."""
    src = root / "src"
    for path in sorted(src.rglob("*")):
        if path.suffix not in (".c", ".h") or not path.is_file():
            continue
        rel = path.relative_to(src).parts
        allowed = rel[:2] in CRYPTO1_ALLOWED_DIRS or rel[:2] in CRYPTO1_ALLOWED_FILES
        for lineno, line in enumerate(path.read_text(errors="replace").splitlines(), 1):
            m = INCLUDE_RE.match(line)
            if m and Path(m.group(1)).name in CRYPTO1_HEADERS and not allowed:
                violations.append(
                    f"{path}:{lineno}: R9 '{m.group(1)}' included outside mf_classic "
                    f"and util/{lib_name(root)}_crypto1.c (P5-12)"
                )
    for path in source_files(src / "protocols" / "mf_classic"):
        if not path.is_file():
            continue
        text = re.sub(r"crypto1", "", stripped_text(path), flags=re.I)
        for lineno, line in enumerate(text.splitlines(), 1):
            m = CRYPTO_RE.search(line.lower())
            if m:
                violations.append(
                    f"{path}:{lineno}: R9 crypto reference '{m.group(0).strip()}' "
                    f"in mf_classic: Crypto1 only (P5-12)"
                )


def check_no_key_recovery(root, violations):
    """R10: no key-recovery name in any code file under src/, include/mimc/ or
    tests/ (.c, .h, and Kconfig / CMakeLists.txt in any directory)."""
    for top in (root / "src", pub_dir(root), root / "tests"):
        if not top.is_dir():
            continue
        for path in sorted(top.rglob("*")):
            if not path.is_file() or not (
                path.suffix in (".c", ".h")
                or path.name in ("Kconfig", "CMakeLists.txt")
            ):
                continue
            for lineno, line in enumerate(stripped_text(path).splitlines(), 1):
                m = KEY_RECOVERY_RE.search(line.lower())
                if m:
                    violations.append(
                        f"{path}:{lineno}: R10 key-recovery name '{m.group(0)}' "
                        f"(no attacks or key recovery, P5-12)"
                    )


# libc headers an app may include (R7): the C11 headers Zephyr's libcs
# (picolibc, newlib, minimal) provide.
LIBC_HEADERS = {
    "assert.h",
    "ctype.h",
    "errno.h",
    "inttypes.h",
    "limits.h",
    "math.h",
    "stdalign.h",
    "stdarg.h",
    "stdbool.h",
    "stddef.h",
    "stdint.h",
    "stdio.h",
    "stdlib.h",
    "stdnoreturn.h",
    "string.h",
    "strings.h",
    "time.h",
}

INCLUDE_RE = re.compile(r'^\s*#\s*include\s+[<"]([^>"]+)[>"]')
KCONFIG_RE = re.compile(r"^\s*(?:menu)?config\s+(" + KCONFIG_RE_ALT + r"_\w+)")


def check_includes(root, violations):
    src = root / "src"
    for path in sorted(src.rglob("*")):
        if path.suffix not in (".c", ".h"):
            continue
        rel = path.relative_to(src)
        own = LAYER_RANK.get(rel.parts[0]) if len(rel.parts) > 1 else None
        text = path.read_text(encoding="utf-8", errors="replace")
        for lineno, line in enumerate(text.splitlines(), start=1):
            m = INCLUDE_RE.match(line)
            if not m:
                continue
            inc = m.group(1)
            if inc.startswith("zephyr/shell/"):
                violations.append(
                    f"{path}:{lineno}: R4 shell include '{inc}' under src/"
                )
                continue
            if ".." in Path(inc).parts:
                # Resolve against the including file, then map to a layer.
                try:
                    parts = (
                        (path.parent / inc).resolve().relative_to(src.resolve()).parts
                    )
                except ValueError:
                    parts = ()
            else:
                parts = tuple(inc.split("/")) if "/" in inc else ()
            target = LAYER_RANK.get(parts[0]) if len(parts) > 1 else None
            if own is not None and target is not None and target > own:
                violations.append(
                    f"{path}:{lineno}: R1 upward include '{inc}' from layer '{rel.parts[0]}'"
                )
            check_protocol_include(path, rel.parts, parts, inc, lineno, violations)


def header_protocol(stem):
    """Protocol of a public header <mimc/protocols/<stem>.h>: the stem itself when it
    names a protocol, else the longest protocol <p> with stem = <p>_<suffix>
    (mf_desfire_admin.h belongs to mf_desfire), else the stem."""
    if stem in PROTOCOL_PARENT:
        return stem
    owners = [p for p in PROTOCOL_PARENT if stem.startswith(p + "_")]
    return max(owners, key=len) if owners else stem


def include_protocol(inc_parts):
    """Protocol an include belongs to: protocols/<q>/... or <mimc/protocols/<q>.h>."""
    if len(inc_parts) >= 3 and inc_parts[0] == "protocols":
        return inc_parts[1]
    if len(inc_parts) == 3 and inc_parts[0] in LIB and inc_parts[1] == "protocols":
        return header_protocol(Path(inc_parts[2]).stem)
    return None  # not a protocol header (other layer, layer root, same-dir name)


def check_protocol_include(path, own_parts, inc_parts, inc, lineno, violations):
    """R6: protocols/<p>/ includes only protocols/<p>/ or protocols/<parent(p)>/."""
    if len(own_parts) < 3 or own_parts[0] != "protocols":
        return  # not inside a protocol directory
    check_protocol_target(
        path, own_parts[1], include_protocol(inc_parts), inc, lineno, violations
    )


def check_protocol_target(path, own, target, inc, lineno, violations):
    if target is None or target == own or target == PROTOCOL_PARENT.get(own):
        return
    violations.append(
        f"{path}:{lineno}: R6 protocol '{own}' includes '{inc}' "
        f"(only its own dir or its parent's)"
    )


def check_public_headers(root, violations):
    pub = pub_dir(root)
    if not pub.is_dir():
        return
    for path in sorted(pub.rglob("*.h")):
        text = path.read_text(encoding="utf-8", errors="replace")
        for lineno, line in enumerate(text.splitlines(), start=1):
            m = INCLUDE_RE.match(line)
            if not m:
                continue
            inc = m.group(1)
            first = Path(inc).parts[0] if "/" in inc else None
            if first in LAYER_RANK or ".." in Path(inc).parts:
                violations.append(
                    f"{path}:{lineno}: R5 public header includes private '{inc}'"
                )
            elif path.parent == pub / "protocols":
                check_protocol_target(
                    path,
                    header_protocol(path.stem),
                    include_protocol(Path(inc).parts),
                    inc,
                    lineno,
                    violations,
                )


def check_module_docs(root, violations):
    src = root / "src"
    dirs = sorted({p.parent for p in src.rglob("*.c")})
    for d in dirs:
        for doc in ("API.md", "DEFAULTS.md"):
            if not (d / doc).is_file():
                violations.append(f"{d}:1: R2 missing {doc}")
    for kconfig in sorted(src.rglob("Kconfig")):
        defaults = kconfig.parent / "DEFAULTS.md"
        listed = defaults.read_text(encoding="utf-8") if defaults.is_file() else ""
        text = kconfig.read_text(encoding="utf-8")
        for lineno, line in enumerate(text.splitlines(), start=1):
            m = KCONFIG_RE.match(line)
            if m and not re.search(
                r"(?<![A-Za-z0-9])(?:CONFIG_)?" + m.group(1) + r"\b", listed
            ):
                violations.append(
                    f"{kconfig}:{lineno}: R3 {m.group(1)} not listed in DEFAULTS.md"
                )


APP_INCLUDE_RE = re.compile(r'^\s*#\s*include\s+([<"])([^>"]+)[>"]')


def app_include_ok(root, inc, quoted, private_names, in_tests=False):
    parts = Path(inc).parts
    if ".." in parts:
        return False
    if (
        in_tests
        and quoted
        and inc.endswith("_test.h")
        and (root / "src" / inc).is_file()
    ):
        # An app's tests may use a private test seam (R13 keeps it out of include/).
        return True
    if len(parts) > 1:
        if parts[0] in LIB:
            # A real public header, not a name that only resolves through an
            # extra include path.
            return (root / "include" / inc).is_file()
        return parts[0] == "zephyr"
    if quoted:
        return inc not in private_names
    return inc in LIBC_HEADERS


def is_build_dir(path, apps):
    """A build output directory under apps/ (build*, twister-out*)."""
    return any(
        p.startswith(("build", "twister-out"))
        for p in path.relative_to(apps).parts[:-1]
    )


def check_apps(root, apps, violations):
    """R7: an app includes only <mimc/...>, Zephyr, libc and its own files."""
    if not apps.is_dir():
        return
    private_names = {p.name for p in (root / "src").rglob("*.h")}
    for path in sorted(apps.rglob("*")):
        if (
            path.suffix not in (".c", ".h")
            or not path.is_file()
            or is_build_dir(path, apps)
        ):
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        for lineno, line in enumerate(text.splitlines(), start=1):
            m = APP_INCLUDE_RE.match(line)
            if not m:
                continue
            inc = m.group(2)
            in_tests = "tests" in path.relative_to(apps).parts
            if not app_include_ok(
                root, inc, m.group(1) == '"', private_names, in_tests
            ):
                violations.append(
                    f"{path}:{lineno}: R7 app includes '{inc}' "
                    f"(only existing <{lib_name(root)}/...>, Zephyr, libc and app-local files)"
                )


# R12-R14: the public surface (include/mimc/API.md), no test seams in public
# headers, and API.md names that resolve.
C_WORDS = {
    "if",
    "for",
    "while",
    "switch",
    "return",
    "sizeof",
    "defined",
    "typedef",
    "struct",
    "enum",
    "union",
    "void",
    "int",
    "char",
    "bool",
    "const",
    "static",
    "inline",
    "extern",
    "unsigned",
    "signed",
}
DECL_RE = re.compile(r"(?:^|[;}])(\s*)((?:[A-Za-z_]\w*[\s*]+)+?)([A-Za-z_]\w*)\s*\(")
MACRO_FN_RE = re.compile(r"^\s*#\s*define\s+([A-Za-z_]\w*)\(", re.M)
NAME_CALL_RE = re.compile(r"\b([A-Za-z_]\w*)\s*\(")
SPAN_RE = re.compile(r"`([^`\n]+)`")
FENCE_RE = re.compile(r"^```.*?^```[^\n]*$", re.M | re.S)
TEST_SEAM_RE = re.compile(r"\b\w*(?:ZTEST|_TEST_|FAKE|MOCK)\w*\b")
ZTEST_IF_RE = re.compile(r"^\s*#\s*(?:el)?if\b.*\bCONFIG_ZTEST\b", re.M)
TEST_KCONFIG_RE = re.compile(
    r"^\s*(?:menu)?config\s+(" + KCONFIG_RE_ALT + r"_\w*(?:TEST|FAKE)\w*)"
)


def file_scope(text):
    """Code at brace depth 0 (extern "C" blocks count as depth 0), preprocessor
    lines and brace bodies blanked; line numbers kept."""
    text = re.sub(
        r"^[ \t]*#(?:[^\n]*\\\n)*[^\n]*",
        lambda m: "\n" * m.group(0).count("\n"),
        text,
        flags=re.M,
    )
    text = re.sub(r'extern\s*"C"\s*\{', lambda m: " " * len(m.group(0)), text)
    out, depth = [], 0
    for ch in text:
        if ch == "{":
            depth += 1
            out.append("{" if depth == 1 else " ")
        elif ch == "}":
            depth = max(depth - 1, 0)
            out.append("}" if depth == 0 else " ")
        else:
            out.append(ch if depth == 0 or ch == "\n" else " ")
    return "".join(out)


def declared_functions(path):
    """{name: line} of the functions (and static inline functions) a header
    declares at file scope; typedefs and function-pointer members excluded."""
    text = file_scope(stripped_text(path))
    found = {}
    for m in DECL_RE.finditer(text):
        words = m.group(2).split()
        if words[0] == "typedef" or m.group(3) in C_WORDS:
            continue
        found.setdefault(m.group(3), text.count("\n", 0, m.start(3)) + 1)
    return found


def header_names(paths):
    """Functions and function-like macros the headers declare."""
    names = set()
    for path in paths:
        names.update(declared_functions(path))
        names.update(MACRO_FN_RE.findall(stripped_text(path)))
    return names


def md_spans(text):
    """(line, span) of each inline backtick span outside fenced blocks."""
    text = FENCE_RE.sub(lambda m: "\n" * m.group(0).count("\n"), text)
    for lineno, line in enumerate(text.splitlines(), 1):
        for s in SPAN_RE.findall(line):
            yield lineno, s


def code_mentions(top, skip):
    """Identifiers in the code (.c/.h, comments removed) under top."""
    words = set()
    if not top.is_dir():
        return words
    for path in sorted(top.rglob("*.[ch]")):
        if path.is_file() and not skip(path):
            words.update(re.findall(r"[A-Za-z_]\w*", stripped_text(path)))
    return words


def api_rows(api):
    """(line, name, row) of each table row whose first cell's first span is a
    function signature."""
    if not api.is_file():
        return
    for lineno, line in enumerate(api.read_text(encoding="utf-8").splitlines(), 1):
        cells = line.split("|")
        if not line.lstrip().startswith("|") or len(cells) < 3:
            continue
        span = SPAN_RE.search(cells[1])
        if not span or span.group(1).split()[0] == "typedef":
            continue
        m = next(
            (
                c
                for c in NAME_CALL_RE.finditer(span.group(1))
                if c.group(1) not in C_WORDS
            ),
            None,
        )
        if m:
            yield lineno, m.group(1), line


def library_only_test_ok(repo, name, row):
    """The row says library-only and names a test directory that uses name."""
    if "library-only" not in row:
        return False
    for tok in re.findall(r"[\w./-]*tests[\w./-]*", row):
        d = repo / tok.strip("/.")
        if d.is_dir() and name in code_mentions(d, lambda p: False):
            return True
    return False


def check_public_surface(root, apps, violations):
    """R12: every public function has a row in include/mimc/API.md and a caller
    under apps/ (tests excluded), or under src/svc/ for a function declared in
    another header than mimc_svc.h (a service is not its own caller), or a
    library-only row naming its test; every row names a declared function."""
    pub = pub_dir(root)
    if not pub.is_dir():
        return
    api = pub / "API.md"
    declared = {}
    for path in sorted(pub.rglob("*.h")):
        for name, lineno in declared_functions(path).items():
            declared.setdefault(name, (path, lineno))
    rows = {}
    for lineno, name, row in api_rows(api):
        rows.setdefault(name, row)
        if name not in declared:
            violations.append(
                f"{api}:{lineno}: R12 row names '{name}', not a function of include/{pub.name}"
            )
    callers = code_mentions(
        apps, lambda p: is_build_dir(p, apps) or "tests" in p.relative_to(apps).parts
    )
    svc_callers = code_mentions(root / "src" / "svc", lambda p: False)
    svc_headers = tuple(f"{p}_svc.h" for p in LIB)
    for name, (path, lineno) in sorted(
        declared.items(), key=lambda kv: (str(kv[1][0]), kv[1][1])
    ):
        row = rows.get(name)
        if row is None:
            violations.append(
                f"{path}:{lineno}: R12 public '{name}' has no row in include/{pub.name}/API.md"
            )
        elif (
            name not in callers
            and not (name in svc_callers and path.name not in svc_headers)
            and not library_only_test_ok(root.parent, name, row)
        ):
            violations.append(
                f"{path}:{lineno}: R12 public '{name}' has no caller "
                f"under apps/ or src/svc/ and no library-only row naming its test"
            )


def check_test_seams(root, violations):
    """R13: no ZTEST/_TEST_/FAKE/MOCK symbol or CONFIG_ZTEST #if in a public
    header; every MIMC_*TEST*/*FAKE* Kconfig symbol depends on ZTEST."""
    pub = root / "include"
    for path in sorted(pub.rglob("*.h")) if pub.is_dir() else []:
        text = stripped_text(path)
        for lineno, line in enumerate(text.splitlines(), 1):
            m = ZTEST_IF_RE.match(line) or TEST_SEAM_RE.search(line)
            if m:
                violations.append(
                    f"{path}:{lineno}: R13 test seam '{m.group(0).strip()}' "
                    f"in a public header"
                )
    for kconfig in sorted(root.rglob("Kconfig*")):
        if not kconfig.is_file():
            continue
        lines = kconfig.read_text(encoding="utf-8", errors="replace").splitlines()
        for i, line in enumerate(lines):
            m = TEST_KCONFIG_RE.match(line)
            if not m:
                continue
            ok = False
            for nxt in lines[i + 1 :]:
                if re.match(
                    r"\s*(?:menu)?config\s|\s*(?:-*help-*|endmenu|menu|choice|if|endif|"
                    r"source)\b",
                    nxt,
                ):
                    break
                dep = re.match(r"\s*depends\s+on\s+(.*)", nxt)
                if (
                    dep
                    and re.search(r"\bZTEST\b", dep.group(1))
                    and "||" not in dep.group(1)
                ):
                    ok = True
            if not ok:
                violations.append(
                    f"{kconfig}:{i + 1}: R13 {m.group(1)} does not depend on ZTEST"
                )


def library_name_re(root):
    """Names of this library: mimc_* and <protocol>_* (a protocol directory)."""
    d = root / "src" / "protocols"
    protos = sorted(p.name for p in d.iterdir() if p.is_dir()) if d.is_dir() else []
    return re.compile(r"(?:" + "|".join(list(LIB) + protos) + r")_\w+")


def visible_header_dirs(root, module):
    """The src/ directories whose headers a module may include (R1, R6): its
    own directory, lower layers, peer layers (not other protocols), and for a
    protocol its parent's directory and the protocols/ root headers."""
    src = root / "src"
    rel = module.relative_to(src).parts
    own = LAYER_RANK.get(rel[0]) if rel else None
    dirs = [(module, True)]
    for layer, rank in LAYER_RANK.items():
        if own is not None and (rank < own or (rank == own and layer != "protocols")):
            dirs.append((src / layer, True))
    if rel and rel[0] == "protocols":
        dirs.append((src / "protocols", False))
        parent = PROTOCOL_PARENT.get(rel[1]) if len(rel) > 1 else None
        if parent:
            dirs.append((src / "protocols" / parent, True))
    return dirs


def check_api_md_names(root, violations):
    """R14: a backticked name( of this library (mimc_*, <protocol>_*) in
    src/**/API.md is a function or function-like macro declared in a header
    the module may include (visible_header_dirs) or in include/mimc. Zephyr,
    libc, driver and Flipper names, and pseudo-code, are not checked."""
    lib = library_name_re(root)
    pub = (
        header_names(sorted((root / "include").rglob("*.h")))
        if (root / "include").is_dir()
        else set()
    )
    for api in sorted((root / "src").rglob("API.md")):
        names = set(pub)
        for d, deep in visible_header_dirs(root, api.parent):
            names |= header_names(sorted(d.rglob("*.h") if deep else d.glob("*.h")))
        for lineno, span in md_spans(api.read_text(encoding="utf-8")):
            for m in NAME_CALL_RE.finditer(span):
                if lib.fullmatch(m.group(1)) and m.group(1) not in names:
                    violations.append(
                        f"{api}:{lineno}: R14 '{m.group(1)}(' is not "
                        f"declared in this module's headers or include/{lib_name(root)}"
                    )


def public_header_rank(pub, name):
    """Owner rank of include/mimc/<name>, or None when it is not ours (the file
    does not exist) or has no rank."""
    if not (pub / name).is_file():
        return None
    if name.startswith("protocols/") and name.endswith(".h"):
        return PROTOCOLS_HEADER_RANK
    return PUBLIC_HEADER_RANK.get(canonical_header(name))


def r17_home_definition_re(name):
    """A definition of name at column 0: return type on the same line, a `{`
    after the closing parenthesis (calls, prototypes and comments never match)."""
    return re.compile(
        r"^[A-Za-z_][\w \t*]*\b" + re.escape(name) + r"\s*\([^;{]*\)\s*\{", re.M
    )


def check_public_header_ranks(root, violations):
    """R17: each public header outside protocols/ (but top-level names other than
    mimc_*.h) has an owner rank; no include of a header ranked above
    the includer's layer; no rank 4-6 public function defined in a lower layer."""
    pub = pub_dir(root)
    lib = lib_name(root)
    src = root / "src"
    if not pub.is_dir():
        return
    for path in sorted(pub.rglob("*.h")):
        rel = path.relative_to(pub)
        if rel.parts[0] == "protocols" or (
            len(rel.parts) == 1
            and not path.name.startswith(tuple(f"{p}_" for p in LIB))
        ):
            continue
        if canonical_header(rel.as_posix()) not in PUBLIC_HEADER_RANK:
            violations.append(
                f"{path}:1: R17 <{lib}/{rel.as_posix()}> has no owner rank"
            )
    files = []
    for path in sorted(src.rglob("*")):
        rel = path.relative_to(src)
        if path.suffix in (".c", ".h") and len(rel.parts) > 1:
            if rel.parts[0] in LAYER_RANK:
                files.append((path, rel.parts[0]))
    for path, layer in files:
        text = path.read_text(encoding="utf-8", errors="replace")
        for lineno, line in enumerate(text.splitlines(), start=1):
            m = INCLUDE_RE.match(line)
            if not m or m.group(1).partition("/")[0] not in LIB:
                continue
            inc = m.group(1)
            if f"<{inc}>" not in line:
                continue  # a quoted include is not R17's
            rank = public_header_rank(pub, inc.partition("/")[2])
            if rank is not None and rank > LAYER_RANK[layer]:
                violations.append(
                    f"{path}:{lineno}: R17 <{inc}> belongs to rank {rank} "
                    f"({RANK_OWNER[rank]}), above {layer}"
                )
    for header in sorted(pub.glob("*.h")):
        name = header.name
        rank = PUBLIC_HEADER_RANK.get(canonical_header(name))
        if rank is None or rank < 4:
            continue
        funcs = {fn: r17_home_definition_re(fn) for fn in declared_functions(header)}
        for path, layer in files:
            if path.suffix != ".c" or LAYER_RANK[layer] >= rank:
                continue
            text = stripped_text(path)
            for fn, regex in funcs.items():
                m = regex.search(text)
                if m:
                    violations.append(
                        f"{path}:{text.count(chr(10), 0, m.start()) + 1}: R17 "
                        f"{fn} is declared in <{lib}/{name}> (rank {rank}) "
                        f"but defined in {layer}"
                    )


def svc_include_ok(root, inc, quoted):
    """R16: an include an L4 file may make."""
    parts = Path(inc).parts
    if ".." in parts:
        return False
    if len(parts) > 1:
        if quoted:
            return False
        if parts[0] == "zephyr":
            return True
        if parts[0] in LIB:
            return parts[1] != "protocols" and (root / "include" / inc).is_file()
        return False
    return quoted or inc in LIBC_HEADERS


def check_svc(root, violations):
    """R16: src/svc/ sees public headers only."""
    svc = root / "src" / "svc"
    if not svc.is_dir():
        return
    for path in sorted(svc.rglob("*")):
        if path.suffix not in (".c", ".h") or not path.is_file():
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        for lineno, line in enumerate(text.splitlines(), start=1):
            m = APP_INCLUDE_RE.match(line)
            if m and not svc_include_ok(root, m.group(2), m.group(1) == '"'):
                violations.append(
                    f"{path}:{lineno}: R16 svc includes '{m.group(2)}' (only "
                    f"<{lib_name(root)}/...> without protocols, Zephyr, libc and this "
                    f"directory's headers)"
                )


def r15_exempt(root, path):
    """R15: where a protocol's Kconfig symbol may be named: the protocol layer
    (src/protocols/), the public protocol headers (include/mimc/protocols/) and the
    list headers (mimc_protocol_list*.h)."""
    rel = path.relative_to(root).parts
    return (
        rel[:2] == ("src", "protocols")
        or (
            len(rel) >= 3
            and rel[0] == "include"
            and rel[1] in LIB
            and rel[2] == "protocols"
        )
        or (
            len(rel) >= 2
            and rel[0] == "include"
            and rel[1] in LIB
            and re.fullmatch(LIB_RE + r"_protocol_list\w*\.h", rel[-1])
        )
    )


def r15_excepted(path):
    posix = path.as_posix()
    return any(posix.endswith(key) for key in R15_EXCEPTIONS)


def check_protocol_symbols(root, apps, violations):
    """R15: a protocol's CONFIG_MIMC_<P> is named only by the protocol layer and the
    list headers; apps/ and src/svc/ also never read a protocol model member
    (.data.<member>). Adding a protocol is its directory and one list block."""
    for tree in (root / "src", root / "include", apps):
        if not tree.is_dir():
            continue
        for path in sorted(tree.rglob("*")):
            if path.suffix not in (".c", ".h") or not path.is_file():
                continue
            in_apps = tree == apps
            if in_apps and "tests" in path.relative_to(apps).parts:
                continue  # an app's tests may name any protocol
            if (not in_apps and r15_exempt(root, path)) or r15_excepted(path):
                continue
            code = stripped_text(path)
            hits = [(m, "names") for m in R15_CONFIG_RE.finditer(code)]
            if in_apps or path.relative_to(root).parts[:2] == ("src", "svc"):
                hits += [(m, "reads") for m in R15_DATA_RE.finditer(code)]
            for m, how in sorted(hits, key=lambda h: h[0].start()):
                violations.append(
                    f"{path}:{code.count(chr(10), 0, m.start()) + 1}: R15 {how} protocol "
                    f"'{m.group(0).strip()}' outside the protocol layer and the list "
                    f"headers ({lib_name(root)}_protocol_list*.h)"
                )


# R18: mimc on zephyr-nfc-stack (docs/NFC_STACK_MAPPING.md).

# R18: nfc-stack's public headers (<nfc_stack/X.h>) a file may include.
NFCS_PUBLIC_HEADERS = (
    "stack.h",
    "rw.h",
    "xfer.h",
    "ce.h",
    "rf.h",
    "ndef.h",
    "ndef_wkt.h",
    "errors.h",
    "types.h",
)
# R18: nfc-stack's public test-support headers (include/nfc_stack/test/), for test code only.
NFCS_TEST_HEADERS = ("test/card_model.h",)

SKIP_DIRS = (".git", ".worktrees", "build", "twister-out")


def _walk(top, suffixes=None, names=None):
    """Files under top, build and twister output directories and .git left out."""
    top = Path(top)
    if not top.is_dir():
        return
    for dirpath, dirnames, filenames in os.walk(top):
        dirnames[:] = sorted(d for d in dirnames if not d.startswith(SKIP_DIRS))
        for name in sorted(filenames):
            path = Path(dirpath) / name
            if suffixes is not None and path.suffix in suffixes:
                yield path
            elif names is not None and names(name):
                yield path


def _files(root, apps):
    """(path, repository-relative path) of every .c and .h file of the module, the apps and
    the samples."""
    repo = root.resolve().parent
    files = []
    seen = set()
    for top in (root, apps, repo / "samples"):
        for path in _walk(Path(top), suffixes=(".c", ".h")):
            res = path.resolve()
            if res in seen:
                continue
            seen.add(res)
            try:
                rel = res.relative_to(repo).as_posix()
            except ValueError:
                rel = path.as_posix()
            files.append((path, rel))
    return files


def r18_include_problem(inc, test=False):
    """Why R18 forbids <inc>, or None. @p test: the file is test code."""
    parts = inc.split("/")
    if parts[0] == "nfc_stack":
        if len(parts) == 2 and parts[1] in NFCS_PUBLIC_HEADERS:
            return None
        if test and "/".join(parts[1:]) in NFCS_TEST_HEADERS:
            return None
        return "nfc-stack is used only through <nfc_stack/{" + ",".join(
            NFCS_PUBLIC_HEADERS
        ) + "}>"
    if parts[0] in ("subsys", "drivers") or any(
        p in ("zephyr-nfc-stack", "nfc-stack") for p in parts
    ):
        return "a path into nfc-stack's subsys/ or drivers/"
    if inc.startswith(("nfc/pn7160", "zephyr/drivers/nfc/st25r3916")):
        return "a chip driver header"
    if parts[-1] in ("nrfx_nfct.h", "nrf_nfct.h"):
        return "an nrfx NFCT header"
    return None


def check_port_api(root, apps, violations):
    """R18: only nfc-stack's public headers, in every file of the module, the apps and
    the samples."""
    for path, rel in _files(root, apps):
        text = path.read_text(errors="replace")
        for lineno, line in enumerate(text.splitlines(), 1):
            m = APP_INCLUDE_RE.match(line)
            if not m:
                continue
            why = r18_include_problem(m.group(2), "tests" in Path(rel).parts)
            if why:
                violations.append(f"{path}:{lineno}: R18 includes '{m.group(2)}': {why}")


def main(argv=None):
    ap = argparse.ArgumentParser(
        description=__doc__.splitlines()[0], allow_abbrev=False
    )
    ap.add_argument("--root", default=None, help="module root (default: mimc)")
    ap.add_argument(
        "--apps", default=None, help="apps directory for R7 (default: <root>/../apps)"
    )
    args = ap.parse_args(argv)
    root = Path(args.root or default_root())
    apps = Path(args.apps) if args.apps else root.parent / "apps"
    if not (root / "src").is_dir():
        print(
            f"check_nfc_layers: '{root / 'src'}' is not a directory (bad --root?)",
            file=sys.stderr,
        )
        return 2
    violations = []
    check_includes(root, violations)
    check_public_headers(root, violations)
    check_module_docs(root, violations)
    check_apps(root, apps, violations)
    check_no_crypto(root, violations)
    check_crypto1_scope(root, violations)
    check_no_key_recovery(root, violations)
    check_public_surface(root, apps, violations)
    check_public_header_ranks(root, violations)
    check_test_seams(root, violations)
    check_api_md_names(root, violations)
    check_svc(root, violations)
    check_protocol_symbols(root, apps, violations)
    check_port_api(root, apps, violations)
    for v in violations:
        print(v)
    return 1 if violations else 0


if __name__ == "__main__":
    sys.exit(main())
