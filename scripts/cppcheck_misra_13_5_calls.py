#!/usr/bin/env python3
# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later
"""cppcheck addon: MISRA C:2012 Rule 13.5 for function calls.

cppcheck 2.22's misra addon counts only assignments and ++/-- as side
effects in the right operand of && / || (misra.py countSideEffectsRecursive:
"Todo: Check function calls"), so `ok && post(x)` is never reported. This
addon reports a call in the right operand of a logical operator unless the
callee has no persistent side effect:
- defined in the same translation unit and its body writes only its own
  locals (or by-value parameters) and calls only such functions (depth 4);
  a k_spin_lock/k_spin_unlock pair inside such a body is allowed;
- or listed in PURE below (side-effect-free functions defined elsewhere).
A call through a function pointer (`o->fn(x)`, `(*o->fn)(x)`, `fp(x)` on a
pointer variable) is always reported: its targets are not known here.
A write through a pointer, `->`, or an array-typed parameter (`p[i] = v`
with `uint8_t p[4]` declared as a parameter: it is a pointer) is a side
effect.

It reports with the misra addon's id (misra-c2012-13.5), so
scripts/misra-check.sh counts it with the other findings. When the
environment variable NFC_MISRA_RAN_DIR is set, it also leaves one marker file
per analysed source there, so the script can tell that the addon ran.

Known limitations (not implemented): a read of a volatile object is a side
effect in MISRA's sense (C11 5.1.2.3) but is not detected here; calls are
judged by name and body, not by data flow (a function that writes only
through a pointer to the caller's own local is still reported).

Run with:
  cppcheck --enable=style --addon=misra \
           --addon=scripts/cppcheck_misra_13_5_calls.py ...
"""

import os
import re
import shutil
import sys

_CC = shutil.which("cppcheck")
if _CC:
    sys.path.insert(
        0,
        os.path.normpath(
            os.path.join(
                os.path.dirname(os.path.realpath(_CC)),
                "..",
                "share",
                "cppcheck",
                "addons",
            )
        ),
    )

import cppcheckdata  # noqa: E402  pylint: disable=wrong-import-position

# Side-effect-free functions defined outside the analysed file (accessors and
# predicates). Review every addition: a function here may not write through
# a pointer, change a global or call anything that does.
PURE = {
    # Zephyr / libc
    "atomic_get",
    "atomic_ptr_get",
    "k_current_get",
    "device_is_ready",
    "memcmp",
    "strcmp",
    "strncmp",
    "strlen",
    "sys_timepoint_expired",
    "sys_timepoint_cmp",
    # nfc util
    "mimc_buf_size_bits",
    "mimc_buf_size_bytes",
    "mimc_buf_cdata",
    "mimc_buf_parity",
    "mimc_crc_a",
    "mimc_crc_a_check",
    "mimc_mem_equal_ct",
    "mimc_radio_listen_uid_refused",
    "mimc_kv_key_is",
    "mimc_kv_value_is",
    # protocols, l3, storage (pure lookups)
    "mf_plus_mac_equal",
    "mf_ultralight_type_by_version",
    "mf_ultralight_features",
    "mf_ultralight_authlim",
    "mf_ultralight_type_name",
    "mf_ultralight_config_page",
    "mimc_protocol_name",
    "mimc_l3_radio",
    "mimc_l3_owner",
    "mimc_storage_name_valid",
    "mimc_storage_track_has_reader",
}

# Allowed only inside a body judged for purity (a lock taken and released in
# one function leaves no persistent effect); never as the operand itself.
PURE_IN_BODY = {"k_spin_lock", "k_spin_unlock"}

MAX_DEPTH = 4
# Names followed by '(' that are not calls.
_NOT_CALLS = {
    "sizeof",
    "_Alignof",
    "alignof",
    "defined",
    "if",
    "for",
    "while",
    "switch",
    "return",
    "do",
    "else",
    "case",
    "_Static_assert",
    "__typeof__",
    "typeof",
}
_memo = {}


def _base(expr):
    """The variable an lvalue expression is rooted at, and whether the write
    goes through a pointer (*p, p->x, p[i] on a pointer or an array-typed
    parameter)."""
    through_ptr = False
    e = expr
    while e is not None:
        if e.str == "*" and e.astOperand2 is None:  # unary dereference
            through_ptr = True
            e = e.astOperand1
        elif e.str == "." and e.originalName == "->":
            through_ptr = True
            e = e.astOperand1
        elif e.str == "[":
            var = e.astOperand1.variable if e.astOperand1 is not None else None
            if var is not None and (var.isPointer or var.isArgument):
                through_ptr = True  # p[i] on a pointer or an array parameter
            e = e.astOperand1
        elif e.str == ".":
            e = e.astOperand1
        elif e.str == "(":  # cast or call result
            through_ptr = True
            e = e.astOperand1
        else:
            break
    var = e.variable if e is not None else None
    return var, through_ptr


def _writes_outside(tok):
    target = tok.astOperand1
    if target is None:
        return True
    decl = target
    while decl is not None and decl.str == "[":  # int a[] = {...}
        decl = decl.astOperand1
    var = decl.variable if decl is not None else None
    if tok.str == "=" and var is not None and var.nameToken is decl:
        return False  # a declaration's initialiser, not a write at run time
    var, through_ptr = _base(target)
    if through_ptr or var is None:
        return True
    return not (var.isLocal and not var.isStatic) and not var.isArgument


def _body_scope(cfg, func):
    for scope in cfg.scopes:
        if scope.type == "Function" and scope.function is func:
            return scope
    return None


def _is_call(expr):
    """A call: '(' after a name or a closing ')' / ']' that is not a cast
    or a keyword."""
    if expr.str != "(" or getattr(expr, "isCast", False) or expr.astOperand1 is None:
        return False
    prev = expr.previous
    if prev is None:
        return False
    if prev.isName:
        callee = expr.astOperand1
        # f(x), or o->fn(x) / o.fn(x) (the callee is the member access)
        return (callee is prev or callee.str == ".") and prev.str not in _NOT_CALLS
    return prev.str in (")", "]") and expr.link is not None


def _direct_callee(expr):
    """The named function of a call, or None for a call through a pointer."""
    callee = expr.astOperand1
    if callee is not None and callee.isName:
        var = callee.variable
        if var is None or not var.isPointer:
            return callee
    return None


def is_pure(cfg, func, name, depth=0):
    if name in PURE or (depth > 0 and name in PURE_IN_BODY):
        return True
    if func is None or depth > MAX_DEPTH:
        return False
    key = func.Id
    if key in _memo:
        return _memo[key]
    _memo[key] = False  # recursion: assume impure until proven
    scope = _body_scope(cfg, func)
    pure = scope is not None
    tok = scope.bodyStart if scope is not None else None
    while pure and tok is not None and tok is not scope.bodyEnd:
        if tok.isAssignmentOp or tok.str in ("++", "--"):
            pure = not _writes_outside(tok)
        elif _is_call(tok):
            callee = _direct_callee(tok)
            pure = callee is not None and is_pure(
                cfg, callee.function, callee.str, depth + 1
            )
        tok = tok.next
    _memo[key] = pure
    return pure


def _calls(expr, out):
    if expr is None:
        return
    if _is_call(expr):
        out.append(expr)
    _calls(expr.astOperand1, out)
    _calls(expr.astOperand2, out)


def check(cfg):
    _memo.clear()
    for tok in cfg.tokenlist:
        if not tok.isLogicalOp:
            continue
        found = []
        _calls(tok.astOperand2, found)
        for call in found:
            callee = _direct_callee(call)
            if callee is None:
                cppcheckdata.reportError(
                    tok,
                    "style",
                    f"call through a function pointer in the right operand of {tok.str}",
                    "misra",
                    "c2012-13.5",
                )
            elif not is_pure(cfg, callee.function, callee.str):
                cppcheckdata.reportError(
                    tok,
                    "style",
                    f"call to '{callee.str}' (side effects) in the right operand of {tok.str}",
                    "misra",
                    "c2012-13.5",
                )


def _mark_ran(dumpfile):
    ran_dir = os.environ.get("NFC_MISRA_RAN_DIR")
    if not ran_dir:
        return
    src = re.sub(r"(\.\d+)?\.dump$", "", dumpfile)
    name = os.path.abspath(src).replace(os.sep, "_")
    os.makedirs(ran_dir, exist_ok=True)
    with open(os.path.join(ran_dir, name), "w", encoding="utf-8") as f:
        f.write("ran\n")


def main():
    parser = cppcheckdata.ArgumentParser()  # pylint: disable=argument-parser-with-abbreviations
    args = parser.parse_args()
    for dumpfile in args.dumpfile:
        data = cppcheckdata.CppcheckData(dumpfile)
        for cfg in data.iterconfigurations():
            check(cfg)
        _mark_ran(dumpfile)
    sys.exit(cppcheckdata.EXIT_CODE)


if __name__ == "__main__":
    main()
