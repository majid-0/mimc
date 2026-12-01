# MISRA C:2012 in this repository

The C code in `mimc/` and `apps/nfc_shell/` follows MISRA C:2012 (rule A13 of
`docs/contracts/API_RULES.md`). `scripts/misra-check.sh` is the one check. This page holds how it runs, how
it sorts findings, and the project's deviation records. Module `API.md` files list the deviations of their
own module and point here.

## How `scripts/misra-check.sh` runs

```sh
scripts/misra-check.sh [out_dir]   # out_dir default: a new mktemp directory, never inside the repo
```

- It sources `scripts/ncs-env.sh` and needs cppcheck 2.22 with its `misra` addon, python3 and the
  zephyr-nfc-stack module at the `west.yml` pin (`$NFC_STACK_MODULE`, else the clone `scripts/run_suites.sh`
  makes in `~/.cache/nfc-hw-bench`). Only the stack's public headers are on the include path; its sources are
  not analysed.
- Scope: `mimc/src`, `mimc/include`, `apps/nfc_shell/src`, and the shared test code under
  `mimc/tests/common/` (tests follow the same rules).
- It builds several configurations with `west build` so that a real `autoconf.h` and devicetree exist: the
  shell's tests on the stack's emulated chips (every default-on family with RAM storage: all of `mimc/src` but
  the file backend), the MIFARE Ultralight 2K model, the Plus SL3 emulation, LittleFS storage, the large-ceiling
  ISO-DEP configuration and the nRF54LM20 DK image of the app. It then runs
  `cppcheck --addon=misra --std=c11 --enable=style` on each with the real include paths and
  `--include=<build>/zephyr/include/generated/zephyr/autoconf.h`. Zephyr, NCS and toolchain headers are suppressed.
  The run passes `--inline-suppr`, but no source of `mimc/` or `apps/` holds a `cppcheck-suppress`
  comment: a finding is fixed, classified or recorded, never suppressed in the code.
  Only the Kconfig of the built configurations is analysed; other `#if CONFIG_*` branches are not.
- Rule 13.5 for calls: cppcheck 2.22's addon never counts a function call as a side effect in the right
  operand of `&&` / `||`, so `scripts/cppcheck_misra_13_5_calls.py` reports those under the same rule id.
- Workarounds that keep the run valid: the inline asm of `arch/arm/arm-m-switch.h` and GCC built-ins
  (`__builtin_types_compatible_p`, `__builtin_unreachable`, `__builtin_constant_p`) are defined away; Zephyr's
  minimal-libc `errno.h` is copied into `out_dir/shim` (picolibc's stops cppcheck); `<zephyr/logging/log.h>`
  is replaced by a stub (the log macros produce bogus Mandatory findings under DEV-ZEP-008, so the code's own
  statements and format arguments are analysed, the log internals are not); `__CPPCHECK__` is defined for the
  files that hide a `DT_INST_FOREACH_STATUS_OKAY` line from cppcheck (it would drop the file as an
  `unknownMacro`).
- Output: `<out>/*.xml`, `<out>/rows.tsv` (rule, class, `file:line`, category, source line) and a summary.
  Exit 1 if a Mandatory finding or an unclassified Required finding is left.
  `NFC_MISRA_REUSE=1` reuses builds made from the same tree; `NFC_MISRA_JOBS=n` runs n at once.

## Classes

`classify()` in the script gives each Required finding one class, by pattern on the rule and source line:

| Class | Meaning | What happens |
|---|---|---|
| (a) | A real finding, or one not yet classified (`a?`). | Fixed in the code. An `a?` row fails the run. |
| (b) | Tool limitation: cppcheck over-reports or misreads. | Left alone in the code, not suppressed; the pattern is in `classify()`. |
| (d) | Deviation: a recorded rule departure the code needs. | Matches a record below; the module `API.md` lists it. |

Known (b) patterns: a constant-expression operand for 10.4 that cppcheck does not accept as the allowed
exception (`ARRAY_SIZE`, `DIV_ROUND_UP`, an int `CONFIG_` value in `BUILD_ASSERT`, `MIMC_BUF_DEFINE`, the array
size `EMUL_BUF_MAX`); 10.8 on a
narrowing cast of an unsigned composite inside the same essential category (`BITS(n)`, a CRC size times 8, `~STATIC_L_OTP`);
7.3 on the identifiers `cl`, `afl`, `full` and `all`, which cppcheck reads as a literal with a suffix; 11.1 on
`ARG_UNUSED()` of a function-pointer parameter (a `(void)` expression, no conversion) and on a function assigned to
a member of its own pointer type (`rnd_a_fill`: an array parameter decays to the pointer cppcheck does not see); 9.3 on the `{0U}`
zero initialiser; 9.3 on a `const struct` copied from a member of its own type
(`const struct iso14443_4a_data identity = d->iso14443_4a;`: cppcheck 2.22 reports the declared name as partly
initialised, but there is no initializer list, so no array element can be left out; the pattern takes only that
shape for the ISO 14443-3A and 4A data); 9.2 on fully braced designated initialisers (`protocol_table`); 5.7 on one `struct mimc_buf`
tag forward-declared in several headers; 20.7 on the token-pasted `MIMC_BUF_DEFINE` name; 21.6 on Zephyr's
`snprintk`; the ztest macros (`ZTEST`, `ZTEST_SUITE`, `zassert_mem_equal`, `K_THREAD_DEFINE`) in
`mimc/tests/common`; and 10.4 inside Zephyr's `z_tmcvt` time-unit macros.

A new (b) or (d) pattern needs a line in `classify()` and, for (d), a record below. Advisory findings are
listed in the output and recorded in the module `API.md`; they do not fail the run (15.5 early returns, 2.5
unused public constants, 8.7 and 8.9 single-use functions and tables, 5.9 equal static names, 19.2 unions).

## Deviation records

Zephyr macro deviations (`DEV-ZEP-nnn`: `K_MSEC`, `DEVICE_DT_GET`, the log macros, ...) are the shared
Zephyr records the module tables cite. The records below are this project's own. The first two were accepted by the
maintainer on 2026-11-09; DEV-NFC-003 is proposed and not yet accepted (its Approval line). A new
record needs the same acceptance before it is used.

### DEV-ZEP-013 extended to Rule 10.4 (timeouts)

- **Rule:** 10.4 (Required).
- **Scope:** every use of `K_MSEC`, `K_USEC`, `K_SECONDS`, the FWT macros `ISO14443_3A_FWT_*` and `MF_UL_FWT`
  (which expand to `K_USEC`/`K_MSEC`).
- **Justification:** the macros expand to a `k_timeout_t` compound literal that mixes signed and unsigned operands
  of the kernel's tick conversion. They are the only kernel timeout API, and the opaque struct type is safer
  than a plain integer because a wrong use fails at compile time. The arithmetic is the kernel's, on
  compile-time or range-checked values.
- **Risk:** low. No arithmetic of ours is involved.
- **Detection:** `classify()` marks rule 10.4 as (d) when the source line contains one of those identifiers as a
  whole word (`TIME` pattern; no substring match).

### DEV-NFC-001: `K_MUTEX_DEFINE`, Rule 9.2

- **Rule:** 9.2 (Required): an aggregate initialiser shall be enclosed in braces.
- **Scope:** the `static K_MUTEX_DEFINE(...)` statements: `poll_lock` and
  `listen_lock` (`mimc_l3_claim.c`), `storage_lock` (`mimc_storage_lock.c`), `replay_lock` (`mimc_svc_replay.c`),
  `app_lock` (`shell_nfc.c`); in test code the same for `K_SEM_DEFINE`.
- **Justification:** `K_MUTEX_DEFINE(name)` expands to `struct k_mutex name = Z_MUTEX_INITIALIZER(name)`, and the
  kernel's initialiser leaves the nested `wait_q` / `dlist` members unbraced. It is the static, no-init-call way
  to define a kernel mutex, and the same style is accepted for `K_SEM_DEFINE` and `K_MEM_SLAB_DEFINE`.
- **Risk:** low. The kernel defines the object fully at build time; the members it leaves out are zero
  (static storage). No run-time effect.
- **Detection:** `classify()` marks rule 9.2 as (d) when the source line contains `K_MUTEX_DEFINE` or
  `K_SEM_DEFINE`.

### DEV-NFC-003: the definition macros of the stack, Rules 8.4, 8.5 and 9.2

- **Rule:** 8.4 (a compatible declaration shall be visible when an object with external linkage is defined), 8.5
  (an external object shall be declared once, in one file) and 9.2 (braces of an aggregate initialiser), Required.
- **Scope:** `NFCS_STACK_DT_DEFINE()` (`run_stack0` to `run_stack3`, `mimc_run.c`) and the card profiles
  `NFCS_CE_*_DEFINE()` (`mimc_nfcs_emul.c`, `mimc_nfcs_listen.c` of Classic, `ntag424_nfcs_listen.c`).
- **Justification:** the stack's header says what each macro makes: `NFCS_STACK_DT_DEFINE()` defines the
  `struct nfcs_stack`, one object with external linkage named after the node's ordinal that makes a second stack on the
  node a link error, and declares the backend and the radio `extern` and weak (link-time choice of the backend); a
  `NFCS_CE_*_DEFINE()` defines the profile and the private data of its kind in two statements, so a `static` in front
  of the macro would reach only the first. They are the stack's only way to define a stack or a card profile;
  mimc does not write the initialiser or the declarations.
- **Risk:** low. The names are unique in the image (`run_*`, `mimc_nfcs_emul_*`, `ntag424_nfcs_profile`,
  `mf_classic_nfcs_profile`), the objects are used in their file only, and a second definition is a link error.
- **Detection:** `classify()` marks rules 8.4, 8.5 and 9.2 as (d) when the source line contains `NFCS_STACK_DT_DEFINE(`
  or `NFCS_CE_<kind>_DEFINE(`.
- **Approval:** proposed, not yet accepted. A review asked for the 43 findings in the changed
  files to be fixed or classified; this record is that classification.
