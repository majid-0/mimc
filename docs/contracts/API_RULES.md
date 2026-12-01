# API rules

Every function, header and Kconfig symbol in `mimc/` follows these. A reviewer rejects a change
that breaks one.

## Rules

| # | Rule |
|---|---|
| A1 | Names: `mimc_<module>_<verb>` (`mimc_poller_start`, `mimc_card_save`). Types and macros use the same module prefix. |
| A2 | Errors: return `0` or a negative errno. No custom error codes, no error enums. |
| A3 | Every pointer parameter's doc line states ownership with one of the tags below. |
| A4 | Every function's doc states its thread with one of the tags below. |
| A5 | No `init` in the public API. Everything is initialised by devicetree / `SYS_INIT`; the app calls no `*_init`. |
| A6 | No getter for config the caller passed in. The caller already has it. |
| A7 | A function exists only if it has a caller. No API "for later", no abstraction without a second user. |
| A8 | Kconfig symbols use the prefix `MIMC_` (`CONFIG_MIMC_*`), never `NFC_`, to avoid NCS's own symbols. |
| A9 | Public headers live only in `mimc/include/mimc/` and include only `mimc/` public headers, Zephyr and libc. Everything else is private: `mimc/src` is a shared include root (`mimc/CMakeLists.txt`) and layer direction is enforced by `scripts/check_nfc_layers.py` (R1..R18; R18 also holds mimc to zephyr-nfc-stack's public headers). |
| A10 | Callbacks run on the session's runner thread, return a command (`CONTINUE`/`STOP`/`RESET`, …) and never call `*_stop`. `*_stop` is synchronous (joins). |
| A11 | No heap, except a protocol-owned `K_HEAP_DEFINE` listed in that module's DEFAULTS.md, for data that cannot be bounded. Buffers are static, sized by Kconfig, listed in the module's `DEFAULTS.md`. |
| A12 | An operation a radio cannot do returns `-ENOTSUP`, and its caps say so. |
| A13 | New C code follows MISRA C:2012. Deviations are recorded in `docs/MISRA.md` and listed in the module's `API.md` (MODULE_DOCS.md template), and suppressed project-wide, never with inline comments. | `docs/MISRA.md` |
| A14 | Every public symbol is documented in its header as Doxygen, by the rules in "Doxygen in headers" below. `mimc/Doxyfile` builds with warnings as errors. |

## Ownership tags (A3)

| Tag | Meaning |
|---|---|
| `borrowed` | Read during the call only; the callee keeps no reference. |
| `caller-owned, filled` | Caller provides the storage; the callee writes into it. |
| `must outlive session` | Callee keeps the pointer until the session stops (e.g. the `struct mimc_card` passed to `mimc_poller_start`). |

## Thread tags (A4)

| Tag | Meaning |
|---|---|
| `any` | Safe from any thread (e.g. `mimc_radio_caps()`, the stack's capability queries, `mimc_run_is_runner()`). |
| `worker only` | Only from a session's runner thread (`mimc/src/l3/mimc_run.c`: the stack's exchange and release calls on its target, a job's callback). "Worker" in a header's `@note Thread:` is this thread. |
| `not worker` | Never from a runner thread or a callback (all `*_start` / `*_stop`). From a runner thread, stop returns `-EDEADLK`; start while a session runs returns `-EBUSY`. |

## Doxygen in headers

The header is the reference for every function, type, enum value and macro. This covers `mimc/include/mimc/**`.
`mimc/Doxyfile` reads exactly those files (and `mimc/include/mimc/mimc_groups.dox`, which defines the groups); its
warnings are errors.

**Content rules** (a `/** ... */` block directly before the declaration):
- `@file` once per header: the header's purpose and its layer.
- `@brief`: one sentence, a verb phrase, no function name in it.
- Details after a blank line: the behaviour a caller cannot guess (what is started, what stays claimed, what is
  written into a caller buffer and when).
- `@param` for every parameter, with its ownership tag (A3: `borrowed`, `caller-owned, filled`, `must outlive
  session`), its lifetime where it outlives the call, and its unit (ms, bytes, bits) where it has one.
- `@return` lists `0` or the value, then every errno the function can return and the condition for each. An
  errno that comes from a callee ("else as `mimc_run_start`") is named with that callee.
- `@note Thread:` with one tag of A4 (`any`, `worker only`, `not worker`).
- `@note` with the Kconfig symbol when the function or type is compiled out without it.
- Types: `@brief` on the struct or enum, one `/**< ... */` per field or enumerator, with units and valid range.
- Every public symbol belongs to a group (`@ingroup`). The groups, defined in `mimc_groups.dox`:
  `nfc_api` (top) with `nfc_api_radio` (radios, caps), `nfc_api_session` (scanner, poller, listener, writer,
  auth), `nfc_api_device` (device, file, types, protocol ids), `nfc_api_keys` and `nfc_api_ndef`; `nfc_proto`
  with one `nfc_proto_<protocol>` per protocol.
- The doc says what the code does. A line the code does not back is a defect of the doc (fix it) or of the
  code (open an issue); never leave both.

**Where things go.** The header holds the per-symbol contract. `mimc/include/mimc/API.md` is only the index
(MODULE_DOCS.md). A module's `API.md` holds purpose, layers, state machines, threading, memory and design notes.

**Check.** `doxygen mimc/Doxyfile` must print no warning.

### Example

```c
/** Read one card of @p protocol into @p dev.
 *
 *  On 0, @p dev belongs to the session until mimc_poller_stop() returns. On any
 *  error @p dev is untouched. Every session needs exactly one mimc_poller_stop(),
 *  also after it ended on its own.
 *
 *  @param radio       borrowed; must outlive the session
 *  @param protocol    MIMC_PROTOCOL_*
 *  @param dev         caller-owned, filled; must outlive the session
 *  @param auth        borrowed, may be NULL; the key bytes are copied, so the
 *                     caller's buffers need not outlive this call
 *  @param max_resets  field cycles in a row without a card allowed before the
 *                     read gives up with READ_FAILED -ETIMEDOUT; 0 = never
 *  @param cb          called on the worker
 *  @param ctx         passed to @p cb; must outlive the session
 *  @return 0; -EINVAL NULL radio/dev/cb or a protocol not in this build;
 *          -EBUSY the poll role is claimed, or called from the worker;
 *          -ENODEV the radio is not ready; -ENOTSUP the radio cannot poll
 *          @p protocol; -E2BIG @p auth holds more keys than the Kconfig limit
 *  @note Thread: not worker.
 *  @ingroup nfc_api_session
 */
int mimc_poller_start(const struct device *radio, uint8_t protocol, struct mimc_card *dev,
		     const struct mimc_auth *auth, uint32_t max_resets, mimc_poller_cb cb, void *ctx);
```

## Checked by `scripts/check_nfc_layers.py`

R12: every public function has a row in `mimc/include/mimc/API.md` and a caller under `apps/`, or the
row says `library-only` and names its test. R13: no test seam in `mimc/include/**`. R14: a backticked
`name(` of this library (`mimc_*`, `<protocol>_*`) in an `API.md` resolves; it covers library names only,
not drivers, Zephyr, libc or Flipper names. R15: a protocol's `CONFIG_MIMC_<P>` is named only
under `mimc/src/protocols/`, in `mimc/include/mimc/protocols/` and in the list headers
(`mimc_protocol_list*.h`); the shell and `mimc/src/svc/` read no `.data.<member>`.
