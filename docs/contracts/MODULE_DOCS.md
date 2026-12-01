# Module docs

Every module directory under `mimc/src/` (`l3/`, `svc/`, `keys/`, each protocol, `device/`,
`storage/`, `util/`) has an `API.md` and a `DEFAULTS.md`, written in the same change as the
code. CI fails if either is missing or if a `config MIMC_*` symbol in the module's `Kconfig`
is not in its `DEFAULTS.md`, and `scripts/check_stale.py` (S4) rejects ruling ids and phase words above the `## Design notes` heading. Copy the templates below; keep them short.

The per-symbol contract (parameters, ownership, errors, thread) lives in the header as Doxygen
(`docs/contracts/API_RULES.md`, "Doxygen in headers"), not in `API.md`.

## `API.md` template

````markdown
# <module>

## Purpose
<At most 3 lines: what this module does and which layer it is in (L0-L3b, L4, L5, util: see `docs/ARCHITECTURE.md`).>

## Layers and threading
<The module's place in the layers, which thread runs what, the teardown order, locks.>

## State machines
<States, events and transitions as a table or list, for a module that has them.>

## Memory
<Static buffers and where their sizes come from (see `DEFAULTS.md`).>

## Limits
<What is not supported and why.>

## Does not do
- <Things a reader might expect here and where they live instead.>

## MISRA deviations
| Rule | Where | Why | Approved |
|---|---|---|---|
| <e.g. 11.5> | <file:symbol> | <one line> | <who, date> |
<Or: "None.">  (Records: `docs/MISRA.md`.)

## Design notes
- <A decision in this module: what was chosen and the reason. No ruling ids (`P<n>-...`, `DCR-...`) and no
  phase words here or anywhere above; the reason is stated itself.>
````

## `DEFAULTS.md` template

````markdown
# <module> defaults

| Kconfig symbol | Default | RAM cost | Why this value |
|---|---|---|---|
| `CONFIG_MIMC_<...>` | <value> | <bytes, or formula e.g. 2 × (MAX_FRAME + MAX_FRAME/8)> | <one line> |

`.bss` budget at default config: <N> B.
<If the module has no Kconfig sizes, say so and where its sizes come from.>
````

## `mimc/include/mimc/API.md` (the public index)

One table per header, one row per public function. It is an index, not the contract:

| Signature | Used by |
|---|---|
| `int mimc_poller_start(const struct device *radio, uint8_t protocol, ...)` | `nfc read` |

- `Signature`: the first cell; its first backticked span is the full declaration (R12 reads it).
- `Used by`: the app command that calls it (`nfc <cmd>`), or `library-only: <test dir>` naming a test directory
  (path relative to the repo) that uses it. A header gets a one-line purpose above its table.
- Thread, ownership and return columns do not belong here: they are in the header's Doxygen.
- A backticked `name(` of this library in any `API.md` must resolve to a declared function (R14).
