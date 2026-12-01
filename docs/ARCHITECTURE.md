# NFC stack architecture

Flipper Zero's `lib/nfc` shape on Zephyr. Radios (nRF54LM20 DK): the ST25R3916B on SPI, the
SoC's nRF54L NFCT and the PN7160 on I2C, all reached through zephyr-nfc-stack. Rules:
`docs/contracts/`. Public API: `mimc/include/mimc/API.md`. mimc has no radio layer of its own: the
stack's public API is the one it uses (`docs/NFC_STACK_MAPPING.md`). What each radio and protocol
does on silicon: `docs/hardware/SUPPORT.md`. Code: in-repo Zephyr module `mimc/`
(`include/mimc/`, `src/<layer>/`, `Kconfig`, `tests/`); the product app is the `nfc` shell in
`apps/nfc_shell/`.

## Layers

```
L5  apps/nfc_shell/  shell commands; uses only mimc/include/mimc/*.h (layer rule R7)
L4  mimc/src/svc/ whole-card flows: read, clone, replay, verify; public <mimc/mimc_svc.h>
L3b device/  storage/  keys/   mimc_card (one card, any protocol) · .nfc reader/writer · fs, ram
                               · keys file (UL passwords, UL-C keys) looked up by UID
L3a l3/          radios, scanner, poller, listener: run a protocol in a session, stop it
                 (credentials come in as const struct mimc_auth *, no file I/O on start)
L2  protocols/    iso14443_3a ─┬─ iso14443_4a ─┬─ type4 (NDEF), mf_desfire, emv, aliro
                               │               ├─ mf_plus
                               │               └─ ntag424
                               ├─ mf_ultralight
                               └─ mf_classic
                  iso14443_3b ── iso14443_4b
                  iso15693_3 ── slix          felica
    (external)    zephyr-nfc-stack: the radios, activation, exchange and card emulation, through its
                  public headers only (R18)
--  util/         mimc_buf, mimc_crc (CRC_A, CRC_B / ISO 15693, CRC_F), mimc_crypto1 (MIFARE Classic cipher,
                  scoped by R9), mimc_des, mimc_aes, mimc_ev2, mimc_apdu, mimc_isodep, mimc_isodep_link
                  (the ISO-DEP block engine, shared by 4A and 4B), mimc_kv, mimc_ndef_build
```

| Label | Directory | Checker rank | Responsibility |
|---|---|---|---|
| L5 apps | `apps/nfc_shell/` (and future apps) | (R7) | Commands, text and operator interaction. |
| L4 app services | `mimc/src/svc/` | 6 | Whole-card flows: read, clone, replay, verify. |
| L3b card model and files | `mimc/src/device/`, `mimc/src/storage/`, `mimc/src/keys/` | 5 | The `mimc_card` card model, `.nfc` text, storage and the keys file. |
| L3a sessions | `mimc/src/l3/` | 4 | Radios, scanner, poller, listener, writer: one protocol in one session, on the session runner (`mimc_run.c`). |
| L2 protocols | `mimc/src/protocols/` | 3 | Card logic and models, with the parent chain (R6). |
| util | `mimc/src/util/` | 0 | Buffers, CRC, crypto primitives, ISO-DEP engine. |

Note: L3a + L3b + L4 together are the public NFC API (`mimc/include/mimc/`).

### Host layers (the hardware-test scripts, `scripts/check_host_layers.py`)

| Label | Home | Responsibility | May import |
|---|---|---|---|
| H5 profiles | scripts/hw_replay/profiles.toml (data) | Which stages make an "app": smoke, functional, stress, soak, known-rates, cards, verify; a stage is only CLI flags. | nothing |
| H4 report | scripts/hw_report.py | Results to report, evidence record, support matrix. | ids and schema, rules |
| H3 runner | scripts/hw_run.py (wrapper) and the profile executor | Caps, watchdog, keep-awake, sleep detection, resume. | H2 |
| H2 case engine | scripts/nfchw/cases/ (one module per case kind), ids.py, rules.py, diff.py, cards.py | A case is card + reader + steps, giving one row with a case ID. | H1 |
| H1 transport | scripts/nfchw/transport.py, commands.py | Serial, Shell, every `nfc ...` command string and reply regex (the shell output contract). | pyserial |

`scripts/hw_replay.py` stays the CLI entry point of the stage runner; the layers above are the modules it imports.

| Layer rule | Enforced or defined in |
|---|---|
| Include from your own layer, lower layers, or `util/`. Never higher. | `scripts/check_nfc_layers.py` |
| A protocol includes only its parent protocol (`mf_ultralight` → `iso14443_3a`). | `scripts/check_nfc_layers.py` |
| Only `mimc/include/mimc/` is public. Inside the module `mimc/src` is a shared include root (`mimc/CMakeLists.txt`), so private headers are included layer-qualified (`"util/mimc_buf.h"`). Layer direction is enforced by `scripts/check_nfc_layers.py` in CI, not by the compiler. | `scripts/check_nfc_layers.py` |
| No shell code below L5. No Kconfig `default y` that pulls in an upper layer. | `scripts/check_nfc_layers.py` |
| CI fails on: upward include, module dir without `API.md`/`DEFAULTS.md`, Kconfig symbol missing from `DEFAULTS.md`, `.bss` over budget. | `scripts/check_nfc_layers.py`, `scripts/check_stale.py`, CI |
| **R8** no cryptographic code in the replay-only protocols (`emv`, `aliro`, `felica`, `iso15693_3`, `slix`, `iso14443_3b`, `iso14443_4b`): no FeliCa MAC/3DES, no SLIX signature check. | `scripts/check_nfc_layers.py` |
| **R9** `util/mimc_crypto1.h` is included only from `protocols/mf_classic/` and `util/mimc_crypto1.c`; `mf_classic` names no other crypto primitive. | `scripts/check_nfc_layers.py` |
| **R10** no key-recovery name (`nested`, `darkside`, `hardnested`, `mfkey`, `rollback`, `recover_key`, ...) in any code file under `mimc/src`, `mimc/include/mimc` or `mimc/tests`. | `scripts/check_nfc_layers.py` |
| **R12** every public function has a row in `mimc/include/mimc/API.md` and a caller under `apps/` (or under `mimc/src/svc/`, for a function declared in another header than `mimc_svc.h`), or the row says `library-only` and names its test. | `docs/contracts/API_RULES.md` |
| **R13** no test seam in `mimc/include/**`; test and fake Kconfig symbols `depends on ZTEST`. | `docs/contracts/TEST_RULES.md` |
| **R14** a backticked `name(` of this library (`mimc_*`, `<protocol>_*`) in an `API.md` is a function or macro declared in a header the module may include; driver, Zephyr, libc and Flipper names are not checked (R14 covers library names only). | `docs/contracts/MODULE_DOCS.md` |
| **R15** a protocol's Kconfig symbol (`CONFIG_MIMC_<P>`, the exact symbol) is named only under `mimc/src/protocols/`, in `mimc/include/mimc/protocols/` and in the list headers (`mimc_protocol_list*.h`); `apps/` and `mimc/src/svc/` also never read a model member (`.data.<member>`). Files that still do are listed with their owner in `R15_EXCEPTIONS` (`scripts/check_nfc_layers.py`). Adding a protocol is its directory and one block in the list. | `scripts/check_nfc_layers.py` |
| **R16** a file under `mimc/src/svc/` (L4) includes only `<mimc/...>` public headers (not `<mimc/protocols/...>`), `<zephyr/...>`, libc and its own directory's headers: L4 sees no private header. | `scripts/check_nfc_layers.py` |
| **R17** every public header under `mimc/include/mimc/` outside `protocols/` (the top-level `mimc_*.h` and the headers of any other subdirectory) has an owner rank (`PUBLIC_HEADER_RANK` in `scripts/check_nfc_layers.py`; `protocols/*.h` are rank 3); a file under `mimc/src/<layer>/` does not include a public header ranked above its layer (the external driver headers are not ours and are skipped); a function declared in a rank 4, 5 or 6 header is not defined in a lower directory. | `scripts/check_nfc_layers.py` |
| **R18** mimc uses only zephyr-nfc-stack's public API: no file under `mimc/`, `apps/` or `samples/` includes from nfc-stack anything but `<nfc_stack/{stack,rw,xfer,ce,rf,ndef,ndef_wkt,errors,types}.h>` (not `<nfc_stack/drivers/...>`, nothing of its `subsys/` or `drivers/`), a chip driver header or an nrfx NFCT header; test code may also include `<nfc_stack/test/card_model.h>`. Which nfc-stack calls each function makes, and at which tier: [NFC_STACK_MAPPING.md](NFC_STACK_MAPPING.md). | `scripts/check_nfc_layers.py` |

## Radios and seams

A radio is a chip node of zephyr-nfc-stack named by a devicetree alias `nfc-radio0` to
`nfc-radio3`; mimc has no radio driver and no wrapper node of its own. On the nRF54LM20 DK the
aliases are `nfc-radio0` (ST25R) and `nfc-radio1` (NFCT) in the board overlay of the shell
(`apps/nfc_shell/boards/nrf54lm20dk_nrf54lm20b_cpuapp.overlay`); the three-radio image adds
`nfc-radio2` (PN7160, `apps/nfc_shell/boards/three_radio_lm20.overlay`). What a radio can do is
what the stack states of it (`mimc_radio_caps()`, `docs/NFC_STACK_MAPPING.md`); what works on
silicon: `docs/hardware/SUPPORT.md`.

| Radio | Node and bus | Reached through | On qemu (mps2/an385) |
|---|---|---|---|
| ST25R3916B | `st,st25r3916b` on `spi21` | the stack's digital backend over its `rf.h` handle | the stack's emulated chip on Zephyr's `spi-emul` and `gpio-emul`, a card model on its antenna (`mimc/tests/common/boards/nfcs_emul.overlay`) |
| NFCT | the SoC's NFCT (nRF54L), card emulation of type A | the stack's NFCT radio | the stack's peripheral model |
| PN7160 | `nxp,pn7160` on I2C (`i2c22` on the three-radio image) | the stack's NCI backend: no `rf.h` handle, so mimc states its caps itself (`nci_caps()` in `mimc/src/l3/mimc_run.c`) | the stack's emulated PN7160 on `i2c-emul` |

The conformance of the radios themselves is the stack's (its own suites); mimc's suites test the
families and the sessions on the emulated chips (tier 4, `docs/contracts/TEST_RULES.md`).

### The radio layer is the stack's

mimc has no radio layer of its own. The stack chooses the technology and the frame level per
radio; mimc reads what the stack states of a radio (`mimc_radio_caps()`) and matches a protocol's
levels against it. What a radio provides is the stack's own documentation
(`<nfc_stack/stack.h>`, `rw.h`, `xfer.h`, `ce.h`, `rf.h`, `errors.h` and the documents of that
repository); how mimc sits on it is `docs/NFC_STACK_MAPPING.md`.

- **mimc's own:** the protocols' card logic and models; `mimc_card`, the `.nfc` text format,
  storage and keys; the public session API (`mimc_detect_*`, `mimc_poller_*`, `mimc_listener_*`,
  `mimc_writer_*`, `mimc_card_*`, `mimc_keys_*`); the shell commands and their output.
- **For apps:** `mimc_radio_caps()` and `struct mimc_radio_caps` (public, one caller: `nfc radios`
  / `nfc info`).
- **Hardware tests** (`scripts/hw_replay.py`) talk to a board only through the shell, and the
  result lines they read are the shell output contract of `apps/nfc_shell/README.md`
  (`scripts/tests/test_shell_contract.py` fails when the shell, the contract and the parser
  drift apart).
- **Guard rails:** mimc includes only the stack's public headers (R18); the public surface is the
  one listed in `mimc/include/mimc/API.md` (rule R12); the shell output contract changes only
  together with the parser.

## Frame levels and where a chain attaches

| Level | What the stack gives | Anticollision / CRC done by |
|---|---|---|
| `RAW` | bit-exact frames, short frames, standard odd parity (caller parity for Classic Crypto1 where the radio states `MIMC_RADIO_F_RAW_CUSTOM_PARITY` when polling, `MIMC_RADIO_F_LISTEN_RAW_CUSTOM_PARITY` when listening) | mimc's families (software anticollision, CRC) |
| `FRAME` | byte frames; the chip activated the card (UID/ATQA/SAK known), adds and checks the CRC | chip |
| `APDU` | ISO-DEP payloads (the stack or the chip handles the I-blocks) | stack or chip |
| `CLASSIC_CMD` | the chip's own MIFARE Classic authentication (PN7160 TAG-CMD) | chip |

- A radio states, per role and per technology, a **bitmask** of levels (`struct mimc_radio_caps`).
  Each protocol declares the levels it can run on. Supported = the masks intersect.
- **A chain attaches at the level the card was activated on.** On a RAW radio the chain starts at
  RAW.
- `iso14443_3a`: RAW: software anticollision and CRC_A; FRAME: UID/ATQA/SAK from the activation,
  frames pass through; APDU: filled from the activation, no I/O. `iso14443_4a` at APDU takes the
  ATS from the activation and passes APDUs through.
- Protocols above 3A/4A never know the level. **One named exception: MIFARE Classic**, with two
  small transport files (Crypto1 over RAW, the chip's authentication over CLASSIC_CMD) picked from
  what the radio states. Nothing else has a level switch.

## Threading

| Rule | Kept by |
|---|---|
| One L3 claim per role: each L3 `*_start` takes its role's claim (poll: poller or scanner; listen: listener) and returns `-EBUSY` while that role runs. Below it, the session runner (`mimc/src/l3/mimc_run.h`) runs one session per radio, each on its own runner thread. | review (no checker rule) |
| One runner thread per running session, one stack instance per radio (the aliases `nfc-radio0` to `nfc-radio3`), static stack each (`CONFIG_MIMC_NFCS_STACK_SIZE`, default 4 KB), bound to that session's radio. Created on start, joined on stop. No system workqueue. All protocol code and all user callbacks of a session run on its runner thread. | review (no checker rule) |
| The stack is driven only from the runner thread (`nfcs_process()`, the exchange and release calls), except the capability queries (any thread) and the `nfcs_stop()` of `mimc_run_stop()`, which the stack allows from any thread. | review (no checker rule) |
| No callbacks from the radio up. The runner pulls the stack's events with `nfcs_process()`; a job's callback runs on the runner thread and returns at once, as the reader's next frame waits for the pump. | review (no checker rule) |
| **Stop** = `mimc_run_stop()`: set the session's stopping flag, `nfcs_stop()` from the caller (it ends the runner's wait in `nfcs_process()` at once; a job that drives the radio itself gets `nfcs_rf_abort()`, and its next call answers `-ECANCELED`), then `k_thread_join()`. From a runner thread, stop returns `-EDEADLK`; start while a session runs on that radio returns `-EBUSY`. Callbacks must not call `*_stop`. | review (no checker rule) |
| The runner checks the stop request before every `nfcs_process()` and every exchange, so an early stop is never lost. | review (no checker rule) |
| Teardown order: stop (join) → read data → free/reset. start→stop→start is a tested path. There is no deinit→init: a stop leaves the radio to sleep and the next start brings the stack up again, so a restart covers it; a stack that went to FAULT is restarted once (`nfcs_stop()`, `nfcs_start()`) before the session ends with its error. | review (no checker rule) |
| Poll: `nfcs_start()` → the stack discovers targets (its states are the stack's, `<nfc_stack/stack.h>`) → each activated target (or the one a job chooses among the candidates) goes to the job (`MIMC_STEP_CONTINUE` polls on, `MIMC_STEP_STOP` ends the session) and is released afterwards. A round with no target is counted by the clock (`on_idle`) for `max_resets`. | review (no checker rule) |
| Listen: `nfcs_start()` with the job's card-emulation profile → the stack answers the reader's detection and sends the job each event (`NFCS_EVT_FIELD`, `NFCS_EVT_CE_ACTIVATED`, `NFCS_EVT_CE_DEACTIVATED`) and, for a listener of mimc, each frame the profile hands to its host (`mimc/src/protocols/mimc_nfcs_emul.c`). A listener replies inside that call into the capture its host set and returns `CONTINUE \| SLEEP \| RESET \| STOP`. `SLEEP` = card halted (after HLTA, field off): keep waiting, so only WUPA or a field cycle wakes it. `RESET` = card back to IDLE (after NAK, silence, a bad frame): it answers REQA again. ISO 14443-3 meaning; the Flipper Zero firmware's `Sleep` (ST25R GOTO_SENSE) is our `RESET`. | review (no checker rule) |

## Packet paths

Poll — read a MIFARE DESFire, all on the session's runner thread:
```
app callback  ◄─ event ─  mimc_nfcs.c           the session job; one event per session
                              │
                          mf_desfire_nfcs.c     the DESFire read: native commands, EV1/EV2 keys
                              │ APDU
                          mimc_nfcs_io.c        the target as the families reach it
                              │
                          nfcs_rw_exchange      the stack: ISO-DEP link, activation, CRC
                              │
                          provider              chip
```

Listen — emulate an NTAG: the stack's frame card (ce.h) hands each frame to `mimc_nfcs_emul.c` →
`iso14443_3a_listener` (HLTA handled there) → `mf_ultralight_listener` builds the reply in its tx
buf → `mimc_nfcs_emul.c` sends it through the stack.

Buffers: `mimc_buf` = the Flipper Zero firmware's `BitBuffer` without malloc (`MIMC_BUF_DEFINE(name, capacity)`,
static data + parity). Each layer owns its tx/rx `mimc_buf`s and copies once per layer per
direction. No `net_buf`: nothing crosses a thread. Pollers write straight into the caller's
`mimc_card`; listeners run on it in place and set `dirty` on writes.

## Memory

| What | Where | Default | Notes |
|---|---|---|---|
| Card being read/emulated | `struct mimc_card`, owned by the app (static) | union of enabled protocols' data | one card in RAM, not one per protocol |
| Runner thread stack | one per radio slot (`nfc-radio0` to `nfc-radio3`), static | 4 KB (`CONFIG_MIMC_NFCS_STACK_SIZE`) | never holds a card model |
| Frame bound of a listener | none held: a bound, not a buffer (`CONFIG_MIMC_MAX_FRAME`, default 256 B, until the host states the radio's own) | 0 B | a listener builds its frames for it; the stack owns the receive buffer of a card emulation |
| Protocol tx/rx | per enabled protocol, static | 64–512 B | The Flipper Zero firmware's sizes, trimmed |
| `.nfc` line buffer | device/ (file API) | 258 B (`MIMC_STORAGE_LINE_MAX`) | file streamed line by line |
| Storage backend | fs: LittleFS (app mounts it); ram: `(RAM_SLOTS + 1) × (slot + 32)` | ram: 3 files (2 cards + keys) + 1 staging slot of 6 KB = 24.7 KB | ram backend for tests, qemu and boards without a file system |
| Keys file | keys/: one 98 B line buffer + 2 handles | 150 B | streamed; no table |
| Heap | none | — | see below |

Heap: none. Card data is bounded by Kconfig maxima; a read that exceeds them records a partial
card. An unboundable protocol gets its own `K_HEAP_DEFINE` + `DEFAULTS.md` entry, never a global
heap. Target: < 25 KB static at default config, all protocols.
