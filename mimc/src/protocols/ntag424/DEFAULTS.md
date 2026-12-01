# protocols/ntag424 defaults

| Kconfig symbol | Default | RAM cost | Why this value |
|---|---|---|---|
| `MIMC_NTAG424` | n (depends on `MIMC_ISO14443_4A`) | 0 B in the library (the model and the contexts are caller-owned) | NTAG 424 DNA card model, native reader and emulation, child of ISO14443-4A. `struct ntag424_data` is 4A + version/UID + `NTAG424_FILE_MAX` (256 B), 344 B measured, under the MIFARE Ultralight union size; `struct ntag424_nfcs` and `struct ntag424_listener` are caller-owned contexts. |

Sizes at the defaults (4A ATS 32 B, measured by
`mimc/tests/nfcs_families` `test_context_sizes`): `struct ntag424_data` 344 B (4A 47 B
+ version 28 B + UID 7 B + counters + 256 B file) and `struct ntag424_listener` 2548 B (the 4A
listener, the EV2 session, the original-key schedule, a 64 B Full-write
scratch and a 261 B RX buffer).
`.bss` budget: 0 B (the caller declares the model and the contexts).

On nfc-stack: `struct ntag424_nfcs` (read and write state) is caller-owned; the session's read
uses one static copy. The emulation (`CONFIG_NFC_STACK_CE_APDU`) keeps in `.bss` one
`struct ntag424_data` copy of the model (344 B), one `struct ntag424_nfcs_card` and the stack's own
APDU session buffers (2 x `CONFIG_NFC_STACK_CE_APDU_MAX`, 261 B each by default); not measured.

Wiping: `ntag424_listener_begin_auth` wipes the whole context. A bad MAC, bad padding, a session
error, DESELECT/HLTA and a field cycle wipe the EV2 keys, TI and CmdCtr (`mimc/tests/nfcs_families`
`test_ntag424_listen.c`: the session is wiped on every end event).

Stack: one native command reply at a time; the secure reply is one frame. The
module builds with `-Werror=frame-larger-than=192` (CMakeLists.txt); the
deepest measured frame is 112 B (`ntag424_listener` authentication); the
write's command and padding scratch (`wr_args`, `wr_pad`) and the RX buffer
live in the caller-owned `struct ntag424_nfcs`, not on the stack.
