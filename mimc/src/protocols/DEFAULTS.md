# protocols defaults

| Kconfig symbol | Default | RAM cost | Why this value |
|---|---|---|---|
| `MIMC_PROTOCOLS` | y if `MIMC_UTIL` | 0 B (gate only) | Every protocol runs on the session layer; the layer is on whenever the utilities are. Each protocol has its own symbol and its own `DEFAULTS.md`. |
| `MIMC_MAX_FRAME` | 256 (range 64..4096) | 0 B (a bound, not a buffer) | The frame size the listeners build their frames and blocks for (the 4A and 4B listeners' link bound, the Type 4 file's MLe and MLc) until their host states the radio's own `max_frame` (`struct mimc_emul_params`, `caps_set`); the stack host states it, so a product leaves it at 256. A suite that needs larger blocks raises it (`mimc/tests/nfcs_families/boards/large.conf`: 4096). |
| `MIMC_PROTOCOLS_TEST_SUPPORT` | y (depends on `ZTEST`) | 0 B (code only, tests only) | Compiles the protocol functions only the tests call (`mf_classic_copy`, `iso14443_4b_copy`, `mf_plus_copy`, `iso14443_3b_copy`, `iso15693_3_copy`, `ntag424_copy`, `slix_copy`, `mf_ultralight_prot`, `slix_listener_set_random`), declared in `protocols/mimc_protocols_test_support.h`. Never in a product image. |

`.bss` budget at default config: 0 B. The protocol table (`mimc_protocols.c`) is `const` (flash): 15 rows
(`MIMC_PROTOCOL_COUNT`, built or not) of 24 B on a 32-bit target (name pointer, parent, 4 poll and 4 listen level bytes, two feature words) = 360 B. Protocol contexts are caller-owned, so their RAM is
counted where the caller declares them (see each protocol's `DEFAULTS.md` for the size).
