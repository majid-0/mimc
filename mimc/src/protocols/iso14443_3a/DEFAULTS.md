# protocols/iso14443_3a defaults

| Kconfig symbol | Default | RAM cost | Why this value |
|---|---|---|---|
| `MIMC_ISO14443_3A` | y (when `MIMC_PROTOCOLS`) | 0 B in the library (contexts are caller-owned) | Every type A protocol (MIFARE Ultralight, Classic, ISO-DEP) sits on it. |
| `MIMC_ISO14443_3A_BUF_SIZE` | 64, or 258 when `MIMC_ISO14443_4A` is on (range 34..4098) | 2 × (BUF_SIZE + BUF_SIZE/8) per listener context = 144 B at 64, 580 B at 258 | R2a §B.4 option: 64 B holds every Ultralight/NTAG frame + CRC_A (READ reply 16 + 2, FAST_READ capped at 15 pages by the Ultralight listener: 60 + 2). With ISO-DEP enabled (the default) it is 258, an FSD of 256 plus the two EDC bytes, so a FRAME `rx` holds a full I-block (`MIMC_ISO14443_4A_BLOCK_SIZE + 2`). At the R2a full-frame size (256) the listener context would cost ~580 B instead of ~175 B. |

Context sizes, measured with `sizeof` on qemu_cortex_m3:

| Struct | Size at BUF_SIZE 64 | Made of |
|---|---|---|
| `struct iso14443_3a_listener` | 172 B | 2 × 12 B `struct mimc_buf` + 2 × (64 + 8) B storage + level, state, padding |
| `struct iso14443_3a_data` | 14 B | uid[10], uid_len, atqa[2], sak |

The listener uses `rx` only at RAW (the child's CRC-stripped copy); `tx` is a reply buffer a child
may build in.

Stack: no recursion; the listener keeps no large locals.

`.bss` budget at default config: 0 B (the caller declares the contexts).

## Design notes

- With ISO-DEP on, `MIMC_ISO14443_3A_BUF_SIZE` is 258: an FSD of 256 plus the two EDC bytes, so a FRAME `rx` holds a full I-block.
