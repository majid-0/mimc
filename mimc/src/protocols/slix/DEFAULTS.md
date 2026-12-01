# protocols/slix defaults

| Kconfig symbol | Default | RAM cost | Why this value |
|---|---|---|---|
| `MIMC_SLIX` | y (depends on `MIMC_ISO15693_3`) | 0 B in the library (models and contexts are caller-owned) | SLIX family replay. |

The model, the reader and the card-emulation filter add no ceiling of their own: the card
memory is the parent's (`MIMC_ISO15693_3_DATA_MAX`, `MIMC_ISO15693_3_MAX_BLOCKS`, see
`../iso15693_3/DEFAULTS.md`).

## Fixed values
| Constant | Value | Meaning |
|---|---|---|
| `SLIX_PASSWORD_LEN` | 4 | bytes of one password (file order) |
| `SLIX_SIGNATURE_LEN` | 32 | bytes of the signature, stored as read, never verified |
| `SLIX_LISTENER_TX_MAX` | 40 | the reply buffer of the NXP commands (flags + 32 B signature + CRC_B = 35 B) |
| password defaults | READ, WRITE, EAS `00 00 00 00`; PRIVACY, DESTROY `0F 0F 0F 0F` | used when a file omits a password (Flipper `slix.c:173-200`) |

## Sizes
Measured with `sizeof` on qemu_cortex_m3 (`mimc/tests/nfcs_nfcv`, `test_model_size_under_the_union_bound`):

| Struct | Size | Made of |
|---|---|---|
| `struct slix_data` | 722 B | `struct iso15693_3_data` 662 B, capabilities, `password[5][4]`, `password_set`, `signature[32]`, flags, protection pointer and condition |
| `struct slix_listener` | 412 B | the parent's listener (`iso`), the random, the unlock mask, `tx_data[40]` + parity |

**Union bound.** At the defaults `sizeof(struct slix_data)` is 722 B, under the 1104 B of
`struct mf_ultralight_data` (the union); `test_model_size_under_the_union_bound` asserts it. A
larger `MIMC_ISO15693_3_DATA_MAX` grows the model by the same amount, as for ISO15693-3.

The SLIX cases run in `mimc/tests/nfcs_nfcv` on mps2/an385.

## Design notes

- The model stays within the MIFARE Ultralight union size at the defaults; a larger `MIMC_ISO15693_3_DATA_MAX` grows it.
- SLIX is a replay-only child of ISO15693-3: the signature is stored as read and never verified.
