<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# NFC-V: ISO 15693-3 and SLIX

Directories: mimc/src/protocols/iso15693_3 and slix. Public models:
mimc/include/mimc/protocols/iso15693_3.h and slix.h. SLIX is the child of ISO 15693-3.

Summary:

| | State |
|---|---|
| read | implemented, addressed mode, falls back to a partial card |
| write | not implemented |
| emulate | the card logic is complete and unit-tested, but no radio can carry it |

## Data model

`struct iso15693_3_data` (mimc/include/mimc/protocols/iso15693_3.h:121): `uid[8]`, optional
`dsfid`, `afi`, `ic_ref` each with a "has" flag, `lock_dsfid`, `lock_afi`, `block_count`,
`block_size` (1..32), `blocks_read`, `data[CONFIG_MIMC_ISO15693_3_DATA_MAX]`, and one security
byte per block.

**UID byte order.** The model stores the UID as it is printed and saved (0xE0 first). On the
air and in the stack it is the other way round. Every boundary reverses it: the detect event
and the model (mimc/src/protocols/mimc_protocol_nfcs.c:78), the reader's request builder
(mimc/src/protocols/iso15693_3/iso15693_3_nfcs.c:71), the listener's compare
(mimc/src/protocols/iso15693_3/iso15693_3_listener.c:34), the emulation identity
(mimc/src/protocols/mimc_nfcs_emul.c:551).

`struct slix_data` (mimc/include/mimc/protocols/slix.h:79): the 15693 model, `capabilities`,
five passwords with a "set" mask (read, write, privacy, destroy, EAS), `signature[32]`,
`privacy`, the protection pointer and condition, `lock_eas`, `lock_ppl`.

The SLIX type is derived from the UID alone (mimc/src/protocols/slix/slix.c:38): NXP
manufacturer code, then a type byte and bits: SLIX, SLIX2, SLIX-S, SLIX-L. Each type has its
own set of password kinds (:86).

File keys: `UID`, `DSFID`, `AFI`, `IC Reference`, `Lock DSFID`, `Lock AFI`, `Block Count`,
`Block Size`, `Blocks Read`, `Data Content`, `Security Status`; SLIX adds `Capabilities`, the
five `Password ...` keys, `Signature`, `Privacy Mode`, `Protection Pointer`, `Protection
Condition`, `Lock EAS`, `Lock PPL`. A SLIX file therefore can hold passwords.

## Activation

The stack runs the inventory. mimc receives a Type 5 target with an 8-byte id and sends no
inventory itself. The scan sends nothing: SLIX when the UID says so, else ISO 15693-3
(mimc/src/protocols/mimc_protocol_nfcs.c:271).

## READ

`iso15693_3_nfcs_read()` (mimc/src/protocols/iso15693_3/iso15693_3_nfcs.c:243). Every request is
addressed, high data rate, no option flag. The stack adds and checks the CRC. Each request
waits 50 ms (the module docs say the stack's backend adds about 20 ms).

```text
GET SYSTEM INFO 0x2B                                                              (:152)
   silent or malformed -> the result is the UID alone; no probing
READ MULTIPLE BLOCKS 0x23, up to 64 bytes per request                             (:177)
   on "not supported", silence or a wrong length -> switch to READ SINGLE 0x20
     for the rest of the read
   another card error -> stop: partial card
GET MULTIPLE BLOCK SECURITY STATUS 0x2C                                           (:217)
   any failure -> the security bytes stay 0
```

SLIX adds (mimc/src/protocols/slix/slix_nfcs.c:78), each non-fatal:

- SLIX2: GET NXP SYSTEM INFO (0xAB): protection pointer, condition and lock bits;
- SLIX2 and SLIX-S: READ SIGNATURE (0xBD).

Never sent: GET RANDOM, SET PASSWORD, privacy or EAS commands. The reader has no password path.
A card in privacy mode does not answer the inventory and is not found.

Not read: the lock state of DSFID and AFI on a plain 15693 card; EAS state; passwords.

## WRITE

Not implemented. There is no write branch for NFC-V in the dispatch
(mimc/src/protocols/mimc_protocol_nfcs.c:686-710), and no reader-side write, lock, AFI or DSFID
command anywhere.

## EMULATE

### The card logic

mimc/src/protocols/iso15693_3/iso15693_3_listener.c, at RAW level:

| State | Inventory | Addressed requests | Selected-mode requests |
|---|---|---|---|
| READY | answered | answered | ignored |
| QUIET | ignored | answered | ignored |
| SELECTED | answered | answered | answered |

Commands answered: inventory (one answer when AFI and mask match), STAY QUIET, SELECT, RESET TO
READY, READ SINGLE, READ MULTIPLE, WRITE SINGLE, WRITE MULTIPLE, LOCK BLOCK, WRITE and LOCK of
AFI and DSFID, GET SYSTEM INFO, GET MULTIPLE BLOCK SECURITY STATUS. Others get "not supported".

mimc/src/protocols/slix/slix_listener.c adds: GET RANDOM, SET PASSWORD (constant-time compare,
needs a prior GET RANDOM), ENABLE PRIVACY, GET NXP SYSTEM INFO, READ SIGNATURE, and for SLIX2
the read and write protection by pointer. In privacy mode only GET RANDOM and SET PASSWORD are
processed. EAS and destroy are not modelled.

Dirty is set by block writes, lock, AFI and DSFID changes, and privacy changes.

### No radio

The profile is the frame kind of NFC-V (mimc/src/protocols/mimc_nfcs_emul.c:365). None of the
three radios listens on NFC-V: the ST25R on A and optionally F, the NFCT on A, the PN7160 on A
and B (mimc/src/l3/mimc_run.c:682-689 for the controller; the stack's capability queries for
the others). A listen start for these families is refused. The public header says the same
(mimc/include/mimc/mimc_listener.h:96-102).

The listeners and the NFC-V frame profile are built only with
`CONFIG_MIMC_ISO15693_3_EMULATION` (default n); without it "is there a profile" answers no and a
listen start is `-ENOTSUP`. The two listener files, about 1700 lines, run only in unit tests. See
[code review](code-review.md) F-13.

## Per-radio

| | ST25R | PN7160 | NFCT |
|---|---|---|---|
| read | yes (stack option `CONFIG_NFC_STACK_POLL_V`) | yes | no |
| write | no | no | no |
| emulate | no | no | no |

## Kconfig and limits

| Symbol | Default | Range |
|---|---|---|
| `MIMC_ISO15693_3` | y | |
| `MIMC_SLIX` | y | |
| `MIMC_ISO15693_3_DATA_MAX` | 512 | 32..8192 |
| `MIMC_ISO15693_3_MAX_BLOCKS` | 128 | 8..256 |

Block numbers are one byte, so a card is read up to 256 blocks. An 8 KB card needs the two
limits raised (the DK images do).

## Tests

mimc/tests/nfcs_nfcv: reads on both emulated readers; scripted exchanges for the SLIX custom
commands (the stack's test card cannot answer them); the listeners at handler level.
