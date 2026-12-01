<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# ISO 14443-3A, ISO 14443-4A (ISO-DEP) and Type 4 tag

Directories: mimc/src/protocols/iso14443_3a, iso14443_4a, type4. Utilities:
mimc/src/util/mimc_isodep.c, mimc_isodep_link.c, mimc_apdu.c, mimc_ndef_build.c.

These three families form the chain every type A ISO-DEP family builds on:
3A (identity) -> 4A (ATS) -> Type 4, MIFARE DESFire, EMV, Aliro, Plus, NTAG 424.

## Who runs ISO-DEP

This is the question that causes most confusion, so first the answer:

| Situation | ISO-DEP is run by |
|---|---|
| reading or writing any type A or B ISO-DEP card | the stack (the controller on PN7160) |
| emulating a type A ISO-DEP card, any radio | the stack (the controller on PN7160) |
| emulating a 4B card on a PN7160 | the controller |
| emulating a 4B card on an RF radio | mimc's own card-side engine - but no radio carries that profile today |
| tests of listeners at frame level | mimc's own card-side engine |

In the product, mimc never sends RATS or PPS and never builds an I-block on the reader side.
Every reader exchange, an APDU or a raw frame, ends in `nfcs_rw_exchange()`
(mimc/src/protocols/mimc_nfcs_io.c:39, :56). The reader-side engine in mimc_isodep_link.c has no
caller in mimc/src. See [code review](code-review.md) F-23.

## ISO 14443-3A

Model: `struct iso14443_3a_data`: `uid[10]`, `uid_len` (4, 7 or 10), `atqa[2]` in on-air order,
`sak` (mimc/include/mimc/protocols/iso14443_3a.h:40).

File keys: `UID`, `ATQA`, `SAK`. ATQA is byte-swapped for file versions above 2
(mimc/src/protocols/iso14443_3a/iso14443_3a_file.c:60-67).

**Read.** The stack does REQA, anticollision and SELECT. mimc copies the result:
`mimc_nfcs_identity()` takes the target id as the UID and the stack's SENS_RES and SEL_RES as
ATQA and SAK (mimc/src/protocols/mimc_protocol_nfcs.c:63). A read of protocol 3A sends nothing.

**Listener.** iso14443_3a_listener.c is a filter, not a card. It relies on the radio answering
the collision resolution itself. It tracks ACTIVE / IDLE, recognises HLTA, checks and strips
CRC_A at RAW level, and passes other frames to its child
(mimc/src/protocols/iso14443_3a/iso14443_3a_listener.c:70-119). Its send function appends
CRC_A at RAW level except to a 4-bit frame (:156). A bare 3A card answers no command.

**Emulation in the product:** the frame kind of NFC-A at FRAME level
(mimc/src/protocols/mimc_nfcs_emul.c:278, :647-650). The SAK must not claim ISO-DEP (:467).

## ISO 14443-4A

Model: the 3A model plus `ats[32]` and `ats_len`. The ATS is stored as TL, T0, TA(1), TB(1),
TC(1), historical bytes, without CRC (mimc/include/mimc/protocols/iso14443_4a.h:46).

File keys: `T0`, `TA(1)`, `TB(1)`, `TC(1)`, `T1...Tk`, and a legacy one-line `ATS`. They must
appear in that order; T0's bits say which must follow
(mimc/src/protocols/iso14443_4a/iso14443_4a_file.c:25-45, :93-115).

**Read.** The stack sent RATS. `nfcs_ats()` copies the stack's ATS bytes (which start at T0)
and prepends a length byte (mimc/src/protocols/mimc_protocol_nfcs.c:94-104). A read of protocol
4A sends nothing more.

**Listener** (mimc/src/protocols/iso14443_4a/iso14443_4a_listener.c): it can run at three
levels.

| Level | The listener does | Used by |
|---|---|---|
| APDU | passes each whole command APDU to its child | the product: every type A ISO-DEP family except NTAG 424, which has its own handler |
| FRAME / RAW | answers RATS with its ATS, answers PPS for 106 kbit/s, runs the block engine | tests |

`present_ats()` builds the ATS a card would show (:88): FSCI clamped to the frame the link can
carry, TA(1) forced to "106 kbit/s only", NAD support cleared, TB(1) and historical bytes
passed through.

A bare 4A card (no child) answers every SELECT with "file not found" and everything else with
"instruction not supported" (mimc/src/util/mimc_isodep_link.c:559).

### The ATS on the air

At APDU level the stack builds the ATS. mimc gives it only parts of the stored one
(mimc/src/protocols/mimc_nfcs_emul.c:445):

| Field | Given to the stack | Limits |
|---|---|---|
| TA(1) | yes, as presented | already forced to "106 kbit/s only" by `present_ats()` |
| historical bytes | yes | the stack refuses more than 15 |
| FSCI | only if 2..12 | the stack announces the smaller of this and its own frame |
| TB(1) | yes | FWI and SFGI each clamped to 8; an RF radio may raise a lower FWI to its own |
| TC(1), rest of T0 | no | the stack's |

On a PN7160 the controller builds T0, FSCI and TC(1) itself.

## The ISO-DEP utilities

**mimc_isodep.c** is a codec with no state: the frame-size table, FWT from FWI, ATS parse and
build, RATS parse and build, PCB encode and decode for I, R and S blocks.

**mimc_isodep_link.c** is the block engine.

- Card side: starts at block number 1; assembles a chained command and acknowledges each part;
  retransmits on R(NAK) or a repeated R(ACK); answers S(DESELECT); answers "wrong length" for a
  command longer than the buffer; ignores blocks for another CID
  (mimc/src/util/mimc_isodep_link.c:335-547).
- Reader side: chaining both ways, retransmission rules, waiting-time extension with a cap,
  drain of an over-long reply (:57-329). **Unused in the product.**

## mimc_apdu

`mimc_apdu_parse()` handles all ISO 7816-4 cases, short and extended
(mimc/src/util/mimc_apdu.c:97). `mimc_apdu_build()` picks the extended form when needed (:128).
`mimc_apdu_rsp()` and `mimc_apdu_sw()` handle the response. Twelve status words are named
(mimc/src/util/mimc_apdu.h:31-42). `mimc_apdu_native_wrap()` builds the DESFire wrapped form.

The Type 4 **reader** builds its APDUs by hand and does not use this module
(mimc/src/protocols/type4/type4_nfcs.c:110-187). The listeners do use it.

## Type 4 tag

Model: `struct type4_data` (mimc/include/mimc/protocols/type4.h:82): the 4A model; the
capability container values (`t4t_version`, `mle`, `mlc`, `ndef_file_id`, `ndef_max_len`,
`read_lock`, `write_lock`); `ndef_len` (the card's message length), `ndef_read` (how much was
read), and `ndef[CONFIG_MIMC_TYPE4_NDEF_MAX]`.

Capability container: 15 bytes with one NDEF file control TLV
(mimc/src/protocols/type4/type4.c:80-135). Mapping versions 1 to 3 parse. The extended file
control TLV of version 3 (4-byte size) is not supported.

File keys: `NDEF Data Size`, `NDEF Data` lines of 16 bytes, and `NDEF Length` for a partial
card. **The capability container values are not saved.** A loaded card gets defaults: version
2.0, default file id, open access (mimc/src/protocols/type4/type4_file.c:44-52). See
[code review](code-review.md) F-20.

### Detection

Third probe on an ISO-DEP target, after DESFire and Plus. SELECT the NDEF application (version
2 name, then version 1), SELECT the capability container, READ 15 bytes; the container must
check out (mimc/src/protocols/type4/type4_nfcs.c:305).

### READ

`type4_nfcs_read()` (mimc/src/protocols/type4/type4_nfcs.c:382):

```text
SELECT application by name (v2, else v1)                 not found -> not a Type 4 tag
SELECT capability container (E103); READ length; READ 15 bytes, more if the TLV is further on
parse the container; read access not free -> -EACCES
SELECT the NDEF file named by the container
READ 2 bytes: NLEN                                       larger than the file -> -EBADMSG
READ in chunks of min(card MLe, link room, remaining)    short or extended Le as needed
stop at min(NLEN, NDEF_MAX); ndef_read < ndef_len marks a partial card
```

Every answer must be "success" with exactly the requested length.

### WRITE

`type4_nfcs_write()` (mimc/src/protocols/type4/type4_nfcs.c:645). Writes the NDEF message only.
The capability container is never written; no file is created.

```text
pre-flight:  partial file -> PARTIAL_FILE
open the card as for a read          no application/container -> NOT_FORMATTED
container checks:  write access closed -> READ_ONLY;  read access closed -> LOCKED;
                   message too long    -> TOO_LARGE
another card (UID differs) that already holds a different message -> UID_MISMATCH
write:   UPDATE BINARY  NLEN = 0            header_cleared = true
         UPDATE BINARY  data chunks at offset 2
         UPDATE BINARY  NLEN = length
verify:  READ NLEN and the message, compare -> VERIFY on a difference
```

Citations: :463-555 (checks), :577 (write), :610 (verify). Setting NLEN to 0 first is the
standard's order: a torn write leaves an empty, valid tag.

### EMULATE

mimc/src/protocols/type4/type4_listener.c: the 4A listener plus a command table, hosted behind
the stack's APDU card with ATS. It is **not** the stack's own Type 4 tag emulation.

| Command | Behaviour |
|---|---|
| SELECT by name | either NDEF application name: success; other: not found |
| SELECT by id | the container id or the model's NDEF file id |
| READ BINARY | from the selected file; the NDEF file is NLEN + message + zero padding |
| UPDATE BINARY | NDEF file only, if write access is open; bounds checked; marks the card dirty |
| other | the matching ISO status word |

Citations: :130 (SELECT), :210 (READ), :255-305 (UPDATE), :309 (dispatch). The selection is
cleared on activation and on any reset.

At begin the model is normalised: missing container values get defaults, MLe and MLc are
clamped to what the link and the stack's APDU buffer can carry (:68-86;
mimc/src/protocols/mimc_nfcs_emul.c:683-692). A partial card presents only the part that was
read.

## mimc_ndef_build

Public API (mimc/include/mimc/mimc_ndef_build.h): `mimc_ndef_build_uri()`,
`mimc_ndef_build_text()`, `mimc_ndef_tlv_message()`.

- The builders produce a **Type 2 TLV** (tag, length, one record, terminator), not a bare
  message. A Type 4 user strips the TLV with `mimc_ndef_tlv_message()`.
- One record per message. URI prefixes are abbreviated from the standard table. Text is UTF-8
  with a language code, default "en".
- The capacity is checked before any byte is written.

Used by the shell (`nfc ndef`) and the samples.

## Per-radio

| | ST25R | PN7160 | NFCT |
|---|---|---|---|
| read / write Type 4 | yes | yes | no |
| emulate 4A, Type 4 | yes | yes | yes |
| emulate bare 3A | yes | no | yes |

## Kconfig

| Symbol | Default | Meaning |
|---|---|---|
| `MIMC_ISO14443_3A` | y | |
| `MIMC_ISO14443_3A_BUF_SIZE` | 258 with 4A, else 64 | the 3A listener's frame buffers |
| `MIMC_ISO14443_4A` | y | |
| `MIMC_ISO14443_4A_BLOCK_SIZE` | 256 | frame size a RAW/FRAME listener presents |
| `MIMC_ISO14443_4A_APDU_MAX` | 261 | APDU buffers |
| `MIMC_ISO14443_4A_WTX_MAX_MS` | 5000 | cap of a helper used only by tests |
| `MIMC_TYPE4` | y | |
| `MIMC_TYPE4_NDEF_MAX` | 1024 | message buffer; the DK images set 8192 |
| `MIMC_MAX_FRAME` | 256 | listener frame bound until the host states one |
