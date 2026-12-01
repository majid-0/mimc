<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# NFC-B: ISO 14443-3B and ISO 14443-4B

Directories: mimc/src/protocols/iso14443_3b and iso14443_4b. Public models:
mimc/include/mimc/protocols/iso14443_3b.h and iso14443_4b.h. 4B is the child of 3B.

Scope: identity only. mimc reads what the activation gives and can present a card that answers
status words. No application on top of NFC-B exists (EMV, Type 4 and the others are wired for
NFC-A only).

## Data model

`struct iso14443_3b_data` (mimc/include/mimc/protocols/iso14443_3b.h:44): `pupi[4]`,
`app_data[4]`, `proto_info[3]`: the 11 bytes of the ATQB. Helpers read "supports ISO-DEP", FSCI
and FWI from the protocol info (mimc/src/protocols/iso14443_3b/iso14443_3b.c:46-65).

`struct iso14443_4b_data` holds a 3B model and nothing else (there is no ATS on NFC-B).

File keys: `UID` (the PUPI), `Application data`, `Protocol info`; all required, exact lengths
(mimc/src/protocols/iso14443_3b/iso14443_3b_file.c:19-21).

## Activation and READ

The stack polls NFC-B. For a card with ISO-DEP it also sends ATTRIB and activates ISO-DEP.

- 3B: the model is a copy of the stack's SENSB_RES. mimc sends nothing
  (mimc/src/protocols/iso14443_3b/iso14443_3b_nfcs.c:27, :44). An extended twelfth byte is
  dropped.
- 4B: the same, plus two checks: the protocol info must state ISO-DEP, and the ATTRIB answer
  must carry CID 0 (mimc/src/protocols/iso14443_4b/iso14443_4b_nfcs.c:30).

The scan gives exactly one protocol for an NFC-B target and sends no probe: 4B when the target
is ISO-DEP, else 3B (mimc/src/protocols/mimc_protocol_nfcs.c:247).

An APDU helper for 4B exists (mimc/src/protocols/iso14443_4b/iso14443_4b_nfcs.c:60) but only
tests call it.

## WRITE

Not supported.

## EMULATE

### 3B

mimc/src/protocols/iso14443_3b/iso14443_3b_listener.c is a complete card-side state machine at
RAW level:

```text
IDLE  --REQB/WUPB, AFI matches-->  send ATQB        --> READY
READY --ATTRIB with our PUPI-->    answer           --> ACTIVE
READY --HLTB-->                    answer           --> HALT
HALT  --WUPB-->                    send ATQB        --> READY
any   --field off-->                                    IDLE
```

In ACTIVE a plain 3B card answers nothing; a 4B child takes the frames.

It is hosted behind the stack's frame kind of NFC-B (mimc/src/protocols/mimc_nfcs_emul.c:359).
Because the radio would answer the detection itself, the host "primes" the listener with a
synthetic REQB before the first real frame (:289).

**No radio carries this profile.** The comment in the host says so
(mimc/src/protocols/mimc_nfcs_emul.c:38-48): the ST25R and the NFCT have no NFC-B listen, and
the PN7160 listens on NFC-B at APDU level only, which a 3B card cannot use
(mimc/src/l3/mimc_radio.c:105-119). The 3B listener runs only in tests.

### 4B

mimc/src/protocols/iso14443_4b/iso14443_4b_listener.c is a "plain" card: it answers every
command APDU with a status word only ("file not found" for a SELECT, "instruction not
supported" otherwise). There are two hostings, chosen by what the radio states
(mimc/src/l3/mimc_nfcs_listen.c:151, :196):

| Radio | Profile | Who runs ISO-DEP | Level |
|---|---|---|---|
| PN7160 | the stack's APDU card on NFC-B (mimc/src/protocols/mimc_nfcs_emul.c:371) | the controller | APDU |
| an RF radio | the frame kind of NFC-B | mimc's own card-side engine (mimc/src/util/mimc_isodep_link.c) | RAW |

Only the first exists on hardware. On the PN7160 the controller answers the detection and
ATTRIB with the model's PUPI, application data and protocol info, and keeps its own frame size.

The identity given to the radio is filtered (`protocol_info_take`,
mimc/src/protocols/mimc_nfcs_emul.c:495): the bit-rate byte keeps only the "same rate both
ways" flag, FSCI is clamped to the stack's frame, the NAD and CID bits are cleared.

## Per-radio

| | ST25R | PN7160 | NFCT |
|---|---|---|---|
| read 3B, 4B | yes (needs stack option `CONFIG_NFC_STACK_POLL_B`) | yes | no |
| emulate 3B | no | no | no |
| emulate 4B | no | yes, status words only | no |

## Kconfig

| Symbol | Default | Meaning |
|---|---|---|
| `MIMC_ISO14443_3B` | y | |
| `MIMC_ISO14443_3B_BUF_SIZE` | 258 with 4B, else 32 | listener frame buffer |
| `MIMC_ISO14443_4B` | y | |
| `MIMC_ISO14443_4B_BLOCK_SIZE` | 256 | block size at RAW level |
| `MIMC_ISO14443_4B_APDU_MAX` | 261 | |
| `MIMC_ISO14443_4B_WTX_MAX_MS` | 5000 | caps a helper |

## Tests

mimc/tests/nfcs_nfcbf: reads on both emulated readers; the listeners driven frame by frame in
process. The bench tools carry a known-failure entry for reading a PN7160-emulated 4B card with
the ST25R; see [bench-tools](bench-tools.md).
