<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# FeliCa (NFC-F)

Directory: mimc/src/protocols/felica. Public model: mimc/include/mimc/protocols/felica.h. No
parent. Stack path: a Type 3 target on poll; the frame kind of NFC-F on listen.

Scope: what a FeliCa card gives without authentication. No authentication, no MAC, no
encryption exists in this family (rule R8).

## Data model

`struct felica_data` (mimc/include/mimc/protocols/felica.h:130):

- `idm[8]`, `pmm[8]`;
- `workflow`: UNKNOWN, LITE or STANDARD, derived from the IC code in PMm
  (mimc/src/protocols/felica/felica.c:108);
- Lite: `lite[CONFIG_MIMC_FELICA_MAX_BLOCKS]`, each with two status flags and 16 data bytes;
  `blocks_total`, `blocks_read`. The Lite dump is 28 fixed block numbers (:211);
- Standard: `system[MAX_SYSTEMS]`, each with a code and lists of areas and services; and
  `pub[MAX_PUBLIC_BLOCKS]`, the blocks of services readable without authentication;
- `truncated`: how many items did not fit the build's ceilings. Not saved, not compared.

File (mimc/src/protocols/felica/felica_file.c, format version 4; versions 1 to 4 load): `UID`,
`Manufacture id`, `Manufacture parameter`, `IC Type`, then for Lite `Blocks total`, `Blocks
read`, `Block n`; for Standard `System found`, `System nn`, `Area found`, `Area nnn`, `Service
found`, `Service nnn`, `Public blocks read`, `Block nnnn`. A model above the build ceilings is
refused on save. "Directory Tree" lines of other tools are skipped on load.

## Activation

The stack polls NFC-F and gives a target whose id is the 8-byte IDm
(mimc/src/protocols/felica/felica_nfcs.c:65). mimc then sends **its own** POLL to get PMm and
the system code; the IDm in the answer must equal the stack's (:425). The workflow follows from
that PMm.

On the reader side the stack adds and removes the length byte and the CRC. The family's frame
helper (felica_frame.c) is used only by the listener.

## READ

`felica_nfcs_read()` (mimc/src/protocols/felica/felica_nfcs.c:414), one target, no retry. Each
exchange checks the answer code and the echoed IDm (:86).

Commands sent: POLL (0x00), Request System Code (0x0C), Search Service Code (0x0A), Read Without
Encryption (0x06). Never sent: Request Service, Request Response, Write, any authentication.

```text
POLL (any system)                          IDm, PMm -> workflow

Lite                                                                              (:156)
  Read service 0x000B, up to 4 blocks per command
  a refused group is read again one block at a time
  a refused single block is stored with its status flags and zero data

Standard                                                                          (:378)
  Request System Code                      the list of systems
  per system (up to MAX_SYSTEMS):                                                 (:360)
     POLL that system                      a Standard card answers each system with its own IDm
     Search Service Code, cursor 0..       areas and services, until the end mark  (:231)
     per service readable without authentication:
        Read one block at a time until the card refuses                           (:337)
```

Waits follow the card's own response-time parameters in PMm (mimc/src/protocols/felica/felica.c:197),
with a floor of 5 ms (mimc/include/mimc/protocols/felica.h:35).

What the model does **not** get:

- blocks of services that need authentication (the service is listed, no block is stored);
- key versions (Request Service is never sent; every key version is "unknown");
- the per-system IDm (only the first is kept);
- anything beyond the ceilings: at the first full area or service list the walk of that system
  stops (:279).

See [code review](code-review.md) F-27.

## WRITE

Not supported for a reader. The only write in this family is on the card side of the emulation.

## EMULATE

mimc/src/protocols/felica/felica_listener.c, hosted at RAW level behind the stack's frame kind
of NFC-F (mimc/src/protocols/mimc_nfcs_emul.c:362, :323). The radio answers the polling request
itself from the identity mimc gives it: IDm, PMm and the first system code. The host puts the
CRC back before the listener sees a frame and strips it from the reply.

Begin refuses a card that is neither Lite nor Standard with systems
(mimc/src/protocols/felica/felica_listener.c:56). Response-time values in the presented PMm
that are too short for the host are widened; the stored card is not changed.

| Command | Behaviour |
|---|---|
| POLL 0x00 | answered for "any" or one of the card's system codes; always time slot 0 |
| Read Without Encryption 0x06 | up to 4 blocks; Lite by block number; Standard only from the stored public blocks; a block recorded as refused replays its recorded status |
| Write Without Encryption 0x08 | Lite only, the read/write service, up to 2 blocks of the writable range; marks the card dirty. No MAC, no write counter |
| Request Service 0x02 | key versions from the model |
| Request Response 0x04 | mode 0 |
| Search Service Code 0x0A | Standard only |
| Request System Code 0x0C | the system list |
| other | silence |

A reply that does not fit the stack's frame buffer is dropped. The stack default for that buffer
is 64 bytes; a 4-block read answer needs 77. A build that listens on NFC-F asserts a buffer of
256 bytes (the DK images set it). See [code review](code-review.md) F-27.

## Per-radio

| | ST25R3916B | PN7160 | NFCT |
|---|---|---|---|
| read | yes | yes, when the session polls NFC-F | no |
| emulate | only with the stack option `CONFIG_NFC_STACK_ST25R3916_LISTEN_F` (default off) | no | no |

## Kconfig

| Symbol | Default | Range |
|---|---|---|
| `MIMC_FELICA` | y | |
| `MIMC_FELICA_MAX_BLOCKS` | 28 | 1..64 |
| `MIMC_FELICA_MAX_SYSTEMS` | 2 | 1..8 |
| `MIMC_FELICA_MAX_AREAS` | 4 per system | 1..32 |
| `MIMC_FELICA_MAX_SERVICES` | 8 per system | 1..64 |
| `MIMC_FELICA_MAX_PUBLIC_BLOCKS` | 16 for the whole card | 1..256 |

Model 1072 B at the defaults. Polling NFC-F on an RF radio also needs the stack option
`CONFIG_NFC_STACK_POLL_F`.

## Tests

mimc/tests/nfcs_nfcbf: reads on the emulated ST25R and PN7160, scripted multi-system cards, the
listener at handler level. A FeliCa listen session is started and stopped on the emulated ST25R
in mimc/tests/nfcs_families; no test reads the emulated card over the emulated air.
