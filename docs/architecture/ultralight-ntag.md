<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# MIFARE Ultralight and NTAG

Directory: mimc/src/protocols/mf_ultralight. Public model:
mimc/include/mimc/protocols/mf_ultralight.h. Parent: ISO 14443-3A. Stack path: a Type 2 target
on poll, the frame kind of NFC-A on listen.

## Data model

`struct mf_ultralight_data` (mimc/include/mimc/protocols/mf_ultralight.h:171): the 3A identity,
`type`, `version[8]`, `signature[32]`, `counter[3]`, `tearing[3]`, `pages_read`, `pages_total`,
`auth_attempts`, and `page[CONFIG_MIMC_MF_ULTRALIGHT_MAX_PAGES][4]`.

Types (table at mimc/src/protocols/mf_ultralight/mf_ultralight.c:57):

| Type | Pages | Config page |
|---|---|---|
| Ultralight (also the fallback for unknown cards) | 16 | - |
| NTAG203 | 42 | - |
| Ultralight C | 48 | - |
| Ultralight EV1 11 / 21 | 20 / 41 | 16 / 37 |
| NTAG210 / 212 | 20 / 41 | 16 / 37 |
| NTAG213 / 215 / 216 (and the F variants) | 45 / 135 / 231 | 41 / 131 / 227 |
| Ultralight Nano | 14 | - |
| Ultralight AES | 60 | 41 |
| NTAG I2C 1K / Plus 1K | 231 / 236 | - / 227 |
| NTAG I2C 2K / Plus 2K | 485 / 492 | only with `CONFIG_MIMC_MF_ULTRALIGHT_I2C_2K` |

A feature mask per type drives both the reader and the listener (:49-98).

### Identification

1. GET_VERSION (0x60). The type follows from product type, subtype, major, minor and storage
   size (mimc/src/protocols/mf_ultralight/mf_ultralight.c:158).
2. No answer: READ page 0, then the UL-C probe (AUTHENTICATE 0x1A). An "AF + block" answer means
   Ultralight C and leaves the handshake open
   (mimc/src/protocols/mf_ultralight/mf_ultralight_nfcs.c:92, :129).
3. Not UL-C: READ 0 again, GET_VERSION once more.
4. Still nothing: size probe (:169-243). A valid capability container in page 3 gives the
   expected end; READs from there on find the real end (NAK, silence or roll-over). No
   container: READ page 41. A card of exactly 42 pages is NTAG203; any other size is a plain
   Ultralight with its real page count.

### File

Keys (mimc/src/protocols/mf_ultralight/mf_ultralight_file.h:129): the 3A keys, `NTAG/Ultralight
type`, `Data format version` (2), `Mifare version`, `Signature`, `Counter 0..2`, `Tearing 0..2`,
`Pages total`, `Pages read`, one `Page n` per page, `Failed authentication attempts`. Pages must
come in order from 0. Legacy device type names of versions 2 and 3 are accepted; Ultralight is
the fallback family for them.

## READ

Runs on the runner, one call per activated target
(mimc/src/protocols/mf_ultralight/mf_ultralight_nfcs.c:730, :811). Credentials come from the
session copy: `pwd`, `key` (UL-C), `ul_aes`.

```text
1. type                    GET_VERSION 0x60, fallbacks above
2. size probe              only when there was no version
3. password                PWD_AUTH 0x1B + 4 bytes -> 2-byte PACK         (:621)
                           refused: the password is dropped from the session copy
4. key                     UL-C: finish the 3DES handshake                (auth.c:118)
                           UL AES: AUTHENTICATE 0x1A, AES token           (auth.c:190)
                           no key: READ 0 closes an open handshake; no default key is tried
5. pages                   READ 0x30, four pages per command              (:568)
                           NTAG I2C: one READ per page, SECTOR_SELECT 0xC2 between sectors (:527)
                           a NAK after the first read ends the read: partial card
6. signature               READ_SIG 0x3C, where the type has it
7. counters                READ_CNT 0x39; CHECK_TEARING 0x3E on EV1       (:269)
8. whole-card extras       default-password probe, keep PWD/PACK, keep the UL-C key,
                           fix up AUTH0/PROT for a short read             (:322, :710, :796-806)
```

FAST_READ is never sent by the reader.

### Re-activation is the stack's

A Type 2 READ or WRITE that is refused or unanswered is followed by the stack's own
re-activation and sent once more; the second result is returned. Other commands are not retried
and leave the card idle. So the reader sends a throw-away READ 0 before commands that need a
live card (:92, :322). A retry after re-activation runs **without authentication**, so a read
can end at the first protected page (comment at :12-15).

### Silent pages

A timeout in a whole-card read from page 0 returns `-ETIMEDOUT` the first time; the session
tries the next activation. If the same card is silent at the same page again, the read ends
there as a partial card (:498). The record of "which page was silent" is static and reset at
each session start (mimc/src/protocols/mimc_protocol_nfcs.c:778).

### The default-password probe

After a whole-card read, if no password was supplied, the config pages were read, the
authentication limit is 0 and the type has PWD_AUTH, the reader sends PWD_AUTH once with the
factory default. If accepted, PWD and PACK go into the model (:322). The limit check exists so
the probe cannot use up attempts on a card that counts them.

### What the model says after a partial read

- Read stopped short and nothing authenticated: AUTH0 is set to `pages_read` and the PROT bit
  is set, so an emulation protects the same pages.
- All pages read but the password is unknown: `pages_read` is reduced by 2, because PWD and
  PACK read as zeros.

## 4-bit ACK and NAK on the reader side

The exchange descriptor carries `rx_len` and `rx_last_bits`. For a command that expects an ACK
(WRITE, SECTOR_SELECT packet 1) the helper requires one byte with 4 valid bits and the value
0xA (mimc/src/protocols/mf_ultralight/mf_ultralight_nfcs_auth.c:33-61). Anything else is
`-EPROTO`. The NAK value is not interpreted. Meaning by context: on a WRITE it is LOCKED; on a
PWD_AUTH it is "refused". Each exchange waits 100 ms.

SECTOR_SELECT packet 2 has no reply by design: a timeout is success, any answer is an error
(:449).

## WRITE

`mf_ultralight_nfcs_write()` (mimc/src/protocols/mf_ultralight/mf_ultralight_nfcs.c:1181), one
target per call. A transient failure runs the whole write again on the next activation; WRITE is
idempotent.

**What is written:** user pages only, from page 4 to the last user page of the type (:820).
Never pages 0..3, never the lock pages, never CFG0, CFG1, PWD or PACK. There is no "NDEF only"
mode and no config write (`MIMC_WRITE_F_CONFIG` is refused, mimc/src/l3/mimc_nfcs.c:846).

Writable types: plain Ultralight, EV1 11 and 21, Ultralight AES, NTAG213, 215, 216. Not
writable: Ultralight C, NTAG203, Nano, NTAG210/212, the F variants, NTAG I2C.

```text
pre-flight (no card):  partial file -> PARTIAL_FILE
on the card:
  type must equal the file's type                      -> TYPE_MISMATCH
  protected range? READ the config page                (:945)
     PWD type: PWD_AUTH with the saved password;  UL AES: AES handshake
     no credential -> PASSWORD_NEEDED;  refused -> PASSWORD_REJECTED
  other UID than the file's: every page in range must be blank, or the empty
     NDEF TLV, or already equal; else UID_MISMATCH, nothing written   (:1047, :1126)
  header first: if page 4 starts an NDEF TLV, write an EMPTY NDEF TLV to page 4,
     then pages 5..last, then the real page 4 last                    (:1135-1152)
  each page: WRITE 0xA2 -> ACK;  NAK -> LOCKED
     refused after authentication: authenticate again, retry once     (:988)
  read back every page and compare -> VERIFY on a difference          (:1011)
```

The header-first order means a torn write leaves a card that reads as "empty NDEF" instead of a
half message. The report's `header_cleared` is true between the clearing write and the final
page 4.

Report: unit PAGE, `first`, `last`, `done` (ACKed pages), `at` (failed page or -1), `verified`.

## EMULATE

mimc/src/protocols/mf_ultralight/mf_ultralight_listener.c, hosted by the emulation host behind
the frame kind of NFC-A (mimc/src/protocols/mimc_nfcs_emul.c:243, :278). mimc does not use the
stack's own Type 2 tag. The stack does collision resolution and hands each frame without CRC.

States: IDLE, ACTIVE, OFF. OFF means the begin failed closed because the model cannot represent
its own protection; the card then never answers (:1055, :1074).

| Command | Behaviour |
|---|---|
| READ 0x30 | 4 pages; PWD and PACK read as zeros; rolls over at the card end; counts the NFC counter on the first read of a field |
| FAST_READ 0x3A | range; capped by the 3A buffer (15 pages at the default 64-byte buffer) |
| WRITE 0xA2 | pages 0..1 refused; page 2 and 3 and the dynamic lock page are OR-written; lock bits respected |
| COMPATIBILITY_WRITE 0xA0 | two frames |
| GET_VERSION, READ_SIG, READ_CNT, CHECK_TEARING | from the model |
| INCR_CNT 0xA5 | adds; overflow is refused |
| PWD_AUTH 0x1B | constant-time compare; with a limit set, counts failures and locks out |
| AUTHENTICATE 0x1A | Ultralight C 3DES as a card, when the model holds the key pages |
| SECTOR_SELECT 0xC2 | NTAG I2C sectors |
| anything else | silence, card goes idle |

Access rules follow AUTH0, PROT and CFGLCK for password types (:154) and AUTH0/AUTH1 for UL-C
(:179). An authenticated state is dropped on every reset, halt and re-activation. The emulated
Ultralight AES card has no AES handshake and refuses the page reads and writes from AUTH0. See
[code review](code-review.md) F-30.

A NAK is sent as a 4-bit frame; then the card goes idle on the next frame because the stack has
no "send then idle" action.

`no_ack`: if a radio could not send a 4-bit frame as a card, every command that is answered by
an ACK would be refused before it changes anything (:1028). No radio sets it today
(mimc/src/l3/mimc_run.c:88).

**Dirty** is set by: WRITE, COMPATIBILITY_WRITE, a real INCR_CNT, the NFC counter, and a change
of the failed-authentication count.

## Per-radio

| | ST25R | PN7160 | NFCT |
|---|---|---|---|
| read, write | yes | yes (Frame RF interface) | no (not a reader) |
| emulate | yes (frame kind A) | no (a controller emulates ISO-DEP only) | yes |

The family code has no branch on the radio.

## Kconfig and limits

| Symbol | Default | Meaning |
|---|---|---|
| `MIMC_MF_ULTRALIGHT` | y | needs an entropy source |
| `MIMC_MF_ULTRALIGHT_MAX_PAGES` | 256 (492 with I2C 2K) | model size, 4 B per page |
| `MIMC_MF_ULTRALIGHT_I2C_2K` | n | the 2K NTAG I2C types |
| `MIMC_ISO14443_3A_BUF_SIZE` | 64 without 4A | caps FAST_READ in the emulation |

The module builds with a 192-byte stack frame limit. It logs commands and status only.

## Tests

mimc/tests/nfcs_ultralight: read, password, counter, write (also protected pages and sector
select), the AES variant, with mimc's own listener as the card on both emulated readers; the
listener command matrix at frame level with no radio.
