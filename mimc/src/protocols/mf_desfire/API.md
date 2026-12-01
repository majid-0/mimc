# protocols/mf_desfire

## Bench fact: GET_VERSION after an ISO SELECT

Captured on a real MIFARE DESFire EV2 4K (UID `<uid>`, ST25R reader, frame tap, 2026-11): the card
answers **every** ISO SELECT by DF name (the NDEF AID, `2PAY.SYS.DDF01`, the Aliro AID) `90 00` with an FCI
`6F 22 85 20 <32 random bytes>`, and the wrapped GET_VERSION `90 60 00 00 00` sent after those SELECTs gets
`91 0B`, not `91 AF`. Sent first on the activated card it answers `04 01 01 12 00 18 05 91 AF`,
`04 01 01 02 01 18 05 91 AF`, `<uid> CE 68 99 45 00 31 17 91 00` (EV2, hardware major `12`,
storage `18` = 4 KB). A chip that answers GET_VERSION `91 AF` but is not a DESFire (vendor `04`, another type, e.g. an NTAG 424 DNA) has
its AF chain closed by the detect (at most two AF frames, stopping on a non-AF answer; also before the native retry),
because a DESFire-family chip answers the next different command (the Type 4 SELECT) `91 CA` while a chain is open.
The behaviour on an NTAG 424 DNA is the DESFire family's, covered by a scripted card in `mimc/tests/nfcs_families` `test_ntag424_is_type4_only` (hardware status: `docs/hardware/SUPPORT.md`).
So the scan order DESFire first is **required**, not a preference; the Type 4 detect needs a
valid CC because the SELECT alone proves nothing on this card.

On a zephyr-nfc-stack radio the same order holds (`scan_iso_dep()`, `mf_desfire_nfcs_detect()`): the
wrapped GET_VERSION is the first command of the scan; a card that answered it with something else (an
ISO status, or another chip's version) is asked the unwrapped `60` too, one that did not answer it is
not; a probe that leaves the ISO-DEP target out of step (`xfer.h`) is followed by
`nfcs_rw_reactivate()` before the next one.

## Purpose
L2. MIFARE DESFire as a reader sees it: the card model, its Flipper `.nfc` keys,
the reader (PCD) and the card emulation (PICC). Child of `iso14443_4a`; sees only whole APDUs,
never a block. Native commands go ISO-wrapped (`90 cmd 00 00 [Lc data] 00`, replies
`data 91 xx`), `91 AF` frames are assembled. The reader reads what a card gives any reader and
runs the EV2 AES authentication handshake lazily for an application with a saved AES key 0
(see "EV2 authentication") or the EV1 0x0A/0x1A handshake for a saved 2K3DES/3K3DES row. After
it, a file whose communication setting is MACed or Full is read with secure messaging; a plain
file stays plain. A write runs the DESFire write mode (same-card only) with an AES or a
2K3DES/3K3DES row and its EV1 secure messaging. A third mode, destructive management, changes a
key, deletes a file or application, or formats the card behind a typed UID confirmation and a
whole saved card (see "Management"). The listener emulates the model in place: keyless without
user keys, with them the EV1 0x0A/0x1A read and the EV2/EV3 0x71/0x77 handshake, a keyed file's
MACed or Full read and write, and EV2 CmdCtr bookkeeping. The product's emulation
(`mimc_listener_start()`, `mimc_listener_start_auth()`, the listen hooks) begins the listener
without keys, always: an emulated card refuses every authentication and serves only free-read
files. The keyed listener (`mf_desfire_listener_begin_auth()`) is reached from the suites only. A reader write changes the model and
marks the context dirty.

Behavioural reference only (cited, not copied): Flipper `lib/nfc/protocols/mf_desfire/`
the Flipper Zero firmware's DESFire poller (lines 49-202, state order) and its poller internals (lines 424-470,
chunked reads, free read), `mf_desfire_i.c:9-54` (file keys), `:82-293` (key and file settings layouts),
`mf_desfire.c` (save order, type names) and `lib/nfc/helpers/nxp_native_command.c:7-115`
(wrapping, the `91 AF` loop). The listener answers GET_VERSION in three frames, and has no file
statics, packed overlays or `k_work` deferral.

Headers: public `<mimc/protocols/mf_desfire.h>` (model); private `mf_desfire_file.h`,
`mf_desfire_nfcs.h` (the reader, writer and management on a zephyr-nfc-stack target),
`mf_desfire_listener.h`, `mf_desfire_cmd.h` (command codes and the settings codecs both
sides share). Includes only `iso14443_4a` (parent), `util/` and the public `<mimc/...>` headers
for types (layer rule R6).

Per-function contracts (parameters, ownership, errors, thread) are in the headers
(`<mimc/protocols/mf_desfire.h>` and the private `mf_desfire_*.h`).

## Contexts
`struct mf_desfire_nfcs` (the state of one stack read, write or management request: borrowed
keys, the EV1/EV2 session, one response buffer) and `struct mf_desfire_listener` are caller-owned;
the listener embeds the 4A context by value. `mf_desfire_nfcs_read()`, `mf_desfire_nfcs_write()`,
`mf_desfire_nfcs_admin()` and `listener_begin` set them up, and the session keys are wiped before
each call returns. A write borrows its source model; it never writes it.

## Model and bounds
`MAX_APPS` applications, `MAX_FILES` files per application, `FILE_MAX` bytes per file. Past a
bound the card is still read and recorded **partial**, never failed: `apps_total` counts every
application the card listed (the first `MAX_APPS` kept); `files_skipped` (saturating at 255)
counts files past `MAX_FILES`, files over `FILE_MAX` (read or loaded), files that are not
free-read, files of a type this build does not know, file reads refused `91 9D` / `91 AE`, and
a secure record file whose record is larger than one request; such a file keeps its settings
with `data_len` 0. Up to 14
access-right sets per file (EV2+), up to 14 key versions per key set (`max_keys` is 4 bits;
versions past 14 are not read).

### Free read
An access-right set is 16 bits, little-endian on the wire, in NXP's layout: Read (bits
15..12), Write (11..8), Read&Write (7..4), Change Access Rights (3..0); a nibble names a key
number, `E` free, `F` never. `mf_desfire_file_free_read(ar)` is true when the **Read** or the
**Read&Write** nibble is `E` (as in the
Flipper Zero firmware's MIFARE DESFire poller internals, lines 545-548). A free Write or Change-Access-Rights nibble
says nothing about reading: wire bytes `0E 0E` (W = CAR = `E`, R = RW = key 0) and `0E 00` (CAR
only) are **not** free-read. A file is read by the reader, and served by the listener, when any
of its sets is free-read; otherwise the reader sends no read and counts the file, and the listener answers
`91 9D` even when the model holds data for it (a hand-made `.nfc`). The fixtures use `EE EE`
(every right free, the factory setting); the 2-app fixture's file 4 (`0E 00`) is the keyed
case. (The old `desfire.c:37-43` checked the CAR nibble as "read": that was the bug.)

## `.nfc` keys (Flipper `mf_desfire_i.c:9-54`)
After the 3A/4A keys (`iso14443_4a_load_line_req`), in the Flipper Zero firmware's order:
```
PICC Version: <28 bytes>                    (exactly 28: F MfDesfireVersion)
PICC Free Memory: <dec>                     (optional)
PICC Change Key ID: XX / PICC Config Changeable: true|false / PICC Free Create Delete /
PICC Free Directory List / PICC Key Changeable / PICC Flags: XX (optional on load) / PICC Max Keys: XX
PICC Key N Version: XX                      (N = 0 .. MIN(Max Keys, 14) - 1, in order)
Application Count: <dec>
Application IDs: <3 x count bytes>          (may be long: streamed)
Application xxxxxx <the key-settings keys>  (lowercase hex id, as Flipper's %02x%02x%02x)
Application xxxxxx Key N Version: XX
Application xxxxxx File IDs: <ids>
Application xxxxxx File N Type / Communication Settings / Access Rights (2 bytes a set) /
  Size (standard, backup; record size for record files) | Hi Limit, Lo Limit, Limited Credit
  Value (decimal uint32, two's complement), Limited Credit Enabled | Max, Cur |
  Key Option, Key Version, Counter Limit (transaction MAC, type 05)
Application xxxxxx File N: <data>           (one line, streamed when long)
```
Load: PICC keys once each (a repeat is `-EBADMSG`); application keys after `Application IDs`;
keys of an application past `MAX_APPS` (any length) or of a file past `MAX_FILES` are consumed
and dropped; a `File N` key whose file is not in `File IDs` is `-EBADMSG`. `Application IDs`
over `3 x MAX_APPS` bytes is truncated to the first `MAX_APPS` (`n` saturates at
`cap + 1`); a kept file's data over `FILE_MAX` (on either path) is consumed, the file kept with
`data_len` 0 and counted in `files_skipped`, as the read does (not
`-ENOTSUP`); a dropped file's data is consumed whatever its length. Required (as the Flipper Zero firmware's
loader): `PICC Version`, the PICC key settings but `Flags`, every `PICC Key N Version`,
`Application Count`, and `Application IDs` when the count is not 0. Application and file keys are
optional one by one (a missing one stays 0, a superset of Flipper), with one exception:
`load_check` refuses a kept file whose `Access Rights` never came (its settings block was
missing; Flipper requires the key and it is never empty). A transaction MAC file with an LRP key
option (bit 1 clear: a 2-byte counter limit on the air) and a limit over 0xFFFF is refused. A
file `Type` this build does not know loads as is (no type fields, as Flipper writes them).

Save: the Flipper Zero firmware's order; `PICC Free Memory` only when `has_free_memory`; `Flags` always, as
Flipper (`mf_desfire_i.c:672`; the fixtures carry `Flags: 00`);
`Application Count` is `app_count` (the applications kept); `Application IDs` and file data
through `mimc_kv_write_hex_parts` (parts of ≤ 255 B); a file with `data_len` 0 has no data line
(as Flipper). `MF_DESFIRE_FILE_TEXT_MAX` bounds the text (DEFAULTS.md).

## Read
`mf_desfire_nfcs_read()` reads one activated ISO-DEP target into a model the caller has reset and
filled with the target's 4A identity; the stack does the activation, the ISO-DEP link, chaining and
S(WTX)/R(NAK) recovery. It sends one native command after the other (a `91 AF` reply is continued
with `90 AF 00 00 00` and the frames assembled by `mimc_nfcs_native()`):
```
VERSION      GET_VERSION -> 28 bytes in 3 frames, else -EBADMSG
FREE_MEM     GET_FREE_MEMORY -> 3 bytes: has_free_memory; 91 1C or another length: absent
PICC_KS      GET_KEY_SETTINGS -> 2 bytes; 91 AE: one EV2 attempt when a PICC AES key 0
             was saved, else Flipper's "auth required": {max_keys 1}, rest 0
PICC_KV      GET_KEY_VERSION k, k < MIN(max_keys, 14); then free_directory_list ? APP_IDS : done
APP_IDS      GET_APPLICATION_IDS -> apps_total = n/3 (first MAX_APPS kept); 91 AE: done
per app:
SELECT       SELECT_APPLICATION id -> 91 00 (ends any authentication on the card)
APP_KS       GET_KEY_SETTINGS; 91 AE: one EV2 attempt when this application has an AES
             key 0 saved, else next application (no files without a key)
APP_KV       GET_KEY_VERSION k
FILE_IDS     GET_FILE_IDS -> first MAX_FILES kept, the rest files_skipped; 91 AE: one EV2
             attempt, then none when it still refuses
FILE_SETTINGS GET_FILE_SETTINGS per kept file (Flipper's layout, extra access-right sets;
             decoded into a settings-only local, never a struct mf_desfire_file copy); short,
             over 44 B or a bad extra-set count -> -EBADMSG; an unknown type -> kept (id,
             type, comm, first set), not read, files_skipped++
FILE_READ    per kept file: nothing for an empty file, a transaction MAC file or an unknown
             type; over FILE_MAX -> skipped; not free-read: one EV2 attempt when a read
             right names key 0, then skipped when no session exists; standard/backup
             READ_DATA per step, the frames assembled straight into file.data; value
             GET_VALUE (4 bytes); record READ_RECORDS oldest first, per step as many whole
             records as the request bound holds (at least one): offset (from the newest)
             left - n, count n; rec_size x rec_cur computed in 64 bits (an overflow is over
             FILE_MAX); 91 9D / 91 AE -> skipped; another status or length -> -EBADMSG.
             A plain file (or any file without a session) uses MIN(size - got, apdu_max - 2)
             a request. A MACed file of a session uses the secure frame below, 51 B a
             request; Full also 47 B (its padded ciphertext must fit 48 B). A secure record
             larger than that bound is skipped whole, never truncated. The secure reply must
             be one native frame: a 91 AF reply is -ENOTSUP.
AUTH         0x71 EV2First and its 0xAF continuation, then the step that asked for it
done         the session (keys, TI, RndA/RndB, counter) is wiped, result 0
a transport error (-ETIMEDOUT, -EIO) in any step: the session is wiped and the target ends at
  once, as the stack takes an ISO-DEP target that failed an exchange out of step; the L3 session
  tries the next target.
```
Le is always the short `00` (ISO-wrapped native commands never use extended Le, F
`nxp_native_command.c:29-38`).

### Write mode
`mf_desfire_nfcs_write()` (`mf_desfire_nfcs_write.c`, private `mf_desfire_nfcs.h`) takes a saved
card and writes every application in it, straight through on one `struct mimc_nfcs_io`, with the
exchange, authentication and secure messaging of the read (`mf_desfire_nfcs_i.h`). The source must
be whole: every application the card listed kept (`apps_total == app_count`), no file skipped
(`files_skipped == 0`), every standard/backup file has `data_len == size`, every value file 4 bytes,
every linear record file `rec_size * rec_cur` bytes with `rec_cur <= rec_max`; otherwise the result
is `-ENODATA` (`PARTIAL_FILE`) and no exchange is made. No writable file at all is `-ENOTSUP`. The UID is checked against the
target's 3A identity before any command (`UID_MISMATCH`, `-EPERM`): a DESFire write is same-card only.
```
VERSION      GET_VERSION read whole (28 bytes) as a liveness check, its answer not kept;
             then SELECT per application
SELECT       SELECT_APPLICATION id
AUTH         when a file's write right names a key: one attempt with that key number
             and the application's AES-128 (EV2 0x71, any key number) or 2K3DES/3K3DES
             (EV1 0x0A/0x1A) row; a refused row is KEY_REJECTED. Only files this run
             writes choose the key
FILE_IDS     GET_FILE_IDS, compared with the source's file ids
per file:
  SETUP      a missing id: CREATE_STD/BACKUP/VALUE/LINEAR with the source's type,
             communication setting, first access-right set and geometry; an existing id:
             GET_FILE_SETTINGS, exactly the source's type, size, record geometry,
             communication setting and access-right sets (else TYPE_MISMATCH); write
             right 0xE is free, 0xF is LOCKED, 0..13 selects the key the application
             authenticated with. A non-empty linear target or a cyclic file: ENOTSUP
  DATA       standard WRITE_DATA in as many bytes as one frame holds (59 plain, 51 MACed,
             47 Full); backup in one command; value WRITE_VALUE once; linear record
             WRITE_RECORD one whole record an append. A transport error ends the run; a
             write is never resent
  COMMIT     COMMIT once per application when a backup/value/record file was written
  CHECK      every written file read back and compared (READ_DATA, GET_VALUE,
             READ_RECORDS oldest first); a mismatch is VERIFY with the file id in `at`
```
The target must be the source's file: type, size, record geometry, communication mode and
access-right sets equal, or the setup refuses `TYPE_MISMATCH` before any data. A backup file is
written in one `WRITE_DATA`, so its size is bounded by one frame before a scan (`-EFBIG`). A
linear record file is appended only onto an empty target (`rec_cur == 0`, the record number field
is ignored); a non-empty target and every cyclic record file are `-ENOTSUP`.
`mf_desfire_nfcs_write_keys_check()` pre-flights every file's write right before the first
exchange: one key per application, an AES-128 or 2K3DES/3K3DES row for it, and no 0xF right,
else `-EACCES`. With an EV1 row the write commands use EV1 secure messaging: 3K3DES MACed
appends the CMAC over `cmd || header || data`; 2K3DES MACed appends the CBC-MAC over the data;
Full enciphers only the data with its CRC and leaves the 7-byte header plain. `COMMIT`, `ABORT`
and a created-file `DELETE` use the same setting. The read-back is sent plain (the EV1 read
convention) and its file communication setting is opened with the CMAC/CRC.
Cleanup is best effort: a pending transaction is aborted and files the run created are deleted
only while the session is still valid. Nothing is rolled back: a standard file that existed and
was overwritten keeps the new bytes after a failure, whatever `cleanup_incomplete` says. A failed secure command wipes the session, so
`n->w.cleanup_incomplete` says a transaction or a created file may still be on the card.
`n->w` carries the reason, detail, writable files (`total`), files written (`done`), the file
being written (`at`, -1 when none) and `verified`; the result is 0 only when every application
was written and read back. The session (keys, TI, randoms, counter) is wiped at every end and
after a failed MAC.

A transport error (`-ETIMEDOUT`, `-EIO`) ends the target at once: no ABORT, no DELETE and no resend,
since the stack takes an ISO-DEP target out of step after a failed exchange; `cleanup_incomplete`
says what may be left. A protocol error (`-EBADMSG`, a bad status) is cleaned up as above.
`mf_desfire_nfcs_write_card()` fills the `struct mimc_protocol_write_view` of `mimc_nfcs_write()`.
Not run by the suite: 3K3DES and Full EV1 writes, EV2 value and record writes (the suite's
emulated card takes `WRITE_DATA` only).

### EV1 write hardware risks
Two EV1 write details have no captured real-card `WriteData` trace in this tree:
the 2K3DES MACed command MAC covers only the user data, not the 7-byte file
header (the published nfcjlib behavior), and a 3K3DES Full response to a
command with no data (for example a zero-length write) is assumed to be one
enciphered `SW2 || CRC32` block. The command frames and responses are pinned by
scripted traces and independent fixed-hex KATs (hardware status of the 2K3DES and
3K3DES EV1 writes: `docs/hardware/SUPPORT.md`).

### EV1 authentication (2K3DES / 3K3DES)
Started by the same triggers as EV2. A saved row of type 1 (2K3DES, 16 B) or type 2
(3K3DES, 24 B) selects 0x0A or 0x1A; the key number is the row's, matched against the file's
read or read/write access-right nibble (0xE is free, 0xF never grants). The session key is
the simple `RndA`/`RndB` concatenation (2K3DES: `RndA[0:4]||RndB[0:4]||RndA[4:8]||RndB[4:8]`;
3K3DES: `RndA[0:4]||RndB[0:4]||RndA[6:10]||RndB[6:10]||RndA[12:16]||RndB[12:16]`; the
3K3DES key has DES parity bits cleared, matching the published SessKey). 0x0A uses IV 0 for
every operation: the reader sends the legacy D-primitive CBC token, the PICC undoes it with
`E(C) xor previous ciphertext` from IV 0, and the final reply is `E(rol1(RndA))` from IV 0;
0x1A uses normal CBC with a chained IV. No MAC is exchanged in the handshake; any error
status ends the session. The
final reply is `E(Kx, rol1(RndA))` (8 or 16 B), with no TI. Plain 3K3DES replies carry an
8-byte CMAC over `data || SW2`; 2K3DES plain replies carry none. The enciphered modes carry
`data || SW2 || CRC32` (3K3DES) or CRC16 (2K3DES) inside the encryption. The key-store parser
emits EV1 rows (`type=2k3des|3k3des`, `mimc_keys/API.md`); a write uses them for the file's
write right, one row and one attempt per application.

### EV2 authentication
Started only by `91 AE` to GET_KEY_SETTINGS (PICC or application) or GET_FILE_IDS, or by a
file read right naming key 0; only when `struct mimc_auth` carries an AES-128 row for that
application's key 0. No 0xAA (EV1-style AES) fallback and no key is guessed: a type other
than AES, key number 1..13 or another application's row sends no 0x71.

```
AUTH 0x71 90 71 00 00 02 00 00 00          -> E(Kx, RndB) 91 AF (16 B)
     decrypt with IV 0; draw RndA
AUTH 0xAF 90 AF 00 00 20 E(Kx, RndA || rol1(RndB)) 00
                                             -> E(Kx, TI || rol1(RndA) || caps) 91 00 (32 B)
     decrypt, check rol1(RndA); mimc_ev2_keys_derive(Kx, RndA, RndB); set TI; cmd_ctr = 0
```
No MAC is sent or checked in the handshake. One attempt per level (PICC, then each
application): `91 AE` / `91 40` wipes and resumes the step keyless; `91 AD` disables
authentication for the rest of the read. Any non-OK answer after a session was established
wipes it. Every successful plain command advances `cmd_ctr`; the keys, TI, randoms and
`cmd_ctr` are wiped at STOP and on another application or a field cycle. `rnd_a_fill`,
`auth_done` and `cmd_done` are test-only seams (fixed RndA, a session snapshot and each
counter step) set on the caller-owned context after begin.

### Secure messaging
A read of a file whose communication setting is MACed (bits 1:0 = `01`) or Full (`11`) uses
one secure exchange per request after authentication. The command MAC is
`CMAC(Kmac, cmd || cmd_ctr(LE16) || TI || hdr || data)` truncated to bytes 1, 3, … 15 and
placed after the data and before Le. In Full mode the data is padded (ISO/IEC 9797-1
method 2) and enciphered with the command IV first, and the MAC covers the ciphertext; the
header stays plain. The response MAC is over
`SW2 || (cmd_ctr+1)(LE16) || TI || raw data` and is verified **before** any decrypt, at the
exact counter of the request; `cmd_ctr` advances only after it verifies. A Full response is
then decrypted with the response IV and unpadded (a non-empty one; an empty one is MAC-only).

```
READ 90 BD 00 00 Lc file off(3) len(3) MACt 00
     -> data MACt 91 00            (MAC mode)
     -> E(data padded) MACt 91 00  (Full)
```

The reply must fit one native frame: MAC mode carries 51 B of data, Full 47 B before padding
(48 B of ciphertext), so the secure path never uses `91 AF`; a chained reply is `-ENOTSUP`.
A bad MAC, a reply shorter than its 8-byte MAC, or bad Full padding is `-EBADMSG` and wipes
the session; a non-OK status carries no MAC, also wipes it, and the file is skipped (the
read continues keyless). A secure record larger than the request bound is skipped whole and
counted, never truncated.

## Management (destructive reader)

`mf_desfire_nfcs_admin()` (`mf_desfire_nfcs_admin.c`, private `mf_desfire_nfcs.h`) runs one of
`CHANGE_KEY`, `DELETE_FILE`, `DELETE_APP` or `FORMAT` straight through on one `struct mimc_nfcs_io`,
with the exchange, authentication and secure messaging of the read; `mf_desfire_nfcs_admin_check()`
is the pre-flight alone. The report is the caller's `struct mimc_desfire_admin_report`;
`mimc_desfire_admin_start()` runs it. The source must be a whole card (`apps_total == app_count`, `files_skipped == 0`); the
target application/file must exist in it; the typed UID must be the source's; the stored key for
the operation must exist; and a new key must fit the application's crypto (AES/3K3DES/2K3DES from
`app.ks.flags`; a PICC master key can change type only through an EV2 AES session).

The step order is: the typed UID compared with the target's 3A identity (`UID_MISMATCH`, `-EPERM`;
no command on another card), `GET_VERSION` read whole (28 bytes) and compared with the saved card's,
`SELECT_APPLICATION` for an application operation (and back to the PICC for
`DELETE_APP`), one authentication with the saved key, then a secure `GET_KEY_SETTINGS` and
`GET_KEY_VERSION` compared with the source. `DELETE_FILE` also reads and compares
`GET_FILE_SETTINGS` before the command. A mismatch is reported as a source/card mismatch before
anything is destroyed.

`CHANGE_KEY` (`0xC4`) changes and authenticates with the same key number: EV2 AES keys build
`newKey || version` padded, encrypted with the EV2 command IV and covered by a CMAC; EV1
3K3DES keys build `newKey || CRC32(cmd || keyNo || newKey)` in the session CBC, while 2K3DES
builds `newKey || CRC16(keyNo || newKey)` under the legacy 0x0A cipher (IV 0, `keyNo` header
plain); a DES type change or a version that does not match the key's low bits is refused. `DELETE_FILE`
(`0xDF`), `DELETE_APP` (`0xDA`) and `FORMAT` (`0xFC`) carry a MACed command in EV2 or the EV1
session MAC; each is sent once and never retried. `CHANGE_KEY` and `FORMAT` end the session; the
source model is never written. A lost answer sets `sent` but not `done`; the caller must report the
card state as unknown. Every exit wipes the session and the copied new key.

The authentication takes an AES row for **any** key number and an EV1 row; a card that refuses the
row is `KEY_REJECTED` whatever status it answered (a `91 40` is not told apart), no row is `NO_KEY`.
The destructive command is sent once. Any exchange error ends the target at once (the stack takes an
ISO-DEP target out of step), the report says `sent` true, `done` false, reason `CARD_LOST`
(`INTEGRITY` for a bad MAC or CRC). Not run: DELETE_FILE on EV1, 3K3DES ChangeKey, a ChangeKey of
another key than the authenticated one (not offered), an application's ChangeKey; the same-key EV2
ChangeKey answer is read as a MAC of the command counter, with no card trace here to confirm it.

## Listener (emulation scope)
Emulates the model in place (a reader write changes it; the context sets `dirty`). The reply
form follows the request: ISO-wrapped (`90 cmd 00 00 [Lc data] [Le]`, P1 P2 00, short form) →
`data 91 st`; plain native (`cmd data`) → `st data`. Selection starts at the PICC level on every
activation and after DESELECT/HLTA. Without user keys the listener is keyless, and the product
begins it without keys (see Purpose): the keyed rows below are the suites' listener.

| Command | Answer |
|---|---|
| GET_VERSION `60` | 7 B `AF`, 7 B `AF`, 14 B `00` (three frames) |
| `AF` | the next frame of the pending reply; `1C` when none is pending |
| GET_FREE_MEMORY `6E` | 3 B LE; `1C` without one (MF3ICD40) |
| GET_KEY_SETTINGS `45` | 2 B of the selected level |
| GET_KEY_VERSION `64` k | 1 B; `40` past `MIN(max_keys, 14)` |
| GET_APPLICATION_IDS `6A` | the kept ids in frames of whole ids, at most 19 (57 B) a frame, as an EV1; `AE` without a free directory list; `1C` at application level |
| SELECT_APPLICATION `5A` aid | `00` (000000 = PICC); `A0` unknown; either wipes the EV1/EV2 session |
| GET_FILE_IDS `6F` | the kept ids; `AE` without a free directory list; `1C` at PICC level |
| GET_FILE_SETTINGS `F5` f | the settings (comm bit 7 with more access-right sets, bit 5 with a transaction MAC counter limit); `F0` unknown file |
| READ_DATA `BD` f off len | `data[off, off+len)` (len 0: to the end) in frames of `MIN(59, listener_apdu_max − 2)` bytes, `AF` between, `00` last; `BE` past `data_len`; `9D` not free-read or keyed without a session; `9E` not a standard/backup file. A keyed file uses its own communication setting under a session: EV1 CMAC/CRC/encryption, EV2 MACed (`data || MAC`) or Full (`E(Kenc, padded data) || MAC`) in one frame, with the request's 8-byte MAC verified first (`1E` on a mismatch) |
| WRITE_DATA `3D` f off len data | a standard or backup file inside `size`; `BE` past it; `9D` no session for a keyed setting, a write right that names another key, or an EV1 session; `9E` another type; a free write right and plain setting need no session. MACed/Full requests are verified before the model changes and answered with the 8-byte response MAC; the model's `data_len` becomes `size` |
| GET_VALUE `6C` f | 4 B; `BE` value not read; `9D`; `9E`; secure as READ_DATA |
| READ_RECORDS `BB` f off cnt | records `off` back from the newest, `cnt` (0: all from there), oldest first, framed as READ_DATA; `BE`, `9D`, `9E`; secure as READ_DATA |
| COMMIT `C7` | `00` with an EV2 session and nothing to apply (writes are immediate); restarts CmdCtr at 0; `9D` without an EV2 session |
| AUTHENTICATE `0A`/`1A` (with user keys), `71`/`77`, `AA` | `0A`/`1A` run the EV1 handshake when the selected level's key number matches a 2K3DES/3K3DES row; `71` the EV2/EV3 one with an AES-128 row of the selected level's AID, `77` the same under another key while keeping TI and CmdCtr (one challenge, the reply is `rol1(RndA)` 16 B). `AA` stays `AE`. A wrong key, type, AID or challenge is `AE` and wipes |
| writes that are not `3D`, value ops, abort, create/delete, format, key and setting changes | `9D` |
| a length mismatch | `7E` |
| anything else | `1C` |
| ISO (CLA 00) SELECT | `6A 82` for every SELECT, by DF name or not (ISO/IEC 7816-4: the model holds no ISO DF names, as the Flipper Zero firmware's, so the NDEF application `D2760000850100`/`…0101` is not there either; an emulated DESFire is never reported Type 4); another INS `6D 00` |

A keyed read is served to any live session of the level (the EV1 rule); a write also matches
the session key number to the file's Write or Read&Write right. EV2 security state is one
session per selection: `0x71` resets TI and CmdCtr, `0x77` keeps both,
every other successful command advances CmdCtr once (a chained `AF` reply at its last frame), and
a bad MAC, bad padding, wrong length, SELECT or field cycle ends it. A reader expecting
authentication without a matching user key, a MACed or enciphered file without a session, or an
EV1 write rejects the emulation. The `PICC level 1C`/`A0` choices for commands at the wrong level
are ours (an EV1 answers with its own errors there).

## Does not do
- EV1 AES (`0xAA`), 0x0A single-DES keys, chained secure replies (`91 AF`: a secure read or
  write is one native frame, else `7E`), ISO 7816 file access to DESFire files (ISO SELECT by
  AID only), DESFire Light, transaction MAC computation.
- Listener writes: `WRITE_DATA` on a standard or backup file only. A backup write is applied at
  once (no rollback buffer), so `COMMIT`/`ABORT` have no data effect; no value or record writes,
  no create/delete/format, no key or application setting writes, no transaction MAC files, no
  cyclic record files.
- Reader writes: one authentication (EV2 or EV1) per application pre-flighted before the first
  exchange (a file whose write right names another key, or has no saved AES/EV1 row, is
  `-EACCES`), so an application without a free directory list needs a write right that names a
  key (that AUTH also lists the files); no key or application setting writes, no transaction
  MAC files, no cyclic record files, and a linear record file only onto an empty target
  (append; the record number is ignored).
- Partial file reads: a file over `FILE_MAX`, or a secure record over one request, is
  skipped whole.
- EV1 writes in the listener: an EV1-authenticated reader may read a keyed file but a write is
  `9D` (the EV1 write mode is reader-only).

## MISRA deviations
| Rule | Where | Why | Approved |
|---|---|---|---|
| 15.5 | `mf_desfire_file.c` (`load_desfire`, hex hooks), `mf_desfire_listener.c` (`on_info`, `on_native`, `ev2_auth`, `on_write_data`), `mf_desfire_cmd.c` (`settings_decode`) | Early return on a failed exchange or argument check keeps each handler flat (as 3A/4A/Ultralight). | pending project-level approval |
| 20.7 / 20.4 / 10.4 | `MIN`/`MAX`/`CLAMP`, `DIV_ROUND_UP`, `ARRAY_SIZE` uses | Zephyr utility macros (DEV-ZEP-013 family). | approved 2026-11-09 |

## Design notes

- The `struct mf_desfire_nfcs` and listener contexts are caller-owned structs; the listener embeds the 4A context by value.
- DESFire native framing: ISO-wrapped native commands, `AF` frames assembled, and a file is free to read when its Read or Read&Write nibble is `E`. The listener is keyless without user keys (`91 AE` to authentication, `91 9D` to keyed access), as the product always begins it; with keys (the suites only) it serves EV1 and EV2 authenticated reads and `WRITE_DATA`.
- `mf_desfire_load_hex_begin` streams `Application IDs` and the file data; a value over the ceiling is kept up to it and counted (`n` saturates at `cap + 1`).
- The model is bounded (`MAX_APPS`, `MAX_FILES`, `FILE_MAX`); past a bound the card is recorded partial (`apps_total`, `files_skipped`), never failed.
- A file's data and `Application IDs` stream as line parts when a line is long.
- The 4A keys (`T0`, `TA(1)`, `TB(1)`, `TC(1)`, `T1...Tk`) come first in the file, then the DESFire keys in the Flipper Zero firmware's order.
- The Zephyr-macro MISRA deviation records this module relies on are signed (DEV-ZEP-013 family).
- The scanner tries DESFire first and `mf_desfire_nfcs_detect()` closes an `AF` chain, because a DESFire EV2 answers every ISO SELECT by DF name `90 00` and `91 CA` follows an open chain.
