<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# MIFARE DESFire

Directory: mimc/src/protocols/mf_desfire. Public model:
mimc/include/mimc/protocols/mf_desfire.h. Admin API: mimc/include/mimc/mimc_desfire_admin.h.
Parent: ISO 14443-4A. Stack path: an ISO-DEP target on poll, the APDU card profile on listen.

Four things can be done with a DESFire card: read it, write a saved card back to the same card,
run one destructive admin command, emulate it.

## Data model

`struct mf_desfire_data` (mimc/include/mimc/protocols/mf_desfire.h:133):

```text
4A identity | version[28] | free memory | PICC key settings | PICC key versions
app_count, apps_total, files_skipped
app[MAX_APPS]:  id[3], key settings, key versions, file_count
   file[MAX_FILES]: id, type, comm, access rights, size or value limits or record
                    geometry, data_len, data[FILE_MAX]
```

File types: standard, backup, value, linear record, cyclic record, transaction MAC (:54-59).
`data_len` 0 means "not read".

Bounds (mimc/src/protocols/mf_desfire/Kconfig): 2 applications, 2 files per application, 128
bytes per file, 8 key rows. The DK images raise the file size to 2048. The defaults are small on
purpose: the model must not exceed the MIFARE Ultralight model so the card union does not grow.

**Partial rule:** a card is never failed for exceeding a bound. Extra applications are counted
in `apps_total`. Files beyond the bounds, too large, not readable, or of unknown type keep their
settings, get `data_len` 0, and are counted in `files_skipped`.

File: the 4A keys, then `PICC ...` keys, `Application Count`, `Application IDs`, and per
application its key settings, file ids, and per file its settings and one data line
(mimc/src/protocols/mf_desfire/mf_desfire_file.c:163-185). Data lines can be long and are
streamed.

## Command layer

DESFire native commands are sent wrapped in ISO 7816 APDUs by `mimc_nfcs_native()`
(mimc/src/protocols/mimc_nfcs_io.c:84): class 0x90, the native command as instruction, the
arguments as data. The reply is data plus a status pair whose first byte is 0x91. "More data"
(0xAF) is continued until done, at most 64 frames. A first status byte other than 0x91 means the
card does not take wrapped commands.

A data frame carries at most 59 bytes; with a MAC 51; fully enciphered 47.

Each caller maps statuses itself. A non-OK status ends any open secure session, as on the card
(mimc/src/protocols/mf_desfire/mf_desfire_nfcs.c:134).

## Detection

DESFire is the first probe on an ISO-DEP target (mimc/src/protocols/mimc_protocol_nfcs.c:132).
The reason is written in the module docs: a DESFire answers any ISO SELECT with success, so the
Type 4, EMV and Aliro probes would all be fooled, and a following native command would then be
refused.

`mf_desfire_nfcs_detect()` (mimc/src/protocols/mf_desfire/mf_desfire_nfcs.c:1028): wrapped
GET_VERSION; 28 bytes with the NXP vendor byte and the DESFire hardware type means DESFire. If
the wrapped form got another kind of answer the command is tried once unwrapped. An NTAG 424 DNA
has another hardware type and does not match.

## READ

`mf_desfire_nfcs_read()` (mimc/src/protocols/mf_desfire/mf_desfire_nfcs.c:965), on the runner.

```text
PICC level
  GET_VERSION                          28 bytes
  GET_FREE_MEMORY                      optional
  GET_KEY_SETTINGS                     "auth required" -> one auth attempt with PICC key 0
  GET_KEY_VERSION per key
  no free directory listing            -> stop: partial card
  GET_APPLICATION_IDS
per application (up to MAX_APPS)
  SELECT_APPLICATION
  GET_KEY_SETTINGS                     "auth required" -> one attempt with this app's key 0
  GET_KEY_VERSION per key
  GET_FILE_IDS                         "auth required" -> one attempt with key 0
  GET_FILE_SETTINGS per kept file
  per file:
    skip: size 0, over FILE_MAX, or not free-read and no usable key
    READ_DATA / GET_VALUE / READ_RECORDS
```

Citations: :911 (PICC), :877 (application), :815 (files), :745 and :702 (file data).

### Authentication

- **Lazy.** Only when the card says "authentication required" or a file's read right names a
  key. At most one attempt per level. No key is guessed (:351-363).
- A key row matches by application id and key number (:164).
- EV2 (AES): AuthenticateEV2First 0x71; session keys from `mimc_ev2_keys_derive`; transaction
  identifier and command counter kept (:281).
- EV1: 0x0A for 2K3DES, 0x1A for 3K3DES (:217). Not supported: single DES, the EV1 AES
  authentication 0xAA.
- A refused row is marked and not sent again in this session.
- After authentication, a file's own communication mode (MAC or full) is used only when the
  file is not free-read and a session exists (:776).

Secure messaging for EV2 is in mimc/src/util/mimc_ev2.c: the MAC covers command, counter,
transaction identifier, header and data; the reply MAC is verified before decryption.

A transport error wipes the session and ends this target; the L3 session moves to the next
activation.

## WRITE

mimc/src/protocols/mf_desfire/mf_desfire_nfcs_write.c. "Write" means: copy a previously saved
card back onto **the same physical card**. Per application of the source: create missing files,
write data, commit, read back. It does not create applications, change key settings or change
keys.

Pre-flight without a card (:119, :159):

| Check | Reason on failure |
|---|---|
| each file's data is complete | PARTIAL_FILE |
| a backup file fits one command (59 bytes) | TOO_LARGE |
| no cyclic record file | UNSUPPORTED |
| a write right that is "never" | LOCKED |
| two different write keys in one application (one authentication per application) | NO_KEY |
| a key number with no saved row | NO_KEY |

With a target but still before any exchange (:221): the source's UID must equal the target's,
else UID_MISMATCH.

On the card (:830, :750, :564, :638, :690):

```text
GET_VERSION (liveness only)
per application:
  SELECT; authenticate once if a file names a write key
  GET_FILE_IDS
  per file with data:
    missing  -> CREATE (standard / backup / value / linear) with the source's settings
    existing -> GET_FILE_SETTINGS must match the source in type, communication mode,
                access rights and size (record size and maximum)  -> TYPE_MISMATCH
                value-file limits are NOT compared                          (:525)
                a linear record file must be empty                -> UNSUPPORTED
    WRITE_DATA in frames / one command for backup / WRITE_VALUE / WRITE_RECORD
  COMMIT once per application if a backup, value or record file was written
  read every written file back and compare             -> VERIFY
```

Failure handling (:412): abort a pending transaction and delete files this run created, best
effort, while the session is still valid. `cleanup_incomplete` tells the caller when that could
not be finished. A write is never sent twice after a transport error.

Report: unit FILE; `done` = files written; `at` and `detail` = file id, key number or status.

Hardware status in the support matrix: "not supported (mock only)" on the ST25R and the
PN7160; the NFCT is not a reader (docs/hardware/SUPPORT.md).
The wire formats of several write variants have run only against mimc's own listener.

A write refuses a source that has skipped applications or files ([code review](code-review.md) F-01).
One known problem is open: F-02 (plain commands inside an authenticated session; needs a real card).

## ADMIN

One destructive command per session: CHANGE_KEY, DELETE_FILE, DELETE_APP or FORMAT
(mimc/include/mimc/protocols/mf_desfire_admin.h:36-41).

Safety rules, in the order they apply:

1. **Typed confirmation.** The caller passes a confirmation that is accepted, names the same
   operation, carries a UID of 4, 7 or 10 bytes and the same application (and, for DELETE_FILE, the
   same file, for CHANGE_KEY the same key number). Otherwise `-EPERM` before any radio use
   (mimc/src/l3/mimc_desfire_admin.c:30).
2. **A saved, whole card.** The source must be a saved read of the card with nothing skipped
   (mimc/src/protocols/mf_desfire/mf_desfire_nfcs_admin.c:196). The target application or file
   must exist in it. The key row must exist.
3. **The typed UID is checked against the saved card** (:199), once at session start
   (mimc/src/l3/mimc_nfcs.c:959) and again when a target is handled, **and against the card in
   the field** before any command (:669). L3 itself checks only the form of the confirmation.
4. **Before the command**: GET_VERSION must equal the saved one; authenticate; key settings and
   key version must equal the saved ones; for DELETE_FILE the file settings too.
5. **Sent once.** `sent` is set immediately before the command goes out (:559). After that every
   outcome is the session's last. A lost answer gives `sent = true, done = false`: the caller
   must treat the card state as unknown. The session never repeats the command on a later
   target, even after a stack restart (mimc/src/l3/mimc_nfcs.c:880-921).

The new key of a key change is copied into the session and wiped when the one event is out
(mimc/src/l3/mimc_nfcs.c:113).

Report fields: operation, reason, application id, file id, key number, `sent`, `done`,
`session_ended`, UID. Events: SUCCESS, FAILED, ABORTED; exactly one.

## EMULATE

mimc/src/protocols/mf_desfire/mf_desfire_listener.c (1446 lines). The stack runs ISO-DEP and
hands each whole command APDU to the listener; the listener returns the whole response
(mimc/src/protocols/mimc_nfcs_emul.c:187).

Request forms: wrapped (class 0x90), bare native, and ISO class 0x00 (any SELECT is answered
"file not found", other instructions "not supported").

| Group | Commands | Notes |
|---|---|---|
| information | GET_VERSION (3 frames), GET_FREE_MEMORY, GET_KEY_SETTINGS, GET_KEY_VERSION, GET_APPLICATION_IDS, GET_FILE_IDS, GET_FILE_SETTINGS, SELECT_APPLICATION | from the model; directory listing follows the "free directory" bit |
| reads | READ_DATA, GET_VALUE, READ_RECORDS | free-read files, or with a session |
| writes | WRITE_DATA on standard and backup files only | applied at once; marks the card dirty |
| commit | COMMIT | only with an EV2 session; has no data effect |
| refused | value writes, record writes, abort, create, delete, format, key and setting changes | "permission denied" |
| authentication | EV1 0x0A / 0x1A, EV2 0x71 / 0x77 | only when the listener was given keys; the EV1 AES form 0xAA always gets an authentication error |

State: selected application, a pending multi-frame stream, the authentication step, the EV1 and
EV2 sessions and counter, dirty (mimc/src/protocols/mf_desfire/mf_desfire_listener.h:31-80).
Errors, SELECT, DESELECT, halt and field-off wipe sessions and go back to the PICC level.

**In the product the emulation is keyless.** The listen hook starts the listener with no keys
(mimc/src/protocols/mf_desfire/mf_desfire_listener.c:1424). So every authentication attempt is
refused and only free-read files are served. The keyed listener is used by the tests, where it
plays the card for the reader. See [code review](code-review.md) F-06.

What changes the stored card: WRITE_DATA only.

## Per-radio

The family code is radio-neutral; it only sees the exchange seam and the target's transfer
size.

| | ST25R | PN7160 | NFCT |
|---|---|---|---|
| read, write, admin | yes | yes | no (not a reader) |
| emulate | yes (stack ISO-DEP card) | yes (the controller runs ISO-DEP) | yes |

## Kconfig

| Symbol | Default | Range |
|---|---|---|
| `MIMC_MF_DESFIRE` | y | |
| `MIMC_MF_DESFIRE_MAX_APPS` | 2 | 1..28 |
| `MIMC_MF_DESFIRE_MAX_FILES` | 2 | 1..32 |
| `MIMC_MF_DESFIRE_FILE_MAX` | 128 | 8..8192 |
| `MIMC_MF_DESFIRE_KEYS_MAX` | 8 | 1..32 |

Model 1000 B and listener 2656 B at the defaults
(mimc/src/protocols/mf_desfire/DEFAULTS.md).

## Tests

mimc/tests/nfcs_desfire: 135 tests. The card is always mimc's own listener, on the emulated
ST25R and PN7160, or a scripted exchange. Both ends are mimc's, so a mistake made the same way
on both sides would not be seen.
