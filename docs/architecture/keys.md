<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Keys

How mimc stores keys, picks them for a card, hands them to a session, and keeps them out of
logs. No key value appears in this document.

## Where secrets can be

| Place | What | Protection |
|---|---|---|
| the keys file | keys the user saved | plain text, no encryption (stated in mimc/src/keys/API.md) |
| a card file / card model | whatever the card held: Classic trailer keys, MIFARE Ultralight PWD and PACK, UL-C key pages, SLIX passwords, EMV data | none; the model is a dump |
| a session's credential copy | the keys one session may use | copied at start, wiped when the event is out |
| family state on the runner | session keys, nonces, key schedules | wiped on every exit path |

## The keys file

One text file, one entry per line (mimc/src/keys/mimc_keys.c:36-480). It is stored as the file
`keys` of the storage backend: a RAM slot, or `<mount>/keys.txt` on LittleFS. It shares the
storage lock with card files.

Entry kinds (mimc/include/mimc/mimc_keys.h:56-67):

| Kind | Key size | Extra fields | Used for |
|---|---|---|---|
| `ulpwd` | 4 B | optional UID | Ultralight EV1 / NTAG21x password |
| `ulc` | 16 B | optional UID | Ultralight C 3DES key |
| `ulaes` | 16 B | optional UID | Ultralight AES key |
| `classic` | 6 B | optional UID | MIFARE Classic sector key (A or B is not stated; both are tried) |
| `desfire` | 16 B (AES, 2K3DES) or 24 B (3K3DES) | `app=`, `key=`, `type=`, optional `uid=` | one MIFARE DESFire key of one application |
| `mfp` | 16 B | `block=` (0x4000..0x404F), optional `uid=` | one MIFARE Plus SL3 sector key |

Not stored: NTAG 424 keys, the NTAG PACK, Aliro or EMV material.

Format details:

- Hex is contiguous (no spaces) and case-insensitive.
- `#` starts a comment line, or a trailing comment after an entry.
- A UID is 4, 7 or 10 bytes.
- For `ulpwd`, `ulc`, `classic` and `ulaes` the UID is a bare hex token after the key
  (mimc/src/keys/mimc_keys.c:462-481). The header and the docs give the same bare form.
  See [code review](code-review.md) F-10.
- A line longer than `CONFIG_MIMC_KEYS_LINE_MAX` - 1 (default 128) is an error.

There is no table and no cache. Every call streams the file line by line through one static
buffer on the caller's thread (mimc/src/keys/mimc_keys.c:545-594).

## Scoping by UID

An entry with a UID applies only to the card with exactly that UID (same length, same bytes;
mimc/src/keys/mimc_keys.c:603). An entry without a UID applies to any card.

| Kind | Selection rule |
|---|---|
| `ulpwd`, `ulc`, `ulaes` | the first scoped entry, else the first unscoped one; at most one |
| `classic` | scoped entries first in file order, then unscoped; duplicates removed; silently capped at `CONFIG_MIMC_MF_CLASSIC_KEYS_MAX` (8) (mimc/src/keys/mimc_keys.c:782) |
| `desfire`, `mfp` | scoped first, then unscoped; a scoped row shadows an unscoped row for the same slot; two rows of equal weight for one slot: `-ENOTUNIQ`; more rows than the limit: `-E2BIG` |

So an unscoped `classic` entry behaves as a small user dictionary. The reason for scoping is
stated in the module docs: a key is tried on the card it belongs to first, and keys of one card
are not sent to another when the user scoped them.

### Factory keys

With `CONFIG_MIMC_KEYS_CLASSIC_FACTORY` (default y) a **read** of a Classic card appends three
published factory keys after the saved ones (mimc/src/keys/mimc_keys.c:719-733, :1237-1242).
They are never used for a write. They share the eight slots with the saved keys.

The Classic module's `API.md` and the shell README say so too. See [code review](code-review.md) F-09.

## API

| Function | Purpose |
|---|---|
| `mimc_keys_add`, `_add_desfire`, `_add_mfp` | append one entry |
| `mimc_keys_remove(index)` | remove the entry with that index |
| `mimc_keys_list(cb, ctx)` | call back once per entry line |
| `mimc_keys_lookup`, `_lookup_classic`, `_lookup_desfire`, `_lookup_mfp`, `_lookup_ul_aes` | pick keys for a UID |
| `mimc_keys_auth_for`, `_auth_for_write`, `_auth_wipe` | fill a `struct mimc_auth` for a session |
| `mimc_keys_error_line` | the line number of the last parse error |

There is no "clear all".

Add and remove rewrite the file atomically: the old file is copied to a staging handle with one
line dropped or appended, then committed (mimc/src/keys/mimc_keys.c:1401). Comments are kept.

Every call takes the storage lock, so it returns `-EDEADLK` on a runner thread.

## From the file to a session

```text
caller thread                                     runner thread
mimc_keys_auth_for(uid, protocol, &buf, &auth)
   reads the keys file; fills buf; auth points into buf
mimc_poller_start(radio, protocol, dev, &auth, ...)
   mimc_protocol_creds_check(auth)   counts and pointers
   mimc_protocol_creds_copy(&C, auth)  the session's own copy  ---> family reader uses C
mimc_keys_auth_wipe(&buf)                                           a refused key is dropped
                                                                    from C, so it is sent to
                                                                    one target at most
                                                  event out: mimc_protocol_creds_wipe(&C)
```

Citations: mimc/src/keys/mimc_keys.c:1293-1344; mimc/src/protocols/mimc_protocol_creds.c:21,
:56, :78; mimc/src/l3/mimc_nfcs.c:214, :599; mimc/src/svc/mimc_svc_read.c:148.

`struct mimc_auth` (mimc/include/mimc/mimc_auth.h) carries pointers: an Ultralight password, a
UL-C key, a UL AES key, a list of Classic keys, DESFire key rows, Plus key rows. A session never
keeps those pointers; it copies the bytes.

`struct mimc_l3_poll_creds` is the copy (mimc/src/protocols/mimc_protocol_creds.h:50). A field
exists only when its family is built. Keys for a family that is not built are ignored, not
refused.

Behaviour to know:

- `mimc_keys_auth_for()` fails closed: any error zeroes the output and the buffer
  (mimc/src/keys/mimc_keys.c:1284).
- It reads the keys file only for a family that uses saved keys. A malformed line anywhere in the
  file fails the read of a card of such a family; an unknown kind is still malformed. A line that
  is too long to read is dropped when the file is rewritten, and `mimc_keys_clear()` (`nfc keys
  clear`) empties it. See [code review](code-review.md) F-11.
- For a write, `mimc_keys_auth_for_write()` offers no factory keys. For Ultralight it gives the
  password and, when asked, the AES key, never the UL-C key
  (mimc/src/keys/mimc_keys.c:1316-1338).
- MIFARE Plus rows are looked up separately by the replay service
  (mimc/src/svc/mimc_svc_replay.c:60).
- The Classic run family copies its keys itself and wipes them at the run end
  (mimc/src/protocols/mf_classic/mf_classic_nfcs_session.c:49).
- The DESFire admin session also holds the new key of a key change; it is wiped with the
  credentials (mimc/src/l3/mimc_nfcs.c:113).

## Which family uses what

| Family | Credential | When |
|---|---|---|
| Ultralight EV1 / NTAG21x | `ulpwd` | PWD_AUTH before the page read; before a write to a protected range |
| Ultralight C | `ulc` | 3DES authentication if the card offers the handshake |
| Ultralight AES | `ulaes` | AES authentication |
| Classic | `classic` list (+ factory keys on read) | each key is tried as key A then key B per sector |
| DESFire | `desfire` rows | lazily, when the card answers "authentication required" |
| Plus | `mfp` rows | one authentication per key row |
| NTAG 424 | none through L3 | the session read ignores credentials |
| Type 4, EMV, Aliro, FeliCa, NFC-B, NFC-V | none | - |

Details are in the family files.

Keys learned from a card go into the **card model**, not into the keys file: a Classic key that
opened a sector is written into the model's trailer; an accepted Ultralight password and PACK
are stored in the model's config pages; a proven UL-C key is stored in its key pages.

## Wipe rules

`mimc_wipe()` zeroes through a volatile pointer so the compiler cannot remove it
(mimc/src/util/mimc_buf.c:155). `mimc_mem_equal_ct()` compares without an early exit (:145).

What is wiped:

- the keys module's line buffer and reader state at every close
  (mimc/src/keys/mimc_keys.c:538);
- the session credential copy when the event is out and when a start fails
  (mimc/src/l3/mimc_nfcs.c:221, :599, :749);
- listener contexts after a stop or a refused begin (mimc/src/protocols/mimc_nfcs_emul.c:752);
- session keys, nonces and key schedules in the DESFire, Plus, NTAG 424, Ultralight and Classic
  code on every exit path (about 270 call sites outside tests).

The parsed entry, the decoded key and the entry line are wiped after use, and the RAM storage
backend wipes a slot it frees ([code review](code-review.md) F-21).

Comparisons of secrets (passwords, MACs, authentication proofs) use the constant-time compare.
AES and DES are table implementations and are not constant-time; the util docs say so and call
it acceptable for card authentication.

## Never-print rules

- The keys module has no log call at all.
- The family modules log commands and status only. The Ultralight Kconfig help states that no
  password, key or page data is logged.
- EMV and Aliro have no log or print call.
- `mimc_keys_list()` hands the callback the whole entry line including the key. Redaction is the
  application's job: the shell masks the key token with one `*` per digit
  (apps/nfc_shell/src/shell_nfc.c:3134).
- `nfc cat` prints the stored card keys **unmasked**, by decision, the same as a raw dump. It
  masks the card data of an EMV file; `nfc cat -r` prints the file as stored.
- The bench tools redact key arguments in their own logs
  (scripts/nfchw/transport.py:60, :127).
- A typed `nfc keys add ...` line is echoed by the Zephyr shell and kept in its history. mimc
  cannot prevent that.

## Randomness

Authentication needs random numbers. The families differ in the source they use:

| Family | Source |
|---|---|
| Ultralight C / AES, MIFARE Plus | `sys_csrand_get` (cryptographic) |
| DESFire, NTAG 424 | `sys_csrand_get` (cryptographic) |
| Classic, SLIX | `sys_rand32_get` |

See [code review](code-review.md) F-14.

## Kconfig

| Symbol | Default | Meaning |
|---|---|---|
| `MIMC_KEYS` | y | the keys file |
| `MIMC_KEYS_LINE_MAX` | 128 | line buffer |
| `MIMC_KEYS_CLASSIC_FACTORY` | y | factory keys on a Classic read |
| `MIMC_MF_CLASSIC_KEYS_MAX` | 8 | Classic keys per session |
| `MIMC_MF_DESFIRE_KEYS_MAX` | 8 | DESFire rows per session |
| `MIMC_MF_PLUS_KEYS_MAX` | 32 | Plus rows per session |
