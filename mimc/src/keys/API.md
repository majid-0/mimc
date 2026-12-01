# keys

## Purpose
L3b (rank 5, a peer of `device/` and `storage/`). The keys file: MIFARE Ultralight passwords and
Ultralight C keys, MIFARE Classic keys and MIFARE DESFire application keys the app looks up before a
read and hands to `mimc_poller_start()` in a `struct mimc_auth` (`<mimc/mimc_auth.h>`). Classic and
DESFire keys are the user's saved keys and no others. Sits on the private storage API and the
shared storage lock.

Header: public `<mimc/mimc_keys.h>` (includes `<mimc/mimc_auth.h>`).

## File format
One entry per line, `#` comments and blank lines allowed, hex case-insensitive:

```
ulpwd <8 hex>  [uid hex]     NTAG/Ultralight PWD_AUTH password, 4 B
ulc   <32 hex> [uid hex]     Ultralight C 3DES key, 16 B
classic <12 hex> [uid hex]   MIFARE Classic key, 6 B (`mimc_keys_lookup_classic`)
desfire <32|48 hex> app=<6 hex> key=<0..13> type=<aes|2k3des|3k3des> [uid=<hex>]
                             DESFire application key: AES-128/2K3DES (16 B) or
                             3K3DES (24 B) (`mimc_keys_lookup_desfire`)
mfp   <32 hex> block=<4 hex> [uid=<hex>]
                             AES-128 MIFARE Plus SL3 sector key, block
                             0x4000..0x404F (`mimc_keys_lookup_mfp`)
ulaes <32 hex> [uid hex]     AES-128 Ultralight AES DataProtKey (`mimc_keys_lookup_ul_aes`)
```

The DESFire attributes may be in any order, each once; `app`, `key` and `type` are required.
`type` is `aes`, `2k3des` or `3k3des`; `des` and `lrp` are refused (no
code path). The key is 32 hex digits (16 B) for `aes`/`2k3des` and 48 (24 B) for `3k3des`;
a type that does not match the length is malformed. `key` is a decimal key number 0..13.

A `#` token after the entry starts a trailing comment (`ulpwd 11223344 # office`,
`ulc <32 hex> 04AABBCCDDEEFF # door`); any other extra token is malformed. The UID is 4, 7 or 10 bytes (8, 14 or 20 digits, no spaces). No UID = the entry applies to every
card. Hex is contiguous digits (not `mimc_kv_hex`'s space-separated bytes), decoded by
`mimc_kv_hex_contig` (util). The **index** of an entry is its 0-based position among entry lines; comments and blank
lines are not counted (a malformed entry line is). A line longer than `MIMC_KEYS_LINE_MAX - 1`
characters (not counting `\n` or `\r\n`) is malformed, as is a line holding a NUL byte: a line that fits with LF also fits with CRLF
(the buffer has one byte for the CR). Leading and trailing blanks are ignored; a blank-only line is
an empty line. The longest entry is 111 characters (a 3K3DES key with a 10-byte UID).

## Layers and threading
The per-function contract (parameters, ownership, errors, thread) is in `mimc_keys.h`. Every call
blocks on the shared storage lock and is `-EDEADLK` on a worker.

The shell takes every key through `mimc_keys_auth_for`, `mimc_keys_auth_for_write` and `mimc_keys_auth_wipe`; the `mimc_keys_lookup*` functions are library-only (called by `mimc/tests/keys` and by these three), but `mimc_keys_lookup_mfp`, which has an application caller: the replay service (`mimc_svc_replay_start()`, a MIFARE Plus card in a build with `CONFIG_MIMC_MF_PLUS_EMULATION`) looks the rows of the card's UID up into its own static rows and hands them to `mimc_listener_start_auth()`. `struct mimc_keys_auth_buf` has no Plus rows and `mimc_keys_auth_for()` does not look them up.

Kinds: `MIMC_KEY_KIND_ULPWD` (0), `MIMC_KEY_KIND_ULC` (1), `MIMC_KEY_KIND_CLASSIC` (2),
`MIMC_KEY_KIND_DESFIRE` (3), `MIMC_KEY_KIND_MFP` (4), `MIMC_KEY_KIND_UL_AES` (5).

- **At most one of each kind (tag safety).** `lookup` returns one `ulpwd` and one `ulc`: the first
  entry scoped to the card's UID, else the first unscoped entry. Two `ulpwd` for one UID give the
  first only, so a read sends at most one PWD_AUTH.
  Classic keys: each is tried only on the card it is scoped to (or every card when unscoped); a
  read tries no other key than the file's and, with `MIMC_KEYS_CLASSIC_FACTORY`, the three
  published factory keys below.
- **Classic keys.** `lookup_classic` returns the entries scoped to the card's UID
  first, in file order, then the unscoped ones, each key once, at most `limit` (the caller passes
  `MIMC_MF_CLASSIC_KEYS_MAX`). Two passes over the file, one static buffer; `mimc_keys_lookup`
  leaves `classic_keys` NULL and the count 0 and never reads them. Keys are never logged.
- **Factory Classic keys.** With `MIMC_KEYS_CLASSIC_FACTORY` (default y) `mimc_keys_auth_for`
  appends to a Classic card's saved keys each published factory key that is not among them, in
  this order, while a row of `MIMC_MF_CLASSIC_KEYS_MAX` is free (saved keys always win; a full
  buffer drops the rest): the NXP transport key of a blank card, the public MAD key A (NXP
  AN10787) and the public NFC Forum NDEF key (NXP AN1304). The list is one static array in
  `mimc_keys.c`, the only place a key value lives; adding one is a
  ticket. `buf->classic_saved` counts the saved rows, so the app reports what it used without
  counting keys. A keys-file error offers none (fail closed: `*out` empty, `buf` zeroed); a
  write (`mimc_keys_auth_for_write`) never offers them. The values are public but handled as any
  key: never printed or logged, wiped with the buffer.
- **DESFire keys.** `lookup_desfire` returns one row per (application AID, key number) the card
  may use: the rows scoped to the card's UID first, in file order, then the unscoped ones; an
  unscoped row is skipped when the scoped pass already returned its (AID, key number). Two rows
  of equal specificity for one slot are `-ENOTUNIQ`: the file names two possible keys, so a read
  that must not burn the card's authentication counter sends none. More matching rows than the
  caller's `limit` is `-E2BIG` (L3 passes `MIMC_MF_DESFIRE_KEYS_MAX`). `mimc_keys_lookup` leaves
  `desfire_keys` NULL and the count 0 and never reads them. Keys are never logged.
- **Scope passwords to a UID.** PWD_AUTH sends the password in the clear to whatever card claims
  an NTAG/UL EV1 type, so an unscoped `ulpwd` goes to every such card, and a scoped one to any card
  that replays that (public) UID (inherent to PWD_AUTH; Flipper does the same). Give each
  password its card's UID; the UID scope is the only control.
- **Bad line = -EBADMSG + line number.** The number comes from `mimc_keys_error_line()`, a
  module-wide value set by the failing call (reset to 0 at the start of every call that gets the
  lock). Read it right after the call; it is not per thread.
- **Streaming, no table.** The file is read line by line through one static buffer on the caller's
  thread; its size is bounded only by the storage backend. A missing file is an empty one.
- **Atomic rewrite.** `add` and `remove` copy the old file to a staging handle with the change
  applied and commit it. Any error closes without commit: the old file stays. Unrelated lines and
  comments are kept (line endings normalise to `\n`, leading/trailing blanks are trimmed, a blank-only line becomes empty). `add` writes the
  entry upper-case and creates the file if missing. Committing an empty file removes it, so removing
  the last entry leaves no keys; a file of only comments stays and also means no keys. A line too
  long to read cannot be copied: the rewrite drops it, logs its line number (never its text) and
  does not count it as an entry (a line holding a NUL byte still fails the rewrite, `-EBADMSG`), so a file the lookups refuse can be repaired
  through `remove` or `add`. An entry that parses badly is copied as it is (the lookups still refuse
  it; an unknown kind fails closed).
- **Clear.** `mimc_keys_clear()` commits an empty staged file without reading the old one (any
  file, also one no lookup or rewrite accepts, is removed) and wipes the line buffer; the shell's
  `nfc keys clear`.
- **Shared lock.** Every call holds `mimc_storage_lock()` from open to close, the lock device/ takes
  around card saves: a keys write never races a card save (tested, two threads x 100). `-EDEADLK`
  on a worker and when called back from an `mimc_keys_list` / `mimc_card_list` / `cat` callback.
- **Storage use.** Holds a read handle and a staging write handle open together.

## Does not do
- Pick keys by trying them: one password, one key per read, no retry ladder (the Classic poller does its own bounded tries; DESFire auth gets one row per application/key number).
- Classic key use beyond handing the user's saved keys over (`mimc_keys_lookup_classic`) and the three factory keys above for a read: no other default key, no key recovery, no sweep of keys the user did not save. Tag safety for Classic: each saved key is tried only on the card it is scoped to (or every card when unscoped); a write tries only the file's keys.
- DESFire key use beyond the same hand-over (`mimc_keys_lookup_desfire`): no default or factory key, no dictionary, no key recovery.
- Key hierarchies, encryption of the file, or a size limit of its own (the backend's slot or file
  limit applies).
- The shell (`nfc keys add|ls|rm`) and the call to `mimc_poller_start()` (the app).

## MISRA deviations
None.

## Design notes
- Keys live in L3b (`keys/`), a peer of `device/` and `storage/`; the app looks them up by UID after a scan and passes them to the poller in a `struct mimc_auth`.
- A Classic read tries only keys the user saved, each only on the card it is scoped to (or any card when unscoped), and never a default-key list.
- **Test seam** (`CONFIG_MIMC_KEYS_TEST_RAW`, tests only). `mimc_keys_test_put_raw` (`"keys/mimc_keys_test.h"`, private, empty unless the symbol is set) replaces the whole keys file with the bytes of a string, unvalidated, under the storage lock; `""` leaves no file. The shell tests use it to pin every `Keys file bad line` path.
- `mimc_keys_lookup_classic` returns the keys scoped to the card's UID first, then the unscoped ones.
