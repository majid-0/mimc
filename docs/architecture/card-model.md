<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# The card model, the `.nfc` file and storage

## `struct mimc_card`

One struct represents any card (mimc/include/mimc/mimc_device.h:47):

```text
struct mimc_card {
    uint8_t protocol;                 /* MIMC_PROTOCOL_*, 0xFF = empty        */
    bool    dirty;                    /* a reader changed it during emulation */
    union mimc_protocol_data data;    /* one member per built family          */
};
```

- The union members come from one block per family in mimc_protocol_list.h. A family that is
  not built adds nothing (mimc/include/mimc/mimc_protocol_list.h:240).
- No heap, no allocator. A second card is a second struct; a copy is `*dst = *src`.
- Size at the default configuration: union 1104 B (the MIFARE Ultralight model), struct 1112 B
  (mimc/src/device/DEFAULTS.md). Build asserts keep every other model at or below the
  Ultralight model (mimc/src/protocols/mimc_protocol_list_size.h:27-86). The one accepted
  exception is the emulator for MIFARE Plus cards at SL3, which grows the struct to about 4.2 KB.
- The card is not locked. The caller serialises access (mimc/include/mimc/mimc_device.h:9-12).

Operations (mimc/src/device/mimc_device.c):

| Function | Behaviour |
|---|---|
| `mimc_card_reset` | protocol = invalid, dirty = false, union zeroed (:29) |
| `mimc_card_protocol`, `mimc_card_data` | accessors (:38, :45) |
| `mimc_card_uid` | asks the family's table entry; NULL when empty or not built (:52) |
| `mimc_card_is_equal` | same protocol and the family's `is_equal`; `dirty` is not compared (:67) |

What "UID" means depends on the family (mimc/include/mimc/mimc_device.h:77-89): the 3A UID for
all type A families; the 4-byte PUPI for 3B and 4B; the 8-byte IDm for FeliCa; the 8-byte UID
for ISO 15693 and SLIX.

Each family's model embeds its parent's model as its first part. A Type 4 card holds a 4A card,
which holds a 3A card. That is how the `.nfc` loader and the listeners reuse the parent's code.

### Partial cards

A read that could not get everything still succeeds. The model records what is missing:

| Family | Marker |
|---|---|
| Ultralight | `pages_read` < `pages_total` |
| Classic | per-block read bits, per-sector key-found bits |
| MIFARE DESFire | `apps_total` > `app_count`, `files_skipped`, a file with `data_len` 0 |
| Type 4 | `ndef_read` < `ndef_len` |
| ISO 15693 | `blocks_read` < `block_count` |
| FeliCa | `blocks_read`; `truncated` (not saved) |
| Plus | the read bitmap |

The Ultralight, Type 4 and DESFire writers refuse a partial source with PARTIAL_FILE (the
DESFire writer also refuses a source with skipped applications or files). The Classic writer does not refuse:
it skips the blocks the file lacks and counts them.

## The `.nfc` text format

The file format is the one Flipper Zero uses for NFC device files: `Filetype: Flipper NFC
device`, format version 4 (mimc/include/mimc/mimc_device.h:103). The code states the reason in
several places: files written by one tool can be read by the other. The device type names are
the Flipper Zero firmware's where the family exists there; EMV, Aliro, MIFARE Plus and NTAG 424 DNA names are
mimc's own (mimc/include/mimc/mimc_protocol.h:50-55).

### Header

Order is strict (mimc/src/device/mimc_device_text.c:175-210):

```text
Filetype: Flipper NFC device        exact value
Version: 4                          2..4 accepted
Device type: <name>                 selects the family
UID: ...                            from here on: body lines
...
```

- Version outside 2..4: `-ENOTSUP`. A header key out of place or repeated: `-EBADMSG`.
- Version 4: the device type must be exactly the name of a built family, else `-ENOTSUP`
  (mimc/src/device/mimc_device_text.c:123).
- Versions 2 and 3: each family's `legacy_name` is tried; a name nobody knows goes to the
  fallback family (Ultralight), whose loader sets the card type from it (:144).

### Lines

The tokenizer is `mimc_kv` (mimc/src/util/mimc_kv.c:51):

- `Key: value`. The key ends at the first colon. Key and value are trimmed.
- A line starting with `#` is a comment. Blank lines are skipped. CRLF is accepted.
- Keys are case-sensitive. Hex values are two-digit bytes separated by blanks, either case.
- A line is at most 255 bytes of content, unless the family streams it (below).

Body lines go to the family's `load_line`. An unknown key is skipped. A repeated key is
`-EBADMSG`; there is no "last one wins". A page or block beyond the build's array is `-ENOTSUP`.

### Loading

The parser is a push parser with no line buffer of its own (84 B of state)
(mimc/src/device/mimc_device_text.c:484-600):

```text
mimc_card_parse_begin(parser, dev)      reset dev
mimc_card_parse_part(line, len, eol)    one line, or one part of a long line
  short line  -> parsed in place
  long line   -> the family is asked for a destination (load_hex_begin);
                 hex bytes stream straight into the model with a one-nibble
                 carry between parts; load_hex_end gets the byte count
mimc_card_parse_end(parser)             the family's load_check: required keys
```

- The first error is sticky, resets the card, and records the line number.
- Long lines exist because some values (a DESFire file, an EMV record, a Plus block store) do
  not fit 255 bytes.

### Saving

`mimc_card_serialize()` calls a sink once per line (mimc/src/device/mimc_device_text.c:628):
`Filetype`, `Version: 4`, a comment listing this build's device types, `Device type`, a comment,
`UID`, then the family's `save`. Hex is upper case with single spaces. There are no blank lines.

`MIMC_DEVICE_FILE_TEXT_MAX` is the compile-time upper bound of any card's text in this build
(mimc/src/device/mimc_device_text_max.h:31). It is used to assert that a RAM storage slot can
hold any card (mimc/src/device/mimc_device_file.c:60). At the defaults the largest is DESFire at
6014 B.

### What a family plugs in

`struct mimc_protocol_file_ops` (mimc/src/protocols/mimc_protocols.h:48):

| Field | Purpose |
|---|---|
| `load_line` | one short body line |
| `load_hex_begin`, `load_hex_end` | a long hex line |
| `load_check` | required keys at the end |
| `save` | write the family's lines |
| `skip_line` | lines that are not `Key: value` (FeliCa directory tree) |
| `legacy_name`, `legacy_fallback` | versions 2 and 3 |
| `own_version_key` | the family has its own `Version` key (Plus) |

NTAG 424 DNA is the one family whose load and save both return `-ENOTSUP`: such a card exists
only in RAM (mimc/src/protocols/ntag424/ntag424_file.c).

### Compatibility limits

- mimc is stricter than a key-lookup reader: header order, repeated keys and page order are
  errors.
- A file of a family this build does not contain is refused.
- A Type 4 file stores only the NDEF message. The card's capability container values (locks,
  file id, version) are not saved; a loaded card gets emulation defaults
  (mimc/src/protocols/type4/type4_file.c:44-52).
- A saved file can contain secrets: Classic trailers hold keys, Ultralight pages hold PWD and
  PACK, SLIX files hold passwords, EMV records hold the PAN. The library does not redact on
  save or on `cat`. See [keys](keys.md).

## Files by name

mimc/src/device/mimc_device_file.c gives the "put / cat / ls / rm" model the shell exposes:

| Function | Behaviour |
|---|---|
| `mimc_card_name_valid` | `[A-Za-z0-9_-]`, 1..`CONFIG_MIMC_STORAGE_NAME_MAX` (24) characters, not `keys` (mimc/src/storage/mimc_storage_name.c:21) |
| `mimc_card_save(dev, name)` | serialize into the backend; commit on success, discard on any error (:193) |
| `mimc_card_load(dev, name)` | reset `dev`, parse the file; any error resets `dev`, except `-EDEADLK`, which leaves it untouched (:219-232) |
| `mimc_card_remove`, `mimc_card_list`, `mimc_card_cat` | remove; list names and sizes; stream the raw text (:251-300) |

All of them take the storage lock. Called from a runner thread, or re-entered from a list or cat
callback, they return `-EDEADLK`. The module keeps one static line buffer, one file handle and
one parser, used only under that lock (mimc/src/device/mimc_device_file.c:47-49).

In the shell, `nfc put` feeds pasted lines to the same parser and then saves; `nfc cat` streams
the stored text; `nfc ls` and `nfc rm` map one to one. See [shell](shell.md).

## Storage backends

The interface is small (mimc/src/storage/mimc_storage.h): `open(kind, name, write)`, `read`,
`write` (all or nothing), `close(commit)`, `list`, `remove`. Two kinds of file exist: CARD and
KEYS. The backend is a build choice.

### RAM backend (default)

- `CONFIG_MIMC_STORAGE_RAM_SLOTS` slots (default 3) of `CONFIG_MIMC_STORAGE_RAM_SLOT_SIZE` bytes
  (default 6144), plus one spare slot for staging (mimc/src/storage/mimc_storage_ram.c).
- A write goes to a free slot marked STAGING. On commit the new slot takes the name and the old
  one is freed. A discard frees the staging slot. So a save is atomic.
- The keys file counts as one file.
- Content survives sessions and is lost at reset.

### LittleFS backend

- `CONFIG_MIMC_STORAGE_FS`. LittleFS only, enforced with `#error`
  (mimc/src/storage/mimc_storage_fs.c:44). The application mounts the volume.
- Layout: `<mount>/<name>.nfc` for cards, `<mount>/keys.txt` for keys. The mount point defaults
  to `/nfc`.
- A save writes `<name>.tmp`, closes it, then renames it over the final name
  (mimc/src/storage/mimc_storage_fs.c:344-377). Any error unlinks the temp file.
- The first call after boot removes stale `*.tmp` files in the mount directory (:194-221).

### Shared rules

- **One lock** for card files and keys: a mutex plus an owner
  (mimc/src/storage/mimc_storage_lock.c:45). It refuses a runner thread and re-entry with
  `-EDEADLK`; otherwise it waits for ever.
- **Handle table**: one writer per file name, at most 4 open handles; a commit while a reader of
  the same file is open returns `-EBUSY` (mimc/src/storage/mimc_storage_track.c).
- `-ENOSPC` on a write is sticky and makes the commit fail.

## Dirty and write-back after emulation

```text
mimc_listener_start(radio, dev)     the emulator copies dev into its own model
        |
   reader writes a page, a counter rises, a failed-auth count changes ...
        |                            the family listener sets its own dirty flag
   field off / deactivation / stop
        |                            flush(): if the listener is dirty, copy the
        |                            model back into dev->data, dev->dirty = true
mimc_listener_stop(radio)
        |
   application: if (dev->dirty) { mimc_card_save(dev, name); dev->dirty = false; }
```

- The flush is in mimc/src/protocols/mimc_nfcs_emul.c:604 for hosted families. Classic and NTAG
  424 have their own flush that copies less (blocks and their read bits; the file bytes only)
  (mimc/src/protocols/mf_classic/mf_classic_nfcs_listen.c:45,
  mimc/src/protocols/ntag424/ntag424_nfcs_listen.c:711).
- The library never clears `dev->dirty` and never saves by itself. The application does
  (mimc/include/mimc/mimc_listener.h:73).
- `mimc_svc_replay_stop()` does the save for the caller and reports `changed`
  (mimc/src/svc/mimc_svc_replay.c:128). The shell prints "updated by reader ...; saved".
- What makes a card dirty is listed in each family's file. A plain read by a phone can do it:
  an NTAG21x with the NFC counter enabled counts every first read of a field.

## Kconfig

| Symbol | Default | Meaning |
|---|---|---|
| `MIMC_DEVICE` | y | the card model and its text |
| `MIMC_STORAGE` | y | storage |
| `MIMC_STORAGE_RAM` / `MIMC_STORAGE_FS` | RAM | backend choice |
| `MIMC_STORAGE_FS_MOUNT` | "/nfc" | mount point |
| `MIMC_STORAGE_NAME_MAX` | 24 | name length |
| `MIMC_STORAGE_LINE_MAX` | 258 | file line buffer |
| `MIMC_STORAGE_RAM_SLOTS` | 3 | RAM files |
| `MIMC_STORAGE_RAM_SLOT_SIZE` | 6144 (12288 with NTAG I2C 2K, 16384 with Plus emulation) | bytes per RAM file |

Source: mimc/src/storage/Kconfig, mimc/src/device/Kconfig.

## Committed card dumps

The directory `cards/` can hold dumps of real cards for the bench. The rule is that a committed
dump carries no secret: Classic key bytes are written as `??`, passwords as zeros, EMV numbers
masked; the secrets live in a git-ignored local key file. scripts/check_cards.py checks this
(rules CD1 to CD5). See [bench-tools](bench-tools.md).
