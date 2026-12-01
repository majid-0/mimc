# device

## Purpose
L3b. `struct mimc_card`: one card of any protocol in RAM. Port of
Flipper `lib/nfc/nfc_device.c` with the protocol data in a union inside the struct instead of on
the heap. The app owns the device (usually `static`). L3 pollers write into it; L3
listeners change it in place and report reader writes through `dirty`. Also the `.nfc` text
and the file API on storage.

Header: public `<mimc/mimc_device.h>` (includes `<mimc/mimc_protocol.h>` and the public protocol
models `<mimc/protocols/iso14443_3a.h>`, and under their Kconfig `mf_ultralight.h`,
`iso14443_4a.h`, `type4.h`, `mf_desfire.h`, `emv.h`, `aliro.h`, `mf_classic.h`,
`iso14443_3b.h`, `iso14443_4b.h`, `felica.h`, `iso15693_3.h`, `slix.h`,
`mf_plus.h`, `ntag424.h`).

The members come from the protocol list (`<mimc/mimc_protocol_list.h>`), one per protocol of the build:

```c
union mimc_protocol_data {
	struct iso14443_3a_data iso14443_3a;
	struct mf_ultralight_data mf_ultralight;
	struct iso14443_4a_data iso14443_4a;
	struct type4_data type4;
	struct mf_desfire_data mf_desfire;
	struct emv_data emv;
	struct aliro_data aliro;
	struct mf_classic_data mf_classic;
	struct iso14443_3b_data iso14443_3b;
	struct iso14443_4b_data iso14443_4b;
	struct felica_data felica;
	struct iso15693_3_data iso15693_3;
	struct slix_data slix;
	struct mf_plus_data mf_plus;
	struct ntag424_data ntag424;
};
struct mimc_card { uint8_t protocol; bool dirty; union mimc_protocol_data data; };
```

`protocol` is a `MIMC_PROTOCOL_*` value and selects the union member. Every protocol of this build
carries its 3A data first (MIFARE Ultralight embeds `struct iso14443_3a_data` by value; the ISO-DEP
children embed `struct iso14443_4a_data`, which starts with it), so the UID is always "the 3A
part" (each protocol's entry in the protocol table returns it). Classic embeds the 3A data too; **3B, 4B, FeliCa, ISO15693-3 and SLIX have none**: their UID is in their own model, the PUPI (4 B) of 3B and 4B, the IDm (8 B) of FeliCa, the 15693 UID (8 B, E0 first) of ISO15693-3 and SLIX, and `mimc_card_uid` returns it, so the `UID:` line of their `.nfc` files is the PUPI / IDm / UID.

**Union size.** At the defaults every ISO-DEP model fits inside the Ultralight one (1104 B):
Type 4 1086 B (`NDEF_MAX` 1024), MIFARE DESFire 1000 B (2 apps), EMV 1064 B (margin 40 B), Aliro 1012 B
(`TRANSCRIPT_MAX` 512, ≤ 604 keeps it inside), 4A 47 B. `mimc_device.c` build-asserts each
`sizeof(<p>_data) <= sizeof(struct mf_ultralight_data)` while Ultralight is on, so raising a
protocol's Kconfig past that fails the build here instead of silently growing every device;
`device_model` `test_union_at_defaults_is_ultralight_sized` pins the default. The other models fit too (`sizeof`, qemu_cortex_m3, `device_model` `test_more_protocols`): Classic 1072 B at 64 blocks (4168 B at 256, the DK ceiling), FeliCa 1072 B, SLIX 722 B, 15693 662 B, 3B and 4B 11 B; `mimc_device.c` asserts Classic, FeliCa and SLIX at their default Kconfig, like the ISO-DEP ones.
With `CONFIG_MIMC_MF_PLUS_EMULATION=y` the Plus model carries a 4096 B block store: it is 4210 B,
the union is 4216 B and `struct mimc_card` 4224 B (`storage_ram`
`test_mf_plus_emulation_sizes_and_roundtrip`). The default build keeps the 1104 B Ultralight member
and the 114 B Plus model (the same test, gate off).

## Layers and threading
The per-function contract (parameters, ownership, errors, thread) is in `mimc_device.h`: the in-memory
functions (`mimc_card_reset`, `_protocol`, `_data`, `_uid`, `_is_equal`) take any thread and assert
non-NULL pointers; the text parser and serializer take any thread; the file API takes the storage
lock and refuses a worker thread. One device is not locked: the caller serialises access (during an
L3 session the worker owns it until `*_stop` returns).

## `.nfc` text (`mimc_device_text.c`)
Flipper "Flipper NFC device" files, written as Version 4 and read as Versions 2–4, byte-compatible
with Flipper (`F/lib/nfc/nfc_device.c` save/load). Types in public
`<mimc/mimc_file.h>` (included by `<mimc/mimc_device.h>`): `mimc_line_sink`
(`int (*)(void *ctx, const char *part, size_t len, bool eol)`: a line in one or more parts of at most
255 B, no `\n`, no NUL, `eol` on the last), `MIMC_DEVICE_LINE_MAX` (255) and
`struct mimc_file_req` (internal required-key progress).

The parser and serializer functions are documented in `mimc_device.h`.

Save layout (Version 4):
```
Filetype: Flipper NFC device
Version: 4
# Device type can be ISO14443-3A, NTAG/Ultralight, ISO14443-4A, Type 4 Tag, Mifare DESFire, EMV, Aliro, Mifare Classic, ISO14443-3B, ISO14443-4B, FeliCa, ISO15693-3, SLIX
Device type: <mimc_protocol_name(protocol)>               <- the comment lists this build's protocols
# UID is common for all formats
UID: <uid_len hex bytes>                                <- the device header, as Flipper
<protocol save: iso14443_3a_save, mf_ultralight_save, iso14443_4a_save, type4_save,
 mf_desfire_save, emv_save, aliro_save, mf_classic_save, iso14443_3b_save, iso14443_4b_save,
 felica_save, iso15693_3_save, slix_save, mf_plus_save or ntag424_save>
```
Uppercase two-digit hex, single spaces, decimal without padding, `# ` comments, no blank lines;
the sink adds the line ending (LF). `ATQA` is written `atqa[1] atqa[0]` (the Flipper Zero firmware's MSB order).

Load: header state machine `Filetype` (must be `Flipper NFC device`) → `Version` (2..4) →
`Device type`, then every line to the protocol's `*_load_line_req`. Comment and blank lines are
skipped anywhere; unknown keys after `Device type` are skipped (as Flipper). Legacy names
(Versions 2–3): `UID` → ISO14443-3A; an Ultralight device name (`NTAG215`, `Mifare Ultralight 11`,
...) → NTAG/Ultralight with that type. The ATQA byte order follows the version (on-air up to 2).
Required keys (the Flipper Zero firmware's loaders): 3A `UID`, `ATQA`, `SAK`; Ultralight see
`protocols/mf_ultralight/API.md` (`mf_ultralight_load_check`); the ISO-DEP protocols their own
`<p>_load_check` (`protocols/<p>/API.md`). `Device type` selects the protocol's hooks: every body
line goes to its `<p>_load_line_req`, every long line to its `<p>_load_hex_begin`/`_end` (all four
Aliro keys, a 128 B Select Response being a 400 B line; DESFire `File N` data; EMV records), `parse_end` to its
`<p>_load_check`, and `mimc_card_serialize` to its `<p>_save`. Every ISO-DEP fixture round-trips
(`device_file` `test_isodep_fixtures_round_trip`: parse in parts → serialize → the same text,
`is_equal`). `Page n` must come in order from 0,
so a missing middle page fails at the next page's line, a missing last page at `parse_end`.
Every key may appear once (a repeat is `-EBADMSG` at its line, no last-wins); `Pages read` must
follow `Pages total` and may not exceed it. Indexed keys have no leading zeros (`Page 07`).

`struct mimc_card_parser` is 84 B on qemu_cortex_m3: no line buffer. A short line is parsed
in place from the caller's part; a long line keeps only a copy of its key (`MIMC_DEVICE_KEY_MAX`,
32 B) and the streamer's position. The serializer formats
each line in a 255 B buffer on the stack of the `mimc_kv_write_*` call (one at a time).

### Long lines
A `.nfc` line may be far longer than any buffer: Flipper writes a DESFire file as one hex line
(an 8 KB file is a 24 KB line), and EMV records and Aliro transcripts pass 255 B. Every layer
passes a line in **parts** (`mimc_line_sink`, `mimc_kv_sink`: `bool eol` on the last part; one
typedef each):

- **Parts contract** (asserted in `mimc_card_parse_part`). A part is at most 255 B and
  holds no `\n` (only a whole line in one part may end in `\n` / `\r\n`); `eol` is on the last
  part of a line. A line of at most 255 content bytes comes as **one part with `eol`**: nothing is
  assembled. A longer line comes in parts, and its **first part is its first 255 B**, which hold
  `Key:`. Storage meets this with a chunk buffer of at least 257 B (255 B + CRLF arrive whole);
  the shell's `put` with its 256 B line.
- **Parser.** On the first part of a long line:
  - a comment (`#`), of any length, anywhere, is skipped to `eol`;
  - before `Device type` the line is `-EMSGSIZE` (no header value is long);
  - in the body (a header key is `-EBADMSG`) the protocol's `<p>_load_hex_begin(d, key, &dst,
    &cap, req)` sees the key in that part and answers: `-ENOENT` (a key it does not know, of any
    length: the line is skipped, as a short unknown key is), `-EMSGSIZE` (a key of its that is
    never long: refused) or `0` with `dst`/`cap`: the key is copied for `load_hex_end` (at most
    `MIMC_DEVICE_KEY_MAX` 32 B, else `-EMSGSIZE`; DESFire's longest is 27 B) and the value
    streams. `dst` NULL with `cap` 0 consumes the value and keeps nothing.

  A streamed value is decoded straight into `dst[0..cap)`: two hex digits a byte, blanks
  (space, tab, `\r`) between, a digit may be cut by a part (one-nibble carry), no line buffer. A
  lone last digit, a third digit or a non-hex character is `-EBADMSG`. At `eol` the parser calls
  `<p>_load_hex_end(d, key, n, req)`, `n` the bytes in the value; `n` stops at `cap + 1`. When
  `n > cap`, `dst[0..cap)` holds the first `cap` bytes and **the protocol decides**: `-ENOTSUP`
  (refuse: a card larger than this build, the Ultralight-style default) or `0` (skip, or truncate
  and count, as DESFire's `files_skipped`/`apps_total`). Any error resets the device.
- **Hooks.** Every protocol has the two hooks. 3A and Ultralight never
  stream: `begin` is `-EMSGSIZE` for their own keys (3A: `UID`, `ATQA`, `SAK`; Ultralight: its
  keys, then 3A's) and `-ENOENT` for any other, so a 300 B `Page 4:` line is `-EMSGSIZE` and a
  long unknown key is skipped. Type 4 (16-byte `NDEF Data` lines) streams nothing; DESFire
  (`File N` data, `Application IDs`), EMV (records) and Aliro (transcript) return `0` from `begin`
  for their long keys.
- **Test seam** (`CONFIG_MIMC_DEVICE_TEST_STREAM`, tests only). The reserved key
  `Test stream` (and any key starting with it) streams into a buffer the test registers (`"device/mimc_device_test.h"`, private, empty unless the symbol is set; more than `cap`
  bytes is `-ENOTSUP`), short or long, before any protocol's keys; with an `out` buffer the
  serializer appends it with `mimc_kv_write_hex_parts`. `device_file`, `storage_api` (RAM and FS)
  and the shell's `test_put_long_line_streams` run the streaming path through it.
- **Writer.** `mimc_kv_write_hex_parts(sink, ctx, key, data, n)` (`util/API.md`) writes
  `Key: XX XX ..` in parts of at most 255 B, never cutting a byte's two digits; the one-line
  writers call the sink once with `eol`.
- **Storage.** `mimc_card_save` writes a short line and its `\n` in one write and a long line's
  parts as they come, then `\n`. `mimc_card_load` and `mimc_card_cat` read the file through the
  258 B chunk buffer (`MIMC_STORAGE_LINE_MAX`): a short line comes whole (one part, `eol`); a
  longer one in parts of at most 255 B, its first part its first 255 B, a `\r` at a part's end
  held back until the next byte.
- **Shell.** `nfc cat` prints parts and a newline at `eol`; `nfc put` feeds the pasted bytes to
  `parse_part`: it holds a line whole in its 256 B buffer (to see `END` and `nfc` commands); at
  the 256th byte without a newline it feeds the first 255 B and streams the rest.

The tests prove the parts path on every layer and the streaming path through the test seam: the
value in 1-, 2-, 7- and 255-byte parts, CRLF, bad digits, `n == cap` and `cap + 1` (`device_file`);
a 1330 B value (a 3990 B line) through save → cat → load on RAM and FS (`storage_api`); a 3000 B
pasted line (`nfc_shell`). The protocols with a streamable key are DESFire `File N` data,
EMV records and the Aliro transcript. Type 4 needs none: the Flipper Zero firmware's
`NDEF Data` is 16 bytes a line, the key repeated.

## `.nfc` files (`mimc_device_file.c`, `CONFIG_MIMC_STORAGE`)
The file API on the storage backend (`storage/API.md`). A name is
`[A-Za-z0-9_-]{1,MIMC_STORAGE_NAME_MAX}` (`"keys"` is reserved); a bad name is `-EINVAL`.

The save, load, remove, list and cat functions are documented in `mimc_device.h`. `list` visits cards only (never the keys file), in no particular order.

- **One lock.** The shared storage lock (`mimc_storage_lock`, `storage/API.md`; keys/ uses it too) is held from storage open to close of every call
  above. It guards the static 258 B chunk buffer, the static file handle and the static parser
  (concurrent save + load, and list/cat during an overwrite, are tested on two
  threads × 200).
- **`list` and `cat` callbacks run with the lock held.** A `mimc_card_*` file function called from
  one returns `-EDEADLK` and does nothing; the outer call goes on unharmed. `k_mutex` is recursive,
  so the re-entry would otherwise reuse the static buffer and file handle. `mimc_storage_lock()`
  refuses it (it tracks the owner thread). Copy the names out and act
  after `list` returns.
- **Workers.** Every call returns `-EDEADLK` on a session runner thread (the storage lock's check,
  `mimc_run_is_runner()`): a session callback blocks only in bounded waits.
- **Save** opens the file for writing, streams `mimc_card_serialize` into it (a short line + `\n`
  per write; a long line's parts, then `\n`), and commits only if the serializer returned 0. Any error closes without commit, so lines
  already written are discarded (the serializer can fail after it emitted the header).
- **Load** takes the lock, resets `dev`, then reads the file in chunks into the chunk buffer and feeds
  it to `mimc_card_parse_part` (a short line whole, a longer one in parts; never the `\n` /
  `\r\n`), then `parse_end`. A last line without `\n` counts. No line length is refused here; the
  parser decides (long comments and unknown keys are skipped). The parser's error line
  is not returned.
- **Oversize cards.** A card with more pages than `MAX_PAGES` is `-EFBIG` on save and `-ENOTSUP` on
  load (its `Page n` lines are refused): the save side reports a size, the load side a file this build
  does not support. Both are kept.
- **RAM slot size.** With the RAM backend (`CONFIG_MIMC_STORAGE_RAM` only: the FS backend
  streams, and no buffer is sized by it), `mimc_device_file.c` build-asserts
  `MIMC_STORAGE_RAM_SLOT_SIZE >= MIMC_DEVICE_FILE_TEXT_MAX`, the largest `.nfc` text of this build's
  protocols (`device/mimc_device_text_max.h`): `MAX()` of 1024 B (3A/4A header allowance) and
  every enabled protocol's `<P>_FILE_TEXT_MAX`. At the defaults: Ultralight 5682 B (5629 B before the ISO-DEP names joined the types comment), Type 4 4281 B
  (`TYPE4_FILE_TEXT_MAX(1024)`), **DESFire 6014 B**, EMV 3584 B, Aliro 3968 B, so 6014 B, under
  the 6144 B default slot. With `MIMC_MF_PLUS_EMULATION=y` Plus's `MF_PLUS_FILE_TEXT_MAX` is
  13824 B, so the slot default rises to 16384 B; a 2K card saves 6839 B and a 4K card stays under
  the bound (`storage_ram` `test_mf_plus_emulation_sizes_and_roundtrip`). A build that raises a
  protocol's sizes raises the slot with it
  (the Type 4 model at an NDEF_MAX of 2048: 8192 B; `apps/nfc_shell/tests`: 6144 B, was 4096 B).
  `device_file` `test_ram_slot_holds_largest_text_of_each_protocol` checks the bound per protocol
  through the macro.

## Does not do
- No `copy`/`set_data` (Flipper needs them for heap data): a second card is a second struct and
  `*dst = *src`.
- No heap. The model and text API take no lock (the caller serialises one device); only the file
  API locks, and only around storage.
- No retry, rename or copy of files; no persistence beyond the storage backend (`ram` is lost at
  reset).
- Does not write the Flipper Zero firmware's shadow (`.shd`) files or keep a second copy of the card.
- Does not set `dirty`: L3 `mimc_listener_stop` does; the app clears it after a save.

## MISRA deviations
| Rule | Where | Why | Status |
|---|---|---|---|
| 8.7 (advisory) | `mimc_device_text.c`: `mimc_card_parse_*`, `mimc_card_serialize`; `mimc_device_file.c`: the file API | Public API (`<mimc/mimc_device.h>`) for storage and the shell; in this build one translation unit (tests) may be the only caller, which the rule flags. | pending project-level approval |
| 19.2 (advisory, `union`) | `union mimc_protocol_data` (`<mimc/mimc_device.h>`), `mimc_device.c` | One card of any protocol without heap: the union sizes the device by its largest protocol. No type punning: `protocol` selects the member, and every access (`mimc_device.c`, L3) goes through the member it names. | pending project-level approval |

## Notes on FeliCa, 3B and the text bounds
- **Directory Tree (FeliCa).** The text lines of a FeliCa `Directory Tree` value have no `Key:`
  (`+++ ... are public services`, `|- AREA_0000/`). For a body line that `mimc_kv_parse_line` refuses
  the device parser calls `felica_load_skip_line`: inside the tree value it is skipped, anywhere
  else (a header, another protocol, a tree line after a line that parses as a key) it is `-EBADMSG`
  (`device_file` `test_felica_directory_tree_real_file`, `test_felica_tree_lines_only_inside_the_tree`).
  The tree is not kept: the saved text has none.
- **Section comment.** The 3B section comment is `<mimc_protocol_name> specific data` (the registry
  name, one source with `Device type`).
- **Text bounds.** `MIMC_PROTOCOL_TYPES_LEN` (the ISO-DEP names plus `MIMC_PROTOCOL_TYPES_P5_LEN`)
  is in every bound that counts the types comment: Ultralight's exact `MF_UL_FILE_TEXT_MAX`, Classic's,
  FeliCa's, 15693's and SLIX's in `mimc_device_text_max.h`. `MIMC_DEVICE_FILE_TEXT_MAX` is the largest
  bound of the protocols *in this build*. A Classic card larger than the build (a 4K card at the
  default 64 blocks) is a partial card whose file keeps every `Block n` line of its type (15.8 KB),
  and a 15693 card larger than the build is `ISO15693_3_FILE_TEXT_PARTIAL_MAX`: like that, it is
  **not** asserted against the RAM slot. Its save is `-ENOSPC` when the slot or the disk is too
  small and the old file survives (`storage_fs` `test_oversize_15693_enospc_old_file_survives`, the
  storage layer). A build that raises `MIMC_MF_CLASSIC_MAX_BLOCKS` to 256 (the DK) with the RAM
  backend needs `MIMC_STORAGE_RAM_SLOT_SIZE` of about 16 KB (the build assert says so); the
  slot size is a per-board setting and the default (6144) is unchanged.

## Design notes
- `struct mimc_card` holds one card of any protocol in RAM; the protocol data models are public.
- `parse_end` checks the keys the Flipper Zero firmware's loaders require (3A: `UID`, `ATQA`, `SAK`; the rest by each protocol's `load_check`); a missing one is `-EBADMSG`.
- an Ultralight card with more pages than `MIMC_MF_ULTRALIGHT_MAX_PAGES` is `-EFBIG` to save and `-ENOTSUP` to load; the device does not set `dirty`, L3 `mimc_listener_stop` does.
- at the default Kconfig every ISO-DEP model fits inside the Ultralight member of the union (build-asserted), so the union stays Ultralight-sized.
- a `.nfc` line of any length: up to `MIMC_DEVICE_LINE_MAX` (255 B) it is one part, a longer one comes in parts, and a long hex value streams into the model.
- `mimc_line_sink` (`<mimc/mimc_file.h>`) and the `mimc_kv` sink are one type: a line in one or more parts.
- the parts contract: a part is at most `MIMC_DEVICE_LINE_MAX` bytes with no `\n`, and the parser keeps no line buffer (84 B).
- the parser on a long line: a comment or an unknown key is skipped, a hex value streams, anything else is `-EMSGSIZE`.
- the test seam: with `CONFIG_MIMC_DEVICE_TEST_STREAM` the reserved key `Test stream` streams into a buffer the test registers.
- 3B, 4B, FeliCa, ISO15693-3 and SLIX have no 3A part; their UID (PUPI, IDm, UID) is in their own model and `mimc_card_uid` returns it.
- every text bound that counts the types comment includes `MIMC_PROTOCOL_TYPES_LEN`.
