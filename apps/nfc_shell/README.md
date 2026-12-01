# nfc_shell

The `nfc` shell commands on the library (L5): scan, read, save, emulate,
cards and keys. The app uses only the public API in `mimc/include/mimc/`. The layer checker's rule
R7 enforces that: an app may include only `<mimc/...>`, Zephyr, libc and its own files. There is
no qemu image: without hardware the shell runs in its tests, on `mps2/an385` with three emulated
chips of zephyr-nfc-stack (radio 0 the ST25R3916B, radio 1 the NFCT, radio 2 the PN7160) and a card
on radio 0's antenna (`boards/overlays/nfcs_bench.overlay`).

```bash
source scripts/ncs-env.sh
west twister -T apps/nfc_shell/tests -p mps2/an385 -t ci_unit --no-sysbuild -O <out>
```

## nRF54LM20 DK

`apps/nfc_shell/boards/nrf54lm20dk_nrf54lm20b_cpuapp.overlay` and `.conf`. The two radio
nodes and their aliases: radio 0 comes from `boards/overlays/nfcs_lm20_dk_st25r.overlay`, radio 1
is the board's own `nfct` node:

| Radio | Device | Hardware |
|---|---|---|
| 0 | `nfc-radio0` (`st,st25r3916b`) | ST25R3916B on `spi21`, the DK wiring from `boards/overlays/st25r3916b_lm20_spi21.overlay`: SCK P1.03, MOSI P1.04, MISO P1.05, CS P1.14, IRQ P1.12, 4 MHz. Poll A (and listen A, and listen F in the DK images: `CONFIG_NFC_STACK_ST25R3916_LISTEN_F`) |
| 1 | `nfc-radio1` (the `nfct` node) | The SoC's NFCT, antenna pads P1.01/P1.02. Listen A only |

- **Storage.** `slot1_partition` is relabelled `nfc_storage` and shrunk to 256 KB at 0x102000
  (64 RRAM blocks of 4 KB). It holds LittleFS mounted at `/nfc` by the fstab node (`automount`),
  with the `fs` backend (`CONFIG_MIMC_STORAGE_FS`). Cards survive reset. There is no MCUboot
  or DFU, so the `--no-sysbuild` image links at 0 and must stay below 0x102000 (1032 KB).
  The build enforces this. The app `Kconfig` sets `CONFIG_FLASH_LOAD_SIZE` to `nfc_storage`'s
  start address, read from the devicetree, so the linker's FLASH region ends there. An image
  that would overlap the volume fails to link (`region 'FLASH' overflowed`).
- **First flash and reflash.** `west flash` programs only the image's own range. It does not
  erase slot1, so cards survive a reflash. On the first boot, LittleFS automount formats the
  volume if it cannot mount it (for example, old data at 0x102000), because the fstab node has
  no `no-format`. Use `west flash --erase`, which erases all of RRAM, only if `/nfc` still
  fails to mount.
- **Radio check.** `src/main.c` has a `BUILD_ASSERT` on this board. `nfc-radio0` must be the
  ST25R3916B node and `nfc-radio1` the NFCT node; a missing alias would otherwise only give a
  NULL radio at run time.
- **Driver.** zephyr-nfc-stack, pinned in `west.yml` (`docs/BUILD_AND_TEST.md` §5); the former
  `nfc-st25r3916` module must not be in the build. The chip is powered on first use, never at init.
- **Entropy.** MIFARE Ultralight C takes its RndB from CRACEN through the PSA RNG
  (`CONFIG_ENTROPY_GENERATOR=y`). There is no test random generator.
- **Runner threads.** One per nfc-stack radio that runs a session (`nfc emulate x 1` while
  `nfc read y 0`), at the 4096 B default stack (`CONFIG_MIMC_NFCS_STACK_SIZE`).
- **Not combinable** with the PN7160 overlay with the PN7160 on `i2c21`: `spi21` and `i2c21` are the same peripheral.
- **Analog tuning** is still the driver's defaults: TODO(HW-0) in the board overlay. The board's values
  are recorded in `docs/hardware/HOWTO.md`.

```bash
# needs the module list of docs/BUILD_AND_TEST.md §5 (zephyr-nfc-stack as an extra module)
west build -b nrf54lm20dk/nrf54lm20b/cpuapp --no-sysbuild apps/nfc_shell -d build-nfc-shell-lm20
```

The DK image is the scenario `apps.nfc_shell.lm20dk` (tag `ci_build`). Its flash and RAM, measured
on the DK, are in `docs/footprint.md`. The shell stack has not been measured on the DK with LittleFS
(Configuration, below).

## Commands

`radio` is an index (`0`..`3`; others give `Bad radio index 4 (0..3)`, -EINVAL) or a device name
(`pn7160@28`; unknown gives `No radio x`, -ENODEV). It defaults to 0. A card name follows the
storage rule `[A-Za-z0-9_-]`, 1..24 characters, not `keys`; `read` and `put` check it before doing
anything (`Bad name x ...`, -EINVAL). Timeouts are in
seconds (1..3600) and default to 10. On failure a command prints the error and returns the
negative errno.

| Command | Output (success, then the main failures) |
|---|---|
| `nfc radios` | `idx  name  ready  caps`, then one line per radio: `0  st25r3916b@0  ready  poll:A[RAW] B[RAW] ...  listen:A[RAW] ...+SET_UID+HW_ANTICOLL` |
| `nfc info [radio]` | `Radio 1: nfct@bef20000 ready`, `poll: ...`, `listen: ...`, `features: SET_UID HW_ANTICOLL`, `max frame: 256`, then one line per protocol of the build (13 with every protocol on): `NTAG/Ultralight  read:yes  emulate:yes  write:yes`, `Mifare Classic  read:yes  emulate:no  write:yes`, `FeliCa  ...`, `SLIX  ...`. `read` and `emulate` are `mimc_protocol_supported()` for this radio, both roles; `write` is `yes` for a protocol `mimc_protocol_writable()` accepts that the radio can also read (poll): the same radio can read Classic and not emulate it (no listen custom parity). Failure: `Bad radio index 9 (0..3)` (-EINVAL), `No radio nosuch` (-ENODEV) |
| `nfc scan [radio] [timeout]` | Blocks until a poll finds cards (`mimc_svc_list`) and lists every card with an index, one line each: `[0] ISO14443-3A / NTAG/Ultralight UID 04 51 5C FA 6F 73 81`. The protocol text is one protocol per card. It is the poll's family guess (from ATQA, SAK and what the card offers; nothing is sent to the card). `nfc read` prints the exact protocols of the card it reads. The list holds up to 4 cards; when the poll found more, one more line says how many were left out: `(2 more not listed)`. A new scan replaces it and clears any selection. The text after the index is the protocol, the tech's name for the identifier and the identifier: `ISO14443-3A / NTAG/Ultralight UID 04 51 5C FA 6F 73 81`, `Mifare Classic UID 04 DE AD BE`, an ISO-DEP card as the ISO14443-4A protocol (its read then finds Type 4, MIFARE DESFire, EMV or Aliro), `ISO14443-3B PUPI 3A 41 27 10`, `FeliCa IDm 29 9F FA 53 AB 75 87 6E`, `SLIX UID E0 04 01 08 49 D0 DC 81`. Label by tech: A and V `UID`, B `PUPI`, F `IDm`. The scanner cycles the techs the radio and the build both have (A, B, F, V), so a card of any of them is found. Failures: `No card found (10 s)` (-ETIMEDOUT), `Scan failed: <err> (<NAME>)`, `Bad timeout abc` (-EINVAL). **How long a scan takes:** one round per tech, so a card found on tech V waits for the A, B and F rounds first. Measured on the emulated chips only (qemu, `mps2/an385`; no real radio has been timed): a tech A card 50 ms, a FeliCa card 320 ms, a SLIX card 480 ms. The real figure depends on the chip's field-on guard time and the per-tech timeouts; the owner measures it on the DK (HW-21) |
| `nfc select <index>` | Chooses card `<index>` of the last `nfc scan` (on that scan's radio): `Selected [0] ISO14443-3A / NTAG/Ultralight UID 04 51 5C FA 6F 73 81`. Failures (-EINVAL): `No card [5]: run nfc scan first` (no scan yet, a scan that found nothing, `nfc stop` since, or an index past the list), `Bad index abc` (not a number, or above 255). The selection stays until the next `nfc scan` or `nfc stop`. The selected card is found by its identifier: once it has left the field, or when it shows a new identifier on each activation (a random UID: a 4-byte UID starting `08`, a phone), every `nfc read` on that radio ends `No card found (10 s)` until the next `nfc scan` or `nfc stop` |
| `nfc read <name> [radio] [timeout]` | Scan (prints the scan line of the card read, without an index: its exact protocols, most specific first; the poller takes the first protocol; when a card is selected (`nfc select`) and the radio is the selection's, only that card is read, found by its identifier, `mimc_svc_clone_card`, otherwise the first card found, `mimc_svc_clone`), then keys lookup by UID, then read, then save, all within one timeout: `Saved r1: NTAG215 UID 04 51 ... pages 133/135`, `Saved t1: Type 4 Tag UID 04 A1 ...`. A Classic card also says which keys it uses and saves with its block count: `Using 2 saved Classic keys` then `Saved c1 (Mifare Classic 1K, 64/64 blocks)`, or for a partial card `Saved c1 (Mifare Classic 1K, 62/64 blocks)`; with no key saved for the card: `No saved Classic keys for this card: trying the factory default keys` (the read tries the three published factory keys, never named in the output; with `CONFIG_MIMC_KEYS_CLASSIC_FACTORY=n` the line is `No saved Classic keys for this card: read type and UID only` and no key is tried; at RAW level the scanner's detect and the poller's size probe still send plain AUTH_A requests to block 0, 254 or 62 to recognise the card and its size, and the nonce answers are wiped unused). A DESFire card says how many saved keys the read takes: `Using 1 saved DESFire key`. Failures: `Read failed: -116 (ETIMEDOUT), pages 0/0`, `Save failed: ...`, `No card found (10 s)`, `Keys file bad line N`. Refused before the scan: `Bad name ...`, `e1 is being emulated; nfc stop first` (-EBUSY), `Paste of p1 pending; finish it first` (-EBUSY). `nfc clone <name> [radio] [timeout]` is the same command under a second name (same handler, same lines). The command runs on the app service (`mimc_svc_clone`), so the scan line and the `Using N saved ... key(s)` lines are printed after the read ends, in the same order as before; a person at a terminal sees them later than before |
| `nfc clone <name> [radio] [timeout]` | The same command as `nfc read`, under a second name: the same output and failures |
| `nfc verify <name> [radio] [timeout]` | Loads the saved card `<name>` as the reference (`ref_dev`), reads the card in the field (`mimc_svc_verify`, no save) and compares them strictly (same protocol and every field of the model, counters too): one line, `Verified v1: equal` or `Verified v1: different (ISO14443-3A / NTAG/Ultralight UID 04 51 5C FA 6F 73 81)`, where the text in parentheses is the scan line of the card read; both return 0. A partial read (a locked card without its key) is `different`. Failures print as `nfc read` prints them (`No card found (10 s)`, `Read failed: ...`, `Keys file bad line N`), never `Saved`. Refused before the radio: `Bad name ...`, `Load failed: -2 (ENOENT)`, `Paste of p1 pending; finish it first` (-EBUSY). A name that is being emulated may be verified: the stored file is loaded, the live emulated card is never read. A verify on the radio that runs the replay is refused (`-EBUSY`) on every board, and the replay keeps running; on the single-radio `nrf54l15dk` build (`CORE_MAX_SESSIONS=1`) every verify during a replay gets `-EBUSY` from the core, so two boards are needed there |
| `nfc write <name> [radio] [timeout]` | Writes the saved card `<name>` onto the card in the field, which must be the same card (same UID) or a blank one (MIFARE Classic and DESFire: the same card only). Name check, then refusals before the radio (`Bad name ...`, `Paste of p1 pending; finish it first` and `e1 is being emulated; nfc stop first` (-EBUSY), `Write failed: -2 (ENOENT)`, `Write not supported for Mifare Ultralight C` (-ENOTSUP; an Ultralight-family type with no write range says its type), `Cannot write w1: the file is a partial read (pages 40/135)` (-ENODATA; a DESFire file says `a DESFire file was not read whole`)), then scan (prints the scan line of the card, as `nfc read` does: its exact protocols, no index), keys lookup by the **scanned** card's UID, write, read-back, all within one timeout. Success: `Wrote w1 to NTAG215 UID 04 51 5C FA 6F 73 81: pages 4..129, verified`. Refusals (the card is unchanged): `Write refused: the card is ISO14443-3A, the file is NTAG/Ultralight` and `... the card is NTAG213, the file is NTAG215` (-ENODEV), `Write refused: card UID <uid> is not the file's UID <uid>, and the card is not blank (page 6 holds data)` (-EPERM), `Write refused: the card has lock bits set (page 2)` or `(dynamic lock page 130)` (-EACCES), `Write refused: the card is password protected from page 16; add its password: nfc keys add ulpwd <8 hex> <uid hex>` (-EACCES), `Write refused: the card rejected the saved password (one attempt used)` (-EACCES). Failures after the first write: `Write failed part way: -116 (ETIMEDOUT): pages 5..57 written, page 58 not confirmed (may be torn), page 4 cleared; run nfc write w1 again`, `Write failed part way: -13 (EACCES) at page 58: pages 5..57 written, page 4 cleared (the card reads as empty NDEF)`, `Write failed: another card entered the field (-19 ENODEV): pages 4..20 written to the first card`, `Write failed: read-back differs at page 77 (-5 EIO)`; `Write aborted: pages 4..20 written` (the session was stopped). No card: `No card found (10 s)` (-ETIMEDOUT). Type 4 file: success `Wrote t1 to Type 4 Tag UID 04 A1 B2 C3 D4 E5 F6: NDEF 19 B, verified`; `Cannot write t1: the file is a partial read (NDEF 100/300 B)` (-ENODATA); refusals `Write refused: the card's NDEF file is read-only` (-EROFS), `Write refused: NDEF 900 B does not fit the card (max 254 B)` (-EFBIG), `Write refused: the card has no NDEF application` (-ENOTSUP), `Write refused: card UID <uid> is not the file's UID <uid>, and the card's NDEF is not empty` (-EPERM; for a 4-byte UID starting `08` it adds `(the card has a random UID: only an empty card can be written)`), `Write refused: the card's NDEF file is locked` (-EACCES); part way `Write failed part way: -116 (ETIMEDOUT): 512 of 900 NDEF bytes written, NDEF length still 0 (the card reads as empty); run nfc write t1 again`; `Write aborted: 512 of 900 NDEF bytes written`. Classic file: after the scan line `Using 2 saved Classic keys` (the keys of the scanned UID; none are printed), success `Wrote c1 to Mifare Classic 1K UID 04 DE AD BE: 45 blocks written, verified` and, when some were not written, `Skipped blocks: 2 (no write access with the saved keys, or unknown in the file)`; refusals `Write refused: card UID <uid> is not the file's UID <uid> (Classic: the same card only)` (-EPERM), `Write refused: no saved Classic key opens a sector of this card; add one: nfc keys add classic <12 hex> <uid hex>` (-EACCES); part way `Write failed part way: -116 (ETIMEDOUT): 12 blocks written, block 13 not confirmed (may be torn); run nfc write c1 again`, `Write failed part way: -13 (EACCES) at block 13: 12 blocks written`, `Write failed: read-back differs at block 13 (-5 EIO)`; `Write aborted: 12 blocks written`. DESFire file: after the scan line `Using 1 saved DESFire key` (the keys of the scanned UID; none are printed), success `Wrote d1 to Mifare DESFire UID 04 11 22 33 44 55 66: 3 files written, verified`; every standard and value file of every application, a linear record file only onto an empty target (append), and a missing file is created; a backup file is one command; the target must have the source file's type, size, record geometry, communication mode and access rights, and every written file is read back. Refusals: `Write refused: card UID <uid> is not the file's UID <uid> (DESFire: the same card only)` (-EPERM), `Cannot write d1: no saved DESFire key opens a file of this application, or the application needs more than one key` (-EACCES), `Cannot write d1: a backup file is larger than one DESFire write` (-EFBIG), `Write refused: the card refused the saved key (one attempt used)` (-EACCES), `Write refused: the card's access rights do not allow writing file 5` (-EACCES), `Write refused: the card's file is not the same type, size, communication mode or access rights` (-ENODEV), `Write refused: the card's file already holds records, or a ring file is not supported` (-ENOTSUP), `Write refused: a secure-messaging MAC did not verify` (-EBADMSG), `Write refused: the card did not commit the transaction (status 157); the transaction may still be pending` (-EIO), `Write refused: the card refused the write` (-ENOTSUP); part way `Write failed part way: -5 (EIO): 2 files written, file 5 not confirmed (may be torn); run nfc write d1 again (a transaction or a file created by this run may remain on the card)` |
| `nfc admin yes <UID> <operation> <name> ... [radio]` | Destructive DESFire management, in a build with DESFire; see Admin (`nfc admin`) below |
| `nfc emulate <name> [radio]` | Loads the card and starts the listener: `Emulating e1 (NTAG215)`, `(Type 4 Tag)`, `(DESFire EV1, 2 apps)`, `(EMV, AID A0000000031010)`, `(Aliro, CSA Aliro 1.0 (26-42802-001))` (the library's `ALIRO_FRAMING_SOURCE`), `(Mifare Classic 1K)`, `(FeliCa Lite-S)`, `(SLIX2)`, `(ISO14443-3B)`, `(ISO14443-4B)`. EMV and Aliro cards are read and replayed, not computed. Failures: `Load failed: -2 (ENOENT)`, `Already emulating e1; nfc stop first` (-EBUSY), `Emulate failed: radio 3 cannot emulate Mifare Classic (needs listen custom parity)` (-ENOTSUP; any other protocol a radio lacks says `radio N cannot emulate <name>`), `Emulate failed: ...` |
| `nfc replay <name> [radio]` | The same command as `nfc emulate`, under a second name: the same output and failures |
| `nfc ndef <name> uri\|text <value> [ntag213\|ntag215\|ntag216\|t4t]` | Builds a URI or Text record (`nfc_ndef_build_*`, Text language `en`) and saves a card that holds it (default `ntag215`). NTAG21x: UID `04 7B 3E C2 91 5A 80`, CC (page 3) `E1 10 <size/8> 00`, the Type 2 TLV from page 4, config pages at the factory defaults (AUTH0 `FF`, PWD `FF FF FF FF`). `t4t`: a Type 4 card with ATS `05 77 80 70 02` whose NDEF file is the bare message. Prints `Saved n1 (NTAG215, NDEF 19 B)` (the TLV size) or `Saved t4 (Type 4 Tag, NDEF 16 B)` (the message size). Failures: `NDEF too large for ntag213` (-EMSGSIZE; the Type 4 limit is `MIMC_TYPE4_NDEF_MAX` less the 3 to 5 TLV bytes the builder adds in the same buffer), `Bad kind x (uri\|text)`, `Bad type x (...)`, `Bad name ...` (-EINVAL), `n1 is being emulated; nfc stop first` (-EBUSY), `Build failed: <err> (ENOTSUP)` (an NTAG type that needs more `MIMC_MF_ULTRALIGHT_MAX_PAGES` than the build has, e.g. ntag216 needs 231). Writing to a physical tag is not part of it |
| `nfc stop` | Stops the scanner, poller, writer and listener on every radio. If a reader changed the emulated card (`dirty`), it saves it back under its name: `e1 updated by reader (pages or counters); saved` (or `...; save failed: -27 (EFBIG)`). Always ends with `Stopped`. See "Write-back" below. `nfc stop` cannot interrupt a command that is still running: `nfc scan`, `read`, `write`, `verify`, `admin` and the other blocking commands hold the shell until they end or their timeout passes (only Ctrl-C of paste mode is taken while one waits), so a `nfc stop` typed meanwhile runs after it |
| `nfc version` | One line: `mimc <version> <build id>` (Shell output contract, below) |
| `nfc ls` | `<name>  <bytes>` per card, then `N files` |
| `nfc cat [-r] <name>` | The stored text, comments included, like the Flipper Zero firmware's raw storage read. **It shows keys and passwords** (Classic trailers, SLIX passwords). In an EMV file the card data are masked (`**` per byte): the card number but its first 6 and last 4 digits, the track data but their first 6 digits, the cardholder name, the expiry and the discretionary data. `-r` prints the file as stored. Usage error: `Usage: nfc cat [-r] <name>` (-EINVAL). Failure: `Cat failed: -2 (ENOENT)` |
| `nfc rm <name>` | `Removed <name>`. Failures: `Remove failed: -2 (ENOENT)`, `e1 is being emulated; nfc stop first` (-EBUSY, nothing removed) |
| `nfc put <name>` | `Paste the .nfc text, end with a line "END"`, then paste mode (below): `Saved p1 (NTAG215, 135 pages)`, `Bad line 4: -EBADMSG`, `Put p1 aborted`. Refused before paste mode: `Bad name ...`, `e1 is being emulated; nfc stop first` (-EBUSY) |

### Write (`nfc write`)
What it does, in plain words:
- It writes the data of a saved NTAG/Ultralight card (Ultralight, UL11, UL21, NTAG213, NTAG215,
  NTAG216) onto a card in the field, then reads the pages back and compares them. `verified` is
  printed only after that comparison.
- **Which card.** The card in the field must have the same UID as the saved file, or be *blank*:
  every data page is `00 00 00 00`, or page 4 is the empty NDEF `03 00 FE 00`, or the page already
  holds what the file has (so a write that was cut short can be run again). Any other card is
  refused with the first page that holds data. A card of another type than the file's is refused.
- **What is never written.** Pages 0..3 (serial number, static lock bytes, capability container),
  the dynamic lock bytes, and the configuration, password and PACK pages. There is no lock, OTP or
  configuration option. A card with lock bits set is refused before anything is written.
- **Order.** If the file's page 4 starts with the NDEF tag `03`, page 4 is first written as an
  empty NDEF, then pages 5.. and last the file's page 4. A write cut short therefore leaves a card
  that reads as an empty NDEF, never a header that claims data that is not there. Run the same
  command again to finish.
- **Passwords.** The shell looks up the password of the card **in the field** by its UID in the
  keys file (`nfc keys add ulpwd ...`) and sends it only if the card needs it. A password saved for
  the file's UID is not tried on another card. A wrong password is refused and never retried (one
  attempt on the card's counter is used). No password is ever guessed and none is printed.
- **Partial files.** A file read only in part (`pages 40/135`) is refused before the radio is
  used. A card of another protocol, an Ultralight C, NTAG203 and the newer Ultralight family types
  are not writable.
- **Type 4 NDEF.** A saved Type 4 card (`nfc read`, `nfc ndef ... t4t`, `nfc put`) writes its NDEF
  message onto a Type 4 card in the field. The card must have the same UID as the file, or hold an
  empty NDEF (length 0) or already exactly this message (so a cut-short write can be run again);
  a card with a random UID (4 bytes starting `08`) never matches its file, so only an empty one can
  be written. Its NDEF file must be writable and large enough (`max 254 B` is the card's message
  size). The shell never creates an NDEF application or file and never writes the capability
  container. The NDEF length is set to 0 first and to the real length last, so a write that is cut
  short leaves a card that reads as empty (a valid NDEF), never one that claims bytes that were not
  written; run the same command again. The message is read back and compared before `verified` is
  printed. No password is used.
- **MIFARE Classic data blocks.** A saved Classic card (`nfc read`, with keys) writes its data blocks
  onto the Classic card in the field, only if that card has the same UID as the file: there is no
  blank card for Classic. Block 0 (serial number) and every sector trailer (keys, access bits) are
  never written. The keys are the **saved** ones of the card in the field, by its scanned UID
  (`nfc keys add classic <12 hex> <uid hex>`): the shell has no key list and never tries a default
  key, and the trailer keys inside the file are not used unless you saved them. A sector no saved
  key opens is left alone. For each sector the card's own access bits are read first and a block is
  written only if they allow it for the key that opened the sector; the others, and the blocks the
  file does not hold (`??`), are skipped and counted. Every block written is read back. The first
  line says how many were written; a second line, `Skipped blocks: <n> (...)`, appears only when
  some were not, so a card that is only partly the file is never reported as a plain success.
  `Write refused: no saved Classic key opens a sector of this card; add one: nfc keys add classic
  <12 hex> <uid hex>` (-EACCES) when nothing could be opened. Value-block commands (increment,
  decrement, transfer, restore) are never sent: value blocks are written as plain data where the
  access bits allow it. Run the same command again after a cut-short write.
- The saved card `<name>` is never changed. To write onto an emulated card, use another radio:
  `nfc emulate a 1`, `nfc write b 0`, then `nfc stop` saves what the reader wrote back into `a`.

### Admin (`nfc admin`)

`nfc admin` changes a real DESFire card and cannot be undone. Nothing starts without the typed
confirmation `yes`, the card's UID (8, 14 or 20 hex digits) and the operation; without them it
prints `Confirmation required: nfc admin yes <UID> <operation> <name> ...` (-EPERM). `<name>` is a
saved DESFire read of the same card: the check compares it with the request, and the keys come
from the keys file entries for that UID.

| Form | Success |
|---|---|
| `nfc admin yes <UID> change-key <name> picc <key-no> <aes\|2k3des\|3k3des> <hex> <version> [radio]` | `Changed PICC key 0 to AES-128 version 1 on UID 04 ...` |
| `nfc admin yes <UID> change-key <name> app <aid> <key-no> <aes\|2k3des\|3k3des> <hex> <version> [radio]` | `Changed key 1 of application 112233 to AES-128 version 1 on UID 04 ...` |
| `nfc admin yes <UID> delete-file <name> <aid> <file> [radio]` | `Deleted file 2 of application 112233 on UID 04 ...` |
| `nfc admin yes <UID> delete-app <name> <aid> [radio]` | `Deleted application 112233 on UID 04 ...` |
| `nfc admin yes <UID> format <name> [radio]` | `Formatted the card UID 04 ...: all applications and files deleted` |

A new key is 32 hex digits (48 for 3K3DES), `<aid>` 6 hex digits, `<key-no>` 0..13. The command
scans once and refuses a card whose UID is not the confirmed one (`Admin refused: the card UID ...
is not the confirmed UID ...`, -EPERM) or that is not a DESFire. Other refusals and failures start
with `Admin refused:` (nothing was sent) or `Admin failed:`; a failure after the command was sent
says that the card state is unknown. The success paths are not tested yet (the tests cover the
refusals).

### Write-back (`nfc stop`)
- `dirty` is set by any change a reader makes to the emulated card: page writes, and also counter
  or auth-attempt changes. A phone that only *reads* an NTAG21x with NFC_CNT_EN bumps counter 2,
  so the message says "pages or counters" rather than claiming a write.
- The shell's own `nfc read` as the reader of an emulated card (counter-driven write-back) has no
  shell test on the stack yet: it needs a reader for a listening emulated chip. Page write-back (a reader's WRITE landing in the card model, `dirty` set at the
  stop) is the listener's, in `mimc/tests/nfcs_ultralight/src/test_listen.c`.
- While a card is emulated, `nfc rm`, `nfc put` and `nfc read` of that name are refused, so the
  file cannot change or vanish under the pending write-back (which would otherwise overwrite a
  fresh read on `nfc stop`).
| `nfc keys add <ulpwd\|ulc\|classic\|ulaes\|desfire\|mfp> <hex> [uid]` | `Key added`. A `classic` key is 12 hex digits; with a UID it is tried only on that card, without one on every Classic card. A read tries the saved keys first, then (with `CONFIG_MIMC_KEYS_CLASSIC_FACTORY`, default y) the three published factory keys (the NXP transport key, the MAD key A, the NFC Forum NDEF key) in the key rows left free; a write tries only the file's keys. There is no other key list, no key recovery, no dictionary. A `desfire` key is 32 hex digits (AES-128) with `app=<6 hex> key=<0..13> type=aes [uid=<hex>]` in any order; the file gets the canonical line and the list hides the key. An `ulaes` key (Ultralight AES) is 32 hex digits with an optional bare UID; an `mfp` key (MIFARE Plus SL3) is 32 hex digits with `block=<4 hex>` (4000..404F) `[uid=<hex>]` in any order. Failures: `Key add failed: -22 (EINVAL)`, `Unknown key kind foo` |
| `nfc keys ls` | `<index>  <kind> <stars> [uid]` per entry (one `*` per hex digit; the key itself is never printed), then `N keys`. The index is what `nfc keys rm` takes. A malformed file: `Keys file bad line N` |
| `nfc keys rm <index>` | `Key 0 removed`. An add or a remove drops a line too long to read from the file (a warning in the log names its line number) and is not counted in the index. Failures: `Key remove failed: -2 (ENOENT)`, `Bad index x` |
| `nfc keys clear` | `Keys cleared`: every line of the keys file is removed, without reading it (also a file `nfc keys ls` refuses), and the shell's key buffer is wiped. Failures: `Keys clear failed: <err>` |

### Secrets (never in a log or a summary)
- `nfc cat` prints the stored file (like the Flipper Zero firmware); it shows keys and passwords.
- A saved EMV card holds what the card gave any reader, in clear: the card number, the expiry,
  the cardholder name and the track data. `nfc cat` masks them; `nfc cat -r` shows them. Only
  `nfc emulate` changes them, in what it sends: it always zeroes the track discretionary data
  (the stored file keeps it).
- `nfc keys ls` prints `*` for each key digit, never the key.
- `nfc put` does not echo the pasted text (bypass mode), and a bad line is reported by number
  only (`Bad line 4: -EBADMSG`), never by content.
- `nfc write` looks up only the scanned card's password (or, for a Classic file, its saved Classic
  keys), hands them to the writer and wipes the app's copy at once; the writer wipes its own when the session ends. The password is never printed, not
  even in a refusal.
- `nfc read` (`nfc clone`): the service it calls hands the saved Classic and DESFire keys to the
  poller and wipes its copy at once; the poller wipes its own at the end of the read. No key or nonce is logged.
- A `nfc keys add` line you type stays in your terminal and in the shell's command history
  (`CONFIG_SHELL_HISTORY`, left at the Zephyr default in the app, on): the app cannot hide what
  the user typed.

### Save errors
A save that does not fit prints `Save failed: -28 (ENOSPC)` and names the options: raise
`CONFIG_MIMC_STORAGE_RAM_SLOT_SIZE` (the text is larger than a slot) or
`CONFIG_MIMC_STORAGE_RAM_SLOTS` (every slot is used), or free space on the volume with the `fs`
backend. The per-board slot size is a per-board choice, so the shell does not pick one.
A 4K Classic card saved on a RAM-storage build needs its text to fit a slot: at
`MIMC_MF_CLASSIC_MAX_BLOCKS=256` that is about 15 KB, so the RAM-slot build-assert applies; the DK uses the `fs` backend and has no such limit.

### Threading
- Session callbacks run on the session runner's thread. They only copy their event and give a semaphore.
- Every file and keys call (save, load, list, cat, keys) runs on the shell thread. So none of
  them returns `-EDEADLK`.
- The `ls`, `cat` and `keys ls` callbacks run with the storage lock held. They only print.
- `scan` and `read` wait on a semaphore with the command's timeout, then stop their session. The
  stop joins the runner's thread, so the copied event is stable afterwards.
- One app mutex serialises the handlers and the paste callback.

### `nfc put`
- **Bypass mode.** `put` uses shell bypass mode (`shell_set_bypass`): the raw transport bytes go
  to the app.
- **Line assembly.** `\r` is dropped and `\n` ends a line, so CRLF and LF both work. A static
  256 B line buffer holds a line of up to 255 B (`MIMC_DEVICE_LINE_MAX`).
- **Parsing.** Each line goes to `mimc_card_parse_line` straight away, into a dedicated device
  (never the emulated one).
- **End of paste.** `END` (or Ctrl-D) calls `parse_end`. If the card is valid it is saved once;
  if not, `Bad line N: -E...` gives the parser's line, and nothing is saved.
- **Long lines.** A line over 255 B is an `-EMSGSIZE` error at that line. The rest of the paste
  is drained up to `END`.
- **Abort.** Ctrl-C, a new `nfc put` command, or any line starting with `nfc ` typed in the
  paste aborts with nothing saved (`Put <name> aborted`). A `nfc put <name>` line or command
  then starts the new paste; any other `nfc ...` line is not run (type it again).
- **One work device.** `nfc read` and `nfc put` share one static device under the app mutex;
  `nfc read` is refused while a paste is pending (a second shell backend could otherwise run it
  mid-paste).

## Shell output contract

`scripts/hw_replay.py` (and with it every hardware test) talks to the board only through this
shell and discovers radios and protocols from the lines below. A line listed here changes only
together with the parser (`scripts/hw_replay.py`, `scripts/hw_replay/rules.toml`); the pytest
`scripts/tests/test_shell_contract.py` checks that each format string occurs in
`apps/nfc_shell/src/shell_nfc.c` and that the parser reads a sample of each.

| Command | Line (C format string) | Read by the parser as |
|---|---|---|
| `nfc radios` | `%d  %s  ready  poll:%s  listen:%s%s` | `<idx>  <name>  ready  <caps>` row of a ready radio |
| `nfc radios` | `%d  %s  not-ready` | row of a radio that is not ready |
| `nfc info` | `max frame: %u` | the radio's max frame, in bytes |
| `nfc info` | `%s  read:%s  emulate:%s  write:%s%s` | one row per protocol: `<protocol>  read:<yes\|no>  emulate:<yes\|no>  write:<yes\|no>` (a row without `write:` still parses) |
| `nfc scan` | `[%u] ` | one line per card listed: `[<index>] <guess protocol> <UID label> <identifier>`; a scan with no card prints `No card found (%u s)` |
| `nfc scan` | `(%u more not listed)` | after the list: the poll found more cards than the list holds (4) |
| `nfc select` | `Selected ` | success: `Selected [<index>] <the scan line of that card>` |
| `nfc select` | `No card [%u]: run nfc scan first` | failure: nothing listed at that index |
| `nfc select` | `Bad index %s` | failure: not a number, or above 255 |
| `nfc read`, `nfc clone` | `Saved %s: %s UID %s` | success: the card is saved as `<name>` (also `Saved %s (%s`) |
| `nfc read`, `nfc clone`, `nfc verify` | `No card found (%u s)` | failure: nothing in the field |
| `nfc read`, `nfc clone`, `nfc verify` | `Keys file bad line %u` | failure: the key file is bad |
| `nfc write` | `Wrote %s to %s UID %s: pages %u..%u, verified` | success: the card in the field holds the file's pages |
| `nfc write` | `Wrote %s to %s UID %s: NDEF %u B, verified` | success (Type 4): the card's NDEF holds the file's message |
| `nfc write` | `Wrote %s to %s UID %s: %u blocks written, verified` | success (MIFARE Classic): the card's data blocks hold what the file has, each read back |
| `nfc write` | `Skipped blocks: %u` | after a Classic success: data blocks left unwritten (no write access with the saved keys, or unknown in the file); the card is only partly the file |
| `nfc write` | `Cannot write %s: the file is a partial read (NDEF %u/%u B)` | failure before the radio (Type 4): the file holds less than its NDEF length |
| `nfc write` | `Write refused: %s` | failure: the card was refused, nothing written (UID, type, locks, password) |
| `nfc write` | `Write failed part way: %s` | failure: some pages were written; the text says which and how to go on |
| `nfc write` | `Write failed: %s` | failure: another card entered the field, or the read-back differs |
| `nfc write` | `Write aborted: %s` | failure: the session was stopped |
| `nfc write` | `Cannot write %s: the file is a partial read (pages %u/%u)` | failure before the radio: the file was read in part |
| `nfc write` | `Write not supported for %s` | failure before the radio: the file's protocol or type cannot be written |
| `nfc emulate`, `nfc replay` | `Emulating %s (%s)` | success: the card is served |
| `nfc emulate`, `nfc replay` | `Already emulating %s; nfc stop first` | failure |
| `nfc verify` | `Verified %s: equal` | success: the card in the field is equal to the saved card `<name>` |
| `nfc verify` | `Verified %s: different (` | the card differs: `Verified <name>: different (<the card's scan line>)`, the closing parenthesis is printed after the scan line |
| `nfc version` | `mimc %s %s` | exactly one line: `mimc <version> <build id>`; the version is the app's `VERSION` file, the id the first 12 hex digits of the source identity (`unknown` in a build without `MIMC_STACK_ID`) |
| `nfc stop` | `Stopped` | every session is stopped |
| `nfc put` | `Paste the .nfc text` | the shell waits for the paste (ends with a line `END`) |
| `nfc put` | `Saved %s (%s` | success |
| `nfc put` | `Bad line %u: -%s` | failure: the parser's line and error |
| `nfc put` | `Put %s aborted` | failure: the paste was aborted |
| `nfc rm` | `Removed %s` | success |
| `nfc keys add` | `Key added` | success |
| `nfc read`, `clone`, `verify`, `write`, `cat`, `rm`, `emulate`, `replay`, `keys` | `%s failed: %d (%s)` | failure: `Read failed`, `Save failed`, `Scan failed`, `Cat failed`, `Remove failed`, `Emulate failed`, `Write failed` (the file did not load); the parser matches the words, the negative errno follows |
| any | `%s is being emulated; nfc stop first` | failure: the card is being emulated |

The text `nfc cat` prints starts with a `Filetype` line (the `.nfc` format, written by the
library, not the shell); the parser takes everything from that line on.

## Configuration

| Setting | Value | Why |
|---|---|---|
| `CONFIG_SHELL_STACK_SIZE` | 4096 | Measured peak **1224 B** with all six protocols and the write path (30 % of 4096; the tests run the handlers on a 2048 B thread, 60 %; it was 932 B before), over the whole test suite plus a deepest-path sequence (`test_shell_stack_headroom`, asserts < 75 %). The deepest paths are read + save and put + save, with the serializer's 255 B line. The default 2048 would do today. 4096 leaves room for the `fs` backend's LittleFS call depth (about +540 B for save/load/cat in `mimc/tests/storage_fs`). The app has no `fs` variant yet: **measure the shell stack on the DK with LittleFS** before trimming. |
| `CONFIG_SHELL_BACKEND_SERIAL_RX_RING_BUFFER_SIZE` | 512 | Found on qemu: the default 64 B ring buffer dropped the CRLF after a 64-character comment line, because a pasted line arrives in one burst. 512 B holds two maximal lines. |
| `CONFIG_SHELL_BYPASS_READ_BUF_SIZE` | 64 | The paste is read in 64 B chunks (on the shell stack). |

## RAM (qemu_cortex_m3, `arm-zephyr-eabi-nm -S`)
The qemu image (`apps.nfc_shell.build`) is no longer built: the figures below are those of
its last build, kept until the DK images are measured the same way.


| Symbol | Size |
|---|---|
| `work_dev`, `emu_dev` (2 x `struct mimc_card`, `MF_ULTRALIGHT_MAX_PAGES=256`)  | 2 x 1112 B |
| `ref_dev` (`struct mimc_card`, the reference of `nfc verify`; loaded only by it, never the emulated card) | 1112 B |
| `put` (line buffer 256 B, name, parser) | 384 B |
| `key_buf` (`struct mimc_keys_auth_buf`: password 4 B, ulc key 16 B, UL AES key 16 B, `MIMC_MF_CLASSIC_KEYS_MAX` 8 x 6 B, `MIMC_MF_DESFIRE_KEYS_MAX` 8 x 41 B; wiped after each read, write and admin) | 412 B |
| text buffers (`radios`/`info`/`scan`, protocols line, emulate line) | 560 B + 2 x 96 B |
| `scan_res`, `read_res`, `emu`, `app_lock` | 148 B |
| `write_res` (the writer's one event), `write_msg` (one refusal text, 224 B) | 60 B + 224 B |
| **App total** | **about 4.7 KB** |

### DK row (`nrf54lm20dk/nrf54lm20b/cpuapp`)

The DK conf sets `MIMC_TYPE4_NDEF_MAX=8192` and `MIMC_MF_DESFIRE_FILE_MAX=2048`, which grows
`union mimc_protocol_data` from the Ultralight size (1108 B) to the DESFire model, so `work_dev`,
`emu_dev` and `ref_dev` are **3 x 8688 B** (`arm-zephyr-eabi-nm -S`). The conf also sets
`MIMC_MF_CLASSIC_MAX_BLOCKS=256` (a whole 4K card) and the 15693 ceilings (8192 B data, 256 blocks; the block count caps at 256, so a tag with 4-byte blocks is held up to 1 KB);
`work_dev` is 8688 B with the 15693 data at 2048 and at 8192 (measured), so the 15693 model is not the biggest one and the DESFire or Type 4 model still sizes the union. The image's flash and RAM, measured on the DK,
are in `docs/footprint.md`. The storage is LittleFS, so no RAM slot holds a card text.

The third card buffer (`ref_dev`, `nfc verify`), `sizeof(struct mimc_card)` from
`arm-zephyr-eabi-nm -S` and RAM from the `Memory region` table of the five `sample.yaml` builds
(NCS v3.4.1, before = the commit before `nfc verify`):

| Config | `struct mimc_card` | RAM before | RAM after |
|---|---|---|---|
| `qemu_cortex_m3` (`apps.nfc_shell.build`) | 1112 B | 61968 B, 94.56 % of 64 KB | 63080 B, 96.25 % |
| `nrf54l15dk` (`apps.nfc_shell.l15dk`) | 1112 B | 58360 B, 22.26 % of 256 KB | 59472 B, 22.69 % |
| `nrf54lm20dk` (`apps.nfc_shell.lm20dk`) | 8688 B | 56288 B, 10.76 % of 511 KB | 64976 B, 12.42 % |
| `three_radio_lm20` (`apps.nfc_shell.lm20dk.three_radio`) | 8688 B | 61392 B, 11.73 % | 70080 B, 13.39 % |
| `pn7160_lm20` (`apps.nfc_shell.lm20dk.pn7160`) | 8688 B | 60048 B, 11.48 % | 68736 B, 13.14 % |

RAM of qemu's 64 KB (twister build, `Memory region RAM`). Neither image may pass 88 %: any
growth would otherwise break the link.

| Image | Before | After | Change |
|---|---|---|---|
| app (`sample.yaml`) | 55656 B, 84.92 % | **51560 B, 78.67 %** | workers 2 × 4096 → 2 × 2048 |
| app (`sample.yaml`), six protocols | 58536 B, 89.32 % | **58616 B, 89.44 %** | +80 B: the Classic key buffer (48 B) and the new code's statics. Over the 88 % rule; the image is build-only (its tests are on `mps2/an385`), so it is reported, not moved |
| tests (`tests/`) | 64440 B, 98.33 % | **56312 B, 85.93 %** | workers 2 × 4096 → 2 × 2048; `SHELL_STACK_SIZE` 4096 → 2048 (runner and dummy shell thread) |

Stack use (asserted < 75 %): runner (every shell handler of the suite) 1224 of 2048 B
(`test_shell_stack_headroom`). `test_zz_all_threads_stack_headroom`
checks every live thread at the end of the suite: main 460 of 2048, dummy shell thread 268 of 2048,
idle 68 of 256. Its "ztest" figure (300 of 2048) is that one test's own ztest thread only: ztest
creates and repaints the thread for each test, and the suite's commands run on the runner, not on
it. The storage slots
(16.5 KB in tests at 4 KB slots, 24.7 KB in the app) and the dummy backend's 2 × 4.6 KB buffers
(`nfc cat` of NTAG215) are the other big users; RAM_SLOTS (3) and the slot size are not cut, so
NTAG216 still fits.

## Tests (`tests/`)
- CI: these tests run on `mps2/an385` (`-T apps/nfc_shell/tests -p mps2/an385`, `MPS2_DIRS`).
  The app has no qemu image; its DK images are the scenarios of `sample.yaml` (`ci_build`).
- The tests use the dummy shell backend. Each test checks the command's return value and its
  output strings.
- Two scenarios run the suite (`testcase.yaml`: `apps.nfc_shell.nfcs`, and
  `apps.nfc_shell.nfcs_i2c_2k` with the 492-page Ultralight model), both on the bench. Radio 0 is the stack's
  emulated ST25R3916B, radio 1 the NFCT, radio 2 the emulated PN7160
  (`boards/overlays/nfcs_bench.overlay`); the card of a case is on radio 0's antenna (a card model
  of the stack's test support, or the Classic card of `mimc/tests/common/classic_card`), and the
  NFCT is what `nfc emulate` uses. A reader reading what the NFCT emulates has no counterpart there
  yet.
- Cards come from the fixtures of `mimc/tests/fixtures/{classic,felica,iso14443_3b,iso14443_4b,slix}`
  and the NTAG215 one, put on radio 0's antenna by the test.
- Paste input is fed to the shell's bypass callback in 7-byte chunks, as the shell thread's
  `state_collect` does.
- Every command runs on a runner thread with `CONFIG_SHELL_STACK_SIZE` stack. The dummy backend
  never wakes the real shell thread, so the runner stands in for it, and its high-water mark is
  the stack measurement.

## MISRA deviations
`scripts/misra-check.sh` runs on `src/` too (`docs/MISRA.md`).

| Rule | Where | Why | Approved |
|---|---|---|---|
| 9.2 | `shell_nfc.c` `K_MUTEX_DEFINE(app_lock)` | `K_MUTEX_DEFINE` expands to `Z_MUTEX_INITIALIZER` with unbraced nested initialisers. **DEV-NFC-001** (`docs/MISRA.md`): Zephyr static-object macro, zero-initialised and fully defined by the kernel; no runtime risk. | accepted 2026-11-09 |
| 10.4 | `shell_nfc.c` `K_SECONDS(secs)` (`scan`, `read`) | Zephyr `k_timeout_t` macros mix signed and unsigned operands inside their expansion. Covered by DEV-ZEP-013, **extended to Rule 10.4** (`docs/MISRA.md`). | accepted 2026-11-09 |
| 19.2 (advisory), 20.x | `SHELL_*` command macros | Zephyr shell macros. Covered by DEV-ZEP-009. | pending project-level approval |

## Library gaps
- Card type names and the name rule come from the library (`mf_ultralight_type_name()`,
  `mimc_card_name_valid()`); the app keeps no copy.
- No public query for the level a poller or listener would use. `info` and `emulate` therefore
  print `read:yes` and `(NTAG215)`, with no level in brackets.
- No public free-space query for storage, so `nfc ls` prints `N files` without `free X KB`.
