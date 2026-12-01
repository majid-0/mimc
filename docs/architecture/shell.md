<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# The `nfc` shell app

Directory: apps/nfc_shell. One source file holds every command: apps/nfc_shell/src/shell_nfc.c
(3055 lines, cited below as S). The app is the product image and the device under test of the
bench: the host tools drive it by typing commands and parsing the printed lines. So its output
is a contract.

## Run context

- Every handler runs on the Zephyr shell thread (stack 4096 bytes, apps/nfc_shell/prj.conf).
- One mutex, `app_lock`, is taken by every handler that touches shared state, for its whole
  run (S:66). `nfc version` takes none.
- A session callback from the runner only copies the event and gives a semaphore. All printing,
  all file and key calls happen on the shell thread.
- No heap. Static state: three cards (`work_dev`, `emu_dev`, `ref_dev`; S:128-133), the
  emulation record, the paste state, the scan selection table, one key buffer.

Consequences:

- A blocking command (`scan`, `read`, `clone`, `verify`, `write`, `admin`) holds the shell
  thread and `app_lock` until it ends or times out (up to 3600 s).
- `nfc stop` takes `app_lock` first (S:2255), so it **cannot interrupt** a blocking command. It
  stops the background emulation. See [code review](code-review.md) F-15.
- Emulation runs in the background on a runner. A `read` on another radio during an emulation
  is allowed; that is how one board tests itself.

## Common argument rules

| Argument | Rule | Failure line |
|---|---|---|
| radio | digits: index 0..3; else matched against the device name; default 0 (S:534) | `Bad radio index %s (0..3)` / `No radio %s` |
| timeout | seconds 1..3600, default 10 (S:592) | `Bad timeout %s` |
| card name | `[A-Za-z0-9_-]`, 1..24 characters, not `keys` (S:569) | `Bad name %s (...)` |

Failures print `<What> failed: <negative errno> (<NAME>)` (S:180). Handlers return 0 or a
negative errno, but the shell prints no return value: **scripts parse text only**. Error lines
use the shell's error colour and can carry terminal escape codes.

There is no end-of-output marker. The host tools detect the end of a variable-length output by
sending a second command whose answer is fixed; see [bench-tools](bench-tools.md).

## Commands

Registered at S:3256-3290.

| Command | Handler | mimc API | Blocks |
|---|---|---|---|
| `nfc radios` | S:636 | `mimc_radio_get`, `mimc_radio_caps` | no |
| `nfc info [radio]` | S:688 | `mimc_protocol_supported`, `mimc_protocol_writable` | no |
| `nfc scan [radio] [timeout]` | S:819 | `mimc_svc_list` | yes |
| `nfc select <index>` | S:855 | none | no |
| `nfc read <name> [radio] [timeout]` | S:994 | `mimc_svc_clone` / `_clone_card` | yes |
| `nfc clone ...` | same handler as `read` | | yes |
| `nfc verify <name> [radio] [timeout]` | S:1041 | `mimc_card_load`, `mimc_svc_verify` | yes |
| `nfc write <name> [radio] [timeout]` | S:1636, S:1564 | `mimc_writer_check`, detect, `mimc_keys_auth_for_write`, `mimc_writer_start/stop` | yes |
| `nfc admin yes <UID> <op> <name> ...` | S:1927 | `mimc_desfire_admin_check/start/stop` | yes, fixed 10 s |
| `nfc emulate <name> [radio]` | S:2199 | `mimc_svc_replay_start` | no |
| `nfc replay ...` | same handler as `emulate` | | no |
| `nfc stop` | S:2249 | `mimc_svc_replay_stop`, every `*_stop` on every radio | joins |
| `nfc ls` | S:2320 | `mimc_card_list` | no |
| `nfc cat [-r] <name>` | S:2578 | `mimc_card_cat` | no |
| `nfc rm <name>` | S:2605 | `mimc_card_remove` | no |
| `nfc put <name>` | S:2791 | `mimc_card_parse_*`, `mimc_card_save` | paste mode |
| `nfc ndef <name> <uri\|text> <value> [type]` | S:2968 | `mimc_ndef_build_*`, `mimc_card_save` | no |
| `nfc keys add / ls / rm / clear` | S:3066, S:3171, S:3191 | `mimc_keys_*` | no |
| `nfc version` | S:2241 | none | no |

## Output contract

The stable lines. `%s`, `%u` are placeholders; hex bytes are printed separated by spaces.

### Discovery

```text
nfc radios
  idx  name  ready  caps
  <i>  <name>  ready  poll:<techs>  listen:<techs><features>
  <i>  <name>  not-ready
  No radios

nfc info <i>
  Radio <i>: <name> ready            (or: not-ready)
  poll: ...
  listen: ...
  features: ...
  max frame: <n>
  <protocol>  read:yes|no  emulate:yes|no  write:yes|no
```

The protocol rows of `nfc info` are what the bench uses to plan which pair can do which family.

### Scan and select

```text
nfc scan
  [<i>] <family guess> <UID|PUPI|IDm> <hex>
  (<n> more not listed)
  No card found (<s> s)
  Scan failed: ...
nfc select <i>
  Selected [<i>] ...
  Bad index <s>
  No card [<i>]: run nfc scan first
```

The scan sends nothing to a card. The family is a guess from the activation data
(mimc/src/l3/mimc_nfcs.c:319). At most four cards are listed. A selection makes the next
`read` on that radio read only that card. `nfc stop` clears the table.

### Read, clone, verify

```text
<protocols> <UID|PUPI|IDm> <hex>                         the card found
Using <n> saved Classic key(s)                            when keys were looked up
No saved Classic keys for this card: trying the factory default keys
   (without the factory-key option: "...: read type and UID only")
Using <n> saved DESFire key(s)
Saved <name> (<type>, <read>/<total> blocks)             Classic
Saved <name>: <type> UID <hex> pages <read>/<total>      Ultralight
Saved <name>: <type> UID <hex> blocks <read>/<total>[ (partial)]   ISO 15693
Saved <name>: <type> UID <hex>                           others
No card found (<s> s)
Scan failed: ... | Keys file bad line <n> | Keys failed: ... | Read failed: ... | Save failed: ...
Verified <name>: equal
Verified <name>: different (...)
```

The one timeout covers scan, key lookup, read and save. The retry budget is fixed inside the
service (3); the shell has no option for it.

### Write

```text
Cannot write <name>: the file is a partial read (...)     before any radio use
Write not supported for <name>
Write refused: the card is <x>, the file is <y>
Wrote <name> to <type> UID <hex>: pages <a>..<b>, verified
Wrote <name> to <type> UID <hex>: NDEF <n> B, verified
Wrote <name> to <type> UID <hex>: <n> blocks written, verified
Wrote <name> to <type> UID <hex>: <n> files written, verified
Write refused: <reason text>
Write failed part way: <text>; run nfc write <name> again
Write failed: <text>
Write aborted: ...
No card found (<s> s)
```

The deadline is computed before the file is loaded, so the load counts against it (S:1564).

### Emulate and stop

```text
Emulating <name> (<type ...>)
Already emulating <name>; nfc stop first
Load failed: ... | Emulate failed: ...
<name> updated by reader (pages or counters); saved
<name> updated by reader (pages or counters); save failed: ...
Stopped
```

`nfc stop` always ends with `Stopped`, also after an error. The "updated by reader" line is the
write-back of a dirty card (see [card-model](card-model.md)).

### Card store

```text
nfc ls        <name>  <bytes>            then   <n> files
nfc cat       the stored text            or     Cat failed: ...   |   Usage: nfc cat [-r] <name>
nfc rm        Removed <name>             or     Remove failed: ...   or   <name> is being emulated; nfc stop first
nfc put       Paste the .nfc text, end with a line "END"
              Saved <name> (...)         or     Bad line <n>: -<ERRNO>   |   Save failed: ...   |   Put <name> aborted
```

`nfc cat` prints keys and passwords stored in a card. It masks the card data of an EMV file
(card number, track data, cardholder name, expiry, discretionary data: `mimc_shell_emv_mask_line`);
`nfc cat -r` prints the file as stored, and the bench tools use it.

### `nfc put`: how a file arrives over the console

`nfc put` switches the shell into bypass mode (S:2791, S:2764). Raw console bytes then go to the
paste handler:

- carriage returns are ignored; a line feed ends a line;
- a line that is exactly `END`, or a Ctrl-D byte, ends the paste; Ctrl-C aborts it;
- each line goes to the card parser; a line longer than the 256-byte buffer is fed in parts;
- nothing is echoed;
- there is no total size limit in the shell: the limits are the card model and the storage;
- a line starting with `nfc ` aborts the paste.

### Keys

```text
nfc keys add <ulpwd|ulc|classic|ulaes> <hex> [uid]   Key added    |  Key add failed: ...
nfc keys add desfire <hex> app=<aid> key=<n> type=<t> [uid=<hex>]
nfc keys add mfp <hex> block=<4 hex> [uid=<hex>]
nfc keys ls        <i>  <kind> <****...> [fields]    then  <n> keys   |  Keys file bad line <n>
nfc keys rm <i>    Key <i> removed
nfc keys clear     Keys cleared
```

`keys ls` masks the key with one `*` per digit (S:3134). The shell can add all six key
kinds.

### Admin

`nfc admin yes <UID> <change-key|delete-file|delete-app|format> <name> ...`, only in builds with
MIFARE DESFire. The literal `yes` and the typed UID are the confirmation; the UID must match the saved
card and the card in the field. See [desfire](desfire.md).

```text
Confirmation required: nfc admin yes <UID> <operation> <name> ...
Admin refused: ...
Changed key <n> of application <aid> to <type> version <v> on UID <hex>
Changed PICC key <n> to <type> version <v> on UID <hex>
Deleted file <n> of application <aid> on UID <hex>
Deleted application <aid> on UID <hex>
Formatted the card UID <hex>: all applications and files deleted
Admin operation done on UID <hex>
Admin failed: ... | Admin aborted ...
```

The refusal and failure texts are many (S:1776-1910); only the prefixes are stable.

### Version

`mimc <app version> <build id>`, one line. The build id comes from a CMake variable; the bench
build script passes the first 12 hex digits of a hash of the mimc sources
(scripts/hw_bench.sh:401). Despite the variable's name it is not the stack's commit.

## Guards while emulating

`read`, `write`, `admin`, `ndef`, `rm` and `put` of the name being emulated are refused
(S:581). `verify` is allowed.

## Board configurations

| Configuration (apps/nfc_shell/boards) | Radios | Storage |
|---|---|---|
| nrf54l15dk_nrf54l15_cpuapp | 0: NFCT | RAM |
| nrf54lm20dk_nrf54lm20b_cpuapp | 0: ST25R3916B (SPI), 1: NFCT | LittleFS at `/nfc` |
| pn7160_lm20 | 0: PN7160 (I2C), 1: NFCT | LittleFS |
| three_radio_lm20 | 0: ST25R3916B, 1: NFCT, 2: PN7160 | LittleFS |

The two images with the ST25R (the LM20 default and three-radio) raise the model limits (Type 4
message 8192, DESFire file 2048, Classic 256 blocks, ISO 15693 8192 bytes) and enable polling
of NFC-B, F and V. The pn7160_lm20 image raises only the Type 4 and DESFire limits. An app Kconfig caps the
image size so it cannot overlap the storage partition.

## Tests

apps/nfc_shell/tests: 135 tests run the real commands through the dummy shell backend on an
image with all three emulated chips, and compare the printed text. scripts/tests/
test_shell_contract.py compares the host tools' patterns with the shell source.

## Gaps

See [code review](code-review.md): F-15 (`nfc stop` cannot interrupt a blocking command; documented).
