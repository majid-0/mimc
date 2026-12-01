<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Hardware testing: nRF54LM20 DK + ST25R3916B + NFCT + PN7160

There is one hardware-test method. `scripts/hw_run.py` runs one campaign profile of
`scripts/hw_replay/profiles.toml` on the bench under a watchdog, `scripts/hw_report.py` turns the
results into the report, and `--resume` continues an interrupted run. The report of the last full
run is `docs/hardware/RESULTS.md`. A few checks no profile automates (a phone, a real tag, a
current meter, LPCD, a Classic card with a known key) are manual cases of the same method, listed
under "Manual cases".

The bench is the **nRF54LM20 DK** (`nrf54lm20dk/nrf54lm20b/cpuapp`) with the ST25R3916B board on
SPI, the NFCT and the PN7160 (three radios stacked, see "Three-radio setup"). Manual cases also use
an **NTAG215** tag and an **Android NFC phone**.

## Setup

### What to build for which test

One script builds and flashes every image: `scripts/hw_bench.sh` (`list` prints this table;
`--help` the rest). Build first, then flash one image at a time with `--image`.

| Option | What to run | Tests it can complete |
|---|---|---|
| ST25R + NFCT (our shell on zephyr-nfc-stack's radios) | `scripts/hw_bench.sh --radio st25r build`, then `flash` (image `shell`, the only one) | HW-0, HW-1, HW-4, HW-5, HW-7..HW-11 and HW-13..HW-17 (HW-6b too, with a phone). HW-13, HW-14 and the reader half of HW-16 also need the cards listed under "Bench gaps"; HW-21 needs a Classic reader |
| PN7160 driver sample | `scripts/hw_bench.sh --radio pn7160 build` (the driver's `pn7160_shell` sample over I2C; needs `--driver <checkout of the PN7160 driver>`, west.yml has no pin for it) | None of HW-0..HW-22: it runs the driver's own sample only, and can settle the driver's open bench questions: NCI listen/field parameter IDs, TA1, the ISO-DEP status byte and the identity presented |
| PN7160 (our shell on the stack's NCI backend) | `scripts/hw_bench.sh --radio pn7160-stack build` (`apps/nfc_shell`, PN7160 on i2c21 + NFCT), then `flash`. **Wiring first:** i2c21 @ 0x28, SDA P1.08, SCL P1.09, IRQ P1.10, VEN P1.11 (P1.08 and P1.09 are the DK's push buttons 2 and 1: the image disables them, and they cannot be used while the PN7160 is wired) | HW-22 (Type A read, NFC-V, then Classic with saved keys; the items marked UNVERIFIED in its steps stay so until it runs). Superseded on the bench by the three-radio row (PN7160 on i2c22) once that image runs; kept for a PN7160-only board |
| Three radios (our shell on zephyr-nfc-stack's radios) | `scripts/hw_bench.sh --radio three-radio build`, then `flash` (`apps/nfc_shell`, ST25R on spi21 = radio 0, NFCT = radio 1, PN7160 on **i2c22** = radio 2; the one `west.yml` pin of zephyr-nfc-stack). Wiring: "Three-radio setup" below | Everything the `shell` image serves (radios 0 and 1 are unchanged), HW-22 (on radio 2) and the PN7160 pairs of HW-R |

The ST25R build prints the stack module's path and commit before it builds, and warns loudly if
the commit is not the `west.yml` pin of zephyr-nfc-stack. By default it makes a checkout of that pin in
`~/.cache/nfc-hw-bench`, so the "Setup" step below that sources `scripts/ncs-env.sh` is all the manual
commands in the steps need. `--driver <path>` uses another stack checkout.

> **The shell images run on zephyr-nfc-stack's radios**. `apps/nfc_shell` and
> `samples/clone_replay` take `nfc-radio0` to `nfc-radio2` from the stack's own chip nodes: the
> ST25R3916B (`st,st25r3916b`, `boards/overlays/nfcs_lm20_dk_st25r.overlay`), the board's `nfct`
> node (`nordic,nrf-nfct-v2`) and the PN7160 (`nxp,pn7160`, NCI backend), all from the one stack
> module at the `west.yml` pin. The ST25R wiring: `spi21` on P1.03–P1.05, CS P1.14,
> IRQ P1.12; overlay `boards/overlays/st25r3916b_lm20_spi21.overlay`.
> `docs/hardware/SUPPORT.md` and `support-matrix.toml` are generated from evidence files (see
> "Support matrix"): a run on the stack's radios counts only once it is written into an evidence
> file.

### Three-radio setup

One `apps/nfc_shell` image with all three radios (`scripts/hw_bench.sh --radio three-radio`,
image `three-radio`; `apps/nfc_shell/boards/three_radio_lm20.{overlay,conf}`, radios from
`boards/overlays/nfcs_lm20_dk_readers.overlay` with the NFCT as radio 1 and the PN7160 as radio 2):

| Alias | Node (`nfc radios` name) | Chip and bus | Pins |
|---|---|---|---|
| `nfc-radio0` | `st25r@0` | ST25R3916B, `spi21`, 4 MHz | SCK P1.03, MOSI P1.04, MISO P1.05, CS P1.14, IRQ P1.12 |
| `nfc-radio1` | `nfct@d6000` | SoC NFCT | antenna pads P1.01/P1.02 |
| `nfc-radio2` | `pn7160@28` | PN7160, `i2c22` @ 0x28, 100 kHz, internal pull-ups | SDA P1.08, SCL P1.09, IRQ P1.10, VEN P1.11 |

The names are the devicetree device names of the stack's chip nodes.
`scripts/hw_replay/boards.toml` carries the same
names and the shell's port: **the DK's shell is the second J-Link VCOM** (`/dev/tty.usbmodem<serial>3`
on this DK, `scripts/nfc_console.py`'s default), not the first.

- The PN7160 is on `i2c22`, not `i2c21`: `i2c21` is `spi21`'s peripheral (0xc7000), so a PN7160 on
  `i2c21` can never coexist with the ST25R. `i2c22` (0xc8000) is unused on the DK.
  Wiring verified on 2026-11-17.
- P1.08 and P1.09 are DK push buttons 2 and 1: the image disables both button nodes.
- Indexes 0 and 1 are those of the default DK image, so every HW step that names radio 0 or 1
  runs unchanged on this image. The PN7160 is in this image only, under the stack's NCI backend
  (`CONFIG_NFC_STACK_NCI_BACKEND`, with the TAG-CMD interface for Classic).
- What each radio does (`nfc radios`, `nfc info <r>` and `hw_replay --list` on the flashed image
  show it): the ST25R polls A, B, F and V and listens on NFC-A. It also listens on NFC-F (FeliCa
  emulation by the ST25R, HW-16 and the replay's FeliCa pairs) with
  `CONFIG_NFC_STACK_ST25R3916_LISTEN_F`, which the DK images set: the stack says that chip's NFC-F
  listen has run on the emulated chip only; on this bench the PN7160 reads it (2026-11-30). The ST25R emulates 3A and NTAG/Ultralight as a frame card and
  reads Classic. The NFCT emulates MIFARE Classic (needs `CONFIG_NFC_STACK_NFCT_SELRES_RFU`, set).
  The PN7160 polls NFC-A, NFC-B, NFC-F and NFC-V on the stack's NCI backend (its reads of NFC-B,
  NFC-F and NFC-V cards are HW-22 step 7, HW-29 and HW-30), and listens on NFC-A and NFC-B at the
  APDU level: it emulates the ISO-DEP type A cards and a 4B card. A 3B card is emulated by no radio.
  Frame-level type A and type B cards on the PN7160 are not emulated (the stack's `ce.h`).
- **The PN7160 states its caps in `nfc radios`** (ready, with listen on NFC-A and NFC-B at APDU):
  the stack reaches the chip through its NCI backend only, so mimc states them for it
  (`mimc_run_caps()`). `hw_replay` plans the PN7160 pairs from them and `boards.toml` has radio 2
  enabled.
- Both IRQ lines are on `gpio1` (P1.10, P1.12): each takes one of `gpiote20`'s 8 channels
  (edge to active).
- Antennas: the PN7160 antenna lies on the ST25R antenna, which lies on the DK's NFCT antenna.
  All three hear each other, so run **one pair at a time with the third radio idle**:
  `nfc stop` stops every radio of the board, and `scripts/hw_replay.py` sends it to every board
  before each pair.

**First check after flashing**: `nfc radios` prints the header `idx  name  ready  caps`, then one
line per radio, each `ready`:

- `0  st25r@0`: poll on A, B, F and V at RAW; listen on A and on F at RAW (F with
  `CONFIG_NFC_STACK_ST25R3916_LISTEN_F`, set in the DK images), with the SET_UID and HW_ANTICOLL
  features;
- `1  nfct@d6000`: no poll; listen on A at RAW, with SET_UID and HW_ANTICOLL;
- `2  pn7160@28`: poll on A and B at FRAME and APDU and on F and V at FRAME; listen on A and B at
  APDU, with SET_UID and HW_ANTICOLL.

A missing line 2 means the wrong image. `nfc info <r>` lists the protocols per radio, read and
emulate (`hw_replay.py --list` prints them). `nfc scan 0 3` on the empty antenna ends
`No card found (3 s)`.

**Pairs the three-radio image adds** (HW-R plans them from the caps; every pair with cases passed in the bench run of 2026-11-30, `docs/hardware/RESULTS.md`):

| Card (emulates) | Reader | What | Status in this image |
|---|---|---|---|
| NFCT (1) | PN7160 (2) | every NFCT emulation (3A, NTAG/Ultralight, 4A, Type 4, MIFARE DESFire, EMV, Aliro) | runs |
| ST25R (0) | PN7160 (2) | ST25R listen A emulations | ISO-DEP family and EMV (4A, Type 4, DESFire, Aliro, EMV): planned from the caps (replay, `--generations`, `--pingpong`; PASS-EXPECTED with the ISO-DEP rules); `docs/hardware/RESULTS.md` holds the last full run |
| ST25R (0) | PN7160 (2) | ST25R listen F (FeliCa Lite, Standard): the PN7160 reads at FRAME (HW-28) | planned from the caps (PASS-EXPECTED with the FeliCa rules): `nfc info 0` says `FeliCa ... emulate:yes` with `CONFIG_NFC_STACK_ST25R3916_LISTEN_F`, set in this image. A FeliCa card starts on the emulated chip and the chip layer's reader model gets its SENSF_RES and a Lite block (`mimc.nfcs_families.sessions.listen_f`); on hardware the PN7160 reads it (bench 2026-11-30: 5 of 5 in `functional`, 51 of 51 in `stress`) |
| PN7160 (2) | ST25R (0) | PN7160 Type 4 card emulation over NFC-A (`nfc emulate <t4> 2`, `nfc read x 0`) | planned from the caps: 4A, Type 4, DESFire, Aliro, EMV (replay, `--generations`, `--pingpong`; PASS-EXPECTED with `pn7160-listen-fsci-8`, `pn7160-listen-rid-random`) (listen A, HW-25/HW-26); `docs/hardware/RESULTS.md` holds the last full run |
| PN7160 (2) | ST25R (0) | PN7160 4B card emulation over NFC-B (`nfc emulate <4b> 2`, `nfc read x 0`; listen B, HW-34) | planned from the caps (`nfc info 2` says `ISO14443-4B  read:yes  emulate:yes`); passes (bench 2026-11-30): the card is found and read, its Protocol info difference covered by the rule `pn7160-listen-4b-protocol-info` |
| ST25R (0) | PN7160 (2) | 3B, 4B | none: the ST25R listens A and, with `CONFIG_NFC_STACK_ST25R3916_LISTEN_F`, F only; PN7160 poll B is checked on the emulated tiers and with a real NFC-B card (HW-30) |
| ST25R / NFCT | PN7160 (2) | 15693, SLIX | none: no radio here emulates V; the PN7160 reads real V tags (HW-22 step 7, HW-29) |
| PN7160 (2) | any | FeliCa, 3B, 15693 emulation | none: the PN7160 listens A and B at APDU only (an NCI controller takes no frame kind, so no T2T, Classic or T3T card emulation on it; the stack's `ce.h`) |
| PN7160 (2) | NFCT (1) | none: the NFCT does not poll | - |

### One-time host setup

```bash
cd <this repo>
REPO=$PWD
source scripts/ncs-env.sh          # NCS v3.4.1; sets ZEPHYR_BASE, NCS_ROOT, PATH
```

`scripts/hw_bench.sh` makes the zephyr-nfc-stack checkout at the `west.yml` pin by itself; nothing
else is cloned by hand.

Serial console: the DK's shell UART, 115200 8N1. On the DK of this bench it is the **second**
J-Link VCOM (`/dev/tty.usbmodem<serial>3`; the first, `...1`, gives no shell answer), e.g.
`screen /dev/tty.usbmodem<serial>3 115200` (macOS) or `minicom -D /dev/ttyACM1 -b 115200`.
`<tty>` below is that device.

### HW-0 Wiring

Wire the ST25R board to the DK as `boards/overlays/st25r3916b_lm20_spi21.overlay` says:

| ST25R signal | DK pin | Note |
|---|---|---|
| SCK | P1.03 | `spi21`, SPI mode 1 |
| MOSI | P1.04 | |
| MISO | P1.05 | |
| CS (BSS/NSS) | P1.14 | active low, CS setup/hold 1000 ns |
| IRQ | P1.12 | `GPIO_ACTIVE_HIGH` |
| GND, VDD | GND, VDD | check the ST25R board's supply range against the DK's VDD |

`spi-max-frequency` is 4 MHz (within the binding's 5 MHz at any I/O supply; at 8 MHz the chip read IC 0x00 after most flashes, bench 2026-11-28). `spi21` shares its
peripheral with `i2c21`: no image can hold a PN7160 on `i2c21` too.

Also:
1. PN7160 shield **disconnected** for the steps that use the `shell` image (the three-radio image has it on `i2c22`).
2. The DK's own NFC antenna on its NFC connector (NFCT pads P1.01/P1.02).
3. For loopback steps (HW-8): the ST25R antenna 1–3 cm over the DK's NFC antenna,
   parallel, fixed in place (tape). For phone/tag steps keep the two antennas at least 10 cm
   apart, or the ST25R field wakes the NFCT.
4. Check on this DK revision that P1.03–P1.05, P1.12 and P1.14 reach the header the ST25R
   board is wired to, and that the P1 IO level matches the ST25R board's IO level.
   **Pass:** both true; note the DK revision and IO voltage with the result.

### HW-1 Flash and boot

```bash
cd "$REPO"
west build --no-sysbuild -b nrf54lm20dk/nrf54lm20b/cpuapp apps/nfc_shell -d build-lm20-shell
west flash -d build-lm20-shell
```

**Pass (build):** the build ends linking `zephyr/zephyr.elf`, and
`grep -E 'nfc-radio[01] = |spi-max-frequency = < 0x3d0900 >' build-lm20-shell/zephyr/zephyr.dts`
prints three lines: `nfc-radio0 = &st25r;`, `nfc-radio1 = &nfct;` and the 4 MHz
`spi-max-frequency` of `st25r@0` (see the wiring section above for why 4 MHz).

Then in the console (reset the DK):

| Command | Pass |
|---|---|
| (boot log) | no `<err>` lines at boot |
| `nfc radios` | the header `idx  name  ready  caps`, then exactly 2 lines: `0  st25r@0  ready  poll:A[RAW] B[RAW] F[RAW] V[RAW]  listen:A[RAW] F[RAW]+SET_UID+HW_ANTICOLL` and `1  nfct@d6000  ready  poll:-  listen:A[RAW]+SET_UID+HW_ANTICOLL` (device names = the devicetree names of the stack's chip nodes; index = alias `nfc-radio0` / `nfc-radio1`). The F in the listen caps of radio 0 is `CONFIG_NFC_STACK_ST25R3916_LISTEN_F`, set in the DK images. The shell prints only the SET_UID and HW_ANTICOLL feature names; the ST25R's caller-parity and LPCD bits are not in the text |
| `nfc info 0` | `Radio 0: st25r@0 ready`, `poll: A[RAW] B[RAW] F[RAW] V[RAW]`, `listen: A[RAW] F[RAW]`, `features: SET_UID HW_ANTICOLL`, `max frame: 256` (the smaller of `CONFIG_NFC_STACK_CE_FRAME_MAX`, 256 in the DK images, and the radio's NFC-A frame of 512: the frame the stack's ISO-DEP card receives, so the most an emulated card of that radio announces in T0), then one row `<name>  read:<yes\|no>  emulate:<yes\|no>` per protocol the image builds (all 13 in the default DK conf). `read:yes  emulate:yes`: `ISO14443-3A`, `NTAG/Ultralight`, `ISO14443-4A`, `Type 4 Tag`, `Mifare DESFire`, `EMV`, `Aliro` (followed by `  (CSA Aliro 1.0 (26-42802-001))`) and `FeliCa` (the NFC-F listen of this chip has run on the emulated chip only: unverified on hardware). `read:yes  emulate:no`: `Mifare Classic`, `ISO14443-3B`, `ISO14443-4B`, `ISO15693-3`, `SLIX` (the ST25R has no caller parity on listen, and listens on NFC-A and NFC-F only). The listen F caps and the FeliCa row are what the caps give, not yet seen on a flashed image |
| `nfc info 1` | `Radio 1: nfct@d6000 ready`, `poll: -`, `listen: A[RAW]`, `features: SET_UID HW_ANTICOLL`, `max frame: 255` (the NFCT's own NFC-A frame, below `CONFIG_NFC_STACK_CE_FRAME_MAX`), then the same protocol rows with `read:no` everywhere; `emulate:yes` for `ISO14443-3A`, `NTAG/Ultralight`, `ISO14443-4A`, `Type 4 Tag`, `Mifare DESFire`, `EMV`, `Aliro` and `Mifare Classic` (SEL_RES 08h, `CONFIG_NFC_STACK_NFCT_SELRES_RFU`); `emulate:no` for the rest |
| `nfc ls` | empty on the first boot after a full erase (`west flash --erase` once if unsure) |

The first `nfc scan 0` is the first use of the ST25R after flashing (each image brings the ST25R
up on its own first use). **Pass:** no `-EIO` (`Scan failed: -5 (EIO)`), `No card found (10 s)`
with nothing on the antenna.

## Run a profile

Build and flash the three-radio image (`scripts/hw_bench.sh --radio three-radio build`, then
`flash`), check `nfc radios` lists the three radios ready, then run one profile under the wrapper
(`<results>` is a directory of your choice outside the repository, here and below):

```bash
source scripts/ncs-env.sh
python3 scripts/hw_run.py --results <results>/smoke -- --profile smoke
```

`--results DIR` must be a fresh directory. The wrapper holds the Mac awake, watches the run,
writes `run.<n>.json` and `DIR/report.md` at the end, and exits with a verdict (below).

### Profiles

The shipped profiles are in `scripts/hw_replay/profiles.toml`; a stage maps one-to-one onto the
CLI flags of the same name and writes its results to `DIR/<stage id>/`. `--profiles FILE`
selects another file. The seven profiles:

| profile | stages | budget |
|---|---|---|
| `smoke` | one read per family, one NTAG215 write | 5 min |
| `functional` | every read and write case once (with refusals), ping-pong 10, generations 3 | 45 min |
| `stress` | every read x5, the sample sets x30, ping-pong 100, generations 20 | 270 min |
| `soak` | one 90 min loop: the sample reads plus the NTAG215 write, `kernel uptime` per loop | 95 min |
| `known-rates` | the known K-F1 writes (kept out of `stress`) and the 4B read | 40 min |
| `cards` | attended: clone the cards into `cards/`, then replay every committed card (see "Cards") | 60 min |
| `verify` | the `functional` reads and writes, then every committed card replayed and verified | 75 min |

Plan a profile without hardware (the capabilities file comes from an earlier `--list` or run):

```bash
python3 scripts/hw_replay.py --profile smoke --dry-run --caps <results>/stress/reads-x5/capabilities.json --results out/smoke
```

Each stage prints its planned non-SKIP case count and IDs, and `out/smoke/campaign.json` records
the plan. Run it on the bench under the wrapper:

```bash
python3 scripts/hw_run.py --results <results>/smoke -- --profile smoke
```

The wrapper forwards `--resume` to the stage runner, so an interrupted campaign continues with
`python3 scripts/hw_run.py --results DIR --resume -- --profile soak`. The pass criteria are under "The report".


Which old checklist steps each profile now covers:

| profile | covers |
|---|---|
| `smoke`, `functional`, `stress` | the replay matrix of every fixture (card radio x reader radio, "Stage runner reference" below), ping-pong and generations, the emulated write cases with refusals (HW-W1, HW-W2, the automated part of HW-W4 and HW-W5), the PN7160 pairs (HW-22 emulated, HW-27 and HW-34 pairs) |
| `soak` | a long mixed loop with the uptime and reset check |
| `known-rates` | the known K-F1 write rate (its writes kept out of `stress`) and the 4B read rate |
| `cards`, `verify` | the committed real cards, cloned (attended) and replayed |

### Cards

`cards/` holds the dumps of real cards (`<label>.nfc`, secrets stripped) and one
`<label>.card.toml` of evidence per card; keys stay in the git-ignored `keys.local.toml`. The
rules of the directory are in [cards/README.md](../../cards/README.md) and the list of personal
cards that never ship is in [docs/CARD_PRIVACY.md](../CARD_PRIVACY.md).

The attended run clones the cards (an operator puts each card on the readers when asked) and then
replays every committed card. `hw_run.py` refuses a stage that needs an operator unless
`--attended` is given:

```bash
python3 scripts/hw_run.py --attended --results <results>/cards-1 -- --profile cards
```

The unattended verification of the committed cards, after the reads and writes of `functional`:

```bash
python3 scripts/hw_run.py --results <results>/verify-1 -- --profile verify
```

A new card by hand (plan it first with `--dry-run`, then drop `--dry-run` and give `--results DIR`):

```bash
python3 scripts/hw_replay.py --mode cards-clone --cards <label> --card-type "<protocol>" --dry-run
```

Put the keys of a keyed card in `cards/keys.local.toml` before cloning or replaying it.

- `--cards-record`: with `--mode cards-replay`, write the `[[replay]]` tables of each `card.toml`
  (every profile with `evidence = true` does this for its replay stage).
- `--cards-pull LABEL --from DIR --pair CARD:READER`: take the changed device copy a replay kept
  back into the dump.
- `--cards-update`: replace the files of a label that already exists.

Check the directory:

```bash
python3 scripts/check_cards.py
```

### The run wrapper (`hw_run.py`)

`python3 scripts/hw_run.py [options] --results DIR -- <hw_replay args>` runs one child under a
watchdog and appends its output to `DIR/run.log`. The wrapper appends `--results DIR` to the child
arguments. Options: `--wall-max-min 600`, `--awake-max-min 480`, `--stall-min 10`, `--tick-s 5`,
`--drift-s 2`, `--gap-s 30`, `--term-grace-s 60`, `--resume`, `--no-preflight`,
`--attended`, `--board-file PATH --holder NAME`, `--expect-sha SHA`, `--port` (default: `NFC_DK_PORT_<ID>` of the first `[[board]]`, else its
port in `scripts/hw_replay/boards.toml`), `--min-free-gb 2`, `--child CMD` (the default is the
`hw_replay.py` next to `hw_run.py`).

Sleep: a wall/monotonic drift above `--drift-s` (the monotonic clock pauses in macOS sleep) or a
wall gap above `tick + --gap-s` is a sleep window; slept time is excluded from the awake total and
the stall timer. A `run.log` unchanged for `--stall-min` awake minutes gets SIGINT, then SIGTERM
after `--term-grace-s`. The wall and awake caps send SIGINT the same way; a second signal to the
wrapper kills the child at once. The wrapper holds `caffeinate -ims -w <child pid>`, prints one
status line per minute (`hw_run <hh:mm> awake <m> min, slept <m> min, log +<bytes>`), writes
`run.<n>.json` (see the schema) and runs `hw_report.py` at the end; `report_rc` records the
report's exit code (0 unless the report's own verdict is FAIL, then 1; 2 for a usage or write error) and never changes the verdict.

Verdicts and exit codes:

| verdict | exit | meaning |
|---|---|---|
| `completed` | the child's rc | rc 0/1/3/4 with complete results (rc 3 always counts) |
| `refused` | 64 | a preflight check failed; nothing started |
| `capped-wall` | 65 | the wall cap was reached |
| `capped-awake` | 66 | the awake cap was reached |
| `stalled` | 67 | `run.log` did not grow for the stall limit |
| `host-slept` | 68 | a cap or stall within 2 ticks after a sleep window |
| `crashed` | 69 | any other child rc, a missing/partial result, or a wrapper failure |

The preflight refuses (exit 64, reasons in `run.<n>.json` `refused`) when the results dir is not
fresh (or `--resume` has no `campaign.json`), the worktree is not a clean git repo at
`--expect-sha`, the board file's holder does not hold the hardware, `lsof` reports the port busy,
`caffeinate`/`pmset`/`west` or pyserial are missing, the machine is on battery, a conformance
stage has no `build-hw/three-radio` or no `[conformance].test_root` in the tree, or the disk is below `--min-free-gb`. A run with a
`cards-clone` stage (`--profile cards`, `--mode cards-clone`) is refused without `--attended`,
also under `--no-preflight`; with `--resume`, stages that are already `complete` do not count.
`--no-preflight` skips every other check; `--expect-sha ""` is rejected.

### Stage runner reference (`hw_replay.py`)

A profile stage replays every fixture card file (`mimc/tests/fixtures/**/*.nfc`) through every capable
(card radio, reader radio) pairing on the connected boards and checks the read-back against
the source. It is a black-box test: `scripts/hw_replay.py` only types `nfc ...` shell commands
on the serial console and reads the printed lines. It touches no internal API, so it keeps
working whatever radio layer sits under the shell.

**Setup.** `source scripts/ncs-env.sh` (gives pyserial and Python 3.11+). Edit
`scripts/hw_replay/boards.toml`: one `[[board]]` per DK (serial port, baud), its radios
(index, name), and the `[coupling]` block (radios of one board are coupled by default; add
`groups` for a card board sitting on a reader board, `isolate` for pairs that cannot hear each
other). The shipped file holds a placeholder serial port (`/dev/tty.usbmodem<serial>`): give
your DK's port in the environment, `export NFC_DK_PORT_DK0=/dev/tty.usbmodem...` (one
`NFC_DK_PORT_<ID>` per board id; `ls /dev/tty.usbmodem*` lists them), so that no local serial
number is committed. `hw_replay.py` and `hw_run.py` read it. A new board, a PN7160 or a second DK
is a config change only. The shipped file lists
the three-radio image's radios (`dk0/2` = `pn7160@28`, enabled; all three coupled: the antennas are
stacked); set `enabled = false` on radio 2 for a two-radio image. The tool runs one pair at a
time: before each case it sends `nfc stop` to the pair's boards and to every other board, so
no third radio is active. Capabilities are not in
the file: they come from `nfc radios` and `nfc info <r>` at run time (`read:yes/no`,
`emulate:yes/no` per protocol row, plus `max frame`). The protocol of a fixture is its
`Device type` (older names such as `NTAG215` are mapped in `rules.toml`).

```bash
source scripts/ncs-env.sh
python3 scripts/hw_replay.py --list --results out/hwr          # discovered radios and protocols
python3 scripts/hw_replay.py --dry-run --caps out/hwr/capabilities.json   # plan, no serial
python3 scripts/hw_replay.py --results out/hwr                 # the whole matrix
python3 scripts/hw_replay.py --results out/hwr --only 'ultralight/*' --pair dk0/1:dk0/0
```

Options: `--only GLOB` (repeatable, matched on the path under `mimc/tests/fixtures` or the file
name), `--pair CARD:READER` (radio refs `board/index` or `board/name`), `--board ID`,
`--read-timeout S`, `--repeat N`, `--manual-reader ID`, `--manual-card ID`, `--generations N`,
`--pingpong N`, `--write`, `--conformance`, `--conformance-logs DIR`, `--no-dedupe` (by default a
fixture with the same content as an earlier one is skipped), `-v` (commands to stderr; key
values are always redacted).

**What one case does.** Clean up (`nfc stop`, `nfc rm`), `nfc put` the fixture, `nfc cat` it as
the canonical source, add the keys the fixture itself carries (below), `nfc emulate` on the
card radio, `nfc read` on the reader radio, `nfc stop`, `nfc cat` the read-back and the
emulated card, then always stop, remove both cards and the keys it added and check with
`nfc ls` / `nfc keys ls` that nothing is left. Each step has its own timeout; a step that fails
or times out gives an ERROR / FAIL-READ row and the recovery still runs.

**Keys.** Classic keys (Key A / Key B of each readable sector trailer), the MIFARE Ultralight C key
(pages 44..47) and the NTAG21x password (every NTAG21x whose file holds the PWD page) are taken from the
fixture file alone, scoped to the card's UID, added with `nfc keys add` and removed afterwards.
There is no dictionary and no default key list. Key values are never printed or written.

**Verdicts.** `PASS`: read-back identical. `PASS-EXPECTED`: it differs, and every difference
is covered by a rule in `scripts/hw_replay/rules.toml` (each rule states its reason and source
in the code). `FAIL`: a difference no rule covers, or something left on the device.
`FAIL-READ`: `nfc read` reported an error or no card. `ERROR`: put, emulate, cat or a step
timeout. `SKIP`: no capable coupled pair, a duplicate fixture, or not a card file. The card
side is checked too: after `nfc stop` the emulated card may differ from its source only where a
rule says so (the NFC counter rising).

**Parties.** A party is anything that can be one end of a replay. Board radios are found by
discovery; manual parties are declared in `boards.toml`.

| Party | Role | Where it comes from | Run with |
|---|---|---|---|
| NFCT (`nfct@d6000`) | card only | `nfc info`: `emulate:yes`, `read:no` | always |
| ST25R3916B (`st25r@0`) | card and reader | `nfc info` per protocol | always |
| PN7160 | card and reader | `nfc info` per protocol | always, once it is in `[[board.radio]]` |
| Phone, commercial reader (`[[manual_reader]]`) | reader only, manual | `reads = [...]` in the config | `--manual-reader phone` |
| Physical tag (`[[manual_card]]`) | card only, manual | `protocol = ...` in the config | `--manual-card tag213` |

**How to add a party, a card or a suite.**
- A new real tag: one `[[manual_card]]` (`id`, `protocol` as `nfc info` names the row, optional
  `label`, `uid`, `reference`). Run it with `--manual-card <id> --repeat N`.
- A new write-mode fixture: it is picked up when its type is in `rules.toml` `[write.ultralight.last_user_page]`. A new `--write` case: add the fixture path to `[write].fixtures`; a card type other than NTAG21x
  needs a blank-target derivation in `blank_target()`.
- A radio on a known board (a PN7160 on the DK, say) is one more
`[[board.radio]]` entry. A second DK is one more `[[board]]` block; add a `[coupling]` group
(`["dk0/1", "dk1/0"]`) for each pair of antennas that face each other, because radios of
different boards are not coupled by default. A phone is a `[[manual_reader]]` with its `id` and
`reads` list (protocol rows as `nfc info` names them, for example `"NTAG/Ultralight"`,
`"Type 4 Tag"`, `"FeliCa"`); edit the list per phone. A tag is a `[[manual_card]]` with `id`,
`protocol`, an optional `label` and an optional `reference` (a `.nfc` file you name). No code
change in any case.

**Manual reader.** Without `--manual-reader` every (card radio, phone) pair is listed as
`SKIP: needs operator`. With `--manual-reader phone` (or `all`) the tool emulates the fixture
on the card radio, prints what the phone should show (product type, UID, ATQA/SAK, the NDEF
records decoded from the file) and asks `pass / fail / skip` on stdin, then a note. The answer
and note go into the report row; end of input counts as skip. Use `--only` and `--pair
dk0/1:manual/phone` to keep the session short.

**Manual card (real tag).** With `--manual-card ntag213` (or `all`) the tool asks you to put the
tag on each board reader that can read its protocol, one by one (Enter, or `skip`). Each reader
reads it `--repeat N` times (default 1) with `nfc read`. Every read is compared with the previous
good read, so readers are compared with each other and with their own earlier reads; only rules
with `side = "cross"` (a rising counter, never a falling one) excuse a difference. If
`reference` names a file, each read is also compared with it, and that file's keys (and only
those) are used. One row per reader: `PASS`, `PASS-EXPECTED`, `FAIL` or `FLAKY` (passes/N). A
real NTAG213 read by the ST25R and by the PN7160 must match. `boards.toml` carries the bench
tags as `[[manual_card]]` entries (NTAG213, ST25TN01K, three ISO 15693 tags, DESFire EV2 4K);
the UID is a label for the operator, not a check.

**Ping-pong.** `--pingpong N` (N >= 2) adds, for every replay case (card A, reader B), a chain
that swaps the roles each hop: A emulates the fixture and B reads copy 1; B emulates copy 1 (it is
`nfc put` on B's board) and A reads copy 2; A emulates copy 2 and B reads copy 3; ... N hops.
Copy k+1 must equal copy k unless a rule with `side = "pingpong"` covers the difference
(shipped: `pp-nfc-counter-rises`); the last copy against the source takes the reader rules and
the pingpong rules (for example `isodep-ta1-106`, and `pn7160-listen-fsci-8`, which is scoped to
the PN7160 with `card_names`). Both radios must read and emulate the type; otherwise the row is
SKIP "ping-pong needs both radios to read and emulate". It works for any two coupled radios,
on one board or two; keys from the fixture are added on both boards and removed afterwards.
Start it from either side with `--pair`:

```bash
python3 scripts/hw_replay.py --results out/pp-st --pingpong 4 --pair dk0/0:dk0/2   # A = ST25R
python3 scripts/hw_replay.py --results out/pp-pn --pingpong 4 --pair dk0/2:dk0/0   # A = PN7160
```

A NTAG21x copy whose counter was readable rises a few counts per hop; over many hops the last
copy against the source can exceed `ul-nfc-counter-increments`' margin of 4: that row then FAILs
on `Counter 2` only, and the hop rows show whether each step stayed within `pp-nfc-counter-rises`.

**Generations.** `--generations N` (N >= 2) adds, for every replay case, a chain: emulate the
source, read it to copy 1, emulate copy 1 (it is `nfc put` on the card board), read it to
copy 2, and so on to copy N. Copy k+1 must equal copy k exactly. A difference is a FAIL unless a
rule with `side = "generation"` covers it; the shipped `rules.toml` has one, `gen-nfc-counter-rises` (the NFC counter may rise by a few fields per generation, never fall). Add one only for a
legitimate consequence of a page the copy cannot hold (with its reason); a wrongly built copy
is a product bug and stays a FAIL. The keys of the source fixture are used for every
generation, so the reader authenticates the same way each time. Generation 1 against the source
is the normal replay row.

NTAG215 (`flipper_ours/Ntag215.nfc`, counter PWD-protected): read without the password, the
counter is not readable and stays 0 in every copy, and the copy keeps `Pages read: 133`
(`mf_ultralight_poller.c` h_counters / h_default_pass); read with it, the copy carries the
counter and the next read of the copy sees it one higher per generation, because the listener
counts every field (`mf_ultralight_listener.c` mimc_counter). A copy made without the password
cannot authenticate (`pwd_known`, `mf_ultralight_listener.c`): it never reads the counter back.

**Write cases.** `--write` (fixtures listed under `[write]` in `boards.toml`) is prepared for
the shell command `nfc write <name> <radio> [timeout]`. The card radio emulates a blank copy of
the target (NTAG21x: user pages 4..`Pages total`-6 zeroed), the reader radio writes the fixture
to it, `nfc stop` saves the card back, and the saved card's `Page n` fields are compared with
the fixture by data page. If `nfc help` lists no `write`, every write case is `SKIP: needs nfc
write`. The result-line patterns (`ok`, `fail`) are in `[write]`; align them when the command
lands.

#### Write mode (`--mode write`)

`--mode write` replaces the replay: for every Type 4 fixture with a message (below), every Classic fixture with data blocks and keys (below) and every Ultralight-family fixture of a writable type
(Origin, UL11, UL21, NTAG213, NTAG215, NTAG216; the last user page of each is in
`rules.toml` `[write.ultralight.last_user_page]`) and every coupled pair (card radio
emulates, reader radio has `write:yes` for the protocol in `nfc info`), one case:

1. The **target** is the fixture with its data pages (4..last user page) set to `00 00 00 00` and its
   lock bytes cleared (a card with lock bits is refused, and the library never writes them);
   everything else (pages 0..3, configuration, PWD, PACK, counters) is the fixture's.
2. Card board: `nfc put hwrtgt` (the target), `nfc emulate hwrtgt <card radio>`. Reader board:
   `nfc put hwrsrc` (the fixture) and the fixture's own keys (`nfc keys add`, scoped to its UID,
   removed afterwards; no key value is printed or written to a report).
3. Reader: `nfc write hwrsrc <reader radio> <timeout>`. Its result line is matched against
   `Wrote hwrsrc to ...: pages 4..N, verified`; `Write refused`, `Write failed`, `Write aborted`,
   `No card found`, `Cannot write` and `Write not supported` end the case as **FAIL-WRITE**.
4. `nfc stop` on both boards, then `nfc cat hwrtgt` on the card board (the card saved back:
   `hwrtgt updated by reader` is expected).
5. Verdict: the data pages equal the fixture's and every other key equals the target's: **PASS**;
   the only other differences are covered by the emulation rules (the NFC counter, ATQA / ATS):
   **PASS-EXPECTED**; any other difference, a data page that differs, or a page written outside
   the data pages (a configuration, lock or serial page): **FAIL**.

`--write-refusal` adds, per case, the refusal check: the target has a UID whose last byte is one
higher (BCC0, BCC1 and pages 0..2 recomputed) and holds data the file does not, so NW-2 (a blank
card, or one that already holds the file, is written whatever its UID) refuses it for the UID:
Ultralight, the write target (data pages zero, lock bytes clear) with page 5 changed from the
file's; Type 4, the file's message with its last byte changed; Classic, the file itself. The reader must
print `Write refused: card UID ...`, `nfc stop` must not report `updated by reader`, and
`nfc cat hwrtgt` must equal the target (**PASS**; written anyway: **FAIL**).

**Type 4.** The target is the fixture with `NDEF Data Size: 0` (no `NDEF Data` line); the identity
and the ATS are the fixture's. The reader runs `nfc write hwrsrc <radio>` (no keys); the line is
`Wrote hwrsrc to Type 4 Tag UID ...: NDEF N B, verified`. After `nfc stop` the saved card's `NDEF Data
Size` and `NDEF Data` must equal the fixture's (**PASS**); the other keys equal the target's except the
ATS rules reads already use (**PASS-EXPECTED**). The refusal case uses the fixture's UID with its last
byte one higher and the message kept: `Write refused: card UID ... and the card's NDEF is not empty`.

**MIFARE Classic.** A Classic fixture with at least one data block and keys in its trailers
(`classic/MfClassic_1K_4b.nfc`, `Mini`, `4K`) is a write case on a pair where the card radio emulates
Classic (the NFCT radio, listen custom parity on) and the reader radio has `write:yes` for it (ST25R,
PN7160). The target is the fixture with every data block (not block 0, not a trailer) set to zero;
block 0, the trailers and the `??` blocks are the fixture's. The reader board gets the fixture's own
keys (`nfc keys add classic <12 hex> <uid hex>`, removed afterwards) and runs `nfc write hwrsrc <radio>`;
the line is `Wrote hwrsrc to Mifare Classic 1K UID ...: N blocks written, verified`. After `nfc stop` the
saved card's data blocks must equal the fixture's (**PASS**); block 0 and the trailers must be the
target's (a write there is **FAIL**). The refusal case changes the last UID byte and block 0 (and its
BCC) and expects `Write refused: card UID ... (Classic: the same card only)`.

Only **emulated** cards are written by the tool. A real tag is never written by it: writing one
is a manual step (type `nfc write <name> <radio>` yourself, on a tag you own), and only with the tag owner's consent. `--dry-run --caps capabilities.json` prints the plan (`write` per radio is
in `capabilities.json` from `nfc info`).

```bash
python3 scripts/hw_replay.py --mode write --results out/hww                # blank copies
python3 scripts/hw_replay.py --mode write --write-refusal --results out/hww
python3 scripts/hw_replay.py --mode write --dry-run --caps out/hwr/capabilities.json
```

**Conformance.** No conformance suites are configured: `boards.toml` has no `[conformance]` table, there is no `conformance` profile; `conformance.toml` stays as the runner's data file. The `--conformance` flags of the stage runner remain, and the `hw_run.py` preflight refuses a conformance run because `[conformance].test_root` is not set.

**Flakiness.** `--repeat N` runs every board case N times. A case that passes only some of
the runs is `FLAKY` (exit code 1) and the table shows passes/N.

**Rule scope.** The "partial read" rules (`ul-unauth-pages-read-minus-2`,
`ul-partial-read-without-key`, `ul-pages-beyond-read`) apply only to a fixture that is
protected (AUTH0 below the card end with PROT or a PWD-protected counter, or Ultralight C) and
whose file carries no key; the minus-2 rule only to NTAG213/215/216 and `beyond_pages_read` only
from the source AUTH0 up. An unprotected card, or one authenticated with the file's key, that
reads back short is a FAIL. The counter allowances (+4 on the same card, +8 between readers) are
margins, not derived numbers.

**Put check.** The board's own copy after `nfc put` is compared with the fixture file by field.
Data fields (Page, Block, UID, ATS bytes, counters, passwords) must be unchanged or the case
FAILs; header rewrites (Version, Device type naming) are listed as `put-check` notes.

**Exit codes.** 0 all executed cases passed; 1 a FAIL, FAIL-READ, ERROR or FLAKY row, or a
conformance FAIL / ERROR / unexpected SKIP; 3 a
configured radio is missing or not ready (set `enabled = false` to leave one out), or a board's
serial port fails while the radios are discovered (`PROBLEM cannot talk to the boards: ...`); 4 no case
was executed (a wrong `--only` / `--pair`, no capable coupled pair, or every row skipped). Cleanup
(stop, rm, keys rm, leftover check) runs after any error and on Ctrl-C, and the partial report is
still written.

**Output.** `<results>/report.md` (a summary of passes per party pair, then one table per
section: replay, generations, real cards, writes, conformance; discovered radios; rules
applied), `results.json` (the same, machine readable: `sections`, `summary` and the flat
`results` list) and `capabilities.json`. The exit code is 1 if any row is FAIL, FAIL-READ or ERROR. Report values
are shown only for header fields (UID, ATS bytes, counters); page, block and password data
shows "differs" only.

**A pass means**: for every capable pair, a card saved with `nfc put` and emulated by one
radio is read by another and saved back with only the documented differences, and the board is
left clean. A new real difference is never silently accepted: add a rule with its reason, or fix
the stack.

Tests of the tool itself run without hardware: `python3 -m pytest scripts/tests` (a fake serial
shell in `scripts/tests/fake_nfc_shell.py`; `test_hw_matrix.py` covers the generation, real
card, conformance and write stages).

## Resume

Pass `--resume` to the wrapper (it forwards it); the stage runner reads `campaign.json` and every
`run.*.json`. A stage marked `complete` with no suspect row is skipped; other stages keep their
finished, non-suspect rows and run the rest. A row whose `t_start`/`t_end` overlaps a sleep
window (within 2 x `tick_s`) is suspect; a rerun replaces it and moves the old row to
`superseded`, which the report never counts. A sleep window is never a failure by itself.

## The report

### The report generator (`hw_report.py`)

```bash
python3 scripts/hw_report.py out/smoke -o out/smoke/report.md --json out/smoke/report.json
```

The report reads every `results.json` (`superseded` rows are ignored) and every
`run.*.json` under the directories, and writes the case-ID rows, the radio x protocol matrix, the
new/known/suspect failure tables, what was not run, the chains, the conformance and soak
sections, the time table and the five pass criteria; `--json` mirrors it. A directory with a
`campaign.json` makes criterion 2 compare the executed rows with each stage's `planned` list. The
Verdict section ends with the expected SKIPs per `[[expected_skip]]` reason (with the case IDs of
`no capable coupled pair`, which is what a radio that lost a protocol leaves) and the `[[known]]`
blocks that no bad row matched (stale, or their cases were not run); neither changes the verdict.
`--json` has both under `not_run` (`expected_skip`, `known_not_matched`). The
wrapper runs the same command after every invocation.

### Pass criteria

The report prints five criteria; a criterion whose stage the profile does not plan is N/A, not FAIL.

1. last wrapper invocation completed: the LAST `run.<n>.json` verdict is `completed`.
2. no planned case left unrun: "Not run" is empty, and the executed case IDs equal the `planned` list of every stage in `campaign.json`.
3. no new failure, unexpected SKIP or suspect row; clear suspect rows (they overlap a sleep window) with `--resume`.
4. conformance runs all pass: every run of every configured suite PASS, no finding (no suites are configured, so this is N/A).
5. soak uptime rises every loop (no reset), and the last-5 mean read time is within +10 % of the first 5.

A run (`functional`, `known-rates`) exits rc 1 while known K-F1 rows exist: that is a PASS when criteria 1-4 hold. A host sleep is never a failure by itself: use `--resume`.

### Support matrix

Each feature (radio, protocol, operation, or a service) has one level:
- `real-card`: a real card proved it on silicon. Supported.
- `radio-to-radio`: a second radio proved it on silicon. Supported.
- `mock`: only the mock suites pass. Not supported.
- `none`: no passing evidence. Not supported.

Render the matrix and both documents after any change to the evidence or to `features.toml`:

```bash
python3 scripts/hw_report.py --support --render
```

Commit the four outputs together: the new evidence file under `docs/hardware/evidence/`,
`docs/hardware/support-matrix.toml`, `docs/hardware/SUPPORT.md` and the block of `README.md`
between the `support-matrix` markers. Nothing in those files is typed by hand.

The mock record comes from a full suite run:

```bash
scripts/suite_lock.sh scripts/run_all_suites.sh . gate | tee suites.log
scripts/hw_report.py --mock-evidence suites.log -o docs/hardware/evidence/mock-<date>-<sha7>.json
```

Two tests guard the documents. SM1 (`test_sm1_files_equal_fresh_render`) fails when a committed
generated file differs from a fresh render. SM2 (`test_sm2_no_unsupported_claims`) fails when a
current document says an unsupported feature of the matrix is supported or verified. The file
formats are in `docs/hardware/evidence-schema.md`.

## Known failures and expected skips

`scripts/hw_replay/rules.toml` ends with the `[[known]]` and `[[expected_skip]]` blocks. A row is
known only when every bad run matches one block: `case_kinds`, the optional `fixtures`,
`card_names`, `reader_names`, `protocols`, `verdicts` and a case-sensitive `re.search` on the
`symptom`; each block carries its
`reason` and `tracking`, and may carry `expires = "YYYY-MM-DD"`: a block past that date is listed on the
`Known blocks expired` line of the Verdict section (and under `not_run.known_expired` in `--json`);
it still applies and the verdict does not change. The shipped K-F1 block (the PN7160 cannot decode one ST25R reply after about
100 WRITEs) is the one known failure of the three-radio bench. The 4B card of the PN7160 read by
the ST25R3916B passes, its Protocol info difference covered by the rule
`pn7160-listen-4b-protocol-info`. The three-radio image sets `CONFIG_MIMC_MF_ULTRALIGHT_I2C_2K`
(`apps/nfc_shell/boards/three_radio_lm20.conf`), and the NTAG I2C Plus 2K card reads on every
pair (bench 2026-11-30). A known row is not a new failure, and the run
exits rc 1 while they reproduce (a PASS when the pass criteria hold). A SKIP whose summary matches an `expected_skip`
`reason` is expected; any other SKIP is a finding.

## Add a board or a fixture

A new DK is one `[[board]]` block in `scripts/hw_replay/boards.toml` (`id`, `port`, one
`[[board.radio]]` per radio with its `index` and `name` as `nfc radios` prints them). Radios of
one board are coupled by default; add a `[coupling]` group for antennas of different boards that
face each other, or an `isolate` pair for ones that cannot hear each other. A phone is a
`[[manual_reader]]` with its `reads` list; a real tag is a `[[manual_card]]` with its protocol and
optional `reference` file. A new fixture is a `.nfc` file under `mimc/tests/fixtures`; the tool
asks the shell for capabilities at run time. A new write case needs the fixture type in
`[write.ultralight.last_user_page]` (Ultralight family) and its path in `[write].fixtures`; a
card type other than NTAG21x needs a `blank_target()` derivation.
`--dry-run --caps FILE` shows the new cases without hardware.

## Manual cases

These checks have no profile: they need a phone, a real tag or a hand on the card. They
are part of the same method (same images, same `nfc` shell, same `scripts/hw_bench.sh`). Run one
by hand, note its pass line, and put a result in the "Manual cases" table of
`docs/hardware/RESULTS.md` only for a case that was run.

| HW id | needs | pass line |
|---|---|---|
| HW-4 | NTAG215 | `nfc scan 0` / `nfc read` text of the table |
| HW-5 | NTAG215, phone | phone reads the emulated card |
| HW-6b | `shell` image (NFCT = radio 1), phone | the phone reads the NFCT card |
| HW-7 | saved `card1` | 20 stops under the limit |
| HW-8 | antennas stacked | `nfc cat copy` equals `nfc cat card1` |
| HW-9 | NTAG215 with an NDEF record, phone | the same record on tag, ST25R and NFCT; `card1` survives a reboot |
| HW-10 | phone | the phone reads the Type 4 URI from both radios |
| HW-11 | DESFire EV1, second reader | the same applications and files |
| HW-13 | NFC-B card | pending: no NFC-B card on the bench |
| HW-14 | FeliCa card | IDm and PMm 10/10 |
| HW-15 | NTAG 5 or ICODE SLIX | UID equal, blocks identical 20/20 |
| HW-16 | phone (NFC-F) | the phone shows IDm, PMm and system code |
| HW-17 | Classic 1K, default key | pending: no Classic card with a known key |
| HW-21 | `shell` image (NFCT = radio 1), Classic reader | sector 0 blocks equal the file's |
| HW-22 | Type A card, NFC-V tag, Classic with saved keys | the three reads on radio 2 |
| HW-23 | ST25TN01K, phone | `pages 44/44`, page 3 `E1 10 14 00` |
| HW-27 | three-radio image | three reads without `nfc stop` |
| HW-34 | three-radio image, 4B fixture | the ST25R saves the 4B card |
| HW-W3, HW-W4, HW-W5 | one DK; a Classic card you own for W5 | the by-hand steps of each |

### HW-4 ST25R poll `[HW]` items

NTAG215 flat on the ST25R antenna; ST25R antenna away from the DK antenna.

| Item | Command | Pass |
|---|---|---|
| WUPA → ATQA | `nfc scan 0` | `ISO14443-3A / NTAG/Ultralight  UID 04 ..` (7 bytes) |
| READ 18 B with valid CRC_A | `nfc read tag1 0` | `Saved tag1: NTAG215 UID ... pages 135/135` (each READ is 16 B + CRC_A, CRC checked by the stack) |
| No card | `nfc scan 0 1` with nothing on the antenna | `No card found (1 s)` |
| Read range | `nfc scan 0` with the NTAG215 at 0, 1, 2, 3 cm | record the largest distance that still reads |
| `nfc read` of an NTAG215 | `nfc read tag1 0`, then `nfc cat tag1` | `Saved tag1: ...`; `nfc cat tag1` lists every page |

### HW-5 ST25R listen `[HW]` items, with the phone

> **Gate.** HW-5 (phone activates the emulated tag, 7- and 4-byte UIDs, EON/EOF x100) and HW-9
> (read, save, emulate) must pass on every image.

Prepare: `nfc read card1 0` with the NTAG215 (as HW-4). Remove the tag. Put the phone on the
ST25R antenna only.

| Item | Command | Pass |
|---|---|---|
| Phone sees the card | `nfc emulate card1 0` | `Emulating card1 (NTAG215)`; the phone's tag-info app shows the card's 7-byte UID, ATQA `0x0044` (`44 00`) and SAK `0x00` |
| 4-byte UID | `nfc put card4`, paste the text below with a 4-byte UID, `END`, then `nfc emulate card4 0` | phone shows the 4-byte UID, ATQA `0x0004`, SAK `0x00` |
| EON/EOF ×100 | with `nfc emulate card1 0` running, phone in/out 100 times (≥ 1 s each) | the phone reads the card every time; emulation still running (`nfc stop` prints `Stopped`, not an error); no error lines |
| Field cycle after the phone's HLTA | with the phone app, read the card (it sends HLTA when done, on most phones), take the phone away 2 s, bring it back | the card is read again at once (IDLE after the field cycle, not HALT) |
| HLTA | read twice in a row without moving the phone (the app's "scan again") | the second read works (the phone uses WUPA after HLTA). If the phone app shows nothing to judge by, write "not observable with this phone" |
| Receiver re-arm | phone reads `card1` 20 times in a row | every read succeeds |
| FIFO between frames | same 20 reads | no read returns data of a previous frame (the app shows the right pages) |
| Field gone during a reply | with `nfc emulate card1 0` running, start a read in the phone app and pull the phone away mid-read, 20 times | emulation keeps running after every pull (the phone reads the card again when brought back; `nfc stop` prints `Stopped`); no `-EIO` or error lines |
| ATQA `03 44` and made-up UIDs | right after a replay with the ST25R as reader and `nfc stop`: `nfc emulate MfDesfire_2app 0` (copy `mimc/tests/fixtures/desfire/MfDesfire_2app.nfc` in first), then `nfc put` a plain card (`Device type: ISO14443-3A`, `UID: 04 11 22 33 44 55 66`, `ATQA: 03 44`, `SAK: 00`, as the texts below) and emulate it | the phone shows UID `04 11 22 33 44 55 66`, ATQA `0x0344` (on air `44 03`) and SAK `0x20` / `0x00` on the FIRST emulation; if not, record what it shows |
| 10-byte UID refused | `nfc put big` with the 10-byte text below, then `nfc emulate big 0` | at once: `Emulate failed: this radio cannot emulate a 10-byte UID`; then `nfc emulate card1 0` works (`Emulating card1 ...`) |

Card texts for `nfc put` (paste, then a line `END`):

```
Filetype: Flipper NFC device
Version: 4
Device type: ISO14443-3A
UID: 04 11 22 33
ATQA: 00 04
SAK: 00
```

```
Filetype: Flipper NFC device
Version: 4
Device type: ISO14443-3A
UID: 04 11 22 33 44 55 66 77 88 99
ATQA: 00 84
SAK: 00
```

(The first is `card4`, the second `big`. `ATQA` is written MSB first, as Flipper files are. The UID-size
bits, b8 and b7 of its first byte on air (`04` four bytes, `44` seven, `84` ten), need not say the UID's
length: mimc gives the stack the bits of the UID's length and every other bit as saved, and does not
change the saved card. So a `big` pasted with `ATQA: 00 44` is answered as this one: `nfc emulate big`
prints `Emulate failed: this radio cannot emulate a 10-byte UID` on the ST25R3916B and `Emulating big
...` on the NFCT.)

### HW-6 NFCT items, with the phone

#### HW-6b NFCT with the phone

Image from HW-1. ST25R antenna away from the DK antenna; phone on the DK antenna.

| Item | Command | Pass |
|---|---|---|
| SENS_RES / SEL_RES on the air | `nfc emulate card1 1`, then `nfc emulate card4 1` and `nfc emulate big 1` (after `nfc stop` each) | the phone shows the stored UID (7, 4 and 10 bytes), the ATQA with the UID-size bits from the UID length (`0x0044`, `0x0004`, `0x0084`) and SAK `0x00`. The NFCT takes 10-byte UIDs (only the ST25R refuses them) |
| Start-up time | `nfc emulate card1 1` with the phone already on the antenna | the phone reads the card within ~1 s of the command, without moving the phone |
| Field cycle ×100 | with `nfc emulate card1 1` running, phone in/out 100 times | every time read; emulation still running; `nfc stop` prints `Stopped` |
| Listen stop silences the card | phone held on the antenna; `nfc stop` | the phone no longer sees a tag until the next `nfc emulate card1 1` |
| Restart with the field held | phone held; 100 × (`nfc stop`, `nfc emulate card1 1`) | the phone reads the card again after each `emulate` without being moved (record any time it needs to be moved) |
| Stop → field cycle → start | `nfc stop`, phone out and in, `nfc emulate card1 1` | read |
| One NFC counter step per physical field | only if `card1` has the NTAG NFC counter enabled (`ACCESS` byte `NFC_CNT_EN`): 5 phone taps, then `nfc stop` (it saves the card back), `nfc cat card1` | the counter grew by exactly 5 |

### HW-7 Stop latency

| Command | Pass |
|---|---|
| 20 × `nfc scan 0 1` with nothing on the ST25R antenna. (`nfc scan` blocks the shell until its timeout, then stops the scanner itself; a typed `nfc stop` cannot interrupt it.) | each prints `No card found (1 s)` and the prompt is back about 1 s after the command (not noticeably later: stop ≤ 150 ms); no error lines |
| 20 × (`nfc emulate card1 0`, `nfc stop`) | same |
| 20 × (`nfc emulate card1 1`, `nfc stop`) | same (NFCT) |

### HW-8 Loopback through the shell

ST25R antenna over the DK antenna.

```
nfc emulate card1 1
nfc read copy 0
nfc stop
nfc cat card1
nfc cat copy
```

**Pass:** `Emulating card1 (NTAG215)`; `Saved copy: NTAG215 UID <card1's UID> pages 135/135`;
`Stopped`; the two `cat` outputs are identical (compare them line by line, or copy both into a
diff tool).

### HW-9 Exit criterion

1. NTAG215 holding an NDEF URI or Text record on the ST25R antenna: `nfc read card1 0`
   → `Saved card1: NTAG215 ...`. Read the tag with the phone's NDEF app too: **screenshot**.
2. Remove the tag. `nfc emulate card1 0` (ST25R) → the phone's NDEF app reads the **same**
   record(s) as from the tag: **screenshot**. `nfc stop`.
3. `nfc emulate card1 1` (NFCT) → the phone reads the same record(s): **screenshot**. `nfc stop`.
4. Reset the DK (RESET button, or power-cycle it); `nfc ls` still lists `card1` (LittleFS on
   `nfc_storage`).

**Pass:** all three screenshots show the same record(s); `card1` survives the reboot.

### HW-10 Type 4 NDEF emulation read by a phone

Attended: needs a phone.

1. `nfc ndef t4 uri https://example.com t4t` → `Saved t4 (Type 4 Tag, NDEF 16 B)`.
2. `nfc emulate t4 0` (ST25R) → `Emulating t4 (Type 4 Tag)`. The phone's NDEF app reads the URI
   `https://example.com`: **screenshot**. `nfc stop`.
3. Same with the NFCT: `nfc emulate t4 1`: **screenshot**. `nfc stop`.

**Pass:** the phone shows the URI from both radios.

4. **Large message (phone).** `nfc put t4big`, paste
   `mimc/tests/fixtures/type4/Type4_1200.nfc`, `END`; `nfc emulate t4big 0` (ST25R), then
   `nfc emulate t4big 1` (NFCT). The phone's NDEF app shows the ~1.2 KB Text record
   (`enabcdefghij0123456789 …`) from **both** radios: **screenshot** each. Note which phone
   (model, Android, NFC controller if known).

### HW-11 MIFARE DESFire EV1 read and replay

Attended: needs a DESFire EV1 card and a second reader.

1. A DESFire EV1 on the ST25R antenna: `nfc read d1 0` → `Saved d1: Mifare DESFire UID ...`.
   `nfc cat d1` lists its applications (`Application IDs:`, `Application <id> File <n> ...`).
2. Remove the card. `nfc emulate d1 0` → `Emulating d1 (DESFire EV1, N apps)`. A second phone or
   reader app lists the same applications and files (free-read files only: keyed files are not
   served). `nfc stop`.

**Pass:** the reader app lists the applications and files that `nfc cat d1` shows.

### HW-21 NFCT Classic emulation

The NFCT emulates MIFARE Classic in the DK images (SEL_RES 08h, `CONFIG_NFC_STACK_NFCT_SELRES_RFU`,
set); the ST25R does not (it has no caller parity on listen). The bench's own readers read this
emulation (radio to radio, bench 2026-11-30); a Classic reader of another maker (below) has not
read it yet.

1. Build and flash the `shell` image (HW-1).
2. Get a Classic 1K into slot `c1`: save the card's key first (`nfc keys add classic <12 hex>`;
   the saved keys are the only ones the read tries) and `nfc read c1 0` on a real card, which
   prints `Using 1 saved Classic key` and `Saved c1 (Mifare Classic 1K, 64/64 blocks)` (the
   HW-17 path), or `nfc put` a Flipper `MfClassic_1K_4b.nfc` file. `nfc cat c1` shows
   the stored text, sector 0 included (keys in clear).
3. `nfc emulate c1 1` (NFCT) prints `Emulating c1 (Mifare Classic 1K)`. On a radio that cannot
   emulate Classic (the ST25R, `nfc emulate c1 0`) it prints `Emulate failed: radio 0 cannot emulate
   MIFARE Classic (needs listen custom parity)` (-ENOTSUP).
4. Read it with a reader that does MIFARE Classic: an Android phone with an NXP NFC controller
   and MIFARE Classic Tool, or a Proxmark3 / ACR122U reading sector 0 with key `FF FF FF FF FF FF`
   (the key must be in the saved file's trailer). Do this 10 times (remove and present the
   reader each time).
5. From the reader write a new 16-byte value to block 1 (sector 0 permits it with key A, as
   saved). Then `nfc stop` and `nfc cat c1`.

**Pass:** sector 0 blocks equal the file's blocks 10/10 (record how many of the 10 read-outs
failed in the first authentication, and the reader's name and model); the write to block 1 is
accepted by the reader and `nfc stop` saves it (`nfc cat c1` shows the new block 1, the card
reported `dirty`). **Fail:** note the first block that differs, and whether authentication
(not read) failed: an authentication that never completes points at the parity bit order or the
9-bit packing; a read that differs in single bits points at the parity bit position.

Further checks (record each): after the card is emulated once, (a) HLTA from the reader then WUPA
and a new Classic authentication, and (b) field off, field on, new selection and authentication,
both work; (c) `nfc stop`, then a standard session, e.g. `nfc emulate` of an NTAG or Type 4 card
on the NFCT, is read correctly by the same reader. **Pass:** all three, no power cycle. The
reader never times out in 10 reads of a 16-byte block.

### HW-22 PN7160 reads a Type A card, an NFC-V card and a Classic with saved keys

**HW-22 runs on the three-radio image** ("Three-radio setup" above): the PN7160 is
radio **2** on `i2c22` at address 0x28, SDA P1.08, SCL P1.09, IRQ P1.10, VEN P1.11 (wiring verified
on 2026-11-17). The commands below name radio 2. The ST25R (radio 0) and the NFCT (radio 1) stay idle
during HW-22 (nothing else running; `nfc stop` first). The older `pn7160-stack` image (PN7160 on `i2c21` as
radio 0, no ST25R) still builds for a PN7160-only board: there the radio is 0.

1. Build (needs no hardware): `scripts/hw_bench.sh --radio three-radio build`. It makes a checkout of the
   `west.yml` pin of zephyr-nfc-stack in `~/.cache/nfc-hw-bench` and builds
   `apps/nfc_shell` into `build-hw/three-radio`.
2. Flash: `scripts/hw_bench.sh --radio three-radio flash` (it runs `west flash -d build-hw/three-radio`).
   Check `nfc radios` first (three lines, "Three-radio setup").
   Open the DK's serial console (115200 8N1).
3. Type A, unprotected (an NTAG or Ultralight): `nfc scan 2 10` with the card on the antenna prints
   `ISO14443-3A / NTAG/Ultralight  UID ...`. Then `nfc read t1 2 10` (radio 2 is the PN7160) prints
   `Saved t1: NTAG215 UID ... pages 133/135` (an NTAG215), and `nfc cat t1` shows the pages.
   **Check (UNVERIFIED: HW-23):** the UID and ATQA equal what a phone shows for that card; the same card is
   found again after `nfc stop` and a second `nfc scan` (a halted card needs a field cycle).
4. Type A ISO-DEP (a Type 4 tag or a DESFire): `nfc scan 2 10` prints the Type 4 / DESFire line and `nfc read d1 2 10`
   saves it. **Check (UNVERIFIED: HW-24):** the saved ATS has a plausible TL; a TL missing or doubled in the
   saved file means the chip's RATS response is formatted the other way.
5. Classic with saved keys only: add the card's own key (the factory key of a card you own) with
   `nfc keys add classic FFFFFFFFFFFF`, then `nfc read c1 2 20` on a MIFARE Classic 1K. It reads with the keys in
   the file only: no key is searched or recovered, and a sector the saved keys do not open stays unread (the
   file says which). **Check (UNVERIFIED: HW-27):** `nfc read` ends with a Classic card saved, and a card whose
   authentication failed is revived by the next attempt (use a wrong key first, then the right one).
6. If a step shows nothing: `nfc scan 2 3` must end `No card found (3 s)` on the empty antenna in under 4 s, and
   the console must show no `-EIO`. A silent I2C bus (no `Connected` lines at boot) means the wiring or the VEN
   pin; the image sends nothing to the chip until the first `nfc scan`.
7. NFC-V (an NXP ICODE SLIX/SLIX2 or NTAG 5 tag; an NXP 15693 UID starts `e0 04`):
   `nfc scan 2 10` with the tag on the antenna prints a line for `ISO15693-3` or `SLIX`; then `nfc read v1 2 10`
   saves it (`Saved v1: ...`) and `nfc cat v1` shows the UID, the block size and count and the blocks.
   The PN7160 polls NFC-A, NFC-B, NFC-F and NFC-V in turn (`nfc radios` shows its poll caps), so the first
   report can take up to one empty cycle. A SLIX tag with privacy mode or passwords turned on
   does not answer inventory (privacy) or refuses reads: it is not read, and **no password is ever tried or
   guessed**; the stack has no password path.
   **Seen on silicon (2026-11-09, one NXP tag): activation and an addressed GET SYSTEM INFO
   worked, so the UID order is proven for that tag. READ MULTIPLE of 32 blocks needed 60 ms tx to rx at
   100 kHz I2C.** **HW-29 to do:** re-measure the 128-byte READ MULTIPLE on more tags
   and at other I2C speeds. Other tag makers are untested. **Check (UNVERIFIED: HW-29):** the UID that `nfc scan`
   prints starts `e0 04` for an NXP tag (a UID that does not start with `e0` fails the activation with `-EIO`:
   report it, do not edit the code); `nfc read` ends `blocks x/y` with x = y for a whole read (`(partial)` otherwise); the block data equals what a phone's NFC-V reader app shows for the same tag; READ MULTIPLE
   BLOCKS goes through the chip's Frame interface (a tag read block by block only means it refused the
   multi-block request); on a SLIX2 the NXP system information and signature are read; the time of the
   first scan of a V tag.

**Pass:** steps 3 and 5 end with the card saved and the saved UID equal to the card's; step 4 saves an ISO-DEP
card; step 7 saves the NFC-V tag with a UID that starts `e0` and equals what a phone shows. **Record:** FLASH/RAM of the image, the stack commit printed by the build, the time of a no-card
`nfc scan`, the time of a Classic 1K read, the first-scan time of a V tag, every UNVERIFIED item above (confirmed / differs and how).

### Second-chip steps (HW-13..HW-17): features beyond the first bring-up

Every step below is attended (a real card or a phone); none is recorded as passed. Setup is the "Setup" section.
"Pair on hardware" here means: our **poller** against a real card of
that technology (there is no second ST25R to play cards), and our **listener** against a real
reader (a phone). The `nfc` shell commands used are (`nfc scan`, `nfc read`, `nfc cat`,
`nfc emulate`, `nfc keys`, `nfc stop`).

**Bench gaps (2026-11-06).** There is no NFC-B card and no FeliCa card on the bench. The bench needs:
- **one NFC-B card** (any ISO/IEC 14443-B card; an ePassport works for ATQB/ATTRIB only);
- **one FeliCa card** (e.g. FeliCa Lite-S, which is also an NFC Forum Type 3 tag).

HW-13, HW-14 and the reader half of HW-16 cannot run until they are on the bench. Also needed:
an NTAG 5 or ICODE SLIX tag (HW-15) and a MIFARE Classic 1K with the default key A (HW-17).

| Tech / mode | Poller vs | Listener vs | Step |
|---|---|---|---|
| B RAW | NFC-B card | none (no listen B) | HW-13 |
| F RAW | FeliCa card | none | HW-14 |
| V RAW | NTAG 5 / ICODE SLIX | none (no listen V) | HW-15 |
| listen F RAW | none | phone (NFC-F) | HW-16 |
| A custom parity | Classic 1K | none | HW-17 |

A value that differs from what a step expects is a finding, not a failure of the step: report it
with the log lines.

### HW-13 Poll B: NFC-B card [blocked: no NFC-B card on the bench]

Setup: ST25R antenna, NFC-B card on it.

1. `nfc scan 0` prints `ISO14443-3B PUPI <8 hex>` (the scanner text).
2. `nfc read b1 0` prints `Saved b1: ...`; `nfc cat b1` shows ATQB, PUPI and application data.
3. For a 4B (ISO-DEP) card: the 4B read completes and lists what the 4B poller reads.
4. Remove the card. `nfc scan 0` reports nothing within one round, and there is no `-EIO` line in
   20 rounds.

**Pass:** the PUPI matches the card's label or a reference reader 10/10; `nfc cat b1` matches; the
card is never reported as A, F or V. Record every retry line, any miss, and the read range in cm.

### HW-14 Poll F: FeliCa card

1. `nfc scan 0` prints `FeliCa IDm <16 hex>`.
2. `nfc read f1 0` prints `Saved f1`; `nfc cat f1` shows IDm, PMm, system code(s) and the blocks
   the FeliCa poller reads.
3. Read 10 times.

**Pass:** IDm and PMm match a reference reader 10/10; block data is identical across the 10 reads;
no `-ETIMEDOUT` with the card present. Record how many of the 10 reads failed.

### HW-15 Poll V: NTAG 5 or ICODE SLIX

1. `nfc scan 0` prints `ISO15693 UID E0...` (and `SLIX` for a SLIX tag).
2. `nfc read v1 0`; `nfc cat v1` shows UID, DSFID, block count and blocks.
3. Read the largest block range the poller reads in one exchange (up to 128 data bytes).
4. 20 reads in a row.

**Pass:** the UID equals the tag's; the blocks are identical 20/20; no `-EIO`.
A decode error on the Manchester path shows as `-EIO`: record every one. Every read returns the
full response; record any short or early frame. Silence from a tag that another reader reads is a
finding: report it.

### HW-16 Listen F read by a phone

The ST25R listens on NFC-F with `CONFIG_NFC_STACK_ST25R3916_LISTEN_F`, set in the DK images; the
stack says that listen has run on the emulated chip only, so this step is the first run on the air.

Setup: a phone that reads NFC-F (most Android phones expose `NfcF`; an iPhone reads FeliCa too) with a
tag-info app; optionally a FeliCa reader (RC-S380).

1. Make a FeliCa card file: from HW-14 (`nfc read f1 0`) or a FeliCa fixture (`mimc/tests/fixtures/felica/`) with `nfc put`. The
   `nfc put` route needs no card, so the phone half can start without one.
2. `nfc emulate f1 0` prints `Emulating f1 (FeliCa)`.
3. The phone app shows IDm, PMm and system code: **screenshot**.
4. If the phone app reads blocks, they equal `nfc cat f1`.
5. Move the phone away and back 20 times.

**Pass:** the IDm, PMm and system code shown match the file 20/20; every approach gives one
`ACTIVATED` per SENSF_RES in the log (the stack's logging, debug build only; the shell has no tap).
The system code on the phone screen equals the file's, byte order included (a byte-swapped code is a
failure). Record the bit rate the reader polls at (212 or 424 kbit/s; tag-info apps rarely let you
pick) and, with a reader that sets the time slot (RC-S380 with a tool that does), whether slots 0, 1, 3
and 15 each get one answer.

### HW-17 Custom parity: Classic 1K known key [blocked: no Classic card with a known key on the bench]

Card: MIFARE Classic 1K with the default key A (FF FF FF FF FF FF) on sector 0.

1. `nfc keys add FFFFFFFFFFFF`.
2. `nfc read c1 0` prints `Saved c1: Mifare Classic 1K`.
3. `nfc cat c1` shows block 0 (UID, BCC, manufacturer data) and the sector 0 trailer.
4. Repeat steps 2 and 3 ten times.
5. Then `nfc scan 0` on an NTAG215.

**Pass:** block 0 equals the card's UID + BCC; 10/10 reads with no `-EIO`, block data identical on
every read; the NTAG215 still scans (the parity mode was restored).

After the read, with the Classic card still on the antenna, run `nfc scan 0` immediately, 10 times.
**Pass:** the card is found every time without removing it. If a scan misses, record how long it
takes before the card is found again.

### HW-34 PN7160 listen B: Type 4 over NFC-B read by the ST25R

Three-radio image, antennas stacked (PN7160 on the ST25R). `nfc stop`, then
`nfc emulate b4 2` with the 4B fixture (`mimc/tests/fixtures/iso14443_4b/Iso14443_4b_sample.nfc` loaded as `b4`)
and `nfc read x 0 10` on the ST25R. **Check (HW-34; the automated read passes, bench 2026-11-30):** the PN7160 accepts the NCI 2.0 listen B
parameters (`LB_SENSB_INFO` 0x38, `LB_NFCID0` 0x39, `LB_APPLICATION_DATA` 0x3A; a refusal shows as `-EIO` at
`nfc emulate`); the ST25R saves an ISO14443-4B card; the PUPI is the fixture's (or a random one: record it); the
application data is the fixture's; the protocol info is the controller's (frame size, FWI: record the bytes);
`hw_replay.py --only 'iso14443_4b/*' --pair dk0/2:dk0/0` passes or names the chip-fixed fields.

### HW-23 Type 2 tag sized from the tag: ST25TN01K

Checks the Type 2 size taken from the tag (a bench finding: the ST25TN01K was saved as `NTAG203 ...
pages 42/42`). Needs the ST25TN01K tag and a phone with an NFC tag-info app.

1. Put the ST25TN01K on the ST25R antenna. `nfc read tn 0`.
   **Pass:** `Saved tn: Mifare Ultralight ... pages 44/44` (not `NTAG203`, not 42). If the chip
   exposes readable pages after its data area, the count is higher than 44: record it with the
   pages it shows.
2. `nfc cat tn`. **Pass:** page 3 is `E1 10 14 00`; pages 4..43 hold the whole 160-byte data area:
   the NDEF TLV (`03 ...`) and its full message, then `FE` (terminator) where the phone wrote one.
   Compare the message with what the phone reads from the tag itself.
3. Remove the tag. `nfc emulate tn 1` (NFCT). Read it with the phone.
   **Pass:** the phone shows the same NDEF message as the real tag (and max NDEF size 158 if the
   app shows it).
4. `nfc stop`. With the emulation running again (`nfc emulate tn 1`), put the ST25R antenna on the
   DK's NFCT antenna and `nfc read tn2 0`. **Pass:** `Saved tn2: MIFARE Ultralight ... pages
   44/44`, and `nfc cat tn2` pages 0..43 equal `nfc cat tn`.
5. A real NTAG203, if one is at hand: `nfc read t203 0`. **Pass:** `NTAG203 ... pages 42/42`.
6. Optional, if a Flipper is at hand: copy `tn.nfc` to it and open it. **Pass:** it loads and shows
   44 pages (expected from the Flipper Zero firmware's loader, which takes `Pages total` from the file; not run).

Record: the `Saved` lines, page 3, the last page with data, what the phone showed for the tag and
for the emulation.

### HW-27 ST25R ISO-DEP card deselected and re-selected by the PN7160

Checks: after S(DESELECT) the emulated card is in HALT and the reader's WUPA
is answered by the chip's automaton. Three-radio image (`scripts/hw_bench.sh
--radio three-radio`), ST25R = radio 0, PN7160 = radio 2, antennas stacked. The shell has no frame tap: use the
stack's logging (debug build) if available.

1. `nfc put t4big`, paste `mimc/tests/fixtures/type4/Type4_1200.nfc`, `END` (or `nfc ndef t4 uri
   https://example.com t4t` for a small card). `nfc emulate t4big 0` → `Emulating t4big (Type 4 Tag)`.
2. `nfc read r1 2`, then at once `nfc read r2 2`, then `nfc read r3 2`: **without** `nfc stop` and
   without restarting the emulation between them.
   **Pass:** three `Saved r<n>: Type 4 Tag ...` lines; `nfc cat r1`, `r2`, `r3` show the fixture's
   NDEF message. With a frame-level log: each read after the first starts with the PN7160's `C2` (or
   `CA <cid>`) S(DESELECT) at the card, the card's identical reply, and then **no** 7-bit `52`
   (WUPA) frame at the card's host: the chip answers it, the next host frame is the RATS `E0 ..`.
   **Fail:** the second read prints a no-card / activation-failed error.
3. The same through HW-R: `python3 scripts/hw_replay.py --results out/pp-wupa --pingpong 4 --pair
   dk0/0:dk0/2 --only 'type4/*' --repeat 3`. **Pass:** no FAIL / FLAKY row for the ST25R → PN7160
   hops.
4. Type 2 control (HLTA): `nfc emulate card1 0` (an NTAG215 file), `nfc
   read u1 2`, `nfc read u2 2`. **Pass:** both saved, equal pages.

Record: the image SHA, the `Saved` lines, and for a fail the log lines around the second read.

### HW-W3 A write cut short, then run again

By hand on one DK (radio 1 emulates, radio 0 writes): `nfc ndef a uri https://a`, `nfc ndef b
uri https://bb`, `nfc emulate a 1`, `nfc write b 0` and move the antennas apart (or `nfc stop`
from a second console) while it runs.
1. Expect `Write failed part way: ...; run nfc write b again` (or `Write aborted: ...`).
2. `nfc stop` (the card `a` is saved back). `nfc cat a`: page 4 is `03 00 FE 00` (the card reads
   as an empty NDEF), not a half-written message.
3. `nfc emulate a 1`, `nfc write b 0`: `Wrote b to NTAG215 UID ...: pages 4..129, verified`.

**Pass:** step 2 shows an empty NDEF, step 3 verifies.

### HW-W4 `nfc write` of a Type 4 NDEF message, by hand

The emulated write cases are in the `functional` and `stress` profiles. By hand, a torn write:
`nfc ndef a uri https://a t4t`, `nfc ndef b uri https://bb t4t`, `nfc emulate
a 1`, `nfc write b 0` and move the antennas apart while it runs: `Write failed part way ... NDEF
length still 0 (the card reads as empty); run nfc write b again`. `nfc stop`, `nfc cat a`: `NDEF Data Size: 0`.
Then `nfc emulate a 1`, `nfc write b 0`: `Wrote b to Type 4 Tag UID ...: NDEF N B, verified`. A phone
reading the emulated card afterwards shows the new record.

### HW-W5 `nfc write` of MIFARE Classic data blocks, by hand

The emulated write cases are in the `functional` and `stress` profiles. By hand, with a Classic card you own and its key saved (`nfc keys add classic <12 hex> <uid hex>`):
1. `nfc read k 0`, then `nfc cat k`, `nfc put k2` with that text and one data block changed, `nfc emulate
   k 1`, `nfc write k2 0`. Expect `Using 1 saved Classic key` and `Wrote k2 to MIFARE Classic 1K UID
   ...: 47 blocks written, verified`. `nfc stop`, `nfc cat k`: only that data block differs from before.
2. Remove the key (`nfc keys rm <index>`) and run step 1's `nfc emulate k 1`, `nfc write k2 0` again: `Write refused: no saved Classic key
   opens a sector of this card; add one: nfc keys add classic <12 hex> <uid hex>`, the card unchanged.

**Pass:** step 1 verifies and changes one block only; step 2 refuses with the message and no key is printed anywhere.

## Diagnosing

### Stall, host sleep, crash and refused

`run.<n>.json` is the first place to look: `verdict`/`exit` name the outcome; `sleep_events`
records the sleep windows and their signal (`drift` or `gap`); `events` records `stall`,
`cap-wall`, `cap-awake` and the signals sent; `wall_s`, `awake_s`, `slept_s` and `child_rc` give
the timings. `run.log` holds the child's output (the wrapper's status lines go to its stdout).
A stall (67) means `run.log` stopped growing while the wrapper was awake: rebuild the image with
`--log` only for a manual rerun, and see "Diagnosing writes" below. A `host-slept` (68) means the Mac
slept during the run: the `sleep_events` window and the cap/stall that followed it are the
evidence; keep the Mac awake (`caffeinate -ims`) and resume with `--resume`. A crash (69) with
`events` empty and a missing/partial `results.json` is the child's own failure: the traceback is
in `run.log`; a spawn failure records the exception in `events` and prints
`hw_run: crashed: <Type>: <message>`. A refused run lists every preflight reason in `refused`.

### Diagnosing writes

The bench image has no logging (its timing is the one the HW tests check, and a log line can break
into a shell line hw_replay parses). For a write that fails,
build it with the console diagnostics and repeat the case by hand:
`scripts/hw_bench.sh --radio three-radio --log build && scripts/hw_bench.sh --radio three-radio flash`
(`--log` adds `apps/nfc_shell/diag_log.conf`: deferred logging on the UART, the mimc modules at
INF). Lines look like `<inf> mimc_protocols_mf_ul: card: PWD_AUTH accepted`. No line holds a
password, PACK, key, nonce or page data: command bytes, lengths, results and errnos only. Run
hw_replay on the image without `--log`: a log line can break into a shell line.

Two mimc modules log (`mimc/src/l3/mimc_run.c` and
`mimc/src/protocols/mf_ultralight/mf_ultralight_listener.c`):

| Module | ERR | WRN | INF | DBG |
|---|---|---|---|---|
| `mimc_l3_run` (the session runner, INF) | `nfcs_stop: <errno> (fault layer, cause)` when the stack's stop fails; `release owed by the stop: <errno>` when the release the stop owed failed with `-EIO` | `nfcs_select: index or protocol refused` | | |
| `mimc_protocols_mf_ul` (the Ultralight listener, level `CONFIG_MIMC_MF_ULTRALIGHT_LOG_LEVEL`, default INF) | | the emulated card's PWD_AUTH refused (`card: PWD_AUTH refused (result N)`); a reply not sent (`card: reply (result N) not sent: <errno>`) | `card: PWD_AUTH accepted` | every emulated-card command and its result (`card: cmd 0x.., N bits, composite N: result N`) |

DBG lines are compiled out at the default level. Add `CONFIG_MIMC_MF_ULTRALIGHT_LOG_LEVEL_DBG=y` to
`diag_log.conf` and rebuild (`mimc_l3_run` is built at INF and has no DBG line). The
image still starts at INF; the logs go to the UART backend, so the commands name it:
`log backend log_backend_uart enable dbg mimc_protocols_mf_ul` raises the module,
`log backend log_backend_uart enable inf mimc_protocols_mf_ul` lowers it again and
`log backend log_backend_uart status` lists built-in and current levels (plain `log enable` acts on the
shell backend, which this image does not use). DBG adds work between a frame and the next one: raise
it only for the failing step. `--- N messages dropped ---` lines mean the 115200 Bd console is
outrun even with the 16 KB log buffer.

By failure:
- `Write failed part way ... ETIMEDOUT` against an emulated Ultralight card: `mimc_protocols_mf_ul`
  WRN `card: reply (result N) not sent` says the card side did not send a reply; its DBG lines list
  each command the card received and its result.
- `Write refused: ...`: the shell's own line gives the cause.
- A session that does not stop or start cleanly: `mimc_l3_run` ERR / WRN, above.
