# Footprint of the DK images

What each shipped image of this tree costs in flash and RAM on the nRF54LM20 DK, and how much of it
is mimc, the zephyr-nfc-stack radios and the application. Measured, not estimated: every number
below comes from a build's own RAM and ROM reports and its linker summary.

## How it was measured

Date 2026-11-29. NCS v3.4.1 (GCC 14.3.0 of its Zephyr SDK), this tree at `87eb4931`,
zephyr-nfc-stack at the `west.yml` pin `7b40b96ce8b67c521a8257f8d496fbc6240c2f18`, board
`nrf54lm20dk/nrf54lm20b/cpuapp`, no sysbuild. Each image is one `build_only` scenario of
`apps/nfc_shell/sample.yaml` or `samples/*/sample.yaml`, built with that scenario's
`extra_args` and `extra_configs`, then:

```sh
west build --no-sysbuild -b nrf54lm20dk/nrf54lm20b/cpuapp -d <build> <app> -- <scenario args>
west build -d <build> -t ram_report    # writes <build>/ram.json
west build -d <build> -t rom_report    # writes <build>/rom.json
```

The two former driver modules (`nfc-st25r3916`, `zephyr-pn7160`) are left out of `ZEPHYR_MODULES`
and the stack module is the one at the pin (`docs/BUILD_AND_TEST.md`).

Each symbol of the reports is counted under the file it comes from:

| Column | Files |
|---|---|
| image | The whole image: the root of the report. |
| stack | `subsys/nfc_stack/` and `drivers/nfc/` of zephyr-nfc-stack. |
| mimc | `mimc/src/` and `mimc/include/`. |
| app | The application's own `src/` (`apps/nfc_shell/src/` or `samples/<name>/src/`). |
| rest | image minus the three above: the Zephyr kernel, drivers and subsystems (shell, LittleFS), nrfx, PSA crypto, the C library and the linker's own symbols. |

RAM is static RAM (`.data`, `.bss`, `.noinit`, thread stacks and heaps declared at build time),
not the stack depth reached at run time. The stack instance an application declares
(`NFCS_STACK_DT_DEFINE()`) is in the file that declares it, so in mimc or app, not in stack.
All values are bytes.

## Measured

| Image (scenario) | flash image | flash stack | flash mimc | flash app | flash rest | RAM image | RAM stack | RAM mimc | RAM app | RAM rest |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `apps.nfc_shell.lm20dk` | 283,500 | 45,227 | 122,940 | 13,780 | 101,553 | 89,869 | 2,178 | 41,310 | 28,209 | 18,172 |
| `apps.nfc_shell.lm20dk.three_radio` | 306,808 | 63,889 | 123,556 | 13,780 | 105,583 | 98,643 | 5,300 | 45,854 | 28,209 | 19,280 |
| `apps.nfc_shell.lm20dk.pn7160` | 274,088 | 37,223 | 122,900 | 13,780 | 100,185 | 88,127 | 3,562 | 38,214 | 28,209 | 18,142 |
| `sample.classic_bench.lm20dk` | 174,524 | 58,353 | 72,075 | 770 | 43,326 | 42,896 | 5,304 | 24,587 | 2,248 | 10,757 |
| `samples.clone_replay.lm20dk.three_radio` | 236,256 | 59,115 | 106,394 | 1,004 | 69,743 | 83,851 | 5,300 | 39,706 | 26,064 | 12,781 |
| `samples.emulate_tag.lm20dk` | 95,636 | 17,145 | 43,677 | 448 | 34,366 | 21,861 | 436 | 11,441 | 1,117 | 8,867 |
| `samples.loyalty_card.lm20dk` (and `.pn7160`) | 182,488 | 52,147 | 82,806 | 1,624 | 45,911 | 60,711 | 4,864 | 41,818 | 4,062 | 9,967 |
| `sample.read_tag.lm20dk` (and `.pn7160`) | 173,480 | 52,147 | 73,858 | 1,102 | 46,373 | 56,813 | 4,864 | 40,358 | 1,624 | 9,967 |
| `sample.read_tag.lm20dk.families` (and `.families.pn7160`) | 180,324 | 52,147 | 80,481 | 1,102 | 46,594 | 60,158 | 4,864 | 43,707 | 1,624 | 9,963 |
| `samples.write_ndef.lm20dk` (and `.pn7160`) | 181,932 | 52,147 | 83,002 | 652 | 46,131 | 58,751 | 4,864 | 41,822 | 2,102 | 9,963 |

The `.pn7160` scenarios of the samples only swap the `nfc-radio0` and `nfc-radio1` aliases
(`boards/overlays/nfcs_lm20_dk_pn7160_first.overlay`): the same radios and code are linked, and
both builds measured the same to the byte. The `.families` scenarios add
`CONFIG_MIMC_NTAG424=y` and `CONFIG_MIMC_MF_PLUS=y`.

## Fit on the board

From the linker's memory-region summary of each build. The shell's `Kconfig` sets
`CONFIG_FLASH_LOAD_SIZE` to the start of its `nfc_storage` partition (LittleFS on `slot1`), so the
shell images link into the 1,056,768 bytes below it; the samples keep no storage on the board and
link into the whole 2,084,864-byte code region (`CONFIG_FLASH_SIZE=2036`). `RAM` is the 523,264
bytes of the application core.

| Image (scenario) | flash used | flash region | flash free | RAM used | RAM region | RAM free | Fits |
|---|---:|---:|---:|---:|---:|---:|---|
| `apps.nfc_shell.lm20dk` | 283,512 (26.8 %) | 1,056,768 | 773,256 | 89,864 (17.2 %) | 523,264 | 433,400 | yes |
| `apps.nfc_shell.lm20dk.three_radio` | 306,824 (29.0 %) | 1,056,768 | 749,944 | 98,640 (18.9 %) | 523,264 | 424,624 | yes |
| `apps.nfc_shell.lm20dk.pn7160` | 274,100 (25.9 %) | 1,056,768 | 782,668 | 88,120 (16.8 %) | 523,264 | 435,144 | yes |
| `sample.classic_bench.lm20dk` | 174,536 (8.4 %) | 2,084,864 | 1,910,328 | 42,896 (8.2 %) | 523,264 | 480,368 | yes |
| `samples.clone_replay.lm20dk.three_radio` | 236,264 (11.3 %) | 2,084,864 | 1,848,600 | 83,848 (16.0 %) | 523,264 | 439,416 | yes |
| `samples.emulate_tag.lm20dk` | 95,652 (4.6 %) | 2,084,864 | 1,989,212 | 21,856 (4.2 %) | 523,264 | 501,408 | yes |
| `samples.loyalty_card.lm20dk` (and `.pn7160`) | 182,496 (8.8 %) | 2,084,864 | 1,902,368 | 60,712 (11.6 %) | 523,264 | 462,552 | yes |
| `sample.read_tag.lm20dk` (and `.pn7160`) | 173,500 (8.3 %) | 2,084,864 | 1,911,364 | 56,816 (10.9 %) | 523,264 | 466,448 | yes |
| `sample.read_tag.lm20dk.families` (and `.families.pn7160`) | 180,332 (8.6 %) | 2,084,864 | 1,904,532 | 60,160 (11.5 %) | 523,264 | 463,104 | yes |
| `samples.write_ndef.lm20dk` (and `.pn7160`) | 181,940 (8.7 %) | 2,084,864 | 1,902,924 | 58,752 (11.2 %) | 523,264 | 464,512 | yes |

Every image fits with more than 70 % of its flash region and more than 80 % of the RAM free.
The largest is the three-radio shell: 306,824 bytes of flash and 98,640 bytes of RAM.

## The stack alone

zephyr-nfc-stack measures its own profiles in its `doc/footprint.md` (at the pin `7b40b96c`, with
the footprint script of that repository). Those builds are `tests/footprint` for `mps2/an385` on Zephyr
v4.5.0-rc2 with the GCC of Zephyr SDK 1.0.1, logging off, 2026-11-29: another board, kernel and
compiler, so they are not comparable byte for byte with the DK rows above. The rows of a
product, without the chip emulators and models of its tests (`flash_stk_x`, `ram_stk_x` there):

| Stack profile | What it is | flash | RAM |
|---|---|---:|---:|
| `reader_t2t` | ST25R3916B reader, NFC-A, Type 2 tags | 24,843 | 1,231 |
| `reader_ndef` | ST25R3916B reader, NFC-A and NFC-V, Type 2, 4 and 5 tags, NDEF | 31,753 | 1,727 |
| `nci_reader` | PN7160 reader, Type 2 and Type 4 tags | 26,446 | 3,126 |
| `ce_t4t` | Type 4 card emulation on the NFCT | 15,445 | 436 |
| `all` | Everything, three radios | 69,163 | 5,300 |

On the DK the stack's share of flash is 17,145 bytes (the NFCT alone, `emulate_tag`) to
63,889 bytes (three radios, the shell). The stack's footprint application calls only a small
reader's or card's functions and leaves out `nfcs_rw_exchange()`, `nfcs_targets()` and `nfcs_select()`,
which mimc calls, so its rows are lower. Its static RAM
on the DK matches those rows: 436 bytes for the NFCT alone, 5,300 bytes for the three radios.
