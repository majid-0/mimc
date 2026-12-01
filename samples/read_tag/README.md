# read_tag

The smallest program that reads a tag with the mimc app service and prints its NDEF
message. It calls `mimc_svc_clone()` with no name (nothing is saved) and a 10 s timeout in a
loop, then prints the length of the NDEF message (`NDEF message: <n> bytes`, the line after
`Tag:`) and walks its records. It uses the public headers only
(`<mimc/...>`).

The library has no public NDEF record walker yet (a planned addition). `src/sample.c` carries
a small one for this sample: short records of one message, text and URI records decoded, any
other record shown as its TNF and payload size. A malformed message (a length that runs past
the data, a chunked or long record) prints `Bad NDEF message` and nothing of its records.

## Build and flash (nRF54LM20 DK, ST25R3916B on spi21, PN7160 on i2c22)

```
. scripts/ncs-env.sh
west build --no-sysbuild -b nrf54lm20dk/nrf54lm20b/cpuapp samples/read_tag
west flash
```

The board files are `boards/nrf54lm20dk_nrf54lm20b_cpuapp.{conf,overlay}`; the sample uses
`nfc-radio0`. Both readers are nfc-stack radios in the DK image: the ST25R3916B on spi21 is `nfc-radio0`, the
PN7160 on i2c22 (SDA P1.08, SCL P1.09, IRQ P1.10, VEN P1.11; buttons 1 and 2 are disabled) is
`nfc-radio1`. To use the PN7160 as radio 0, add
`-DEXTRA_DTC_OVERLAY_FILE=$PWD/boards/overlays/nfcs_lm20_dk_pn7160_first.overlay` (scenario
`.lm20dk.pn7160`). In an NCS install that still has the two former driver modules, build with
the module list of `docs/BUILD_AND_TEST.md`, section 5.

## Expected output

```
Hold a tag to the reader
Tag: Type 4 Tag UID 04 A1 B2 C3 D4 E5 F6
NDEF message: 28 bytes
Record 1: T hello
Record 2: U https://example.com
```

The length is the NDEF message's own (the Type 4 NLEN, or the Type 2 NDEF TLV's length), not
counting a TLV header or terminator. A malformed message prints `Bad NDEF message` and no
length. A tag without a message prints `No NDEF message`; after 10 s without a tag it prints `No tag`
and waits again.

## Test

`tests/` is a ztest on `mps2/an385` with the stack's emulated chips serving Type 4 cards and one
NTAG213:
`scripts/run_suites.sh <name> samples/read_tag`.

## What is supported

Features used: `nfc-st25r:Type 4 Tag:read`, `nfc-pn7160:Type 4 Tag:read` (radio to radio),
and the MIFARE Ultralight / NTAG read.
See [docs/hardware/SUPPORT.md](../../docs/hardware/SUPPORT.md). This sample prints NDEF for
Type 4 tags and for Type 2 tags of the Ultralight / NTAG family; on a Type 2 tag it takes the
message out of the page image the read returns (capability container in page 3, the NDEF TLV
after any Lock or Memory Control TLV from page 4).
