# loyalty_card

A stamp card on an NTAG. Hold a tag to the reader: the sample reads its NDEF text record
`stamps=<n>`, adds one, writes the message back, reads it back to confirm and prints `Stamps: <n>`
(and `Reward` at every multiple of 10). A blank tag, or one with no `stamps=` record, starts at 0.
Other records on the tag (a URL, say) are kept. It prints `No tag` when nothing answers and
`Stamp not saved: <errno name>` when the write fails.

It uses only the public API in `mimc/include/mimc/`: `mimc_svc.h` (`mimc_svc_clone`, no save),
`mimc_ndef_build.h`, `mimc_writer.h`, `mimc_radio.h`. It is standalone: it does not link
`samples/write_ndef`.

## Build and run

```bash
source scripts/ncs-env.sh
west build -b mps2/an385 samples/loyalty_card -d build-loyalty -- -DEXTRA_DTC_OVERLAY_FILE=../../boards/overlays/nfcs_emul_st25r.overlay -DEXTRA_CONF_FILE=../../boards/overlays/nfcs_emul_st25r.conf      # emulated ST25R3916B, prints "No tag"
west build -b nrf54lm20dk/nrf54lm20b/cpuapp samples/loyalty_card -d build-loyalty-dk
west flash -d build-loyalty-dk
west twister -T samples/loyalty_card/tests -p mps2/an385 -t ci_unit --no-sysbuild -O <out>
```

On the nRF54LM20 DK the ST25R3916B (`nfc-radio0`) reads and writes. Both readers are nfc-stack radios in the DK image: the ST25R3916B on spi21 is `nfc-radio0`, the
PN7160 on i2c22 (SDA P1.08, SCL P1.09, IRQ P1.10, VEN P1.11; buttons 1 and 2 are disabled) is
`nfc-radio1`. To use the PN7160 as radio 0, add
`-DEXTRA_DTC_OVERLAY_FILE=$PWD/boards/overlays/nfcs_lm20_dk_pn7160_first.overlay` (scenario
`.lm20dk.pn7160`). In an NCS install that still has the two former driver modules, build with
the module list of `docs/BUILD_AND_TEST.md`, section 5.
 Expected output, one tag
held to the antenna three times (taken away in between):

```
Stamps: 1
Stamps: 2
Stamps: 3
```

## Limits

This is a demo. The counter is not protected: anyone with a phone can rewrite it, and the sample
writes unprotected NTAG213, NTAG215 and NTAG216 only (no key or password; any other tag is
`ENOTSUP`). A write changes the tag for good.

- The update is read, then write, then read back. A tag pulled away during the write (a tear) can
  leave a half-written message. The library writes the message header last, so a torn tag holds an
  emptied header with stale bytes behind it. The sample detects that (a message that does not parse,
  or bytes after the terminator) and refuses it with `Stamp not saved: EBADMSG`; it does not repair
  it. A bad counter (`stamps=abc`, `stamps=-1`, `stamps=99999`) is refused the same way. The torn
  write is tested on the emulated chip (`test_torn_write_is_detected_next_time`).
- Two readers stamping the same tag at once can lose a stamp (each reads n, each writes n+1).
- A real loyalty scheme needs a counter the card protects (an NTAG NFC counter with a password) or
  a server that owns the count.

## Hardware status

write: supported radio to radio. The ST25R3916B (`nfc-radio0`) wrote NTAG cards that a second
radio emulated (bench 2026-11-30); no write of a real tag is in the evidence.

Features used: `nfc-st25r:NTAG/Ultralight:read`, `nfc-st25r:NTAG/Ultralight:write` (supported,
radio to radio). See
[docs/hardware/SUPPORT.md](../../docs/hardware/SUPPORT.md) (row NTAG/Ultralight).
