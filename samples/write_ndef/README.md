# write_ndef

The smallest program that writes an NDEF message to an NTAG and checks it. It builds one URL
record (`https://example.com`) or one text record with the public build API, reads the tag
whole, replaces the tag's user pages with the message (the rest zero), writes them with the
public writer and lets the library read every page back and compare it. It prints `Wrote <url>`,
`Write failed: <errno name>` or `No tag`.

It uses only the public API in `mimc/include/mimc/`: `mimc_ndef_build.h`, `mimc_svc.h`
(`mimc_svc_clone`, no save), `mimc_writer.h`, `mimc_radio.h`.

## Warning

A write changes the tag for good. The sample writes unprotected tags only: it sends no key or
password, so a password-protected or locked tag is refused (`Write failed: EACCES`). It writes
NTAG213, NTAG215 and NTAG216; any other tag is refused (`ENOTSUP`).

## Build and run

```bash
source scripts/ncs-env.sh
west build -b mps2/an385 samples/write_ndef -d build-write-ndef -- -DEXTRA_DTC_OVERLAY_FILE=../../boards/overlays/nfcs_emul_st25r.overlay -DEXTRA_CONF_FILE=../../boards/overlays/nfcs_emul_st25r.conf   # emulated ST25R3916B, prints "No tag"
west build -b nrf54lm20dk/nrf54lm20b/cpuapp samples/write_ndef -d build-write-ndef-dk
west flash -d build-write-ndef-dk
west twister -T samples/write_ndef/tests -p mps2/an385 -t ci_unit --no-sysbuild -O <out>
```

On the nRF54LM20 DK the ST25R3916B (`nfc-radio0`) reads and writes. Both readers are nfc-stack radios in the DK image: the ST25R3916B on spi21 is `nfc-radio0`, the
PN7160 on i2c22 (SDA P1.08, SCL P1.09, IRQ P1.10, VEN P1.11; buttons 1 and 2 are disabled) is
`nfc-radio1`. To use the PN7160 as radio 0, add
`-DEXTRA_DTC_OVERLAY_FILE=$PWD/boards/overlays/nfcs_lm20_dk_pn7160_first.overlay` (scenario
`.lm20dk.pn7160`). In an NCS install that still has the two former driver modules, build with
the module list of `docs/BUILD_AND_TEST.md`, section 5.
 Hold an NTAG to the antenna.

Expected output with a blank NTAG215 on the antenna:

```
Wrote https://example.com
```

With nothing on the antenna after 30 s: `No tag`.

## Hardware status

write: supported radio to radio. The ST25R3916B (`nfc-radio0`) wrote NTAG cards that a second
radio emulated (bench 2026-11-30); no write of a real tag is in the evidence.

Features used: `nfc-st25r:NTAG/Ultralight:read`, `nfc-st25r:NTAG/Ultralight:write` (supported,
radio to radio). See [docs/hardware/SUPPORT.md](../../docs/hardware/SUPPORT.md)
(row NTAG/Ultralight).
