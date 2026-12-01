# emulate_tag

The board's own NFCT radio emulates an NDEF URL tag: a Type 4 Tag holding one URI record,
`https://example.com`. No extra radio chip is needed. Hold a phone or a reader to the DK's antenna
and it reads the URL; the sample prints a line when a reader selected the tag.

It uses only the public API in `mimc/include/mimc/`: `mimc_ndef_build_uri()` builds the record,
the card is a `struct mimc_card` of protocol Type 4 Tag, and `mimc_listener_start()` /
`mimc_listener_stop()` serve it. The calls are in `src/sample.c`; `src/main.c` is the loop.

## Build and flash (nRF54LM20 DK)

```bash
source scripts/ncs-env.sh
west build -b nrf54lm20dk/nrf54lm20b/cpuapp --no-sysbuild samples/emulate_tag -d build-emulate-tag
west flash -d build-emulate-tag
```

The board files (`boards/nrf54lm20dk_nrf54lm20b_cpuapp.*`) make the NFCT the only radio
(`nfc-radio0`, the board's `nfct` node), driven by zephyr-nfc-stack: its APDU card answers RATS and
runs ISO-DEP (the ATS is the stack's own) and hands each command to mimc's Type 4 listener, which
answers from the card model (the capability container, the file id, MLe and MLc, and the locks are
the model's). In an NCS install that
still has the two former driver modules, build with the module list of `docs/BUILD_AND_TEST.md`, section 5. The tag's UID is `04 A1 B2 C3 D4 E5 F6` (set in `src/sample.c`).

## Expected output (console, 115200 baud)

```
Emulating https://example.com on nfct@d6000
Read by a reader
```

The second line appears when a reader taps the board. The tag is read-only: a reader cannot change
the URL. The sample emulates until the board is reset; it has no stop path (`sample_emulate_stop()`
is what the tests use).

## Tests

`tests/` runs on the stack's emulated chips (`mps2/an385`, `boards/overlays/nfcs_bench.overlay`: an
ST25R3916B, the NFCT and a PN7160): the sample emulates on the NFCT, and the tests check a URI that is
too long and a second start (`-EBUSY`). That a reader reads the URI back, and that the sample reports
"was read", wait for a reader for a listening emulated chip in the stack's test support.

```bash
scripts/run_suites.sh emulate samples/emulate_tag
```

Features used: `nfc-ce:Type 4 Tag:emulate`. The support level of each feature, and what it has
been verified on, is in [docs/hardware/SUPPORT.md](../../docs/hardware/SUPPORT.md) (the `nfc-ce`
section: Type 4 Tag emulate is supported radio to radio).
