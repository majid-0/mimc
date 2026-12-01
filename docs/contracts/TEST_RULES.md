# Test rules

How tests for `mimc/` are written. A reviewer rejects a test that breaks one.

## Tiers

mimc runs on zephyr-nfc-stack. A tier is written for the stack's emulated chips and its card model.

| Tier | What runs | What it proves |
|---|---|---|
| 1 Model/file | per protocol: each `mimc/tests/fixtures/<p>/*.nfc` → save → load → `is_equal`; save → text-compare ignoring `#` lines | The data model and `.nfc` reader/writer round-trip the Flipper Zero firmware's files exactly. |
| 2 Pair | per protocol × each level the stack's emulated chips present: mimc's own card (listener, emulation) as a card model on the stack's emulated chip (`<nfc_stack/test/card_model.h>`: `mimc/tests/common/nfcs_card`), read through the whole session by the family's reader. The cards of NFC-A, NFC-B, NFC-F and NFC-V are card models on both emulated chips; what a model cannot carry (a second FeliCa system, the NXP custom commands of SLIX) is read behind a scripted exchange (`struct mimc_nfcs_io`). | A read through the whole chain yields the fixture at every level a radio offers (catches CRC/status-byte bugs). |
| 3 Session runner | what a job sees of the runner: its STOP ends the session without `on_end`, also when it races `mimc_run_stop()`; a stop gives `on_end(-ECANCELED)`; manual selection (`on_choose`) activates the chosen candidate (the second of two cards of one field included), none, or ends the session; the poll technologies reach the families, on the real runner thread at the real stack size (`CONFIG_MIMC_NFCS_STACK_SIZE`), on the stack's emulated chip (`mimc/tests/nfcs_families`, scenarios `runner` and `supported_nci`). Not written for the runner: the start/stop/restart ×100 loop and the stack's FAULT restart. | Lifecycle and stop are race-free and never leak a callback after stop returns. |
| 4 Radio | the stack's own suites (zephyr-nfc-stack `tests/`) are the conformance of its radios and chips; mimc does not repeat them. mimc's suites state what a radio's caps say and start each kind of card on each emulated radio (`mimc.nfcs_families.sessions`). | Caps are honest: every advertised op works, every other op returns `-ENOTSUP`. |
| 5 Hardware smoke | manual checklist in `docs/hardware/HOWTO.md`, per radio, per card in the lab box | It works on real silicon; recorded with date and firmware hash. |

## Rules

| # | Rule |
|---|---|
| T1 | Build with the product Kconfig tree. No mirrored or test-only copies of product symbols. |
| T2 | Default sizes, unless the test is *about* a size. Never shrink models to make a test fit. |
| T3 | Product worker stack size (`CONFIG_MIMC_NFCS_STACK_SIZE` default for the runner); no link-time replacement of stack symbols. |
| T4 | Every qemu ztest suite sets `CONFIG_STACK_SENTINEL=y`; a sentinel hit fails the test. |
| T5 | Fakes only at two seams: the stack's card model on its emulated chips (`<nfc_stack/test/card_model.h>`, tiers 2–3; `mimc/tests/nfcs_classic` also drives the emulators' own headers for its Classic links, and so does the shared helper it moved to for a Classic card on the emulated ST25R3916B, `mimc/tests/common/classic_card`, which the bench's apps use too (`apps/nfc_shell/tests`, `samples/clone_replay/tests`), and `mimc/tests/nfcs_families` the chip layer's reader model for a listening chip: these are the places that do) and, below a family, a scripted exchange (`struct mimc_nfcs_io`) for what no emulated chip presents (a second FeliCa system, the custom commands of SLIX, the errors of an exchange). |
| T6 | Every bug fix starts with a test that fails first. |
| T7 | Each test has a one-line comment naming the production change that would make it fail. |
| T8 | Levels come from the radio's own tables (`mimc_radio_caps()`), not chosen by the test: the card kinds the stack's card model presents (`card_model.h`). |
| T9 | ztest stack stays at the default size, except where a suite's own cases need more: the suites set `CONFIG_ZTEST_STACK_SIZE` in their `prj.conf`, overlay or `testcase.yaml` (3072 in `storage_fs` and the `keys` file-system variant, 4096 in `svc`, 8192 in `nfcs_families`, `nfcs_desfire`, `nfcs_ultralight`, `nfcs_nfcv`, `nfcs_nfcbf`, `nfcs_apps` and `nfcs_mf_plus`, 16384 in the `nfcs_classic` scenarios). A suite does not raise it to hide a local blob: large fixtures and blobs are `static`, never locals and blobs are `static`, never locals (a stack overflow once hid in a local blob). |
| T10 | Tests may link-wrap Zephyr APIs for determinism (e.g. `-Wl,--wrap=z_impl_sys_csrand_get` for fixed UL-C nonces). Stack (`mimc/src`) symbols are never wrapped, with one exception: a protocol's own unit tests may wrap its **direct parent's send function** to capture replies (e.g. `mf_ultralight` wraps `iso14443_3a_listener_send`). One storage symbol is also wrapped: `mimc_storage_write` in the large configuration of `mimc/tests/nfcs_families` (`CONFIG_TEST_NFCS_LARGE`), to measure the size of each write a MIFARE DESFire save makes (`test_desfire_8k_*`). No other stack symbol may be wrapped, and the pair tier uses no wraps at all. Other seams for stack code stay T5. |
| T11 | Cases with the same body for different families or inputs are one table-driven case per behaviour, keeping every assert (the table row names the family or the input). |
