# Provenance

Where each file of this tree comes from, and the licence that follows. Technical record, not
a legal opinion. It is built from a copy audit (the audit compared the tree at
`0ca6734b` with the three reference trees pinned below). Commit ids of this repository named in
the docs (like `0ca6734b`) are those of the development history, which is not published; the
published history starts at release 0.1.1 and is read by
`scripts/check_licence.py` (rules L2, L3, L4, L7): a file's SPDX id, its upstream copyright
lines and its modification notice must match its row here.

- Our own files: `GPL-3.0-or-later`, `Copyright 2026 Majid Ahmed`.
- A file copied or derived from an upstream that grants version 3 only: `GPL-3.0-only`. It
  keeps the upstream copyright lines exactly as upstream has them, plus
  `Modified by Majid Ahmed, 2026`.
- Flipper Zero firmware source files carry no copyright line. Their rows say so
  (`no copyright line in upstream (<path>@<commit>)`); the file names its upstream file and
  carries the modification notice, and no copyright line is made up for Flipper.

## Upstreams

The licence id is the one the upstream's own text grants, read at the commit shown.

| project | licence id | URL | commit | what decides the id |
|---|---|---|---|---|
| Flipper Zero firmware | GPL-3.0-only | https://github.com/flipperdevices/flipperzero-firmware | a8a24de3ff394f77d599ea8ba9c073398670c880 | `LICENSE` is the plain GPL version 3 text and `ReadMe.md:36` says only "make sure your code is compatible with our [Project License](/LICENSE)". No file we derive from (`lib/nfc/**`, the unit-test `.nfc` resources) carries a licence header, so nothing grants a later version. GPL-3.0 section 14: "If the Program specifies that a certain numbered version of the GNU General Public License "or any later version" applies to it, you have the option of following the terms and conditions either of that numbered version or of any later version published by the Free Software Foundation." The files used do not specify it: version 3 only. |
| Proxmark3 | GPL-3.0-or-later | https://github.com/RfidResearchGroup/proxmark3 | 0bf02faa49649e51e07896e42943beaf0a38e334 | File header (`common/crapto1/crypto1.c:5-8`, the same text in the other source files): "This program is free software: you can redistribute it and/or modify it under the terms of the GNU General Public License as published by the Free Software Foundation, either version 3 of the License, or (at your option) any later version." |
| Chameleon Ultra | GPL-3.0-only | https://github.com/RfidResearchGroup/ChameleonUltra | 6009a5fb8adbb92d3efb548eaac9e501bd179801 | `LICENSE` is the plain GPL version 3 text; the firmware sources carry no licence header apart from its crapto1 and parity copies (GPL-2.0-or-later headers). GPL-3.0 section 14: "If the Program specifies that a certain numbered version of the GNU General Public License "or any later version" applies to it, you have the option of following the terms and conditions either of that numbered version or of any later version published by the Free Software Foundation." Not specified: version 3 only. No file of this tree is copied or derived from Chameleon Ultra; it was read as a reference. |
| crapto1 | GPL-3.0-or-later | https://github.com/RfidResearchGroup/proxmark3 | 0bf02faa49649e51e07896e42943beaf0a38e334 | Read in `common/crapto1/crypto1.c` and `crapto1.h` (header lines 2-8): "Copyright (C) 2008-2014 bla <blapost@gmail.com>" and "either version 3 of the License, or (at your option) any later version." The original crapto1 header, kept in Chameleon Ultra `firmware/application/src/rfid/mf1_crapto1.c:2-5,14` at 6009a5fb8adb, reads "either version 2 of the License, or (at your option) any later version" with "Copyright (C) 2008-2008 bla <blapost@gmail.com>" (GPL-2.0-or-later). Both grants allow GPL version 3: compatible. |
| Mbed TLS | Apache-2.0 | https://github.com/Mbed-TLS/mbedtls | 0bf02faa49649e51e07896e42943beaf0a38e334 | Read in the copy Proxmark3 carries, `common/mbedtls/des.c:4-7` at the Proxmark3 commit shown: "Copyright The Mbed TLS Contributors", an SPDX line naming Apache-2.0, and "Licensed under the Apache License, Version 2.0". Apache-2.0 code may be included in a GPL version 3 work. The file that follows it carries both ids, `Apache-2.0 AND GPL-3.0-or-later`: the Apache-2.0 terms (text in `LICENSES/Apache-2.0.txt`) stay with the derived code, and our changes are GPL-3.0-or-later. |

## Modules

One row per module of the audit (verdicts: copied 10, derived 5, names-only 18,
independent 75; 108 modules), under today's paths (`nfc/` became `mimc/`). A module verdict is the
strongest finding in the module; the file rows below say which files carry it. The module
`mimc/src/protocols/mf_classic` keeps the audit's `derived`, but today every file in that
directory is `names-only` or `independent`: the Classic code that follows Flipper Zero is the
public model header `mimc/include/mimc/protocols/mf_classic.h` and the Crypto1 port in
`mimc/src/util/` (their rows below).

| module | verdict | sources | audit |
|---|---|---|---|
| `apps/nfc_shell` | independent | - | copy audit |
| `apps/nfc_shell/boards` | independent | - | copy audit |
| `apps/nfc_shell/src` | independent | - | copy audit |
| `apps/nfc_shell/tests` | names-only | flipper | copy audit |
| `mimc` | independent | - | copy audit |
| `mimc/dts/bindings` | independent | - | copy audit |
| `mimc/include/mimc` | names-only | flipper | copy audit |
| `mimc/include/mimc/protocols` | derived | flipper | copy audit |
| `mimc/src/device` | derived | flipper | copy audit |
| `mimc/src/keys` | independent | - | copy audit |
| `mimc/src/l3` | independent | - | copy audit |
| `mimc/src/protocols` | names-only | flipper | copy audit |
| `mimc/src/protocols/aliro` | independent | - | copy audit |
| `mimc/src/protocols/emv` | independent | - | copy audit |
| `mimc/src/protocols/felica` | copied | flipper+pm3+common-origin(PM3 ic_code_list.json / vendor IC list) | copy audit |
| `mimc/src/protocols/iso14443_3a` | derived | flipper | copy audit |
| `mimc/src/protocols/iso14443_3b` | names-only | flipper | copy audit |
| `mimc/src/protocols/iso14443_4a` | names-only | flipper | copy audit |
| `mimc/src/protocols/iso14443_4b` | names-only | flipper | copy audit |
| `mimc/src/protocols/iso15693_3` | names-only | flipper | copy audit |
| `mimc/src/protocols/mf_classic` | derived | flipper | copy audit |
| `mimc/src/protocols/mf_desfire` | copied | flipper | copy audit |
| `mimc/src/protocols/mf_plus` | copied | flipper | copy audit |
| `mimc/src/protocols/mf_ultralight` | copied | flipper | copy audit |
| `mimc/src/protocols/ntag424` | independent | - | copy audit |
| `mimc/src/protocols/slix` | copied | flipper | copy audit |
| `mimc/src/protocols/type4` | independent | - | copy audit |
| `mimc/src/storage` | independent | - | copy audit |
| `mimc/src/util` | derived | flipper+common-origin(crapto1) | copy audit |
| `mimc/tests/common` | independent | - | copy audit |
| `mimc/tests/device_file` | names-only | flipper | copy audit |
| `mimc/tests/device_model` | independent | - | copy audit |
| `mimc/tests/fixtures` | independent | - | copy audit |
| `mimc/tests/fixtures/aliro` | independent | - | copy audit |
| `mimc/tests/fixtures/classic` | independent | - | copy audit |
| `mimc/tests/fixtures/desfire` | independent | - | copy audit |
| `mimc/tests/fixtures/emv` | independent | - | copy audit |
| `mimc/tests/fixtures/felica` | copied | flipper | copy audit |
| `mimc/tests/fixtures/flipper_ours` | copied | flipper | copy audit |
| `mimc/tests/fixtures/iso14443_3b` | independent | - | copy audit |
| `mimc/tests/fixtures/iso14443_4b` | independent | - | copy audit |
| `mimc/tests/fixtures/iso15693_3` | copied | flipper | copy audit |
| `mimc/tests/fixtures/isodep` | independent | - | copy audit |
| `mimc/tests/fixtures/slix` | copied | flipper | copy audit |
| `mimc/tests/fixtures/type4` | independent | - | copy audit |
| `mimc/tests/fixtures/ultralight` | copied | flipper | copy audit |
| `mimc/tests/keys` | independent | - | copy audit |
| `mimc/tests/storage_fs` | independent | - | copy audit |
| `mimc/tests/storage_ram` | independent | - | copy audit |
| `mimc/tests/util_aes` | independent | - | copy audit |
| `mimc/tests/util_apdu` | independent | - | copy audit |
| `mimc/tests/util_buf` | independent | - | copy audit |
| `mimc/tests/util_crc` | independent | - | copy audit |
| `mimc/tests/util_crypto1` | independent | - | copy audit |
| `mimc/tests/util_des` | independent | - | copy audit |
| `mimc/tests/util_ev2` | independent | - | copy audit |
| `mimc/tests/util_isodep` | independent | - | copy audit |
| `mimc/tests/util_isodep_link` | independent | - | copy audit |
| `mimc/tests/util_kv` | names-only | flipper | copy audit |
| `mimc/tests/util_ndef_build` | independent | - | copy audit |
| `scripts` | names-only | flipper+pm3 | copy audit |
| `scripts/ci` | independent | - | copy audit |
| `scripts/hw_replay` | independent | - | copy audit |
| `scripts/nfc` | names-only | flipper+pm3 | copy audit |
| `scripts/tests` | names-only | flipper+pm3 | copy audit |

Directories the audit did not see (added after it, or outside its scope). Their files are
listed as `independent`: written for this project, not compared by the audit.

| directory | files |
|---|---|
| `(top level)` | 4 |
| `boards` | 6 |
| `docs` | 2 |
| `zephyr` | 1 |

## Files

One row per source, build and config file (828 files: copied 6, derived 18, names-only 306,
independent 498). `copied`: holds a table or block taken from the upstream file. `derived`: follows
the upstream file's structure (same file split, state order or data model). `names-only`: in a
module whose names follow an upstream's scheme; code and structure are ours. Upstream paths are
relative to the upstream tree at its pinned commit. Two rows rest on the file's own statement
rather than on an audit finding: `mimc/src/util/mimc_des.c` (Mbed TLS) and
`scripts/nfc/mf_classic_generate_nfc.py` (Flipper Zero's `nfc_data_generator.c`).

| path | verdict | upstream project | upstream path | upstream licence id | upstream copyright line(s) |
|---|---|---|---|---|---|
| `.checkpatch.conf` | independent | - | - | - | - |
| `.readthedocs.yaml` | independent | - | - | - | - |
| `apps/nfc_shell/CMakeLists.txt` | independent | - | - | - | - |
| `apps/nfc_shell/Kconfig` | independent | - | - | - | - |
| `apps/nfc_shell/boards/nrf54l15dk_nrf54l15_cpuapp.conf` | independent | - | - | - | - |
| `apps/nfc_shell/boards/nrf54l15dk_nrf54l15_cpuapp.overlay` | independent | - | - | - | - |
| `apps/nfc_shell/boards/nrf54lm20dk_nrf54lm20b_cpuapp.conf` | independent | - | - | - | - |
| `apps/nfc_shell/boards/nrf54lm20dk_nrf54lm20b_cpuapp.overlay` | independent | - | - | - | - |
| `apps/nfc_shell/boards/pn7160_lm20.conf` | independent | - | - | - | - |
| `apps/nfc_shell/boards/pn7160_lm20.overlay` | independent | - | - | - | - |
| `apps/nfc_shell/boards/three_radio_lm20.conf` | independent | - | - | - | - |
| `apps/nfc_shell/boards/three_radio_lm20.overlay` | independent | - | - | - | - |
| `apps/nfc_shell/diag_log.conf` | independent | - | - | - | - |
| `apps/nfc_shell/prj.conf` | independent | - | - | - | - |
| `apps/nfc_shell/sample.yaml` | independent | - | - | - | - |
| `apps/nfc_shell/src/main.c` | independent | - | - | - | - |
| `apps/nfc_shell/src/shell_nfc.c` | independent | - | - | - | - |
| `apps/nfc_shell/src/shell_nfc.h` | independent | - | - | - | - |
| `apps/nfc_shell/tests/CMakeLists.txt` | names-only | - | - | - | - |
| `apps/nfc_shell/tests/prj.conf` | names-only | - | - | - | - |
| `apps/nfc_shell/tests/src/main.c` | names-only | - | - | - | - |
| `apps/nfc_shell/tests/testcase.yaml` | names-only | - | - | - | - |
| `boards/overlays/nfcs_emul_nfct.conf` | independent | - | - | - | - |
| `boards/overlays/nfcs_emul_nfct.overlay` | independent | - | - | - | - |
| `boards/overlays/nfcs_bench.conf` | independent | - | - | - | - |
| `boards/overlays/nfcs_bench.overlay` | independent | - | - | - | - |
| `boards/overlays/nfcs_emul_pn7160.conf` | independent | - | - | - | - |
| `boards/overlays/nfcs_emul_pn7160.overlay` | independent | - | - | - | - |
| `boards/overlays/nfcs_emul_st25r.conf` | independent | - | - | - | - |
| `boards/overlays/nfcs_emul_st25r.overlay` | independent | - | - | - | - |
| `boards/overlays/nfcs_lm20_dk_pn7160_first.overlay` | independent | - | - | - | - |
| `boards/overlays/nfcs_lm20_dk_readers.overlay` | independent | - | - | - | - |
| `boards/overlays/nfcs_lm20_dk_st25r.overlay` | independent | - | - | - | - |
| `boards/overlays/pn7160_i2c.overlay` | independent | - | - | - | - |
| `boards/overlays/pn7160_lm20_i2c22.overlay` | independent | - | - | - | - |
| `boards/overlays/st25r3916b_lm20_spi21.overlay` | independent | - | - | - | - |
| `docs/conf.py` | independent | - | - | - | - |
| `docs/hardware/support-matrix.toml` | independent | - | - | - | - |
| `license_config.yml` | independent | - | - | - | - |
| `mimc/CMakeLists.txt` | independent | - | - | - | - |
| `mimc/Kconfig` | independent | - | - | - | - |
| `mimc/include/mimc/mimc_auth.h` | names-only | - | - | - | - |
| `mimc/include/mimc/mimc_desfire_admin.h` | names-only | - | - | - | - |
| `mimc/include/mimc/mimc_detect.h` | names-only | - | - | - | - |
| `mimc/include/mimc/mimc_device.h` | names-only | - | - | - | - |
| `mimc/include/mimc/mimc_file.h` | names-only | - | - | - | - |
| `mimc/include/mimc/mimc_groups.dox` | names-only | - | - | - | - |
| `mimc/include/mimc/mimc_keys.h` | names-only | - | - | - | - |
| `mimc/include/mimc/mimc_listener.h` | names-only | - | - | - | - |
| `mimc/include/mimc/mimc_ndef_build.h` | names-only | - | - | - | - |
| `mimc/include/mimc/mimc_poller.h` | names-only | - | - | - | - |
| `mimc/include/mimc/mimc_protocol.h` | names-only | - | - | - | - |
| `mimc/include/mimc/mimc_protocol_list.h` | names-only | - | - | - | - |
| `mimc/include/mimc/mimc_radio.h` | names-only | - | - | - | - |
| `mimc/include/mimc/mimc_svc.h` | names-only | - | - | - | - |
| `mimc/include/mimc/mimc_types.h` | names-only | - | - | - | - |
| `mimc/include/mimc/mimc_write_types.h` | names-only | - | - | - | - |
| `mimc/include/mimc/mimc_writer.h` | names-only | - | - | - | - |
| `mimc/include/mimc/protocols/aliro.h` | names-only | - | - | - | - |
| `mimc/include/mimc/protocols/emv.h` | names-only | - | - | - | - |
| `mimc/include/mimc/protocols/felica.h` | names-only | - | - | - | - |
| `mimc/include/mimc/protocols/iso14443_3a.h` | derived | Flipper Zero firmware | `lib/nfc/protocols/iso14443_3a/iso14443_3a.h` | GPL-3.0-only | no copyright line in upstream (lib/nfc/protocols/iso14443_3a/iso14443_3a.h@a8a24de3ff394f77d599ea8ba9c073398670c880) |
| `mimc/include/mimc/protocols/iso14443_3b.h` | names-only | - | - | - | - |
| `mimc/include/mimc/protocols/iso14443_4a.h` | names-only | - | - | - | - |
| `mimc/include/mimc/protocols/iso14443_4b.h` | names-only | - | - | - | - |
| `mimc/include/mimc/protocols/iso15693_3.h` | names-only | - | - | - | - |
| `mimc/include/mimc/protocols/mf_classic.h` | derived | Flipper Zero firmware | `lib/nfc/protocols/mf_classic/mf_classic.h` | GPL-3.0-only | no copyright line in upstream (lib/nfc/protocols/mf_classic/mf_classic.h@a8a24de3ff394f77d599ea8ba9c073398670c880) |
| `mimc/include/mimc/protocols/mf_desfire.h` | names-only | - | - | - | - |
| `mimc/include/mimc/protocols/mf_desfire_admin.h` | names-only | - | - | - | - |
| `mimc/include/mimc/protocols/mf_plus.h` | names-only | - | - | - | - |
| `mimc/include/mimc/protocols/mf_ultralight.h` | derived | Flipper Zero firmware | `lib/nfc/protocols/mf_ultralight/mf_ultralight.h` | GPL-3.0-only | no copyright line in upstream (lib/nfc/protocols/mf_ultralight/mf_ultralight.h@a8a24de3ff394f77d599ea8ba9c073398670c880) |
| `mimc/include/mimc/protocols/ntag424.h` | names-only | - | - | - | - |
| `mimc/include/mimc/protocols/slix.h` | names-only | - | - | - | - |
| `mimc/include/mimc/protocols/type4.h` | names-only | - | - | - | - |
| `mimc/src/device/CMakeLists.txt` | names-only | - | - | - | - |
| `mimc/src/device/Kconfig` | names-only | - | - | - | - |
| `mimc/src/device/mimc_device.c` | derived | Flipper Zero firmware | `lib/nfc/nfc_device.c` | GPL-3.0-only | no copyright line in upstream (lib/nfc/nfc_device.c@a8a24de3ff394f77d599ea8ba9c073398670c880) |
| `mimc/src/device/mimc_device_file.c` | names-only | - | - | - | - |
| `mimc/src/device/mimc_device_test.h` | names-only | - | - | - | - |
| `mimc/src/device/mimc_device_text.c` | derived | Flipper Zero firmware | `lib/nfc/nfc_device.c` | GPL-3.0-only | no copyright line in upstream (lib/nfc/nfc_device.c@a8a24de3ff394f77d599ea8ba9c073398670c880) |
| `mimc/src/device/mimc_device_text_max.h` | names-only | - | - | - | - |
| `mimc/src/keys/CMakeLists.txt` | independent | - | - | - | - |
| `mimc/src/keys/Kconfig` | independent | - | - | - | - |
| `mimc/src/keys/mimc_keys.c` | independent | - | - | - | - |
| `mimc/src/keys/mimc_keys_test.h` | independent | - | - | - | - |
| `mimc/src/l3/CMakeLists.txt` | independent | - | - | - | - |
| `mimc/src/l3/Kconfig` | independent | - | - | - | - |
| `mimc/src/l3/mimc_desfire_admin.c` | independent | - | - | - | - |
| `mimc/src/l3/mimc_detect.c` | independent | - | - | - | - |
| `mimc/src/l3/mimc_l3.c` | independent | - | - | - | - |
| `mimc/src/l3/mimc_l3.h` | independent | - | - | - | - |
| `mimc/src/l3/mimc_l3_claim.c` | independent | - | - | - | - |
| `mimc/src/l3/mimc_l3_claim.h` | independent | - | - | - | - |
| `mimc/src/l3/mimc_l3_poll_ctx.h` | independent | - | - | - | - |
| `mimc/src/l3/mimc_listener.c` | independent | - | - | - | - |
| `mimc/src/l3/mimc_nfcs.c` | independent | - | - | - | - |
| `mimc/src/l3/mimc_nfcs.h` | independent | - | - | - | - |
| `mimc/src/l3/mimc_nfcs_listen.c` | independent | - | - | - | - |
| `mimc/src/l3/mimc_poller.c` | independent | - | - | - | - |
| `mimc/src/l3/mimc_radio.c` | independent | - | - | - | - |
| `mimc/src/l3/mimc_run.c` | independent | - | - | - | - |
| `mimc/src/l3/mimc_run.h` | independent | - | - | - | - |
| `mimc/src/l3/mimc_writer.c` | independent | - | - | - | - |
| `mimc/src/protocols/CMakeLists.txt` | names-only | - | - | - | - |
| `mimc/src/protocols/Kconfig` | names-only | - | - | - | - |
| `mimc/src/protocols/aliro/CMakeLists.txt` | independent | - | - | - | - |
| `mimc/src/protocols/aliro/Kconfig` | independent | - | - | - | - |
| `mimc/src/protocols/aliro/aliro.c` | independent | - | - | - | - |
| `mimc/src/protocols/aliro/aliro_file.c` | independent | - | - | - | - |
| `mimc/src/protocols/aliro/aliro_file.h` | independent | - | - | - | - |
| `mimc/src/protocols/aliro/aliro_listener.c` | independent | - | - | - | - |
| `mimc/src/protocols/aliro/aliro_listener.h` | independent | - | - | - | - |
| `mimc/src/protocols/aliro/aliro_nfcs.c` | independent | - | - | - | - |
| `mimc/src/protocols/aliro/aliro_nfcs.h` | independent | - | - | - | - |
| `mimc/src/protocols/aliro/aliro_rsp.c` | independent | - | - | - | - |
| `mimc/src/protocols/aliro/aliro_rsp.h` | independent | - | - | - | - |
| `mimc/src/protocols/emv/CMakeLists.txt` | independent | - | - | - | - |
| `mimc/src/protocols/emv/Kconfig` | independent | - | - | - | - |
| `mimc/src/protocols/emv/emv.c` | independent | - | - | - | - |
| `mimc/src/protocols/emv/emv_file.c` | independent | - | - | - | - |
| `mimc/src/protocols/emv/emv_file.h` | independent | - | - | - | - |
| `mimc/src/protocols/emv/emv_listener.c` | independent | - | - | - | - |
| `mimc/src/protocols/emv/emv_listener.h` | independent | - | - | - | - |
| `mimc/src/protocols/emv/emv_nfcs.c` | independent | - | - | - | - |
| `mimc/src/protocols/emv/emv_nfcs.h` | independent | - | - | - | - |
| `mimc/src/protocols/emv/emv_priv.h` | independent | - | - | - | - |
| `mimc/src/protocols/felica/CMakeLists.txt` | names-only | - | - | - | - |
| `mimc/src/protocols/felica/Kconfig` | names-only | - | - | - | - |
| `mimc/src/protocols/felica/felica.c` | copied | Flipper Zero firmware; Proxmark3 | `lib/nfc/protocols/felica/felica.c`; `client/resources/felica/ic_code_list.json` | GPL-3.0-only; GPL-3.0-or-later | no copyright line in upstream (lib/nfc/protocols/felica/felica.c@a8a24de3ff394f77d599ea8ba9c073398670c880)<br>no copyright line in upstream (client/resources/felica/ic_code_list.json@0bf02faa49649e51e07896e42943beaf0a38e334) |
| `mimc/src/protocols/felica/felica_file.c` | names-only | - | - | - | - |
| `mimc/src/protocols/felica/felica_file.h` | names-only | - | - | - | - |
| `mimc/src/protocols/felica/felica_frame.c` | names-only | - | - | - | - |
| `mimc/src/protocols/felica/felica_frame.h` | names-only | - | - | - | - |
| `mimc/src/protocols/felica/felica_listener.c` | names-only | - | - | - | - |
| `mimc/src/protocols/felica/felica_listener.h` | names-only | - | - | - | - |
| `mimc/src/protocols/felica/felica_nfcs.c` | independent | - | - | - | - |
| `mimc/src/protocols/felica/felica_nfcs.h` | independent | - | - | - | - |
| `mimc/src/protocols/iso14443_3a/CMakeLists.txt` | names-only | - | - | - | - |
| `mimc/src/protocols/iso14443_3a/Kconfig` | names-only | - | - | - | - |
| `mimc/src/protocols/iso14443_3a/iso14443_3a.c` | derived | Flipper Zero firmware | `lib/nfc/protocols/iso14443_3a/iso14443_3a.c` | GPL-3.0-only | no copyright line in upstream (lib/nfc/protocols/iso14443_3a/iso14443_3a.c@a8a24de3ff394f77d599ea8ba9c073398670c880) |
| `mimc/src/protocols/iso14443_3a/iso14443_3a_file.c` | derived | Flipper Zero firmware | `lib/nfc/protocols/iso14443_3a/iso14443_3a.c` | GPL-3.0-only | no copyright line in upstream (lib/nfc/protocols/iso14443_3a/iso14443_3a.c@a8a24de3ff394f77d599ea8ba9c073398670c880) |
| `mimc/src/protocols/iso14443_3a/iso14443_3a_file.h` | derived | Flipper Zero firmware | `lib/nfc/protocols/iso14443_3a/iso14443_3a.h` | GPL-3.0-only | no copyright line in upstream (lib/nfc/protocols/iso14443_3a/iso14443_3a.h@a8a24de3ff394f77d599ea8ba9c073398670c880) |
| `mimc/src/protocols/iso14443_3a/iso14443_3a_listener.c` | derived | Flipper Zero firmware | `lib/nfc/protocols/iso14443_3a/iso14443_3a_listener.c` | GPL-3.0-only | no copyright line in upstream (lib/nfc/protocols/iso14443_3a/iso14443_3a_listener.c@a8a24de3ff394f77d599ea8ba9c073398670c880) |
| `mimc/src/protocols/iso14443_3a/iso14443_3a_listener.h` | derived | Flipper Zero firmware | `lib/nfc/protocols/iso14443_3a/iso14443_3a_listener.h` | GPL-3.0-only | no copyright line in upstream (lib/nfc/protocols/iso14443_3a/iso14443_3a_listener.h@a8a24de3ff394f77d599ea8ba9c073398670c880) |
| `mimc/src/protocols/iso14443_3b/CMakeLists.txt` | names-only | - | - | - | - |
| `mimc/src/protocols/iso14443_3b/Kconfig` | names-only | - | - | - | - |
| `mimc/src/protocols/iso14443_3b/iso14443_3b.c` | names-only | - | - | - | - |
| `mimc/src/protocols/iso14443_3b/iso14443_3b_file.c` | names-only | - | - | - | - |
| `mimc/src/protocols/iso14443_3b/iso14443_3b_file.h` | names-only | - | - | - | - |
| `mimc/src/protocols/iso14443_3b/iso14443_3b_listener.c` | names-only | - | - | - | - |
| `mimc/src/protocols/iso14443_3b/iso14443_3b_listener.h` | names-only | - | - | - | - |
| `mimc/src/protocols/iso14443_3b/iso14443_3b_nfcs.c` | independent | - | - | - | - |
| `mimc/src/protocols/iso14443_3b/iso14443_3b_nfcs.h` | independent | - | - | - | - |
| `mimc/src/protocols/iso14443_4a/CMakeLists.txt` | names-only | - | - | - | - |
| `mimc/src/protocols/iso14443_4a/Kconfig` | names-only | - | - | - | - |
| `mimc/src/protocols/iso14443_4a/iso14443_4a.c` | names-only | - | - | - | - |
| `mimc/src/protocols/iso14443_4a/iso14443_4a_file.c` | names-only | - | - | - | - |
| `mimc/src/protocols/iso14443_4a/iso14443_4a_file.h` | names-only | - | - | - | - |
| `mimc/src/protocols/iso14443_4a/iso14443_4a_listener.c` | names-only | - | - | - | - |
| `mimc/src/protocols/iso14443_4a/iso14443_4a_listener.h` | names-only | - | - | - | - |
| `mimc/src/protocols/iso14443_4b/CMakeLists.txt` | names-only | - | - | - | - |
| `mimc/src/protocols/iso14443_4b/Kconfig` | names-only | - | - | - | - |
| `mimc/src/protocols/iso14443_4b/iso14443_4b.c` | names-only | - | - | - | - |
| `mimc/src/protocols/iso14443_4b/iso14443_4b_file.c` | names-only | - | - | - | - |
| `mimc/src/protocols/iso14443_4b/iso14443_4b_file.h` | names-only | - | - | - | - |
| `mimc/src/protocols/iso14443_4b/iso14443_4b_listener.c` | names-only | - | - | - | - |
| `mimc/src/protocols/iso14443_4b/iso14443_4b_listener.h` | names-only | - | - | - | - |
| `mimc/src/protocols/iso14443_4b/iso14443_4b_nfcs.c` | independent | - | - | - | - |
| `mimc/src/protocols/iso14443_4b/iso14443_4b_nfcs.h` | independent | - | - | - | - |
| `mimc/src/protocols/iso15693_3/CMakeLists.txt` | names-only | - | - | - | - |
| `mimc/src/protocols/iso15693_3/Kconfig` | names-only | - | - | - | - |
| `mimc/src/protocols/iso15693_3/iso15693_3.c` | names-only | - | - | - | - |
| `mimc/src/protocols/iso15693_3/iso15693_3_file.c` | names-only | - | - | - | - |
| `mimc/src/protocols/iso15693_3/iso15693_3_file.h` | names-only | - | - | - | - |
| `mimc/src/protocols/iso15693_3/iso15693_3_listener.c` | names-only | - | - | - | - |
| `mimc/src/protocols/iso15693_3/iso15693_3_listener.h` | names-only | - | - | - | - |
| `mimc/src/protocols/iso15693_3/iso15693_3_nfcs.c` | independent | - | - | - | - |
| `mimc/src/protocols/iso15693_3/iso15693_3_nfcs.h` | independent | - | - | - | - |
| `mimc/src/protocols/mf_classic/CMakeLists.txt` | names-only | - | - | - | - |
| `mimc/src/protocols/mf_classic/Kconfig` | names-only | - | - | - | - |
| `mimc/src/protocols/mf_classic/mf_classic.c` | names-only | - | - | - | - |
| `mimc/src/protocols/mf_classic/mf_classic_file.c` | names-only | - | - | - | - |
| `mimc/src/protocols/mf_classic/mf_classic_file.h` | names-only | - | - | - | - |
| `mimc/src/protocols/mf_classic/mf_classic_listener.c` | names-only | - | - | - | - |
| `mimc/src/protocols/mf_classic/mf_classic_listener.h` | names-only | - | - | - | - |
| `mimc/src/protocols/mf_classic/mf_classic_nfcs.c` | independent | - | - | - | - |
| `mimc/src/protocols/mf_classic/mf_classic_nfcs.h` | independent | - | - | - | - |
| `mimc/src/protocols/mf_classic/mf_classic_nfcs_card.c` | independent | - | - | - | - |
| `mimc/src/protocols/mf_classic/mf_classic_nfcs_listen.c` | independent | - | - | - | - |
| `mimc/src/protocols/mf_classic/mf_classic_nfcs_rf.c` | independent | - | - | - | - |
| `mimc/src/protocols/mf_classic/mf_classic_nfcs_session.c` | independent | - | - | - | - |
| `mimc/src/protocols/mf_classic/mf_classic_nfcs_vendor.c` | independent | - | - | - | - |
| `mimc/src/protocols/mf_desfire/CMakeLists.txt` | names-only | - | - | - | - |
| `mimc/src/protocols/mf_desfire/Kconfig` | names-only | - | - | - | - |
| `mimc/src/protocols/mf_desfire/mf_desfire.c` | names-only | - | - | - | - |
| `mimc/src/protocols/mf_desfire/mf_desfire_cmd.c` | names-only | - | - | - | - |
| `mimc/src/protocols/mf_desfire/mf_desfire_cmd.h` | names-only | - | - | - | - |
| `mimc/src/protocols/mf_desfire/mf_desfire_ev1.c` | names-only | - | - | - | - |
| `mimc/src/protocols/mf_desfire/mf_desfire_ev1.h` | names-only | - | - | - | - |
| `mimc/src/protocols/mf_desfire/mf_desfire_file.c` | copied | Flipper Zero firmware | `lib/nfc/protocols/mf_desfire/mf_desfire_i.c` | GPL-3.0-only | no copyright line in upstream (lib/nfc/protocols/mf_desfire/mf_desfire_i.c@a8a24de3ff394f77d599ea8ba9c073398670c880) |
| `mimc/src/protocols/mf_desfire/mf_desfire_file.h` | names-only | - | - | - | - |
| `mimc/src/protocols/mf_desfire/mf_desfire_listener.c` | names-only | - | - | - | - |
| `mimc/src/protocols/mf_desfire/mf_desfire_listener.h` | names-only | - | - | - | - |
| `mimc/src/protocols/mf_desfire/mf_desfire_nfcs.c` | independent | - | - | - | - |
| `mimc/src/protocols/mf_desfire/mf_desfire_nfcs_admin.c` | independent | - | - | - | - |
| `mimc/src/protocols/mf_desfire/mf_desfire_nfcs.h` | independent | - | - | - | - |
| `mimc/src/protocols/mf_desfire/mf_desfire_nfcs_i.h` | independent | - | - | - | - |
| `mimc/src/protocols/mf_desfire/mf_desfire_nfcs_write.c` | independent | - | - | - | - |
| `mimc/src/protocols/mf_plus/CMakeLists.txt` | names-only | - | - | - | - |
| `mimc/src/protocols/mf_plus/Kconfig` | names-only | - | - | - | - |
| `mimc/src/protocols/mf_plus/mf_plus.c` | names-only | - | - | - | - |
| `mimc/src/protocols/mf_plus/mf_plus_cmd.c` | names-only | - | - | - | - |
| `mimc/src/protocols/mf_plus/mf_plus_cmd.h` | names-only | - | - | - | - |
| `mimc/src/protocols/mf_plus/mf_plus_file.c` | names-only | - | - | - | - |
| `mimc/src/protocols/mf_plus/mf_plus_file.h` | names-only | - | - | - | - |
| `mimc/src/protocols/mf_plus/mf_plus_listener.c` | names-only | - | - | - | - |
| `mimc/src/protocols/mf_plus/mf_plus_listener.h` | names-only | - | - | - | - |
| `mimc/src/protocols/mf_plus/mf_plus_nfcs.c` | derived | Flipper Zero firmware | `lib/nfc/protocols/mf_plus/mf_plus_i.c` | GPL-3.0-only | no copyright line in upstream (lib/nfc/protocols/mf_plus/mf_plus_i.c@a8a24de3ff394f77d599ea8ba9c073398670c880) |
| `mimc/src/protocols/mf_plus/mf_plus_nfcs.h` | names-only | - | - | - | - |
| `mimc/src/protocols/mf_plus/mf_plus_rules.c` | copied | Flipper Zero firmware | `lib/nfc/protocols/mf_plus/mf_plus_i.c` | GPL-3.0-only | no copyright line in upstream (lib/nfc/protocols/mf_plus/mf_plus_i.c@a8a24de3ff394f77d599ea8ba9c073398670c880) |
| `mimc/src/protocols/mf_plus/mf_plus_rules.h` | names-only | - | - | - | - |
| `mimc/src/protocols/mf_ultralight/CMakeLists.txt` | names-only | - | - | - | - |
| `mimc/src/protocols/mf_ultralight/Kconfig` | names-only | - | - | - | - |
| `mimc/src/protocols/mf_ultralight/mf_ultralight.c` | copied | Flipper Zero firmware | `lib/nfc/protocols/mf_ultralight/mf_ultralight.c` | GPL-3.0-only | no copyright line in upstream (lib/nfc/protocols/mf_ultralight/mf_ultralight.c@a8a24de3ff394f77d599ea8ba9c073398670c880) |
| `mimc/src/protocols/mf_ultralight/mf_ultralight_aes.c` | names-only | - | - | - | - |
| `mimc/src/protocols/mf_ultralight/mf_ultralight_aes.h` | names-only | - | - | - | - |
| `mimc/src/protocols/mf_ultralight/mf_ultralight_file.c` | derived | Flipper Zero firmware | `lib/nfc/protocols/mf_ultralight/mf_ultralight.c` | GPL-3.0-only | no copyright line in upstream (lib/nfc/protocols/mf_ultralight/mf_ultralight.c@a8a24de3ff394f77d599ea8ba9c073398670c880) |
| `mimc/src/protocols/mf_ultralight/mf_ultralight_file.h` | derived | Flipper Zero firmware | `lib/nfc/protocols/mf_ultralight/mf_ultralight.h` | GPL-3.0-only | no copyright line in upstream (lib/nfc/protocols/mf_ultralight/mf_ultralight.h@a8a24de3ff394f77d599ea8ba9c073398670c880) |
| `mimc/src/protocols/mf_ultralight/mf_ultralight_listener.c` | copied | Flipper Zero firmware | `lib/nfc/protocols/mf_ultralight/mf_ultralight_listener.c` | GPL-3.0-only | no copyright line in upstream (lib/nfc/protocols/mf_ultralight/mf_ultralight_listener.c@a8a24de3ff394f77d599ea8ba9c073398670c880) |
| `mimc/src/protocols/mf_ultralight/mf_ultralight_listener.h` | derived | Flipper Zero firmware | `lib/nfc/protocols/mf_ultralight/mf_ultralight_listener.h` | GPL-3.0-only | no copyright line in upstream (lib/nfc/protocols/mf_ultralight/mf_ultralight_listener.h@a8a24de3ff394f77d599ea8ba9c073398670c880) |
| `mimc/src/protocols/mf_ultralight/mf_ultralight_nfcs.c` | independent | - | - | - | - |
| `mimc/src/protocols/mf_ultralight/mf_ultralight_nfcs_auth.c` | independent | - | - | - | - |
| `mimc/src/protocols/mf_ultralight/mf_ultralight_nfcs_auth.h` | independent | - | - | - | - |
| `mimc/src/protocols/mimc_emul.c` | independent | - | - | - | - |
| `mimc/src/protocols/mimc_emul.h` | independent | - | - | - | - |
| `mimc/src/protocols/mimc_nfcs_emul.c` | independent | - | - | - | - |
| `mimc/src/protocols/mimc_nfcs_emul.h` | independent | - | - | - | - |
| `mimc/src/protocols/mimc_nfcs_io.c` | independent | - | - | - | - |
| `mimc/src/protocols/mimc_nfcs_io.h` | independent | - | - | - | - |
| `mimc/src/protocols/mimc_protocol_creds.c` | names-only | - | - | - | - |
| `mimc/src/protocols/mimc_protocol_creds.h` | names-only | - | - | - | - |
| `mimc/src/protocols/mimc_protocol_files.c` | names-only | - | - | - | - |
| `mimc/src/protocols/mimc_protocol_list_file.h` | names-only | - | - | - | - |
| `mimc/src/protocols/mimc_protocol_list_names.h` | names-only | - | - | - | - |
| `mimc/src/protocols/mimc_protocol_list_size.h` | names-only | - | - | - | - |
| `mimc/src/protocols/mimc_protocol_listen.c` | names-only | - | - | - | - |
| `mimc/src/protocols/mimc_protocol_listen.h` | names-only | - | - | - | - |
| `mimc/src/protocols/mimc_protocol_listen_ctx.h` | names-only | - | - | - | - |
| `mimc/src/protocols/mimc_protocol_nfcs.c` | independent | - | - | - | - |
| `mimc/src/protocols/mimc_protocol_nfcs.h` | independent | - | - | - | - |
| `mimc/src/protocols/mimc_protocol_write.c` | names-only | - | - | - | - |
| `mimc/src/protocols/mimc_protocol_write.h` | names-only | - | - | - | - |
| `mimc/src/protocols/mimc_protocols.c` | names-only | - | - | - | - |
| `mimc/src/protocols/mimc_protocols.h` | names-only | - | - | - | - |
| `mimc/src/protocols/mimc_protocols_test_support.h` | names-only | - | - | - | - |
| `mimc/src/protocols/ntag424/CMakeLists.txt` | independent | - | - | - | - |
| `mimc/src/protocols/ntag424/Kconfig` | independent | - | - | - | - |
| `mimc/src/protocols/ntag424/ntag424.c` | independent | - | - | - | - |
| `mimc/src/protocols/ntag424/ntag424_file.c` | independent | - | - | - | - |
| `mimc/src/protocols/ntag424/ntag424_file.h` | independent | - | - | - | - |
| `mimc/src/protocols/ntag424/ntag424_listener.c` | independent | - | - | - | - |
| `mimc/src/protocols/ntag424/ntag424_listener.h` | independent | - | - | - | - |
| `mimc/src/protocols/ntag424/ntag424_nfcs.c` | independent | - | - | - | - |
| `mimc/src/protocols/ntag424/ntag424_nfcs.h` | independent | - | - | - | - |
| `mimc/src/protocols/ntag424/ntag424_nfcs_i.h` | independent | - | - | - | - |
| `mimc/src/protocols/ntag424/ntag424_nfcs_listen.c` | independent | - | - | - | - |
| `mimc/src/protocols/ntag424/ntag424_nfcs_listen.h` | independent | - | - | - | - |
| `mimc/src/protocols/ntag424/ntag424_nfcs_write.c` | independent | - | - | - | - |
| `mimc/src/protocols/slix/CMakeLists.txt` | names-only | - | - | - | - |
| `mimc/src/protocols/slix/Kconfig` | names-only | - | - | - | - |
| `mimc/src/protocols/slix/slix.c` | names-only | - | - | - | - |
| `mimc/src/protocols/slix/slix_file.c` | names-only | - | - | - | - |
| `mimc/src/protocols/slix/slix_file.h` | names-only | - | - | - | - |
| `mimc/src/protocols/slix/slix_listener.c` | copied | Flipper Zero firmware | `lib/nfc/protocols/slix/slix_i.h` | GPL-3.0-only | no copyright line in upstream (lib/nfc/protocols/slix/slix_i.h@a8a24de3ff394f77d599ea8ba9c073398670c880) |
| `mimc/src/protocols/slix/slix_listener.h` | names-only | - | - | - | - |
| `mimc/src/protocols/slix/slix_nfcs.c` | independent | - | - | - | - |
| `mimc/src/protocols/slix/slix_nfcs.h` | independent | - | - | - | - |
| `mimc/src/protocols/type4/CMakeLists.txt` | independent | - | - | - | - |
| `mimc/src/protocols/type4/Kconfig` | independent | - | - | - | - |
| `mimc/src/protocols/type4/type4.c` | independent | - | - | - | - |
| `mimc/src/protocols/type4/type4_file.c` | independent | - | - | - | - |
| `mimc/src/protocols/type4/type4_file.h` | independent | - | - | - | - |
| `mimc/src/protocols/type4/type4_listener.c` | independent | - | - | - | - |
| `mimc/src/protocols/type4/type4_listener.h` | independent | - | - | - | - |
| `mimc/src/protocols/type4/type4_nfcs.c` | independent | - | - | - | - |
| `mimc/src/protocols/type4/type4_priv.h` | independent | - | - | - | - |
| `mimc/src/storage/CMakeLists.txt` | independent | - | - | - | - |
| `mimc/src/storage/Kconfig` | independent | - | - | - | - |
| `mimc/src/storage/mimc_storage.h` | independent | - | - | - | - |
| `mimc/src/storage/mimc_storage_fs.c` | independent | - | - | - | - |
| `mimc/src/storage/mimc_storage_lock.c` | independent | - | - | - | - |
| `mimc/src/storage/mimc_storage_name.c` | independent | - | - | - | - |
| `mimc/src/storage/mimc_storage_ram.c` | independent | - | - | - | - |
| `mimc/src/storage/mimc_storage_track.c` | independent | - | - | - | - |
| `mimc/src/svc/CMakeLists.txt` | independent | - | - | - | - |
| `mimc/src/svc/Kconfig` | independent | - | - | - | - |
| `mimc/src/svc/mimc_svc_clone.c` | independent | - | - | - | - |
| `mimc/src/svc/mimc_svc_priv.h` | independent | - | - | - | - |
| `mimc/src/svc/mimc_svc_read.c` | independent | - | - | - | - |
| `mimc/src/svc/mimc_svc_replay.c` | independent | - | - | - | - |
| `mimc/src/svc/mimc_svc_test.h` | independent | - | - | - | - |
| `mimc/src/svc/mimc_svc_verify.c` | independent | - | - | - | - |
| `mimc/src/util/CMakeLists.txt` | names-only | - | - | - | - |
| `mimc/src/util/Kconfig` | names-only | - | - | - | - |
| `mimc/src/util/mimc_aes.c` | names-only | - | - | - | - |
| `mimc/src/util/mimc_aes.h` | names-only | - | - | - | - |
| `mimc/src/util/mimc_apdu.c` | names-only | - | - | - | - |
| `mimc/src/util/mimc_apdu.h` | names-only | - | - | - | - |
| `mimc/src/util/mimc_buf.c` | names-only | - | - | - | - |
| `mimc/src/util/mimc_buf.h` | names-only | - | - | - | - |
| `mimc/src/util/mimc_crc.c` | names-only | - | - | - | - |
| `mimc/src/util/mimc_crc.h` | names-only | - | - | - | - |
| `mimc/src/util/mimc_crypto1.c` | derived | Flipper Zero firmware; crapto1 | `lib/nfc/helpers/crypto1.c`; `common/crapto1/crypto1.c` | GPL-3.0-only; GPL-3.0-or-later | no copyright line in upstream (lib/nfc/helpers/crypto1.c@a8a24de3ff394f77d599ea8ba9c073398670c880)<br>Copyright (C) 2008-2014 bla <blapost@gmail.com><br>Copyright (C) Proxmark3 contributors. See AUTHORS.md for details. |
| `mimc/src/util/mimc_crypto1.h` | derived | Flipper Zero firmware; crapto1 | `lib/nfc/helpers/crypto1.h`; `common/crapto1/crapto1.h` | GPL-3.0-only; GPL-3.0-or-later | no copyright line in upstream (lib/nfc/helpers/crypto1.h@a8a24de3ff394f77d599ea8ba9c073398670c880)<br>Copyright (C) 2008-2014 bla <blapost@gmail.com><br>Copyright (C) Proxmark3 contributors. See AUTHORS.md for details. |
| `mimc/src/util/mimc_des.c` | derived | Mbed TLS | `library/des.c` | Apache-2.0 | Copyright The Mbed TLS Contributors |
| `mimc/src/util/mimc_des.h` | names-only | - | - | - | - |
| `mimc/src/util/mimc_ev2.c` | names-only | - | - | - | - |
| `mimc/src/util/mimc_ev2.h` | names-only | - | - | - | - |
| `mimc/src/util/mimc_isodep.c` | names-only | - | - | - | - |
| `mimc/src/util/mimc_isodep.h` | names-only | - | - | - | - |
| `mimc/src/util/mimc_isodep_link.c` | names-only | - | - | - | - |
| `mimc/src/util/mimc_isodep_link.h` | names-only | - | - | - | - |
| `mimc/src/util/mimc_kv.c` | names-only | - | - | - | - |
| `mimc/src/util/mimc_kv.h` | names-only | - | - | - | - |
| `mimc/src/util/mimc_ndef_build.c` | names-only | - | - | - | - |
| `mimc/src/util/mimc_ndef_build.h` | names-only | - | - | - | - |
| `mimc/src/util/mimc_util_test_support.h` | names-only | - | - | - | - |
| `mimc/tests/common/boards/nfcs_emul.conf` | independent | - | - | - | - |
| `mimc/tests/common/boards/nfcs_emul.overlay` | independent | - | - | - | - |
| `mimc/tests/common/boards/nfcs_services.conf` | independent | - | - | - | - |
| `mimc/tests/common/bench_card/CMakeLists.txt` | independent | - | - | - | - |
| `mimc/tests/common/bench_card/bench_card.c` | independent | - | - | - | - |
| `mimc/tests/common/bench_card/bench_card.h` | independent | - | - | - | - |
| `mimc/tests/common/classic_card/CMakeLists.txt` | independent | - | - | - | - |
| `mimc/tests/common/classic_card/classic_card.c` | independent | - | - | - | - |
| `mimc/tests/common/classic_card/classic_card.h` | independent | - | - | - | - |
| `mimc/tests/common/classic_card/front.c` | independent | - | - | - | - |
| `mimc/tests/common/classic_card/front.h` | independent | - | - | - | - |
| `mimc/tests/common/classic_card/st_card.c` | independent | - | - | - | - |
| `mimc/tests/common/classic_card/st_card.h` | independent | - | - | - | - |
| `mimc/tests/common/card_io/CMakeLists.txt` | independent | - | - | - | - |
| `mimc/tests/common/card_io/card_io.c` | independent | - | - | - | - |
| `mimc/tests/common/card_io/card_io.h` | independent | - | - | - | - |
| `mimc/tests/common/card_io/read_view.h` | independent | - | - | - | - |
| `mimc/tests/common/classic_fx/CMakeLists.txt` | independent | - | - | - | - |
| `mimc/tests/common/file_drv/CMakeLists.txt` | independent | - | - | - | - |
| `mimc/tests/common/file_drv/file_drv.c` | independent | - | - | - | - |
| `mimc/tests/common/file_drv/file_drv.h` | independent | - | - | - | - |
| `mimc/tests/common/file_drv/file_drv_models.c` | independent | - | - | - | - |
| `mimc/tests/common/isodep_fixtures/CMakeLists.txt` | independent | - | - | - | - |
| `mimc/tests/common/isodep_fixtures/isodep_fixtures.c` | independent | - | - | - | - |
| `mimc/tests/common/isodep_fixtures/isodep_fixtures.h` | independent | - | - | - | - |
| `mimc/tests/common/mf_plus_card/CMakeLists.txt` | independent | - | - | - | - |
| `mimc/tests/common/mf_plus_card/card.c` | independent | - | - | - | - |
| `mimc/tests/common/mf_plus_card/card.h` | independent | - | - | - | - |
| `mimc/tests/common/nfcs_card/CMakeLists.txt` | independent | - | - | - | - |
| `mimc/tests/common/nfcs_card/host.cmake` | independent | - | - | - | - |
| `mimc/tests/common/nfcs_card/nfcs_card.c` | independent | - | - | - | - |
| `mimc/tests/common/nfcs_card/nfcs_card.h` | independent | - | - | - | - |
| `mimc/tests/common/nfcs_card/nfcs_card_dev.c` | independent | - | - | - | - |
| `mimc/tests/common/nfcs_card/nfcs_card_dev.h` | independent | - | - | - | - |
| `mimc/tests/common/nfcs_card/nfcs_card_host.c` | independent | - | - | - | - |
| `mimc/tests/common/nfcs_card/nfcs_card_host.h` | independent | - | - | - | - |
| `mimc/tests/common/nfcs_card/nfcs_listen_air.c` | independent | - | - | - | - |
| `mimc/tests/common/nfcs_card/nfcs_listen_air.h` | independent | - | - | - | - |
| `mimc/tests/common/probe/CMakeLists.txt` | independent | - | - | - | - |
| `mimc/tests/common/probe/probe.c` | independent | - | - | - | - |
| `mimc/tests/common/probe/probe.h` | independent | - | - | - | - |
| `mimc/tests/common/proto_fixtures/CMakeLists.txt` | independent | - | - | - | - |
| `mimc/tests/common/proto_fixtures/proto_fixtures.c` | independent | - | - | - | - |
| `mimc/tests/common/proto_fixtures/proto_fixtures.h` | independent | - | - | - | - |
| `mimc/tests/common/stack_rule/CMakeLists.txt` | independent | - | - | - | - |
| `mimc/tests/common/stack_rule/stack_rule.c` | independent | - | - | - | - |
| `mimc/tests/common/storage_api/CMakeLists.txt` | independent | - | - | - | - |
| `mimc/tests/common/storage_api/storage_api.c` | independent | - | - | - | - |
| `mimc/tests/common/storage_api/storage_api.h` | independent | - | - | - | - |
| `mimc/tests/common/ul_fixtures/CMakeLists.txt` | independent | - | - | - | - |
| `mimc/tests/common/ul_fixtures/fixtures.c` | independent | - | - | - | - |
| `mimc/tests/common/ul_fixtures/fixtures.h` | independent | - | - | - | - |
| `mimc/tests/device_file/CMakeLists.txt` | names-only | - | - | - | - |
| `mimc/tests/device_file/prj.conf` | names-only | - | - | - | - |
| `mimc/tests/device_file/src/test_3a.c` | names-only | - | - | - | - |
| `mimc/tests/device_file/src/test_isodep.c` | names-only | - | - | - | - |
| `mimc/tests/device_file/src/test_more_protocols.c` | names-only | - | - | - | - |
| `mimc/tests/device_file/src/test_protocol_table_text.c` | names-only | - | - | - | - |
| `mimc/tests/device_file/src/test_stream.c` | names-only | - | - | - | - |
| `mimc/tests/device_file/src/test_ultralight.c` | names-only | - | - | - | - |
| `mimc/tests/device_file/src/text.c` | names-only | - | - | - | - |
| `mimc/tests/device_file/src/text.h` | names-only | - | - | - | - |
| `mimc/tests/device_file/testcase.yaml` | names-only | - | - | - | - |
| `mimc/tests/device_model/CMakeLists.txt` | independent | - | - | - | - |
| `mimc/tests/device_model/prj.conf` | independent | - | - | - | - |
| `mimc/tests/device_model/src/public_only.c` | independent | - | - | - | - |
| `mimc/tests/device_model/src/test_device.c` | independent | - | - | - | - |
| `mimc/tests/device_model/src/test_isodep.c` | independent | - | - | - | - |
| `mimc/tests/device_model/src/test_model_rows.c` | independent | - | - | - | - |
| `mimc/tests/device_model/src/test_more_protocols.c` | independent | - | - | - | - |
| `mimc/tests/device_model/src/test_protocol_table.c` | independent | - | - | - | - |
| `mimc/tests/device_model/src/test_protocol_table_listen.c` | independent | - | - | - | - |
| `mimc/tests/device_model/src/test_protocols.c` | independent | - | - | - | - |
| `mimc/tests/device_model/testcase.yaml` | independent | - | - | - | - |
| `mimc/tests/fixtures/fixtures.cmake` | independent | - | - | - | - |
| `mimc/tests/keys/CMakeLists.txt` | independent | - | - | - | - |
| `mimc/tests/keys/fs.conf` | independent | - | - | - | - |
| `mimc/tests/keys/fs.overlay` | independent | - | - | - | - |
| `mimc/tests/keys/prj.conf` | independent | - | - | - | - |
| `mimc/tests/keys/src/main.c` | independent | - | - | - | - |
| `mimc/tests/keys/src/test_auth_for.c` | independent | - | - | - | - |
| `mimc/tests/keys/src/test_factory_keys.c` | independent | - | - | - | - |
| `mimc/tests/keys/src/test_not_built.c` | independent | - | - | - | - |
| `mimc/tests/keys/testcase.yaml` | independent | - | - | - | - |
| `mimc/tests/common/classic_fx/fx.c` | names-only | - | - | - | - |
| `mimc/tests/common/classic_fx/fx.h` | names-only | - | - | - | - |
| `mimc/tests/nfcs_classic/CMakeLists.txt` | independent | - | - | - | - |
| `mimc/tests/nfcs_classic/Kconfig` | independent | - | - | - | - |
| `mimc/tests/nfcs_classic/boards/api_listen.conf` | independent | - | - | - | - |
| `mimc/tests/nfcs_classic/boards/api_pn7160.conf` | independent | - | - | - | - |
| `mimc/tests/nfcs_classic/boards/api_st25r.conf` | independent | - | - | - | - |
| `mimc/tests/nfcs_classic/boards/nfct.conf` | independent | - | - | - | - |
| `mimc/tests/nfcs_classic/boards/nfct_selres.conf` | independent | - | - | - | - |
| `mimc/tests/nfcs_classic/boards/pn7160.conf` | independent | - | - | - | - |
| `mimc/tests/nfcs_classic/boards/st25r.conf` | independent | - | - | - | - |
| `mimc/tests/nfcs_classic/prj.conf` | independent | - | - | - | - |
| `mimc/tests/nfcs_classic/src/air.c` | independent | - | - | - | - |
| `mimc/tests/nfcs_classic/src/air.h` | independent | - | - | - | - |
| `mimc/tests/nfcs_classic/src/card_img.c` | independent | - | - | - | - |
| `mimc/tests/nfcs_classic/src/card_img.h` | independent | - | - | - | - |
| `mimc/tests/nfcs_classic/src/test_activate.c` | independent | - | - | - | - |
| `mimc/tests/nfcs_classic/src/test_api.c` | independent | - | - | - | - |
| `mimc/tests/nfcs_classic/src/test_api_listen.c` | independent | - | - | - | - |
| `mimc/tests/nfcs_classic/src/test_api_report.c` | independent | - | - | - | - |
| `mimc/tests/nfcs_classic/src/test_card.c` | independent | - | - | - | - |
| `mimc/tests/nfcs_classic/src/test_file.c` | names-only | - | - | - | - |
| `mimc/tests/nfcs_classic/src/test_model.c` | names-only | - | - | - | - |
| `mimc/tests/nfcs_apps/CMakeLists.txt` | independent | - | - | - | - |
| `mimc/tests/nfcs_apps/no_crypto_check.cmake` | names-only | - | - | - | - |
| `mimc/tests/nfcs_apps/prj.conf` | independent | - | - | - | - |
| `mimc/tests/nfcs_apps/src/aliro_text.c` | names-only | - | - | - | - |
| `mimc/tests/nfcs_apps/src/aliro_text.h` | names-only | - | - | - | - |
| `mimc/tests/nfcs_apps/src/emv_text.c` | names-only | - | - | - | - |
| `mimc/tests/nfcs_apps/src/emv_text.h` | names-only | - | - | - | - |
| `mimc/tests/nfcs_apps/src/main.c` | independent | - | - | - | - |
| `mimc/tests/nfcs_apps/src/test_aliro_file.c` | names-only | - | - | - | - |
| `mimc/tests/nfcs_apps/src/test_aliro_listener.c` | names-only | - | - | - | - |
| `mimc/tests/nfcs_apps/src/test_aliro_model.c` | names-only | - | - | - | - |
| `mimc/tests/nfcs_apps/src/test_emv_file.c` | names-only | - | - | - | - |
| `mimc/tests/nfcs_apps/src/test_emv_listener.c` | names-only | - | - | - | - |
| `mimc/tests/nfcs_apps/src/test_emv_model.c` | names-only | - | - | - | - |
| `mimc/tests/nfcs_apps/src/test_emv_store.c` | names-only | - | - | - | - |
| `mimc/tests/nfcs_apps/testcase.yaml` | independent | - | - | - | - |
| `mimc/tests/nfcs_classic/src/test_nfct.c` | independent | - | - | - | - |
| `mimc/tests/nfcs_classic/src/test_pair.c` | independent | - | - | - | - |
| `mimc/tests/nfcs_classic/src/test_pn7160.c` | independent | - | - | - | - |
| `mimc/tests/nfcs_classic/src/test_st25r.c` | independent | - | - | - | - |
| `mimc/tests/nfcs_classic/testcase.yaml` | independent | - | - | - | - |
| `mimc/tests/nfcs_desfire/CMakeLists.txt` | independent | - | - | - | - |
| `mimc/tests/nfcs_desfire/boards/session.overlay` | independent | - | - | - | - |
| `mimc/tests/nfcs_desfire/prj.conf` | independent | - | - | - | - |
| `mimc/tests/nfcs_desfire/src/main.c` | independent | - | - | - | - |
| `mimc/tests/nfcs_desfire/src/session.c` | names-only | - | - | - | - |
| `mimc/tests/nfcs_desfire/src/session.h` | names-only | - | - | - | - |
| `mimc/tests/nfcs_desfire/src/test_file.c` | names-only | - | - | - | - |
| `mimc/tests/nfcs_desfire/src/test_model.c` | names-only | - | - | - | - |
| `mimc/tests/nfcs_desfire/src/text.c` | names-only | - | - | - | - |
| `mimc/tests/nfcs_desfire/testcase.yaml` | independent | - | - | - | - |
| `mimc/tests/nfcs_families/CMakeLists.txt` | independent | - | - | - | - |
| `mimc/tests/nfcs_families/Kconfig` | independent | - | - | - | - |
| `mimc/tests/nfcs_families/boards/large.conf` | independent | - | - | - | - |
| `mimc/tests/nfcs_families/boards/listen.conf` | independent | - | - | - | - |
| `mimc/tests/nfcs_families/boards/pn7160.conf` | independent | - | - | - | - |
| `mimc/tests/nfcs_families/boards/runner.conf` | independent | - | - | - | - |
| `mimc/tests/nfcs_families/boards/runner_classic.conf` | independent | - | - | - | - |
| `mimc/tests/nfcs_families/boards/scan_classic_nci.conf` | independent | - | - | - | - |
| `mimc/tests/nfcs_families/boards/sessions.conf` | independent | - | - | - | - |
| `mimc/tests/nfcs_families/boards/sessions.overlay` | independent | - | - | - | - |
| `mimc/tests/nfcs_families/prj.conf` | independent | - | - | - | - |
| `mimc/tests/nfcs_families/src/sess_claims.c` | independent | - | - | - | - |
| `mimc/tests/nfcs_families/src/sess_common.c` | independent | - | - | - | - |
| `mimc/tests/nfcs_families/src/sess_common.h` | independent | - | - | - | - |
| `mimc/tests/nfcs_families/src/sess_detect.c` | independent | - | - | - | - |
| `mimc/tests/nfcs_families/src/sess_isodep.c` | independent | - | - | - | - |
| `mimc/tests/nfcs_families/src/sess_listen.c` | independent | - | - | - | - |
| `mimc/tests/nfcs_families/src/sess_listen_keys.c` | independent | - | - | - | - |
| `mimc/tests/nfcs_families/src/sess_listen_air.h` | independent | - | - | - | - |
| `mimc/tests/nfcs_families/src/sess_listen_kinds.c` | independent | - | - | - | - |
| `mimc/tests/nfcs_families/src/plus_fixture.h` | independent | - | - | - | - |
| `mimc/tests/nfcs_families/src/sess_noul.c` | independent | - | - | - | - |
| `mimc/tests/nfcs_families/src/sess_poll.c` | independent | - | - | - | - |
| `mimc/tests/nfcs_families/src/sess_start_errors.c` | independent | - | - | - | - |
| `mimc/tests/nfcs_families/src/sess_supported.c` | independent | - | - | - | - |
| `mimc/tests/nfcs_families/src/sess_write.c` | independent | - | - | - | - |
| `mimc/tests/nfcs_families/src/test_budget.c` | independent | - | - | - | - |
| `mimc/tests/nfcs_families/src/t4_wire.c` | independent | - | - | - | - |
| `mimc/tests/nfcs_families/src/t4_wire.h` | independent | - | - | - | - |
| `mimc/tests/nfcs_families/src/test_3a_model.c` | independent | - | - | - | - |
| `mimc/tests/nfcs_families/src/test_frame_listen.c` | independent | - | - | - | - |
| `mimc/tests/nfcs_families/src/test_isodep_file.c` | independent | - | - | - | - |
| `mimc/tests/nfcs_families/src/test_isodep_listen.c` | independent | - | - | - | - |
| `mimc/tests/nfcs_families/src/test_isodep_model.c` | independent | - | - | - | - |
| `mimc/tests/nfcs_families/src/test_large.c` | independent | - | - | - | - |
| `mimc/tests/nfcs_families/src/test_listen_session.c` | independent | - | - | - | - |
| `mimc/tests/nfcs_families/src/test_ntag424.c` | independent | - | - | - | - |
| `mimc/tests/nfcs_families/src/test_ntag424_listen.c` | independent | - | - | - | - |
| `mimc/tests/nfcs_families/src/test_ntag424_script.c` | independent | - | - | - | - |
| `mimc/tests/nfcs_families/src/test_ntag424_write.c` | independent | - | - | - | - |
| `mimc/tests/nfcs_families/src/test_runner.c` | independent | - | - | - | - |
| `mimc/tests/nfcs_families/src/test_scan.c` | independent | - | - | - | - |
| `mimc/tests/nfcs_families/src/test_scan_classic.c` | independent | - | - | - | - |
| `mimc/tests/nfcs_families/src/test_scan_classic_nci.c` | independent | - | - | - | - |
| `mimc/tests/nfcs_families/src/test_scan_order.c` | independent | - | - | - | - |
| `mimc/tests/nfcs_families/src/test_poll_cards.c` | independent | - | - | - | - |
| `mimc/tests/nfcs_families/src/test_poll_refused.c` | independent | - | - | - | - |
| `mimc/tests/nfcs_families/src/test_supported.c` | independent | - | - | - | - |
| `mimc/tests/nfcs_families/src/test_type4_file.c` | names-only | - | - | - | - |
| `mimc/tests/nfcs_families/src/test_type4_listen.c` | independent | - | - | - | - |
| `mimc/tests/nfcs_families/src/test_type4_model.c` | names-only | - | - | - | - |
| `mimc/tests/nfcs_families/src/test_type4_read.c` | independent | - | - | - | - |
| `mimc/tests/nfcs_families/src/test_type4_write.c` | independent | - | - | - | - |
| `mimc/tests/nfcs_families/src/test_write_refusals.c` | independent | - | - | - | - |
| `mimc/tests/nfcs_families/testcase.yaml` | independent | - | - | - | - |
| `mimc/tests/nfcs_mf_plus/CMakeLists.txt` | independent | - | - | - | - |
| `mimc/tests/nfcs_mf_plus/prj.conf` | independent | - | - | - | - |
| `mimc/tests/nfcs_mf_plus/src/main.c` | independent | - | - | - | - |
| `mimc/tests/nfcs_mf_plus/src/test_cmd.c` | independent | - | - | - | - |
| `mimc/tests/nfcs_mf_plus/src/test_file.c` | independent | - | - | - | - |
| `mimc/tests/nfcs_mf_plus/src/test_listen.c` | independent | - | - | - | - |
| `mimc/tests/nfcs_mf_plus/src/test_model.c` | independent | - | - | - | - |
| `mimc/tests/nfcs_mf_plus/testcase.yaml` | independent | - | - | - | - |
| `mimc/tests/nfcs_nfcbf/CMakeLists.txt` | independent | - | - | - | - |
| `mimc/tests/nfcs_nfcbf/prj.conf` | independent | - | - | - | - |
| `mimc/tests/nfcs_nfcbf/src/fcard.c` | independent | - | - | - | - |
| `mimc/tests/nfcs_nfcbf/src/fcard.h` | independent | - | - | - | - |
| `mimc/tests/nfcs_nfcbf/src/file_3b.c` | independent | - | - | - | - |
| `mimc/tests/nfcs_nfcbf/src/file_felica.c` | names-only | - | - | - | - |
| `mimc/tests/nfcs_nfcbf/src/loader.c` | names-only | - | - | - | - |
| `mimc/tests/nfcs_nfcbf/src/loader.h` | names-only | - | - | - | - |
| `mimc/tests/nfcs_nfcbf/src/main.c` | independent | - | - | - | - |
| `mimc/tests/nfcs_nfcbf/src/model_3b.c` | independent | - | - | - | - |
| `mimc/tests/nfcs_nfcbf/src/model_4b.c` | independent | - | - | - | - |
| `mimc/tests/nfcs_nfcbf/src/model_felica.c` | names-only | - | - | - | - |
| `mimc/tests/nfcs_nfcbf/src/test_listen.c` | independent | - | - | - | - |
| `mimc/tests/nfcs_nfcbf/testcase.yaml` | independent | - | - | - | - |
| `mimc/tests/nfcs_nfcv/CMakeLists.txt` | independent | - | - | - | - |
| `mimc/tests/nfcs_nfcv/prj.conf` | independent | - | - | - | - |
| `mimc/tests/nfcs_nfcv/src/main.c` | independent | - | - | - | - |
| `mimc/tests/nfcs_nfcv/src/test_file_slix.c` | names-only | - | - | - | - |
| `mimc/tests/nfcs_nfcv/src/test_file_v.c` | independent | - | - | - | - |
| `mimc/tests/nfcs_nfcv/src/test_listen.c` | independent | - | - | - | - |
| `mimc/tests/nfcs_nfcv/src/test_listen_slix.c` | independent | - | - | - | - |
| `mimc/tests/nfcs_nfcv/src/test_model.c` | independent | - | - | - | - |
| `mimc/tests/nfcs_nfcv/src/vcard.c` | independent | - | - | - | - |
| `mimc/tests/nfcs_nfcv/src/vcard.h` | independent | - | - | - | - |
| `mimc/tests/nfcs_nfcv/src/vframe.c` | independent | - | - | - | - |
| `mimc/tests/nfcs_nfcv/src/vframe.h` | independent | - | - | - | - |
| `mimc/tests/nfcs_nfcv/testcase.yaml` | independent | - | - | - | - |
| `mimc/tests/nfcs_ultralight/CMakeLists.txt` | independent | - | - | - | - |
| `mimc/tests/nfcs_ultralight/prj.conf` | independent | - | - | - | - |
| `mimc/tests/nfcs_ultralight/src/kat.h` | independent | - | - | - | - |
| `mimc/tests/nfcs_ultralight/src/main.c` | independent | - | - | - | - |
| `mimc/tests/nfcs_ultralight/src/test_aes.c` | names-only | - | - | - | - |
| `mimc/tests/nfcs_ultralight/src/test_card.c` | independent | - | - | - | - |
| `mimc/tests/nfcs_ultralight/src/test_file.c` | names-only | - | - | - | - |
| `mimc/tests/nfcs_ultralight/src/test_listen.c` | independent | - | - | - | - |
| `mimc/tests/nfcs_ultralight/src/test_model.c` | names-only | - | - | - | - |
| `mimc/tests/nfcs_ultralight/src/test_small_model.c` | names-only | - | - | - | - |
| `mimc/tests/nfcs_ultralight/src/test_write.c` | independent | - | - | - | - |
| `mimc/tests/nfcs_ultralight/testcase.yaml` | independent | - | - | - | - |
| `mimc/tests/storage_fs/CMakeLists.txt` | independent | - | - | - | - |
| `mimc/tests/storage_fs/boards/mps2_an385.overlay` | independent | - | - | - | - |
| `mimc/tests/storage_fs/prj.conf` | independent | - | - | - | - |
| `mimc/tests/storage_fs/src/main.c` | independent | - | - | - | - |
| `mimc/tests/storage_fs/testcase.yaml` | independent | - | - | - | - |
| `mimc/tests/storage_ram/CMakeLists.txt` | independent | - | - | - | - |
| `mimc/tests/storage_ram/prj.conf` | independent | - | - | - | - |
| `mimc/tests/storage_ram/src/main.c` | independent | - | - | - | - |
| `mimc/tests/storage_ram/testcase.yaml` | independent | - | - | - | - |
| `mimc/tests/svc/CMakeLists.txt` | independent | - | - | - | - |
| `mimc/tests/svc/boards/mps2_an385.overlay` | independent | - | - | - | - |
| `mimc/tests/svc/boards/plus.overlay` | independent | - | - | - | - |
| `mimc/tests/svc/prj.conf` | independent | - | - | - | - |
| `mimc/tests/svc/src/main.c` | independent | - | - | - | - |
| `mimc/tests/svc/testcase.yaml` | independent | - | - | - | - |
| `mimc/tests/util_aes/CMakeLists.txt` | independent | - | - | - | - |
| `mimc/tests/util_aes/prj.conf` | independent | - | - | - | - |
| `mimc/tests/util_aes/src/main.c` | independent | - | - | - | - |
| `mimc/tests/util_aes/testcase.yaml` | independent | - | - | - | - |
| `mimc/tests/util_apdu/CMakeLists.txt` | independent | - | - | - | - |
| `mimc/tests/util_apdu/prj.conf` | independent | - | - | - | - |
| `mimc/tests/util_apdu/src/main.c` | independent | - | - | - | - |
| `mimc/tests/util_apdu/src/test_native.c` | independent | - | - | - | - |
| `mimc/tests/util_apdu/testcase.yaml` | independent | - | - | - | - |
| `mimc/tests/util_buf/CMakeLists.txt` | independent | - | - | - | - |
| `mimc/tests/util_buf/prj.conf` | independent | - | - | - | - |
| `mimc/tests/util_buf/src/main.c` | independent | - | - | - | - |
| `mimc/tests/util_buf/testcase.yaml` | independent | - | - | - | - |
| `mimc/tests/util_crc/CMakeLists.txt` | independent | - | - | - | - |
| `mimc/tests/util_crc/prj.conf` | independent | - | - | - | - |
| `mimc/tests/util_crc/src/main.c` | independent | - | - | - | - |
| `mimc/tests/util_crc/testcase.yaml` | independent | - | - | - | - |
| `mimc/tests/util_crypto1/CMakeLists.txt` | independent | - | - | - | - |
| `mimc/tests/util_crypto1/prj.conf` | independent | - | - | - | - |
| `mimc/tests/util_crypto1/src/main.c` | independent | - | - | - | - |
| `mimc/tests/util_crypto1/src/vectors.h` | independent | - | - | - | - |
| `mimc/tests/util_crypto1/testcase.yaml` | independent | - | - | - | - |
| `mimc/tests/util_des/CMakeLists.txt` | independent | - | - | - | - |
| `mimc/tests/util_des/prj.conf` | independent | - | - | - | - |
| `mimc/tests/util_des/src/main.c` | independent | - | - | - | - |
| `mimc/tests/util_des/testcase.yaml` | independent | - | - | - | - |
| `mimc/tests/util_ev2/CMakeLists.txt` | independent | - | - | - | - |
| `mimc/tests/util_ev2/prj.conf` | independent | - | - | - | - |
| `mimc/tests/util_ev2/src/main.c` | independent | - | - | - | - |
| `mimc/tests/util_ev2/testcase.yaml` | independent | - | - | - | - |
| `mimc/tests/util_isodep/CMakeLists.txt` | independent | - | - | - | - |
| `mimc/tests/util_isodep/prj.conf` | independent | - | - | - | - |
| `mimc/tests/util_isodep/src/main.c` | independent | - | - | - | - |
| `mimc/tests/util_isodep/testcase.yaml` | independent | - | - | - | - |
| `mimc/tests/util_isodep_link/CMakeLists.txt` | independent | - | - | - | - |
| `mimc/tests/util_isodep_link/prj.conf` | independent | - | - | - | - |
| `mimc/tests/util_isodep_link/src/main.c` | independent | - | - | - | - |
| `mimc/tests/util_isodep_link/src/test_pcd_run.c` | independent | - | - | - | - |
| `mimc/tests/util_isodep_link/testcase.yaml` | independent | - | - | - | - |
| `mimc/tests/util_kv/CMakeLists.txt` | names-only | - | - | - | - |
| `mimc/tests/util_kv/prj.conf` | names-only | - | - | - | - |
| `mimc/tests/util_kv/src/main.c` | names-only | - | - | - | - |
| `mimc/tests/util_kv/testcase.yaml` | names-only | - | - | - | - |
| `mimc/tests/util_ndef_build/CMakeLists.txt` | independent | - | - | - | - |
| `mimc/tests/util_ndef_build/prj.conf` | independent | - | - | - | - |
| `mimc/tests/util_ndef_build/src/main.c` | independent | - | - | - | - |
| `mimc/tests/util_ndef_build/testcase.yaml` | independent | - | - | - | - |
| `samples/classic_bench/CMakeLists.txt` | independent | - | - | - | - |
| `samples/classic_bench/boards/nrf54lm20dk_nrf54lm20b_cpuapp.conf` | independent | - | - | - | - |
| `samples/classic_bench/boards/nrf54lm20dk_nrf54lm20b_cpuapp.overlay` | independent | - | - | - | - |
| `samples/classic_bench/prj.conf` | independent | - | - | - | - |
| `samples/classic_bench/sample.yaml` | independent | - | - | - | - |
| `samples/classic_bench/src/main.c` | independent | - | - | - | - |
| `samples/clone_replay/CMakeLists.txt` | independent | - | - | - | - |
| `samples/clone_replay/boards/three_radio_lm20.conf` | independent | - | - | - | - |
| `samples/clone_replay/boards/three_radio_lm20.overlay` | independent | - | - | - | - |
| `samples/clone_replay/prj.conf` | independent | - | - | - | - |
| `samples/clone_replay/sample.yaml` | independent | - | - | - | - |
| `samples/clone_replay/src/main.c` | independent | - | - | - | - |
| `samples/clone_replay/src/sample.c` | independent | - | - | - | - |
| `samples/clone_replay/src/sample.h` | independent | - | - | - | - |
| `samples/clone_replay/tests/CMakeLists.txt` | independent | - | - | - | - |
| `samples/clone_replay/tests/nfcs_bench_classic.conf` | independent | - | - | - | - |
| `samples/clone_replay/tests/nfcs_card_model.conf` | independent | - | - | - | - |
| `samples/clone_replay/tests/prj.conf` | independent | - | - | - | - |
| `samples/clone_replay/tests/src/test_nfcs.c` | independent | - | - | - | - |
| `samples/clone_replay/tests/testcase.yaml` | independent | - | - | - | - |
| `samples/emulate_tag/CMakeLists.txt` | independent | - | - | - | - |
| `samples/emulate_tag/boards/nrf54lm20dk_nrf54lm20b_cpuapp.conf` | independent | - | - | - | - |
| `samples/emulate_tag/boards/nrf54lm20dk_nrf54lm20b_cpuapp.overlay` | independent | - | - | - | - |
| `samples/emulate_tag/prj.conf` | independent | - | - | - | - |
| `samples/emulate_tag/sample.yaml` | independent | - | - | - | - |
| `samples/emulate_tag/src/main.c` | independent | - | - | - | - |
| `samples/emulate_tag/src/sample.c` | independent | - | - | - | - |
| `samples/emulate_tag/src/sample.h` | independent | - | - | - | - |
| `samples/emulate_tag/tests/CMakeLists.txt` | independent | - | - | - | - |
| `samples/emulate_tag/tests/prj.conf` | independent | - | - | - | - |
| `samples/emulate_tag/tests/src/test_nfcs.c` | independent | - | - | - | - |
| `samples/emulate_tag/tests/testcase.yaml` | independent | - | - | - | - |
| `samples/host_python/read_tag.py` | independent | - | - | - | - |
| `samples/loyalty_card/CMakeLists.txt` | independent | - | - | - | - |
| `samples/loyalty_card/boards/nrf54lm20dk_nrf54lm20b_cpuapp.conf` | independent | - | - | - | - |
| `samples/loyalty_card/boards/nrf54lm20dk_nrf54lm20b_cpuapp.overlay` | independent | - | - | - | - |
| `samples/loyalty_card/prj.conf` | independent | - | - | - | - |
| `samples/loyalty_card/sample.yaml` | independent | - | - | - | - |
| `samples/loyalty_card/src/main.c` | independent | - | - | - | - |
| `samples/loyalty_card/src/sample.c` | independent | - | - | - | - |
| `samples/loyalty_card/src/sample.h` | independent | - | - | - | - |
| `samples/loyalty_card/tests/CMakeLists.txt` | independent | - | - | - | - |
| `samples/loyalty_card/tests/nfcs_card_model.conf` | independent | - | - | - | - |
| `samples/loyalty_card/tests/prj.conf` | independent | - | - | - | - |
| `samples/loyalty_card/tests/src/test_nfcs.c` | independent | - | - | - | - |
| `samples/loyalty_card/tests/testcase.yaml` | independent | - | - | - | - |
| `samples/read_tag/CMakeLists.txt` | independent | - | - | - | - |
| `samples/read_tag/boards/nrf54lm20dk_nrf54lm20b_cpuapp.conf` | independent | - | - | - | - |
| `samples/read_tag/boards/nrf54lm20dk_nrf54lm20b_cpuapp.overlay` | independent | - | - | - | - |
| `samples/read_tag/prj.conf` | independent | - | - | - | - |
| `samples/read_tag/sample.yaml` | independent | - | - | - | - |
| `samples/read_tag/src/main.c` | independent | - | - | - | - |
| `samples/read_tag/src/sample.c` | independent | - | - | - | - |
| `samples/read_tag/src/sample.h` | independent | - | - | - | - |
| `samples/read_tag/tests/CMakeLists.txt` | independent | - | - | - | - |
| `samples/read_tag/tests/nfcs_card_model.conf` | independent | - | - | - | - |
| `samples/read_tag/tests/prj.conf` | independent | - | - | - | - |
| `samples/read_tag/tests/src/test_nfcs.c` | independent | - | - | - | - |
| `samples/read_tag/tests/testcase.yaml` | independent | - | - | - | - |
| `samples/write_ndef/CMakeLists.txt` | independent | - | - | - | - |
| `samples/write_ndef/boards/nrf54lm20dk_nrf54lm20b_cpuapp.conf` | independent | - | - | - | - |
| `samples/write_ndef/boards/nrf54lm20dk_nrf54lm20b_cpuapp.overlay` | independent | - | - | - | - |
| `samples/write_ndef/prj.conf` | independent | - | - | - | - |
| `samples/write_ndef/sample.yaml` | independent | - | - | - | - |
| `samples/write_ndef/src/main.c` | independent | - | - | - | - |
| `samples/write_ndef/src/sample.c` | independent | - | - | - | - |
| `samples/write_ndef/src/sample.h` | independent | - | - | - | - |
| `samples/write_ndef/tests/CMakeLists.txt` | independent | - | - | - | - |
| `samples/write_ndef/tests/nfcs_card_model.conf` | independent | - | - | - | - |
| `samples/write_ndef/tests/prj.conf` | independent | - | - | - | - |
| `samples/write_ndef/tests/src/test_nfcs.c` | independent | - | - | - | - |
| `samples/write_ndef/tests/testcase.yaml` | independent | - | - | - | - |
| `scripts/build_docs.sh` | names-only | - | - | - | - |
| `scripts/check_api_docs.sh` | names-only | - | - | - | - |
| `scripts/check_cards.py` | names-only | - | - | - | - |
| `scripts/check_host_layers.py` | names-only | - | - | - | - |
| `scripts/check_licence.py` | names-only | - | - | - | - |
| `scripts/check_nfc_layers.py` | names-only | - | - | - | - |
| `scripts/check_release_tree.py` | independent | - | - | - | - |
| `scripts/check_stale.py` | names-only | - | - | - | - |
| `scripts/ci/footprint_report.py` | independent | - | - | - | - |
| `scripts/cppcheck_misra_13_5_calls.py` | names-only | - | - | - | - |
| `scripts/hw_bench.sh` | names-only | - | - | - | - |
| `scripts/hw_replay.py` | names-only | - | - | - | - |
| `scripts/hw_replay/boards.toml` | independent | - | - | - | - |
| `scripts/hw_replay/conformance.toml` | independent | - | - | - | - |
| `scripts/hw_replay/features.toml` | independent | - | - | - | - |
| `scripts/hw_replay/profiles.toml` | independent | - | - | - | - |
| `scripts/hw_replay/rules.toml` | independent | - | - | - | - |
| `scripts/hw_report.py` | names-only | - | - | - | - |
| `scripts/hw_run.py` | names-only | - | - | - | - |
| `scripts/misra-check.sh` | names-only | - | - | - | - |
| `scripts/misra_health.py` | names-only | - | - | - | - |
| `scripts/ncs-env.sh` | names-only | - | - | - | - |
| `scripts/nfc/mf_classic_generate_nfc.py` | derived | Flipper Zero firmware | `lib/nfc/helpers/nfc_data_generator.c` | GPL-3.0-only | no copyright line in upstream (lib/nfc/helpers/nfc_data_generator.c@a8a24de3ff394f77d599ea8ba9c073398670c880) |
| `scripts/nfc_console.py` | names-only | - | - | - | - |
| `scripts/nfchw/__init__.py` | names-only | - | - | - | - |
| `scripts/nfchw/cards.py` | names-only | - | - | - | - |
| `scripts/nfchw/cases/__init__.py` | names-only | - | - | - | - |
| `scripts/nfchw/cases/cards.py` | names-only | - | - | - | - |
| `scripts/nfchw/cases/chains.py` | names-only | - | - | - | - |
| `scripts/nfchw/cases/common.py` | names-only | - | - | - | - |
| `scripts/nfchw/cases/conformance.py` | names-only | - | - | - | - |
| `scripts/nfchw/cases/manual.py` | names-only | - | - | - | - |
| `scripts/nfchw/cases/read.py` | names-only | - | - | - | - |
| `scripts/nfchw/cases/write.py` | names-only | - | - | - | - |
| `scripts/nfchw/commands.py` | names-only | - | - | - | - |
| `scripts/nfchw/diff.py` | names-only | - | - | - | - |
| `scripts/nfchw/ids.py` | names-only | - | - | - | - |
| `scripts/nfchw/rules.py` | names-only | - | - | - | - |
| `scripts/nfchw/support.py` | names-only | - | - | - | - |
| `scripts/nfchw/transport.py` | names-only | - | - | - | - |
| `scripts/release/archive.sh` | independent | - | - | - | - |
| `scripts/release/manifest.toml` | independent | - | - | - | - |
| `scripts/release/provenance_rows.py` | independent | - | - | - | - |
| `scripts/release/relicense.py` | independent | - | - | - | - |
| `scripts/run_all_suites.sh` | names-only | - | - | - | - |
| `scripts/run_suites.sh` | names-only | - | - | - | - |
| `scripts/stale_rules.toml` | names-only | - | - | - | - |
| `scripts/suite_lock.sh` | names-only | - | - | - | - |
| `scripts/tests/crypto1_ref.py` | names-only | - | - | - | - |
| `scripts/tests/fake_nfc_shell.py` | names-only | - | - | - | - |
| `scripts/tests/hwtest_helpers.py` | independent | - | - | - | - |
| `scripts/tests/test_check_api_docs.py` | names-only | - | - | - | - |
| `scripts/tests/test_check_cards.py` | names-only | - | - | - | - |
| `scripts/tests/test_check_host_layers.py` | names-only | - | - | - | - |
| `scripts/tests/test_check_licence.py` | names-only | - | - | - | - |
| `scripts/tests/test_check_nfc_layers.py` | names-only | - | - | - | - |
| `scripts/tests/test_check_nfc_layers_port.py` | independent | - | - | - | - |
| `scripts/tests/test_check_release_tree.py` | independent | - | - | - | - |
| `scripts/tests/test_check_stale.py` | names-only | - | - | - | - |
| `scripts/tests/test_crypto1_ref.py` | names-only | - | - | - | - |
| `scripts/tests/test_fixture_atqa.py` | names-only | - | - | - | - |
| `scripts/tests/test_fixtures_cmake.py` | names-only | - | - | - | - |
| `scripts/tests/test_hw_bench.py` | names-only | - | - | - | - |
| `scripts/tests/test_hw_cards_clone.py` | names-only | - | - | - | - |
| `scripts/tests/test_hw_cards_plan.py` | names-only | - | - | - | - |
| `scripts/tests/test_hw_cards_pull.py` | names-only | - | - | - | - |
| `scripts/tests/test_hw_cards_replay.py` | names-only | - | - | - | - |
| `scripts/tests/test_hw_cards_update.py` | names-only | - | - | - | - |
| `scripts/tests/test_hw_cards_verify.py` | names-only | - | - | - | - |
| `scripts/tests/test_hw_chain_only.py` | names-only | - | - | - | - |
| `scripts/tests/test_hw_conf_runs.py` | names-only | - | - | - | - |
| `scripts/tests/test_hw_features.py` | names-only | - | - | - | - |
| `scripts/tests/test_hw_felica_rules.py` | names-only | - | - | - | - |
| `scripts/tests/test_hw_heartbeat.py` | names-only | - | - | - | - |
| `scripts/tests/test_hw_ids.py` | names-only | - | - | - | - |
| `scripts/tests/test_hw_keys.py` | names-only | - | - | - | - |
| `scripts/tests/test_hw_known.py` | names-only | - | - | - | - |
| `scripts/tests/test_hw_matrix.py` | names-only | - | - | - | - |
| `scripts/tests/test_hw_operator_heartbeat.py` | names-only | - | - | - | - |
| `scripts/tests/test_hw_pingpong.py` | names-only | - | - | - | - |
| `scripts/tests/test_hw_profile_resume.py` | names-only | - | - | - | - |
| `scripts/tests/test_hw_profile_run.py` | names-only | - | - | - | - |
| `scripts/tests/test_hw_profiles.py` | names-only | - | - | - | - |
| `scripts/tests/test_hw_profiles_cards.py` | names-only | - | - | - | - |
| `scripts/tests/test_hw_profiles_plan.py` | names-only | - | - | - | - |
| `scripts/tests/test_hw_profiles_shipped_cards.py` | names-only | - | - | - | - |
| `scripts/tests/test_hw_replay.py` | names-only | - | - | - | - |
| `scripts/tests/test_hw_replay_write.py` | names-only | - | - | - | - |
| `scripts/tests/test_hw_report.py` | names-only | - | - | - | - |
| `scripts/tests/test_hw_report_conf.py` | names-only | - | - | - | - |
| `scripts/tests/test_hw_report_evidence.py` | names-only | - | - | - | - |
| `scripts/tests/test_hw_report_failures.py` | names-only | - | - | - | - |
| `scripts/tests/test_hw_report_imports.py` | names-only | - | - | - | - |
| `scripts/tests/test_hw_report_time.py` | names-only | - | - | - | - |
| `scripts/tests/test_hw_restore.py` | names-only | - | - | - | - |
| `scripts/tests/test_hw_run_attended.py` | names-only | - | - | - | - |
| `scripts/tests/test_hw_run_evidence.py` | names-only | - | - | - | - |
| `scripts/tests/test_hw_run_logic.py` | names-only | - | - | - | - |
| `scripts/tests/test_hw_run_options.py` | names-only | - | - | - | - |
| `scripts/tests/test_hw_run_preflight.py` | names-only | - | - | - | - |
| `scripts/tests/test_hw_run_preflight_host.py` | names-only | - | - | - | - |
| `scripts/tests/test_hw_run_process.py` | names-only | - | - | - | - |
| `scripts/tests/test_hw_run_sleep.py` | names-only | - | - | - | - |
| `scripts/tests/test_hw_schema.py` | names-only | - | - | - | - |
| `scripts/tests/test_hw_select.py` | names-only | - | - | - | - |
| `scripts/tests/test_hw_shipped_profiles.py` | names-only | - | - | - | - |
| `scripts/tests/test_hw_soak.py` | names-only | - | - | - | - |
| `scripts/tests/test_hw_support.py` | names-only | - | - | - | - |
| `scripts/tests/test_hw_write_repeat.py` | names-only | - | - | - | - |
| `scripts/tests/test_mf_classic_2k_fixture.py` | names-only | - | - | - | - |
| `scripts/tests/test_mf_classic_fields.py` | names-only | - | - | - | - |
| `scripts/tests/test_misra_addon.py` | names-only | - | - | - | - |
| `scripts/tests/test_nfchw_cards.py` | names-only | - | - | - | - |
| `scripts/tests/test_nfchw_cases.py` | names-only | - | - | - | - |
| `scripts/tests/test_nfchw_commands.py` | names-only | - | - | - | - |
| `scripts/tests/test_nfchw_engine.py` | names-only | - | - | - | - |
| `scripts/tests/test_nfchw_keyfile.py` | names-only | - | - | - | - |
| `scripts/tests/test_nfchw_split.py` | names-only | - | - | - | - |
| `scripts/tests/test_readme_conf.py` | names-only | - | - | - | - |
| `scripts/tests/test_release_archive.py` | independent | - | - | - | - |
| `scripts/tests/test_release_licence.py` | independent | - | - | - | - |
| `scripts/tests/test_release_personal_cards.py` | independent | - | - | - | - |
| `scripts/tests/test_sample_host.py` | independent | - | - | - | - |
| `scripts/tests/test_shell_contract.py` | names-only | - | - | - | - |
| `scripts/tests/test_support_docs.py` | names-only | - | - | - | - |
| `west.yml` | independent | - | - | - | - |
| `zephyr/module.yml` | independent | - | - | - | - |

## Fixtures

Data files copied from Flipper Zero firmware (GPL-3.0-only; licensed in `.reuse/dep5`). The
upstream files carry no copyright line. The content of these files is not changed here.

| path | kind | upstream path |
|---|---|---|
| `mimc/tests/fixtures/flipper_ours/Felica.nfc` | identical | `applications/debug/unit_tests/resources/unit_tests/nfc/Felica.nfc` |
| `mimc/tests/fixtures/flipper_ours/Ntag213_locked.nfc` | identical | `applications/debug/unit_tests/resources/unit_tests/nfc/Ntag213_locked.nfc` |
| `mimc/tests/fixtures/flipper_ours/Ntag215.nfc` | identical | `applications/debug/unit_tests/resources/unit_tests/nfc/Ntag215.nfc` |
| `mimc/tests/fixtures/flipper_ours/Ntag216.nfc` | identical | `applications/debug/unit_tests/resources/unit_tests/nfc/Ntag216.nfc` |
| `mimc/tests/fixtures/flipper_ours/Slix_cap_accept_all_pass.nfc` | identical | `applications/debug/unit_tests/resources/unit_tests/nfc/Slix_cap_accept_all_pass.nfc` |
| `mimc/tests/fixtures/flipper_ours/Slix_cap_default.nfc` | identical | `applications/debug/unit_tests/resources/unit_tests/nfc/Slix_cap_default.nfc` |
| `mimc/tests/fixtures/flipper_ours/Slix_cap_missed.nfc` | identical | `applications/debug/unit_tests/resources/unit_tests/nfc/Slix_cap_missed.nfc` |
| `mimc/tests/fixtures/flipper_ours/Ultralight_11.nfc` | identical | `applications/debug/unit_tests/resources/unit_tests/nfc/Ultralight_11.nfc` |
| `mimc/tests/fixtures/flipper_ours/Ultralight_21.nfc` | identical | `applications/debug/unit_tests/resources/unit_tests/nfc/Ultralight_21.nfc` |
| `mimc/tests/fixtures/flipper_ours/Ultralight_C.nfc` | identical | `applications/debug/unit_tests/resources/unit_tests/nfc/Ultralight_C.nfc` |
| `mimc/tests/fixtures/ultralight/Ntag213_locked.nfc` | identical | `applications/debug/unit_tests/resources/unit_tests/nfc/Ntag213_locked.nfc` |
| `mimc/tests/fixtures/ultralight/Ntag215.nfc` | identical | `applications/debug/unit_tests/resources/unit_tests/nfc/Ntag215.nfc` |
| `mimc/tests/fixtures/ultralight/Ntag216.nfc` | identical | `applications/debug/unit_tests/resources/unit_tests/nfc/Ntag216.nfc` |
| `mimc/tests/fixtures/ultralight/Ultralight_11.nfc` | identical | `applications/debug/unit_tests/resources/unit_tests/nfc/Ultralight_11.nfc` |
| `mimc/tests/fixtures/ultralight/Ultralight_21.nfc` | identical | `applications/debug/unit_tests/resources/unit_tests/nfc/Ultralight_21.nfc` |
| `mimc/tests/fixtures/ultralight/Ultralight_C.nfc` | identical | `applications/debug/unit_tests/resources/unit_tests/nfc/Ultralight_C.nfc` |
| `mimc/tests/fixtures/felica/Felica_lite_v4.nfc` | edited copy (90.5 % of its lines identical) | `applications/debug/unit_tests/resources/unit_tests/nfc/Felica.nfc` |
| `mimc/tests/fixtures/iso15693_3/Iso15693_sample.nfc` | edited copy (95.7 %) | `applications/debug/unit_tests/resources/unit_tests/nfc/Slix_cap_default.nfc` |
| `mimc/tests/fixtures/slix/Slix2_privacy.nfc` | edited copy (95.1 %) | `applications/debug/unit_tests/resources/unit_tests/nfc/Slix_cap_default.nfc` |
| `mimc/tests/fixtures/slix/Slix_protected.nfc` | edited copy (95.1 %) | `applications/debug/unit_tests/resources/unit_tests/nfc/Slix_cap_default.nfc` |
| `mimc/tests/fixtures/ultralight/Ntag215_model.bin` | the card bytes of the copied Ntag215.nfc | `applications/debug/unit_tests/resources/unit_tests/nfc/Ntag215.nfc` |

## Other sources named in the code

- `mimc/include/mimc/mimc_ndef_build.h` and `mimc/src/util/mimc_ndef_build.c` name Flipper Zero
  pull request 4372 (`ndef_builder.c`) as a behaviour reference. That pull request is not in the
  pinned Flipper tree, so the audit could not compare them; they are listed as ours.

## Not covered

Nothing: `scripts/check_licence.py` checks every tracked file. A path it should skip goes in a
table here (path prefix, reason).
