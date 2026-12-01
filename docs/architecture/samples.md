<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Samples

Each sample is a small application on the public API. All of them run their logic on the main
thread and block there; session callbacks run on the runner and only hand a result back.

| Sample | Purpose | API level |
|---|---|---|
| read_tag | read a tag, print its NDEF records | svc |
| write_ndef | write a URL to an NTAG | svc + writer |
| emulate_tag | NFCT presents a Type 4 tag with a URL | listener |
| loyalty_card | a stamp counter in an NDEF text record | svc + writer |
| clone_replay | clone to a file, replay it, verify it | svc only |
| classic_bench | Classic check on three radios | poller + listener |
| host_python | a PC script that drives the `nfc` shell | serial |

## read_tag

samples/read_tag/src/sample.c:213. Loop: `mimc_svc_clone(radio, &dev, NULL, 10 s, &info)` with
no save, then print the protocol, the UID and each NDEF record. It has its own small record
walker (short records only) and Type 2 TLV finder.

Output lines: `Hold a tag to the reader`, `Tag: <protocol> UID <hex>`, `NDEF message: <n>
bytes`, `Record <n>: T <text>` / `U <uri>` / `TNF ...`, `No NDEF message`, `Bad NDEF message`,
`NDEF not read for this protocol`, `No tag`, `Radio not ready`, `Read failed: <err>`.

## write_ndef

Builds the message first (so an oversize fails before any radio use), reads the tag fully with
`mimc_svc_clone`, replaces the user pages in the model, then `mimc_writer_start` with a budget
of 3 and waits on a semaphore. NTAG213, 215 and 216 only. No password support. Its README says
the write is not verified on hardware.

## emulate_tag

Builds a Type 4 card by hand (fixed UID, write-locked) from `mimc_ndef_build_uri` and
`mimc_ndef_tlv_message`, then `mimc_listener_start` on radio 0, which must be the NFCT. The
listener callback sets an atomic flag on the runner; `main` polls it every 200 ms and prints
`Read by a reader` once. The flag is set on activation, not on an actual read.

## loyalty_card

`sample_stamp`: read the tag; find the NDEF message; refuse a torn or unparsable one; rebuild
the message with the counter record `stamps=<n>` replaced or appended and other records kept;
write the whole user area; check the library's verified flag. `sample_wait_removed` polls with a
read every 200 ms until the tag is gone. Counter limit 9999.

## clone_replay

Uses only `mimc_svc_*`: `mimc_svc_clone` to a file, `mimc_svc_replay_start`, wait for a button
or 30 s, `mimc_svc_replay_stop` (saves back if a reader changed the card), `mimc_svc_verify`.
With three radios the PN7160 reads and the ST25R emulates; otherwise radio 0 reads and radio 1
emulates. With a single radio the replay step is skipped.

## classic_bench

samples/classic_bench/src/main.c. Three steps on a three-radio board: the ST25R reads a real
card with no key; the PN7160 reads it; the NFCT emulates a built-in test card and the PN7160
reads it with the test key. Lines are prefixed `CLASSIC-BENCH`. No key or block bytes are
printed. It has no README and no test.

## host_python

samples/host_python/read_tag.py: a pyserial client of the shell. It sends `nfc read`, reads the
card with `nfc cat`, and prints type, UID and NDEF text. It waits for the prompt and strips
terminal escape codes. Exit codes: 0 ok, 1 no tag or a failed command, 2 usage or port error.

## Tests

| Sample | Automated test |
|---|---|
| read_tag, write_ndef, loyalty_card | ztest on the emulated ST25R and PN7160 with the stack's card models; console scenarios |
| emulate_tag | two refusal cases on the three-chip image; no reader reads the emulated tag |
| clone_replay | six cases of the sample logic; `main.c` is not tested |
| classic_bench | none; build only |
| host_python | scripts/tests/test_sample_host.py |

All run on the QEMU platform mps2/an385. On the DK the samples are build-only.
