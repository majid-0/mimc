# l3

## Purpose
L3. The public session API: the board's radios, reading a card of a known protocol into a
`struct mimc_card` (`mimc_poller_*`), writing one back onto a card (`mimc_writer_*`), and emulating one (`mimc_listener_*`). Every session
runs on a zephyr-nfc-stack radio as a job of the session runner (`mimc_run.h`): one runner thread per running
session pumps the stack and hands each target found, or each card emulation event, to the job. The public
session files (`mimc_detect.c`, `mimc_poller.c`, `mimc_writer.c`, `mimc_listener.c`,
`mimc_desfire_admin.c`) are thin wrappers: the poll-role sessions are in `mimc_nfcs.c`, the listen-role
session in `mimc_nfcs_listen.c`; `mimc_radio.c` holds the radios, their caps and the protocol checks, `mimc_l3.c` the entropy build check. Without `CONFIG_MIMC_NFCS` there is no radio to run on: a start answers `-ENODEV`
(`mimc_desfire_admin_check` and `mimc_writer_check`: `-ENOTSUP`) and a stop returns 0. Flipper
`lib/nfc/mimc_poller.c` / `mimc_listener.c` without the heap chain: the session state is
static, the credentials are arguments (no file I/O in L3), one claim
per role. The scanner (`mimc_detect_*`), the writer and the MIFARE DESFire admin session share the poll claim with the poller.

Public headers: `<mimc/mimc_radio.h>`, `<mimc/mimc_poller.h>`, `<mimc/mimc_detect.h>`, `<mimc/mimc_listener.h>`, `<mimc/mimc_writer.h>`, `<mimc/mimc_desfire_admin.h>`,
`<mimc/mimc_auth.h>` (the `struct mimc_auth` interface, created here). Private:
`l3/mimc_l3_claim.h` (the per-role claims, taken by every session), `l3/mimc_l3.h` (includes the claim header only), `l3/mimc_l3_poll_ctx.h`
(`mimc_l3_auth_check()`, the check of the credentials a poll-role session takes in), `l3/mimc_nfcs.h` (the sessions on a stack radio) and `l3/mimc_run.h` (the runner).
`enum mimc_step` is in the public `<mimc/mimc_types.h>` because the public callbacks return it.

## Layers and threading
The per-function contract (parameters, ownership, errors, thread) of the public functions is in
their headers (`mimc_radio.h`, `mimc_poller.h`, `mimc_writer.h`, `mimc_desfire_admin.h`,
`mimc_detect.h`, `mimc_listener.h`, `mimc_auth.h`); the private claim, credential-check and runner
functions are documented in `mimc_l3_claim.h`, `mimc_l3_poll_ctx.h`, `mimc_nfcs.h` and `mimc_run.h`.
Session callbacks run on the runner thread. A start from a runner thread (a session callback) is
`-EBUSY`, a stop from one `-EDEADLK`.

### Radios
Radios are the devicetree aliases `nfc-radio0`..`nfc-radio3`. An alias is a
property of the `/aliases` node, so it has no binding; the node it names must be a zephyr-nfc-stack chip node
(readers: ST25R3916, ST25R3916B, PN7160; emulation: the nRF54 NFCT), which the runner serves with one stack instance per
radio (`mimc_run_is_radio()`). `mimc_radio_caps()` on any other device is `-ENODEV` and `mimc_protocol_supported()` is false for it.
Number them from 0 without gaps: an app iterates
`mimc_radio_get(0)`, `mimc_radio_get(1)`, ... until `NULL`. Example (`boards/overlays/nfcs_bench.overlay`):
```dts
/ { aliases { nfc-radio0 = &nfcs_bench_st25r; nfc-radio1 = &nfcs_bench_nfct; }; };
```

### Claims
One claim per role: **poll** (the poller, the scanner, the writer and the DESFire admin session) and **listen** (the
listener). A start takes its role's claim, a stop on the claim's radio releases it, so a second
start of the same role returns `-EBUSY` (two concurrent `mimc_poller_start`, even on two
radios, give one `0` and one `-EBUSY`: `test_concurrent_poller_start_one_ebusy`). A poller and a listener may run together on two radios; the runner
runs one session per radio, so a second start on a radio with a session is `-EBUSY` too.

The claim is an owner field under a per-role `k_mutex` rather than a bare atomic CAS. Start and
stop of one role are then serialised: a stop that joins the runner can never interleave with a
start on another thread (a CAS-only claim would let a concurrent stop see a half-started session,
or two stops release a claim a third start had just taken). The observable rule: one
start wins, the others get `-EBUSY`. A start waits at most for a stop in progress on its role (the stop joins the runner thread).

Every start takes the claim with `mimc_l3_session_open` (lock, `-EBUSY` when held) and ends with
`mimc_l3_session_close` (record the owner on success, unlock), so the entry points share the one
sequence and keep only their own argument checks; a stop locks the role, stops the runner with
`mimc_run_stop` (join), wipes what the session holds and releases the claim.

### Every session needs exactly one stop
A session can end on its own: the poller after its one event (READ_SUCCESS, READ_FAILED, or
ABORTED on a radio error), the listener when its callback returns STOP or on a radio error. The
claim stays taken until the app calls `*_stop` on that radio; until then
`*_start` of that role returns `-EBUSY`. `*_stop` on another radio, or with no session, returns 0
and does nothing (`test_stop_other_radio_returns_0`). Tested x100 (`test_poller_ended_on_its_own_ebusy_until_stop_x100`,
`test_poller_start_stop_x100`, `test_listener_start_stop_x100`).

`mimc_detect_stop`, `mimc_poller_stop`, `mimc_writer_stop`, `mimc_desfire_admin_stop` and `mimc_listener_stop` can return `-EIO`:
the stack's `nfcs_stop()` failed a clean-up step (the backend's stop or the
radio's release; stack.h). The session is stopped, joined and its claim released all the same (the
listener's `dev->dirty` is set too), so the caller has nothing to retry; the code only says the chip
may not be idle (its field may still be on).

### Poller
`mimc_poller_start` checks its arguments (`-EINVAL`: a NULL radio, `dev` or `cb`, a protocol not in this build) and the credentials, then
copies the credentials into L3's static storage (at most one password and one
MIFARE Ultralight C key: tag safety, a read sends at most one PWD_AUTH; the Classic keys of
`mimc_auth.classic_keys`, up to `MIMC_MF_CLASSIC_KEYS_MAX` rows of 6 B: more is `-E2BIG`
before anything starts, `dev` untouched, and `-EINVAL` for a count with a NULL array; and the
DESFire keys of `mimc_auth.desfire_keys`, up to `MIMC_MF_DESFIRE_KEYS_MAX` rows of
`struct mimc_desfire_key`; Plus keys of `mimc_auth.mfp_keys`, up to
`MIMC_MF_PLUS_KEYS_MAX` rows of `struct mimc_mfp_key`: the same `-E2BIG`/`-EINVAL`; and
the one Ultralight AES DataProtKey of `mimc_auth.ul_aes_key`, 16 B). The families that
authenticate read the keys from this copy (`mimc_nfcs_read()`, `mimc_nfcs_write()`), so the caller's array may go
(`test_poller_auth_copied_at_start`, `test_poller_keys_are_copied_at_start`); without `MIMC_MF_CLASSIC` or
`MIMC_MF_DESFIRE` those keys are ignored. A family that runs its own session (`mimc_nfcs_runs()`: Classic on the radio's RF link) copies its keys itself at the start of its run. The copy is wiped
before the session's event is delivered, so it is zero when any callback runs and after the stop, and when a start fails after the copy
(`test_poller_password_is_wiped_at_the_event_and_after_the_stop`, `test_poller_desfire_keys_are_held_then_wiped`).
A protocol that has no read on a stack radio (`mimc_nfcs_reads()`, `mimc_nfcs_runs()`) is `-ENOTSUP`; a radio that polls none of the session's protocols is `-ENOTSUP` too, with the claim released and no event.

The start does not touch `dev`: the session's **first read, on the runner thread**,
resets `dev` to `protocol` (empty data, `dirty` false) and then reads into it. So a start that fails (`-EBUSY`, `-ENOTSUP`, `-E2BIG`, `-ENODEV`) leaves the caller's device
as it was, even one a listener is emulating (`test_poller_start_refused_leaves_dev_untouched`,
`test_poller_start_classic_keys_over_max_e2big_dev_untouched`).

On a stack radio the session polls NFC-A, and NFC-B, NFC-F and NFC-V where their families are built and the stack's backend polls
them (`mimc_nfcs_poll_techs()`; a backend that refuses a technology with `-ENOTSUP` gets NFC-A alone; an NCI controller polls all four). For each target the stack found, on the runner thread:

| Target | L3 |
|---|---|
| a kind the protocol does not read (`mimc_nfcs_readable()`) | skipped: the session waits for another target |
| the whole card read (`mimc_nfcs_read()`) | `READ_SUCCESS`; the protocol's family reads the card into `dev` (`<p>/API.md`) and the event is the session's last |
| a transient error (`mimc_nfcs_transient()`: `-ETIMEDOUT`, `-EBADMSG`, `-EPROTO`, `-ENOTCONN`) | counted against `max_resets` (below); the next target is read again from the start |
| the stack's own `-ECANCELED`, `-EBUSY`, or `-EIO` that is not the family's verdict (VERIFY, COMMIT) | the runner's: it restarts the stack once or ends the session |
| another errno | `READ_FAILED` with the family's errno |
| a stop before the read finished, or a radio error | `ABORTED` |

The stack reports no field cycle and no
empty poll, so the runner counts **rounds without a target**: a round is the time the stack needs
to poll every technology once (the digital backend's `CONFIG_NFC_STACK_DIGITAL_POLL_PERIOD_MS`
plus 100 ms, `CONFIG_MIMC_NFCS_NCI_ROUND_MS` on an NCI radio, the PN7160), counted on the runner
thread from the end of `nfcs_start()` and again after every target; a round and a target whose
read or write failed with a transient error count against the same `max_resets`, and the session
ends `READ_FAILED` / `WRITE_FAILED` / `FAILED` with `-ETIMEDOUT` (writer: reason
`CARD_LOST`, `uid_len` 0 when no card was seen; administration: reason `CARD_LOST`) instead of the (`max_resets` + 1)-th, with
the copied keys wiped first. `max_resets` 0 is no limit, and a detect session scans on for ever.
A run that goes on with the next activation (a Classic run) starts the count again.
A Classic run on the RF link counts four looks 100 ms apart as one round, from the start of the
session (`test_budget.c`, `test_classic_*` budget cases; `test_poller_persistent_silence_is_bounded_by_max_resets`,
`test_poller_max_resets_1_reads_all`).

Each session delivers exactly one event, its last; the callback's return value cannot extend the
session. A stop during the read ends the session with `ABORTED` whatever the callback returned (the runner reports the stop,
not the failed exchange), so the one event is `ABORTED` (`test_poller_stop_mid_read_one_aborted_event`). `dev` is complete when `READ_SUCCESS` is delivered (the callback may read it); it belongs
to the session until `mimc_poller_stop` returns. Partial models (a locked NTAG read up to AUTH0) are
`READ_SUCCESS` with `pages_read < pages_total`, as Flipper.

### Writer
`<mimc/mimc_writer.h>`: write a saved card (`src`, borrowed `const` for the session) back onto a card
in the field. A writer takes the **poll claim** (owner `MIMC_L3_OWNER_WRITER`): a writer, a poller
and the scanner exclude each other, and each one's stop returns 0 and releases nothing while
another owns the claim (`test_writer_shares_the_poll_claim`). It runs on the poll role's static session state and credential
copy (`S` and `C` of `mimc_nfcs.c`, one poll-role session at a time), so it adds no protocol RAM.
`mimc_writer_start` copies the credentials as `mimc_poller_start` does, only after it has won the
claim, so a refused start never touches a running poller's copy; `mimc_writer_stop` joins the
runner, and a session that ends on its own wipes the copy before its event.

Order of the refusals (each starts nothing and delivers no event, and leaves the claim free and no credential copied): `-EINVAL` (NULL radio, `src`
or `cb`, an unknown flag), then the credential check (`-EINVAL`, `-E2BIG`), then `-ENOTSUP` for
`MIMC_WRITE_F_CONFIG` (reserved: no configuration write exists, so a later option adds no
signature) and for a protocol the stack does not write (`mimc_nfcs_writable()`: MIFARE Plus in every build, also with `CONFIG_MIMC_MF_PLUS_EMULATION`), then the refusals of the families that need no card (below): `-ENOTSUP` for an Ultralight
type with no write range (UL-C, NTAG203, the types newer than NTAG21x) or a DESFire source with no
writable file, `-ENODATA` for a file read only in part (Ultralight: `pages_read` at or below the last
page of the range; Type 4: `ndef_read` below `ndef_len`; DESFire: a file whose data is shorter than
its size), `-EFBIG` for a DESFire backup file over one write frame, and `-EACCES` for a DESFire file no saved key can write;
then, under the claim lock, `-EBUSY` for a held claim (or a call from a runner thread), `-ENODEV` for a radio that is not ready and `-ENOTSUP` for a radio that
polls nothing of the protocol (`test_writer_config_flag_enotsup`, `test_writer_unwritable_protocol_enotsup`,
`test_writer_classic_key_count_over_max_e2big`).

The refusals that need no card are one function, `mimc_nfcs_write_check()`
(`protocols/mimc_protocol_nfcs.h`), which asks the family (`mf_ultralight_nfcs_write_check()`,
`type4_nfcs_write_check()`, `mf_desfire_nfcs_write_source_check()` and
`mf_desfire_nfcs_write_keys_check()`; Classic has none: a block the file lacks is skipped and counted, never refused):
`mimc_nfcs_writer_start()` calls it after
the credential check and the `-ENOTSUP` of the flag and the protocol, before the claim is taken. `mimc_writer_check()` calls it with no key rows (the header's `-ENODATA`,
`-EFBIG`, `-ENOTSUP`; no `-EACCES`: a check has no credentials) after its `-EBUSY` test; without `CONFIG_MIMC_NFCS` it answers `-ENOTSUP` there. The
family's write at the first card calls the same function, so the card and the check cannot
disagree (`nfcs_write_refusals` in `mimc/tests/nfcs_families`).

**Writable protocols: Ultralight, Type 4, MIFARE Classic and MIFARE DESFire.** For each target the stack finds, the runner thread runs
the family's card write (`mimc_nfcs_write()`, `<p>/API.md`) with the copied credentials: an Ultralight file with the copied password (the Ultralight C key is never passed: its types are unwritable), a Type 4 file with no credential. A transient error or a round without a target
counts against `max_resets` as for a read (`0`: no limit), and the whole write runs again on the next target. A session ends with exactly one
event carrying a `struct mimc_write_report`; a stop's `-ECANCELED` is not reported (the one event is
`ABORTED`). The credential copy is wiped before the event is delivered
(`test_writer_ul_password_is_copied_at_start`,
`test_writer_stop_mid_write_one_aborted_event_report`). A Classic file
runs as a run (`mimc_nfcs_runs()`, `mf_classic/API.md`) with the session's copy of the saved Classic
keys (`mimc_auth.classic_keys`, the target's own: the app looks them up by the scanned UID), the copy
zero when the event is delivered and after the stop (`test_writer_keys_are_copied_at_start`); a file with unknown blocks is never refused (they are
skipped and counted). A card that never comes back ends `CARD_LOST -ETIMEDOUT` after
`max_resets` rounds (`test_writer_no_card_max_resets_card_lost`). A DESFire file runs the DESFire card write (`mf_desfire/API.md`) with the
session's copy of the saved DESFire keys (the target UID's own); the source must hold every file whole
(else `-ENODATA`) and at least one writable file (else `-ENOTSUP`); the card must be the file's card
(same UID, else `UID_MISMATCH` `-EPERM` before any command). At the start
`mf_desfire_nfcs_write_keys_check()` pre-flights the whole source (one key per application, an
AES-128 or 2K3DES/3K3DES row for it, no 0xF right) and start returns `-EACCES` before the first exchange. A write is never resent after a transport error (a
value or record write is not idempotent); the session is wiped at the end and after a failed MAC.
Cleanup is best effort and `report.cleanup_incomplete` says when a pending transaction or a created
file may remain. `mimc_writer.c` builds with
`-Werror=frame-larger-than=192` (GCC): its frames hold no card model by value.

| Outcome | Event | `err` | `report.reason` |
|---|---|---|---|
| written and read back equal | `WRITE_SUCCESS` | `0` | `NONE`, `verified` |
| other UID, card not blank | `WRITE_FAILED` | `-EPERM` | `UID_MISMATCH`, `detail` = first page with data |
| another type than the file's | `WRITE_FAILED` | `-ENODEV` | `TYPE_MISMATCH`, `card_type` = the type found |
| lock bits set, or a page NAKed | `WRITE_FAILED` | `-EACCES` | `LOCKED`, `detail` = lock page or `at` = page |
| protected, no saved password | `WRITE_FAILED` | `-EACCES` | `PASSWORD_NEEDED`, `detail` = AUTH0 |
| password refused | `WRITE_FAILED` | `-EACCES` | `PASSWORD_REJECTED` |
| read-back differs | `WRITE_FAILED` | `-EIO` | `VERIFY`, `at` = first page or file |
| another UID after a re-activation (Classic) | `WRITE_FAILED` | `-ENODEV` | `ANOTHER_CARD` |
| the card left (`max_resets` transient failures or rounds without a target) | `WRITE_FAILED` | `-ETIMEDOUT` | `CARD_LOST` |
| no saved DESFire key opens a file (none for the write right, or refused) | `WRITE_FAILED` | `-EACCES` | `NO_KEY` / `KEY_REJECTED`, `detail` = key number |
| a secure-messaging MAC or frame did not verify | `WRITE_FAILED` | `-EBADMSG` | `INTEGRITY` |
| a DESFire commit did not complete | `WRITE_FAILED` | `-EIO` | `COMMIT`, `detail` = status byte |
| `mimc_writer_stop` before the end, or a radio error | `ABORTED` | `0` | `NONE` |

Type 4 reports (`unit` `BYTE`, `first` 0, `last` message length - 1): `UID_MISMATCH` (the card's NDEF
is neither empty nor this message; `detail` the first differing byte), `READ_ONLY` (`-EROFS`, `detail`
the CC write access), `TOO_LARGE` (`-EFBIG`, `detail` the card's maximum NDEF **file** size, the two
length bytes included: the message limit is `detail - 2`), `NOT_FORMATTED` (`-ENOTSUP`, no NDEF
application or an unusable CC), `LOCKED` (`-EACCES`, CC read access not open, or an UPDATE refused),
`VERIFY` (`at` the first differing byte, `-1` for the length), `done` the message bytes ACKed,
`header_cleared` true from the zero length being sent until the final length is ACKed (a torn card
reads as an empty NDEF), `at` `-1` while a length UPDATE is in flight.

Classic reports (`unit` `BLOCK`): `first` 1, `last` the last data block of the file's type (the last
block of the card is a trailer), `done` the data blocks written and read back, `skipped` the data blocks of
the opened sectors that were not written (unknown in the file, or denied by the card's access bits for the
key that opened the sector) and those of sectors no saved key opened, `at` the block sent without an ACK, NAKed
or first mismatching. `UID_MISMATCH` (`-EPERM`; the report's UID is the card's, not the file's), `NO_KEY`
(`-EACCES`, no sector opened with a saved key), `LOCKED` (a block NAKed), `VERIFY`, `ANOTHER_CARD`,
`CARD_LOST`; `header_cleared` is always false.

DESFire reports (`unit` `FILE`): `first` 0 and `last` the number of writable source files - 1 (an
ordinal; `at` and `detail` carry file ids), `done` the files written and read back, `at` the file being
written (`-1` when none), `detail` a status byte, file id or key number as the reason names.
`LOCKED` (the file's write right is never), `NO_KEY` (no saved key for the write right), `KEY_REJECTED`,
`INTEGRITY`, `COMMIT` (the card's status in `detail`), `TOO_LARGE` (a backup file over one command or
a record that does not fit one secure frame), `TYPE_MISMATCH` (the target's type, size, communication
mode or access-right sets differ), `PARTIAL_FILE`, `VERIFY` with `at` the file, `CARD_LOST`,
`UNSUPPORTED` (a status the write path does not map, a non-empty linear record target, or a cyclic
record file); `header_cleared` is always false. `cleanup_incomplete` says a pending transaction or a
file the run created may still be on the card (the session was gone when cleanup would have needed
it); the other protocols report it false.

Report fill rules: `unit` is `PAGE` (Ultralight); `first` 4 and `last` the type's last user page; `done`, `at`,
`header_cleared`, `verified` and `detail` are the card write's; `card_type` is the card's
type when it was refused as another type, else the file's; `uid` and `uid_len` are the first
activation's (`uid_len` 0 when no card ever answered). `ABORTED` and every failure carry the report
as it stood, so `done` is what the card confirmed and `at` the page sent without an answer. The
report holds no key, password or PACK.

| Type | What |
|---|---|
| `enum mimc_write_reason` | why a write was refused or failed, with its errno (the errno map is in `mimc_write_types.h`); values fixed, append-only |
| `enum mimc_write_unit` | page (Ultralight), byte (Type 4 message), block (Classic), file (DESFire) |
| `struct mimc_write_report` | the range, units ACKed (`done`), the unit sent without an answer or NAKed or first mismatching (`at`, -1 none), `verified`, `header_cleared`, `reason` and `detail`, Classic `skipped`, the card's Ultralight type and UID; no key, password or PACK |
| `struct mimc_writer_event` | `WRITE_SUCCESS`, `WRITE_FAILED` (`err`), `ABORTED`; every event carries the report |

### MIFARE DESFire management
`<mimc/mimc_desfire_admin.h>`: destructive DESFire only (`CHANGE_KEY`, `DELETE_FILE`,
`DELETE_APP`, `FORMAT`). It takes the same poll claim (owner `MIMC_L3_OWNER_ADMIN`) and the same
credential copy as the poller and writer, so it never runs beside either.
A zeroed `struct mimc_desfire_admin_confirm` is refused (`-EPERM`) before any claim or radio use; the app sets
`accepted` only after the user typed `yes <UID> <operation>`, and `uid`/`op` must match the
request, as must the target the user confirmed: `aid` (every operation but FORMAT), `file_id`
(DELETE_FILE) and `key_no` (CHANGE_KEY); a number the operation does not use is not compared
(`test_confirm_binds_the_application_file_and_key`). `mimc_desfire_admin_check` is the no-radio pre-flight: the saved card must be whole, the
target application/file must exist, the operation's stored key must be present, and a new key
must fit the application's crypto. `mimc_desfire_admin_start` repeats it, copies `auth` and the
request (new key included), and runs one session on `MIMC_PROTOCOL_MF_DESFIRE` as a job of the runner.

The protocol step verifies the activated UID, the card version and the target application/file
settings against the saved card before authenticating, then reads the PICC or application key
version after the one authentication with the saved key; a mismatch is `SOURCE_MISMATCH`.
Authentication is one attempt with the saved key (EV2 AES keys use `0x71`,
2K3DES/3K3DES use `0x0A`/`0x1A`); a wrong key is `KEY_REJECTED` and sends no destructive command.
The destructive command is MACed (EV2) or uses the EV1 session, is sent once and never retried:
once it went out every outcome ends the session.
`CHANGE_KEY` sends `0xC4` with the encrypted new key (EV2 command IV and CMAC; EV1 CRC and
session CBC) and ends the session; `FORMAT` also ends it. `DELETE_FILE` (`0xDF`) and
`DELETE_APP` (`0xDA`) keep the session. A lost answer sets `sent` true and `done` false: the card
state is unknown and the app must say so. A transient error before the command was sent and a round without a target
count against `max_resets` as for the writer (`FAILED` `-ETIMEDOUT`, reason `CARD_LOST`). The credentials and the copied new key are wiped before the one event is
delivered, and by `mimc_desfire_admin_stop` after the join. No key appears in a report, log or shell output.

An event is `SUCCESS` (card acknowledged, `done` true), `FAILED` (`err` and `reason`) or
`ABORTED` (stopped or radio error). `reason` is one of `UNCONFIRMED`, `UID_MISMATCH`,
`SOURCE_MISMATCH`, `PARTIAL`, `NO_KEY`, `KEY_REJECTED`, `UNSUPPORTED`, `CARD_LOST`, `INTEGRITY`
or `REFUSED`; the values are append-only.

### Scanner
`<mimc/mimc_detect.h>`, Flipper `nfc_scanner.c`. `mimc_detect_start` takes the **poll
claim** (owner `MIMC_L3_OWNER_SCANNER`, the same mechanism as the poller: while a scanner runs
`mimc_poller_start` returns `-EBUSY`, and the reverse; `mimc_poller_stop` / `mimc_detect_stop` of
the other owner return 0 and release nothing; `test_detect_and_poller_share_the_poll_claim`).
The session polls every tech a built protocol uses and the stack serves (as the poller, `mimc_nfcs_poll_techs()`: A, and B, F and V), and the runner hands each target
found to the scan job, which probes it (`mimc_nfcs_scan_classic()`), builds one `struct mimc_detect_event` and calls the app. The event carries `tech`.
What the job does with a target:

| Target | Result |
|---|---|
| tech B or F | nothing is sent: `{ISO14443-4B}` for an ISO-DEP target when 4B is built, else `{ISO14443-3B}`; `{FeliCa}` for an NFC-F Type 3 target; no family of that tech built: `{ISO14443-3A}`. `uid` is the PUPI (`uid_len` 4) or the IDm (8) |
| tech V | nothing is sent: `{SLIX}` when the UID is an NXP SLIX one (SLIX built), else `{ISO15693-3}`; `uid` 8 bytes (E0 first; the stack keeps it LSB first), `tech` V |
| type A, the chip reports its Classic interface with SAK bit `0x08` (a controller) | `{Mifare Classic}`, nothing sent (`mf_classic_nfcs_scan_vendor()`); the child supersedes 3A |
| type A, ISO-DEP | one command per child, **sent** in this order: DESFire (GET_VERSION), Plus (only when DESFire did not match), Type 4, EMV (PPSE), Aliro (SELECT). A DESFire or Plus version is a verdict: no PPSE or Aliro SELECT follows it. A child whose Kconfig is off is skipped. A target left out of step by a failed probe is brought back (`nfcs_rw_reactivate()`) before the next one. **Reported** most specific first in the order of the probes (`n` 1..5, the 4A parent omitted; a DESFire with an NDEF application is `{MF_DESFIRE, TYPE4}`); no match `{ISO14443_4A}` |
| type A, Type 2 target with SAK `08` or `18`, Plus built | one GET_VERSION frame: a Plus at SL1 is `{MF_PLUS}` |
| type A, Type 2 target | `mf_ultralight_nfcs_detect()` (READ 00 answers 16 bytes): `{MF_ULTRALIGHT}`, else `{ISO14443_3A}` |
| report | one `struct mimc_detect_event` (`err = 0`) per target found (the same card again in the field is reported again, as Flipper); `uid` / `uid_len` and `tech` from the target (A: 4, 7 or 10; B 4; F 8; V 8), `sak` and `atqa[2]` from the stack's NFC-A activation data (0 for other techs) |
| app returns `MIMC_STEP_CONTINUE` | the target is released and the poll goes on |
| app returns `MIMC_STEP_STOP` | session ends; the claim stays until `mimc_detect_stop` |

**Choosing a card.** Two more starts share the scanner's claim and its one `mimc_detect_stop`.
`mimc_detect_list_start` reports the cards of a poll as a `struct mimc_detect_list` (`n` listed,
`total` found, each with UID, `tech`, `atqa`, `sak` and `protocol`, the family guess) instead of
probing one. It is a runner job with `on_choose`: the poll's candidates
(`MIMC_DETECT_LIST_MAX` = `MIMC_RUN_CANDIDATES_MAX`) are converted, nothing is activated and the
poll goes on unless the callback returns STOP. The guess comes from SENS_RES, SEL_RES and the
protocols the candidate offers only (`mimc_nfcs.c` `guess_of`): ISO-DEP offered gives
`ISO14443_4A` (tech B: `4B`, else `3B`), else SEL_RES bit `0x08` (`SCANNER_SAK_CLASSIC`, the Classic ops' `sak_mask`) `MF_CLASSIC`, else Type 2 offered
`MF_ULTRALIGHT`, else `ISO14443_3A`; F gives `FELICA`, V `ISO15693_3`; a family that is not built
gives its parent. No ATS is read: the exact protocols come from scanning the opened card.
`mimc_detect_start_uid` and `mimc_poller_start_uid` are the scanner and
the poller limited to the card with an identifier (copied at the start; `-EINVAL` for a NULL one or
a length outside 1..10): `on_choose` activates the candidate with that
identifier (none: the poll goes on). Where the protocol runs as a radio job (the Classic RF link, no candidates), the
poller reads whatever card answers and, on READ_SUCCESS, compares
`mimc_card_uid(dev)` with the identifier: another card is READ_FAILED `-ENODEV`.

**The detect event of a Classic card on a stack radio.** A target the chip reports on its
Classic interface (the PN7160's TAG-CMD interface) with SEL_RES bit `0x08` is `{Mifare Classic}`,
nothing sent (`mimc_nfcs_scan()`, `mf_classic_nfcs_scan_vendor()`). On a radio that reads Classic with the RF link (`mimc_nfcs_run_on_rf()` and
`mimc_protocol_supported()` for Classic) the session scans with `mimc_nfcs_scan_classic()`: a type A
target whose SEL_RES has bit `0x08` is `{Mifare Classic}` from the SAK alone, as the list's guess does,
and nothing is sent (the stack gives an activated target no exchange with the caller's parity, so an
authentication probe cannot be sent).
A card with ISO-DEP too (SAK `0x28`) is the ISO-DEP matches followed by `{Mifare Classic}`. As nothing is probed, a SAK `0x08` card is
`{Mifare Classic}` whether or not it would have answered an authentication probe (and the Ultralight probe is skipped), and a MIFARE Plus at
SL1 is `{Mifare Classic}` (no GET_VERSION is sent to it). On the
vendor link a SAK `0x28` target is `{Mifare Classic}` alone (the controller reports one interface per
target; a documented limit, `test_detect_a_sak_28_on_the_vendor_link_is_classic_alone`), and SAK `0x38`
is `{Mifare Classic}`. On the emulated ST25R3916B a Classic card with bit `0x20` (SAK `38`, `39`) is not
found: the stack's digital backend sends RATS to it and it does not answer. On a radio that reads Classic neither way a SAK `0x08` card is probed as any type A card. The list's guess and the
scan are the same rule for a type A card without ISO-DEP; they differ for an ISO-DEP card (the guess is
`ISO14443_4A`, the scan adds Classic after the matches) and on a radio that does not read Classic
(the guess still names Classic from the SAK).

**Errors reach the app.** If the session ends for any reason other
than `mimc_detect_stop` or the callback's own STOP (a radio error: the stack fell into FAULT again after its one restart, or the restart's `nfcs_start()` failed), the
callback gets exactly ONE final event with `n = 0` and `err` the runner's negative errno (`-EIO` when it is no errno); its return value is ignored and the claim stays held until `mimc_detect_stop`, as for
the poller (`-EBUSY` meanwhile). A stop or STOP gives no event
(`test_detect_err_zero_stop_no_event`). A stop that lands during a probe (the exchange fails with
`-ECANCELED`; no later probe is sent) skips that target's event
(`test_detect_stop_mid_detect_no_event`). The session state is static (`S` of `mimc_nfcs.c`); no heap. The probes run on the runner thread (`CONFIG_MIMC_NFCS_STACK_SIZE`). Without `CONFIG_MIMC_MF_ULTRALIGHT` a Type 2 target is `{ISO14443-3A}`; without
`CONFIG_MIMC_ISO14443_4A` an ISO-DEP target is `{ISO14443-3A}`.

**Identification only.** The scanner sends one command per child and reads no records: a match
means the card answered that command (Type 4: `90 00` to the SELECT of the NDEF application; EMV: PPSE `90 00`; Aliro:
an accepted SELECT reply; DESFire: `91 AF` to GET_VERSION). Our DESFire emulation answers every SELECT by DF name
`6A 82` (it holds no ISO DF names), so it is `{MF_DESFIRE}` alone; a real DESFire with an NDEF
application is `{MF_DESFIRE, TYPE4}`. The poller
(`mimc_poller_start` with the protocol the app picks) does the full read. Start/stop are serialised by the
role mutex; stop joins the runner (stop mid-scan then restart x50 leaks nothing and
leaves the claim free, `test_detect_stop_mid_scan_restart_x50`). The UL-off build is tested by
`mimc.nfcs_families.sessions.noul` (`test_detect_reports_3a_for_an_ul_like_card`: a NTAG216-like plain 3A card is `{ISO14443-3A}`).

### Radio support
`mimc_protocol_supported(radio, protocol, role)` is true for a stack radio when, for some tech, the radio's caps (`mimc_radio_caps()`: from the stack's
capability queries for a radio with an rf.h handle, from what the backend does at the pin for a controller the stack reaches through its NCI backend only:
`mimc_run_caps()`) and the protocol row share a level and the radio has the features the role needs. For LISTEN the common mask drops
`MIMC_LEVEL_APDU` unless the radio has `MIMC_RADIO_F_LISTEN_SET_ATS` (an APDU-level listener needs the
chip to present the card's ATS), the protocol's `listen_features` and `MIMC_RADIO_F_LISTEN_SET_UID` are needed, and on a controller (no rf.h handle, listen on NFC-A at APDU, and on NFC-B at APDU for the stack's ISO-DEP card: a 4B card, not a 3B card, whose listener runs at RAW only) the protocol
also needs a card emulation profile in this build (`mimc_nfcs_listens()`: MIFARE Plus has one in a build with `CONFIG_MIMC_MF_PLUS_EMULATION`; a card still needs key rows, which `mimc_listener_start_auth()` takes, so `mimc_listener_start()` answers `-ENOTSUP` for a Plus card whatever this says). POLL has the same kind of rule for `poll_raw_features`: a protocol that needs radio features when it runs at RAW (Classic: custom parity both ways) loses RAW from the common poll mask without them. Other POLL levels are the plain intersection. The cases are in
`mimc/tests/nfcs_families/src/sess_supported.c`.

**What a listen start does, per kind of card and radio (stack `ccecfb33`; one case each, `mimc/tests/nfcs_families/src/sess_listen_kinds.c`).** The caps follow the stack, so `mimc_protocol_supported()` for the listen role is true exactly where a start of a card of that kind starts and stops, and the closing run plans the pair from it. A frame card of type A (an NTAG) and an ISO-DEP card of type A start on the ST25R3916B (listen NFC-A at RAW; a stack that polls emulates on its radio), on the NFCT, and, the ISO-DEP card only, on the PN7160 (listen NFC-A at APDU; a controller serves no frame kind); a FeliCa card starts on the ST25R3916B only when the stack is built with `CONFIG_NFC_STACK_ST25R3916_LISTEN_F`, which states listen on NFC-F for the radio (off by default in the stack: the chip's NFC-F listen has run on the emulated chip only, so no reader has activated it on hardware; the DK images set it, `apps/nfc_shell/boards/three_radio_lm20.conf`), and is `-ENOTSUP` and not stated on the NFCT, the PN7160 and a ST25R3916B built without the option. Classic is not stated for the ST25R3916B (no caller parity in listen). A UID of 10 bytes is stated for the NFCT and not for the ST25R3916B (`listen_uid_sizes`), which presents 7 at most. The scenario `mimc.nfcs_families.sessions.listen_f` builds the option; every other scenario is without it. The cases of the table start and stop a session. Four more (`sess_listen_air.h`) stand the reader model of the emulated ST25R3916B's chip layer (its test interface, not a public header of the stack: the stack's public test support has no reader of a listening chip) on the chip's antenna and read what mimc emulates there: the NFCID1 and SEL_RES of an NTAG216 and of an ISO-DEP card, the SENS_RES of a card stored with other UID-size bits, and, with the NFC-F option, the SENSF_RES and a Read Without Encryption block of a FeliCa Lite card. No mimc reader reads a card emulated on another emulated chip, so the replay cases of `mimc/tests/svc` that need one still wait.

### Listener
`mimc_listener_start` is `mimc_listener_start_auth` with no credentials. The start checks its arguments (`-EINVAL`: a NULL radio or `dev`; `cb` may be NULL) and the
credentials as a read checks them (`mimc_protocol_creds_check()`: `-EINVAL` a key count with a NULL array, `-E2BIG` more rows than the build keeps, for every kind of key; nothing starts,
the claim stays free, `dev` is untouched), takes the listen claim (`-EBUSY` when held),
copies the MIFARE Plus rows of `auth->mfp_keys` of a Plus card into the session's own storage (below), and asks the protocol layer for the card emulation profile of `dev`'s model with them
(`mimc_nfcs_listen_profile_opts()`): `-ENOTSUP` when the protocol (or this model of it) is not emulated on the stack
(an Ultralight model that fails closed, a SLIX card saved in privacy mode, MIFARE Plus with no key row it can use, at SL1 or SL2, or in a build without `CONFIG_MIMC_MF_PLUS_EMULATION`), `-EINVAL` for a malformed model; the claim stays free
and no session starts. `mimc_run_start` then runs a listen job: the stack's card emulation of the profile,
on the model in place (the stack borrows the profile for the session). It returns once `nfcs_start()` has answered, with its error if the stack refused
(for example `-ENOTSUP` for a technology the radio does not listen on: NFC-A does on a radio of rf.h, NFC-F too on the ST25R3916B built with `CONFIG_NFC_STACK_ST25R3916_LISTEN_F`, and an NCI controller, the PN7160, also NFC-B for the ISO-DEP card; or for a UID longer than the radio's largest NFCID1, which is 7 bytes on the ST25R3916B and 10 on the NFCT). The UID-size bits of the ATQA of a type A card follow its UID in the identity the stack gets, whatever the stored ATQA says, which is not changed (on a controller the bits on air are the controller's own). A stack that polls (the ST25R3916B with the digital backend) emulates on its radio since stack ccecfb33; before it every start there was `-ENOTSUP`.
The session tells the profile what the radio serves (`struct mimc_nfcs_listen_opts` `iso_dep_b`, from `mimc_run_caps()`: a controller whose caps state listen on NFC-B at APDU): a 4B card is then the stack's ISO-DEP card on NFC-B with its listener at the APDU level (`NFCS_CE_APDU_B_DEFINE`: the controller runs ATTRIB and the blocks, the session's handler gets the whole C-APDU); on any other radio it is the frame kind as before, and a 3B card is the frame kind on every radio, so a controller does not emulate it (`mimc_protocol_supported()` is true for 4B and false for 3B in the listen role there). On a controller the SENSB_RES carries the model's PUPI and application data, and of the protocol info the bytes the controller takes; its FSCI is the controller's (`docs/NFC_STACK_MAPPING.md`, the `mimc_listener_start()` row).

**The keys of a listen session (`mimc_listener_start_auth`).** Of `auth` a listener uses the MIFARE Plus rows (`mfp_keys`, `mfp_key_count`) only, and only for a Plus card
(`dev->protocol`); the other fields are not copied and a card of another family copies nothing (`test_credentials_for_a_card_of_another_family_are_not_copied`). The rows go into the
listen session's own static storage in `mimc_nfcs_listen.c` (`CONFIG_MIMC_MF_PLUS_KEYS_MAX` rows of `struct mimc_mfp_key`, none in a build without
`CONFIG_MIMC_MF_PLUS_EMULATION`), so the caller's buffer need not outlive the call (`test_the_callers_rows_may_be_overwritten_after_the_start`); the profile's Plus listener borrows that copy
(`struct mimc_nfcs_listen_opts`) and the protocol layer keeps no other. The copy is wiped on every way out: when the start is refused after the claim was taken (the profile, the radio's
`nfcs_start()` refusal: `test_a_plus_card_with_no_usable_row_is_enotsup_and_leaves_nothing`, `test_a_start_the_radio_refuses_leaves_no_copy`), when the callback returns `STOP` or the runner ends
the session on a radio error (before anybody stops it: `test_plus_rows_are_wiped_when_the_callback_ends_the_session`), and when `mimc_listener_stop` has joined the runner
(`test_a_plus_card_with_rows_starts_and_stops_with_no_copy_left`). A start refused for the claim (`-EBUSY`) never touches the copy: it is the running session's. The test hook
`mimc_l3_test_listener_creds_zero()` (`l3/mimc_nfcs.h`, `CONFIG_ZTEST`) says the copy holds no byte but zero. No key byte is logged or written to a card file; the session keeps no key outside the
copy and the Plus listener's context (zero after the stop). The rows' rules are the protocol layer's (`mimc_nfcs_listen_opts`): a row is used when its key block is in 4000h..404Fh and its UID scope is empty or the
card's own; of two usable rows for one key block the first. What a reader sees of the emulated Plus card is proved on the profile's handler (`mimc/tests/nfcs_mf_plus`), not through a reader of a listening chip.

**Listen ready (S3).** A `0` from `mimc_listener_start` means the session is started, not that
the card is on the air: the radio then needs its own start-up (NFCT: HFXO and field validation,
a few ms). There is no "listening" event. A reader that polls in that window gets no answer and
polls again, as for a tag brought into its field.

The job's callback feeds each stack event to the protocol (`mimc_nfcs_listen_event()`), then forwards `ACTIVATED` and `FIELD_OFF` to the app
callback (NULL allowed: the session runs on without events); an app `STOP` ends the session. The stack's field-on and deactivation events give no listener event. `ABORTED` is forwarded (return ignored).
A 3A-only card answers no frame: anticollision is the radio's, every other frame is an unanswered
command, as a real tag. `mimc_listener_stop` joins the
runner, then `mimc_nfcs_listen_stopped()` puts what a reader wrote back into the model and sets `dev->dirty`; which writes a protocol's listener takes (Classic, FeliCa Lite, ISO15693-3, SLIX, Ultralight, Type 4 UPDATE BINARY, NTAG 424, DESFire) is in its `API.md` (a Type 4 read alone leaves `dirty` clear). A plain 4B card answers a SELECT with `6A 82` and any other APDU with `6D 00`, as plain 4A; a plain ISO15693-3 card answers a custom command with the standard's "not supported" error.

**No Classic frame reaches the app.** The Classic listener's frames carry `{nr}{ar}` and the encrypted session. The listener callback forwards the event *type* only (`struct mimc_listener_event` is one enum, build-asserted in `mimc_listener.c`), never a frame. The Classic and SLIX listeners draw their nonces from `sys_rand32_get()`: `mimc_l3.c` build-asserts that an image that is not a test (ZTEST) does not select `CONFIG_TEST_RANDOM_GENERATOR` and has `CONFIG_ENTROPY_HAS_DRIVER`; a product selects `CONFIG_ENTROPY_GENERATOR` as the DK images do. On the stack a reader of an emulated ISO-DEP type A card reads the saved card's TA(1) (as the listener presents it, `80`) and historical bytes (at most 15); its T0 is the stack's with the FSCI of the saved ATS as the listener presents it (the stored FSCI clamped by the listener, 2 to 12; none stated for a card without an ATS or an FSCI outside that range), and the stack announces the smaller of that and the frame its card receives, `max_frame` of `mimc_run_caps()`: the most a card on that radio announces, so a saved card with FSCI 5 reads 5 and one with FSCI above the stack's reads the stack's; TB(1) and TC(1) are the stack's. On a controller the whole of T0, TB(1) and TC(1) are the controller's (the FSCI the host states is accepted and has no effect: a reader sees FSCI 8; `docs/NFC_STACK_MAPPING.md`, the `mimc_listener_start()` row). `mimc_listener_stop` never clears `dirty`
(the app saves and clears).

## Does not do
- File I/O: no key lookup, no save or load (the app does them on its own thread).
- Partial reads through the public API.
- Write a lock bit, OTP or configuration page: `MIMC_WRITE_F_CONFIG` is reserved and refused with `-ENOTSUP`.
- A scan timeout, or de-duplication of repeated cards. A poller or listener session serves its protocol's one tech; only the scanner reports cards of several techs.
- Read anything while scanning: the ISO-DEP detect chain is one command per child; the Classic detect sends nothing (the SAK or the chip's report decides).
- Copy the device for emulation (Flipper copies; here the reader's writes land in the caller's
  model and `dirty` reports them).

## MISRA deviations
| Rule | Where | Why | Approved |
|---|---|---|---|
| 15.5 (advisory) | `mimc_nfcs.c` and `mimc_nfcs_listen.c` (`mimc_nfcs_*_start/stop`) | Early returns for argument and runner-thread checks, before the claim is locked, keep the lock/unlock pairing in one block. | pending project-level approval |
| 20.7 / 20.4 | `mimc_l3_claim.c` (`K_MUTEX_DEFINE`, `K_FOREVER`), `mimc_radio.c` (`COND_CODE_1`, `DT_ALIAS`, `DEVICE_DT_GET`) | Zephyr kernel and devicetree macros. Covered by DEV-ZEP-013 (kernel macros) and DEV-ZEP-003 (`DEVICE_DT_GET`). | pending project-level approval |
| 20.10 (advisory) | `mimc_radio.c` `RADIO_OR_NULL` (`nfc_radio##n`) | Devicetree alias names are tokens; `##` builds `nfc_radio0..3` at compile time only. | pending project-level approval |
| 9.2 | `mimc_l3_claim.c` `K_MUTEX_DEFINE(poll_lock)`, `K_MUTEX_DEFINE(listen_lock)` | `K_MUTEX_DEFINE` expands to `Z_MUTEX_INITIALIZER` with unbraced nested initialisers. **DEV-NFC-001** (`docs/MISRA.md`): Zephyr static-object macro, zero-initialised and fully defined by the kernel; no runtime risk. | approved 2026-11-09 |
| 8.2 | `mimc_l3_claim.c` `K_MUTEX_DEFINE` expansion (cppcheck reports the macro's internal declarator) | Zephyr kernel macro (DEV-ZEP-013 family). | pending project-level approval |
| 19.10 / 2.7 | `mimc_nfcs.c` and `mimc_nfcs_listen.c` job callbacks (`ARG_UNUSED(ctx)`), the `#else` branches of the session files, `mimc_l3_claim.c` (`ARG_UNUSED(ret)` with asserts off) | Covered by DEV-ZEP-016. | pending project-level approval |

## Design notes
- the session state is static; there is no heap chain.
- the credentials are arguments (`struct mimc_auth`), copied in at start; L3 does no file I/O and no key lookup.
- one claim per role (poll, listen), shared by the poller, the scanner, the writer and the DESFire admin session: one start wins and the others get `-EBUSY`.
- L3 never clears `dirty` after a listen session; the app saves and clears it.
- radios are the devicetree aliases `nfc-radio0`..`nfc-radio3`, each a zephyr-nfc-stack chip node served by the runner.
- a transient error of an exchange and a round without a target count against `max_resets`; the stack reports no field cycle.
- an APDU-level listener needs `MIMC_RADIO_F_LISTEN_SET_ATS`; without it APDU is not a common listen level.
- the ISO-DEP detect chain is one command per child, and the scanner reads nothing else while scanning.
- a scanner session polls every tech a built protocol uses and the stack serves, and lists each target found.
- Classic keys are passed in `mimc_auth.classic_keys`, up to `MIMC_MF_CLASSIC_KEYS_MAX` rows; more is `-E2BIG`.
- a protocol whose read needs radio features at RAW (Classic: custom parity) loses RAW on a radio without them.
- The MISRA deviation records the table above lists (DEV-NFC-001 for `K_MUTEX_DEFINE`, DEV-ZEP-013 extended to Rule 10.4) are approved; see `docs/MISRA.md`.
- the ISO-DEP detect commands are sent in a fixed order (DESFire first) and reported most specific first.
- write scope: NTAG/Ultralight (Origin, UL11, UL21, NTAG213/215/216; UL-C, NTAG203 and the later Ultralight-family types stay unwritable), Type 4 NDEF, MIFARE Classic and MIFARE DESFire; every other protocol is unsupported (`mimc_protocol_writable`).
- a card may be written only if its activation UID equals the file's (length and bytes) or it is blank: Ultralight pages of the range all zero, page 4 the empty NDEF TLV, or already equal to the file; Type 4 NLEN 0 or the same message; Classic same UID only.
- never written by default: Ultralight pages 0-3, the dynamic lock page and CFG0, CFG1, PWD, PACK; the Type 4 CC file; Classic block 0 and the sector trailers. `MIMC_WRITE_F_CONFIG` is reserved and refused with `-ENOTSUP`; lock bits and OTP have no option at all.
- credentials are the target UID's saved ones, passed in `struct mimc_auth`, copied and wiped by L3; no default password; at most one PWD_AUTH per session (plus the re-auth with the same accepted password after a field cycle); a rejected password ends the write.
- an Ultralight password is sent only when the card needs it: CFG0 read NAKed or AUTH0 at or below the last page to write; without a password that is `PASSWORD_NEEDED` with AUTH0 in the report.
- Ultralight page order: when the file's page 4 starts with `03`, page 4 is first written as `03 00 FE 00`, then pages 5 to the end, then the file's page 4 last; otherwise 4 to the end in order.
- every write is read back and compared with the file; a mismatch is `-EIO`, `VERIFY`, the first mismatching unit in `at`; `verified` only after a full compare.
- every writer session ends with exactly one event carrying `struct mimc_write_report`; the shell prints from it alone.
- in flight: a transient error counts against `max_resets` and the whole write runs again on the next target; the card gone is `-ETIMEDOUT`; a NAK on a WRITE is `-EACCES`, `LOCKED`, `at` that unit.
- a partial file is refused (`-ENODATA` before any scan for Ultralight and Type 4); a Classic block that was not read is skipped and counted, never written as zeros.
- Type 4: CC checks (write access, maximum size), then NLEN 0, the message in chunks, the final NLEN last, then verify; no NDEF application is `NOT_FORMATTED` (no files are created).
- layering: the writes are the families' (`mimc_nfcs_write()`, no file I/O, no payload or key logging); `mimc_writer_start` and `mimc_writer_stop` on the poll claim with owner `MIMC_L3_OWNER_WRITER`, sharing the poll role's session state and credential copy; `src` borrowed `const`; the shell loads, scans, looks up keys and prints.
- Classic (gated): same UID only, the UID's saved keys only, a data block written only when the card's access bits allow it for the key that authenticated (else skipped and counted), block 0 and trailers never, each written block read back.
- the writer and its families' write modes log nothing secret; the report holds no key, password or PACK. The writer registers no log module and emits no log line.
- the public reason and errno map of `enum mimc_write_reason`: NONE 0, UID_MISMATCH `-EPERM`, TYPE_MISMATCH `-ENODEV`, LOCKED / PASSWORD_NEEDED / PASSWORD_REJECTED / NO_KEY / KEY_REJECTED `-EACCES`, READ_ONLY `-EROFS`, TOO_LARGE `-EFBIG`, NOT_FORMATTED / UNSUPPORTED `-ENOTSUP`, PARTIAL_FILE `-ENODATA`, ANOTHER_CARD `-ENODEV`, CARD_LOST `-ETIMEDOUT`, VERIFY `-EIO`, INTEGRITY `-EBADMSG`, COMMIT `-EIO`.
