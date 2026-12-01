# svc

## Purpose
L4 (rank 6): the app services. Whole-card flows (clone, replay, verify) built only on the public
`<mimc/...>` headers, so an app calls one function where it called a scan, a key lookup, a read and
a save one after the other. Public header: `<mimc/mimc_svc.h>`: `struct mimc_svc_card` (what a
clone or verify found) and the flows.

## Layers and threading
The per-function contract (parameters, ownership, errors, thread) of `mimc_svc_clone`,
`mimc_svc_verify`, `mimc_svc_replay_start` and `mimc_svc_replay_stop` is in `mimc_svc.h`. The flows
share one private read (below).

- **Clone** (`mimc_svc_clone.c`): the shared read, then `mimc_card_save` when a name is given. The
  save is atomic: nothing is saved on any error. Only a NEW name can give `-ENOSPC` on a full RAM
  store (an overwrite stages in the spare slot). A failed save keeps `dev` (the complete card just
  read), so the app can save it under another name.
- **List and choose** (`mimc_svc_read.c`, `mimc_svc_clone.c`): `mimc_svc_list` takes the read's
  lock, runs `mimc_detect_list_start` until the first poll that finds cards or the timeout, stops
  the scanner and copies `min(cap, n)` cards; `*count` is the cards the poll found (`total`, above
  `n` when the poll found more than it lists); no card `-ETIMEDOUT`. On an nfc-stack radio the
  guess in each card is the poll's (`mimc_detect_card.protocol`, `src/l3/API.md`), not a probe.
  `mimc_svc_clone_card` is clone with the chosen card's UID: clone and clone_card share one code
  path (`clone_impl`, then `mimc_svc_read_card_uid`), whose scan is `mimc_detect_start_uid` and
  whose read is `mimc_poller_start_uid`, so the protocol read is the exact one the scan of that
  card found, not the guess; a card that is not in the field is `-ETIMEDOUT` at stage SCAN.
- **Replay** (`mimc_svc_replay.c`): ONE replay at a time. The L3 listen claim is one per role across
  all radios, so the state is one static slot (`active`, `radio`, `dev`, the stored name), not one
  per radio, and a second start on another radio is `-EBUSY` too. One mutex guards the slot (its
  return is checked); no heap, no thread; the service prints nothing. `start` loads the stored
  card and starts the listener with no callback; a refused listener leaves `dev` loaded so the app
  can say why (a refused 10-byte UID on the ST25R). The `-EBUSY` of a replay already active and of
  a listen role another listener holds (`mimc_listener_check()`, asked before the load) leave `dev`
  untouched; a role taken between that check and the start is found after the load, so `dev` then
  holds the file (never pass a card another listener serves). **A MIFARE Plus card** (a build with
  `CONFIG_MIMC_MF_PLUS_EMULATION`) answers a reader only with the user's sector keys, so `start` looks
  the saved `mfp` lines of the card's UID up (`mimc_keys_lookup_mfp()`, the card's own rows first, then
  the unscoped ones) into the service's own static rows (`CONFIG_MIMC_MF_PLUS_KEYS_MAX` rows of
  `struct mimc_mfp_key`, 960 B at the default of 32, measured in the scenario `mimc.svc.plus`; none in a
  build without the symbol; under the replay mutex), starts the listener with them
  (`mimc_listener_start_auth()`, which copies them for the session) and wipes its rows as soon as that
  call has returned, whatever it returned (`mimc_svc_test_replay_rows_zero()`, `CONFIG_ZTEST`). A
  lookup error is the answer (`-ENOTUNIQ` two rows of equal scope for one key block, `-E2BIG` more rows
  than the build keeps, `-EBADMSG` a malformed keys file, a storage error): no session, the slot free,
  `dev` left loaded as for a refused listener. No usable saved row is the start's `-ENOTSUP`. Every
  other card is started as before, with no lookup and no access to the keys file. No key byte is
  written to the card's file (what a reader writes back is the model's blocks) or logged; the shell
  does not build MIFARE Plus, so `nfc emulate` of a Plus card is not a path of the shell today (its
  `nfc keys add mfp` writes the keys file only). Cases: scenario `mimc.svc.plus` (`mimc/tests/svc/boards/plus.overlay`: the NFCT on its model is
  the radio that listens). `stop` frees the slot after the listener
  stopped, then saves back to the stored name when `dev->dirty` (a reader wrote, or bumped a
  counter); the committed `cards/` file is never touched. When `stop` finds no replay on the
  radio it does not call `mimc_listener_stop` (a listener on this radio may be someone else's).
- **Verify** (`mimc_svc_verify.c`): the card read of clone into a scratch device, compared with a
  reference by `mimc_card_is_equal`: same protocol and that protocol's `is_equal`, `dirty` ignored,
  counters compared (a reader's field cycle can change a counter). A partial read (a locked card
  without its key) is 0 and normally different from a full reference; there is no "partial" flag.
  Nothing is saved and no name is used. `ref` is read only; the caller loads it (the shell loads
  the stored file, so verifying a name that is being emulated never reads the live emulated
  device). Verify uses the read's lock and deadline; it takes no second lock and no second deadline.

## Private seam
`mimc_svc_read_card(radio, dev, timeout, card)` (`mimc_svc_priv.h`, `mimc_svc_read.c`): the read that
clone and verify share (it is `mimc_svc_read_card_uid` with no identifier; clone_card passes the
chosen card's, and any other value of its length outside 1..10 is `-EINVAL`). Not public: no app calls it. The shell's `scan_once` and `read_card` without
their prints and without the save:
1. NULL `radio`, `dev` or `card`: `-EINVAL`, nothing touched. Else `*card` is zeroed, stage SCAN.
2. One read at a time in the module, a try-lock that never blocks: a second call returns
   `-EBUSY` at once, `*card` zeroed, `dev` untouched (nothing was started). The lock is needed
   although the L3 poll claim is one per role across all radios: the module's waits and key
   buffer are shared statics a second caller would touch before it reaches the claim, and the
   claim is free for a moment between one call's scan and read. With the module lock free and
   the poll claim held elsewhere (another module, a worker caller), the scanner's `-EBUSY` is
   returned with stage SCAN and `dev` reset (a scan failure, step 6).
3. One deadline, taken at entry, covers scan and read (`K_FOREVER`: until the read ends).
   `mimc_detect_start`, wait for the first event, `mimc_detect_stop`; no event `-ETIMEDOUT`, an error
   event its `err` (stage SCAN); a stop that returns `-EIO` after an event that found the card is
   `-EIO` (stage SCAN, no read). `*card` is filled from the event (`n`, `protocols`, `uid`,
   `uid_len`, `tech`).
4. `mimc_keys_auth_for(uid, uid_len, protocols[0], ...)` for every card (only an MIFARE Ultralight,
   Classic or MIFARE DESFire card reads the keys file; another card, or an 8-byte Ultralight UID, gets
   empty keys there); its error is returned as is (stage KEYS). `keys_tried` = the Classic plus DESFire
   keys handed to the read.
5. `mimc_card_reset(dev)`, `mimc_poller_start(..., protocols[0], dev, &auth, 3, ...)`, the key
   buffer wiped right after, wait, `mimc_poller_stop` (stage READ): READ_SUCCESS 0 (a partial model
   too; `-EIO` when the stop returned `-EIO`, `dev` holding the card, nothing saved), no event
   `-ETIMEDOUT`, READ_FAILED its `err`, ABORTED `-EIO`. The deadline passing
   mid-read stops the poller, whose ABORTED event makes it `-EIO` (as `nfc read` today); a read
   that loses the card ends earlier by `max_resets` with `-ETIMEDOUT`.
6. `dev` after an error: reset when the scan failed (also its L3 `-EBUSY`) or the key lookup
   failed; reset as well when `mimc_poller_start` itself refused (stage READ; for example the L3
   `-EBUSY` of a poll claim taken by another module between scan and read); as the poller left it
   when the read ran and failed (stage READ). Only the module-lock `-EBUSY` leaves it untouched.
   A caller must not pass a device that a listener is emulating. The key buffer is wiped and the
   lock given back on every path.

Test seam: `mimc_svc_test.h` (only with `CONFIG_ZTEST`): `mimc_svc_test_lock_take()` and
`mimc_svc_test_lock_give()` hold the same module lock from a test, so a missing lock shows with the
poll claim free; `mimc_svc_test_keys_wiped()` says the key buffer is all zero (`mimc/tests/svc`).

## Does not do
- Print. The app prints from `struct mimc_svc_card` after a call returns.
- The shell, a radio driver, or any protocol's internals (no `<nfc/protocols/...>`).
- Heap allocation, or a thread of its own.

## MISRA deviations
| Rule | Where | Why | Status |
|---|---|---|---|
| 9.2 | `mimc_svc_replay.c` `K_MUTEX_DEFINE(replay_lock)` | `K_MUTEX_DEFINE` expands to `Z_MUTEX_INITIALIZER` with unbraced nested initialisers. **DEV-NFC-001**, the same record as `mimc_l3_claim.c`: Zephyr static-object macro, zero-initialised and fully defined by the kernel; no runtime risk. | approved 2026-11-09 |
