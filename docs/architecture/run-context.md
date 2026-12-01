<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Run context

Which thread runs what, what blocks, which locks exist, and how one read, one write and one
emulation pass through the system.

## Threads

mimc creates exactly one kind of thread: the **runner**.

| Thread | Created by | Runs |
|---|---|---|
| runner, named `mimc_run` | `mimc_run_start()` (mimc/src/l3/mimc_run.c:758) | `nfcs_start()`, the `nfcs_process()` pump, every job callback, every family reader and listener, every application session callback |
| caller thread (shell thread, `main`) | the application | every `mimc_*_start/stop`, every `mimc_svc_*`, every card file and keys call |

There is no work queue, no timer callback and no ISR code in mimc (grep of mimc/src finds no
`k_work`, `k_timer` or ISR registration; the only `k_thread_create` is mimc/src/l3/mimc_run.c:758).

Runner facts:

- One static thread stack per radio slot, sized `CONFIG_MIMC_NFCS_STACK_SIZE`, default 4096
  (mimc/src/l3/mimc_run.c:130, mimc/src/l3/Kconfig).
- Priority `K_PRIO_PREEMPT(CONFIG_MIMC_NFCS_PRIORITY)`, default 2 (mimc/src/l3/mimc_run.c:760).
- A runner exists only between a start and the stop that joins it. A session that ended by
  itself leaves a finished thread that still counts as "running" until `mimc_run_stop()` joins
  it (mimc/src/l3/mimc_run.c:120, :804, :817).
- Up to four slots exist, one per devicetree alias `nfc-radio0..3` whose node is a chip of the
  stack (mimc/src/l3/mimc_run.c:69, :177).

## How stack events reach mimc

The stack does not call mimc from its own threads on the poll side. The runner asks for the next
event with `nfcs_process(stack, &ev, 100 ms)` and dispatches it itself
(mimc/src/l3/mimc_run.c:485):

```text
runner loop (mimc/src/l3/mimc_run.c:477-515)
  stop flag set?                      -> end with -ECANCELED
  nfcs_process(100 ms)
    -EAGAIN (nothing)                 -> run_idle(): job.on_idle once per round      (:322)
    NFCS_EVT_TARGET_FOUND   (poll)    -> run_target(): job.on_target, then release   (:248)
    NFCS_EVT_TARGETS_FOUND  (poll,    -> run_choose(): nfcs_targets, job.on_choose,
                             manual)     nfcs_select, job.on_target, release         (:292, :268)
    any event, listen job             -> run_ce(): job.on_ce                         (:415)
    -EBUSY with a fault record        -> treated as -EIO                             (:503)
    -EIO, first time                  -> run_restart(): nfcs_stop + nfcs_start once  (:508, :402)
  loop ends: nfcs_stop; job.on_end unless the job itself said STOP                   (:516-534)
```

On the listen side the stack's card-emulation profile holds a handler function. The stack calls
that handler from inside `nfcs_process()`, so it also runs on the runner
(mimc/src/protocols/mimc_nfcs_emul.c:187, :243, :323). A reader's frame waits for the pump, so a
listen callback must return at once (mimc/src/l3/mimc_run.h:58).

A third job kind, the **radio job**, starts no stack at all. The runner claims the radio whole
with `nfcs_rf_claim()` and calls `job.on_rf` once (mimc/src/l3/mimc_run.c:421). Only MIFARE
Classic on an RF radio uses it (mimc/src/l3/mimc_nfcs.c:568).

### Job callbacks

| Callback | When | Return STOP means |
|---|---|---|
| `on_target` | a target is activated; released with `NFCS_RELEASE_DROP` after the call (mimc/src/l3/mimc_run.c:250) | session ends, no `on_end` |
| `on_choose` | a poll found candidates and the job asked for manual selection (mimc/src/l3/mimc_run.c:378) | session ends |
| `on_idle` | a round passed with no target (mimc/src/l3/mimc_run.c:330) | session ends |
| `on_ce` | a card-emulation event: FIELD, CE_ACTIVATED, CE_DEACTIVATED | session ends |
| `on_rf` | once, radio claimed | result delivered |
| `on_end` | the session ended other than by the job's STOP: `-ECANCELED` after a stop, else the stack's error (mimc/src/l3/mimc_run.c:532) | - |

A "round" is counted by the clock because the stack reports no empty poll: the stack's poll
period plus 100 ms on an RF radio, `CONFIG_MIMC_NFCS_NCI_ROUND_MS` (default 1500) on an NCI radio
(mimc/src/l3/mimc_run.c:43-56, :324). Time spent inside `on_target`, `on_choose` and `on_ce`
never counts (mimc/src/l3/mimc_run.c:512). Time inside `on_idle` does: the round clock is
restarted before that callback runs (:331).

## Synchronisation

| Primitive | Where | Protects | Held across |
|---|---|---|---|
| `poll_lock`, `listen_lock` (mutex) | mimc/src/l3/mimc_l3_claim.c:26 | the claim owner and radio of one role | a whole start; a whole stop including the join |
| `run_lock` (mutex, one for all radios) | mimc/src/l3/mimc_run.c:215 | `running`, `job`, result fields of every slot | start; for a listen job also the wait for `nfcs_start()`; the join in stop (mimc/src/l3/mimc_run.c:767, :804) |
| `stopping` (atomic per slot) | mimc/src/l3/mimc_run.c:119 | stop request, read by the runner | - |
| `begun` (semaphore per slot) | mimc/src/l3/mimc_run.c:121 | "nfcs_start answered", listen jobs only | - |
| `svc_busy` (atomic try-lock) | mimc/src/svc/mimc_svc_read.c:58 | the one svc read/list/clone/verify | the whole service call; a second caller gets `-EBUSY` |
| `replay_lock` (mutex) | mimc/src/svc/mimc_svc_replay.c:30 | the one replay slot | replay start and stop |
| storage lock (mutex + owner) | mimc/src/storage/mimc_storage_lock.c:45 | every card file and keys call | open to close |
| `app_lock` (mutex) | apps/nfc_shell/src/shell_nfc.c:66 | all shell state | every shell handler that touches shared state (`nfc version` takes none) |

Lock order, as the code takes them:

```text
app_lock -> replay_lock -> listen_lock -> run_lock
app_lock -> svc_busy    -> poll_lock   -> run_lock
app_lock, replay_lock, svc_busy -> storage lock      (a leaf: nothing is taken under it)
```

- `replay_lock` is held while the replay loads and saves the card and looks up keys
  (mimc/src/svc/mimc_svc_replay.c:91, :142).
- `svc_busy` is held while the keys file is read (mimc/src/svc/mimc_svc_read.c:175).
- `mimc_writer_check()` also takes the poll lock (mimc/src/l3/mimc_writer.c:47).

The poll and listen locks are never nested. No cycle was found.

The session state itself has no lock. The poll session `S`, the credentials `C` and the admin
state `AD` are static and single (mimc/src/l3/mimc_nfcs.c:81, :88, :111). They are written by
the starter while the claim is being taken and then only by the runner. The claim is what makes
that safe.

### Claims

- Two roles, POLL and LISTEN. One claim per role, global across all radios
  (mimc/src/l3/mimc_l3_claim.c:28).
- Owners: POLLER, SCANNER, WRITER, ADMIN hold the poll role; LISTENER holds the listen role
  (mimc/src/l3/mimc_l3_claim.h:30).
- `mimc_l3_session_open()` locks the role and returns `-EBUSY` if it is owned;
  `mimc_l3_session_close()` records owner and radio only on success, then unlocks
  (mimc/src/l3/mimc_l3_claim.c:75, :81).
- Only a stop releases a claim (mimc/src/l3/mimc_nfcs.c:156). A session that ended on its own
  keeps the claim until the application calls the matching stop.

Consequences:

- One poll-role session at a time in the whole system, whatever the radio.
- One listen-role session at a time.
- A poll session and a listen session may run at once on **different** radios. This is how one
  board reads what another radio of the same board emulates.
- On the **same** radio the second start gets `-EBUSY` from the runner
  (mimc/src/l3/mimc_run.c:748).

### Rules for callers

| Call | From a runner thread | Reason |
|---|---|---|
| any session start | `-EBUSY` | mimc/src/l3/mimc_nfcs.c:196, mimc/src/l3/mimc_run.c:741 |
| any session stop | `-EDEADLK` | a runner cannot join itself (mimc/src/l3/mimc_run.c:788) |
| card file and keys calls | `-EDEADLK` | mimc/src/storage/mimc_storage_lock.c:45 |
| `mimc_writer_check()` | `-EBUSY` | see [code review](code-review.md) F-07 |

The public headers call the runner "the worker". It is the same thread.

## Deadlines, timeouts and budgets

| Value | Where | Meaning |
|---|---|---|
| 100 ms | `RUN_PROCESS_WAIT_MS` (mimc/src/l3/mimc_run.c:41) | one `nfcs_process()` wait; `nfcs_stop()` ends it at once |
| 1000 ms | `RUN_SELECT_WAIT_MS` (mimc/src/l3/mimc_run.c:61) | wait for the chosen candidate's activation |
| poll period + 100 ms, or 1500 ms | mimc/src/l3/mimc_run.c:324 | one idle round |
| `max_resets` | mimc/src/l3/mimc_nfcs.c:237 | transient failures and empty rounds tolerated in a row; 0 = no limit |
| 3 | `SVC_READ_MAX_RESETS` (mimc/src/svc/mimc_svc_read.c:35) | the budget a svc read uses |
| caller's timeout | mimc/src/svc/mimc_svc_read.c:192 | one deadline for scan + keys + read |
| 5000 ms | `MIMC_NFCS_APDU_TIMEOUT_MS` (mimc/src/protocols/mimc_nfcs_io.h:87) | one ISO-DEP exchange |
| 100 ms | mimc/src/protocols/mf_ultralight/mf_ultralight_nfcs_auth.c:30 | one MIFARE Ultralight exchange |
| 5 ms / 2 ms | mimc/include/mimc/protocols/mf_classic.h:36; mimc/src/protocols/mf_classic/mf_classic_nfcs_rf.c:43 | Classic command / activation frame wait on the RF link |
| 200 ms / 20 ms | mimc/src/protocols/mf_classic/mf_classic_nfcs_vendor.c:23, :78 | Classic authentication / command on the PN7160 chip link |
| 50 ms | `ISO15693_3_FRAME_REPLY_MS` (mimc/include/mimc/protocols/iso15693_3.h:49) | one NFC-V request; the module docs say the stack's backend adds about 20 ms |

The session budget works like this (mimc/src/l3/mimc_nfcs.c:605-654):

- A target whose read failed with a transient error (`-ETIMEDOUT`, `-EBADMSG`, `-EPROTO`,
  `-ENOTCONN`; mimc/src/protocols/mimc_protocol_nfcs.c:58) counts one.
- An empty round counts one.
- When the count passes `max_resets`, the session delivers a failure with `-ETIMEDOUT`.
- A detect session has no budget and scans for ever.

### The svc read deadline

`mimc_svc_read_card_uid()` computes one `k_timepoint` at entry
(mimc/src/svc/mimc_svc_read.c:192). It is enforced only as the timeout of two semaphore waits:

```text
caller thread                                  runner thread
-------------                                  -------------
deadline = now + timeout
take svc_busy                (-EBUSY if taken)
mimc_detect_start  ------------------------->  scan: on_target -> scan_cb: copy event,
k_sem_take(scan_done, until deadline)   <----    give scan_done, return STOP
mimc_detect_stop (join)
mimc_keys_auth_for(uid, protocol)   (storage lock, keys file)
mimc_poller_start  ------------------------->  read: on_target -> family read ->
wipe key buffer                                  read_cb: copy event, give read_done, STOP
k_sem_take(read_done, until deadline)   <----
mimc_poller_stop (join)
wipe key buffer; give svc_busy
```

Citations: mimc/src/svc/mimc_svc_read.c:101-112 (scan), :132-151 (read), :166-182 (keys).

What happens when the deadline fires:

- During the scan: the caller stops the detect session. A stop delivers no detect event
  (mimc/src/l3/mimc_nfcs.c:275), so the result is `-ETIMEDOUT`, stage SCAN.
- During the read: the caller stops the poller. The runner ends with `-ECANCELED`, `poller_end`
  delivers `ABORTED` (mimc/src/l3/mimc_nfcs.c:656), and the service maps it to `-EIO`, stage
  READ.
- The deadline does not bound the stop. A stop joins the runner, and the runner may be inside a
  card exchange. The overshoot is the stack's abort latency (not determined from mimc code).
- A scan, read or list that succeeded returns its stop's `-EIO`; the header says the deadline does
  not cover the stops (mimc/src/svc/mimc_svc_read.c). See [code review](code-review.md) F-17.

## The life of one read

`mimc_poller_start(radio, protocol, dev, auth, max_resets, cb, ctx)`.

```text
caller thread
  mimc_poller_start                               mimc/src/l3/mimc_poller.c:31
    mimc_nfcs_poller_start -> poller_start_impl   mimc/src/l3/mimc_nfcs.c:664
      check credentials                           :691
      nfcs_session_start_run                      :190
        refuse on a runner thread (-EBUSY)        :196
        open the poll claim                       :199
        nfcs_poll_check: can this radio poll it?  :167
        S = session state; copy credentials to C  :204, :214
        mimc_run_start -> new runner thread       :217
        close the claim: owner POLLER             :227
  returns 0

runner thread
  nfcs_start(poll technologies)                   mimc/src/l3/mimc_run.c:387
  loop nfcs_process ...
    TARGET_FOUND -> poller_target                 mimc/src/l3/mimc_nfcs.c:605
      wrong kind of card -> CONTINUE              :618
      mimc_nfcs_read(io, target, protocol, dev)   :622  -> the family's reader
        0          -> poller_finish(READ_SUCCESS) :624
        transient  -> budget; CONTINUE or FAILED  :635
        ends-session error -> CONTINUE, the runner ends or restarts
      nfcs_rw_release(DROP)                       mimc/src/l3/mimc_run.c:251
    empty round -> poller_idle -> budget          mimc/src/l3/mimc_nfcs.c:643
  poller_finish: wipe C, call cb once             :584-603
  the callback returns; STOP ends the loop; nfcs_stop

caller thread (later)
  mimc_poller_stop -> join, release the claim     mimc/src/l3/mimc_nfcs.c:133
```

Rules that follow:

- The callback runs on the runner. It may read `dev` on success. It must not stop the session.
- Exactly one event is delivered per session (`S.delivered`, mimc/src/l3/mimc_nfcs.c:586).
- Credentials are copied at the start and wiped before the callback runs
  (mimc/src/l3/mimc_nfcs.c:599).
- `dev` belongs to the session until the stop returns.

For Classic the middle part differs: on an RF radio the job is `on_rf` and the family polls by
itself; on an NCI radio each target is one authentication step and the family returns `-EAGAIN`
to ask for the next activation (mimc/src/l3/mimc_nfcs.c:538-565). See [classic](classic.md).

## The life of one write

Same shape, with these differences (mimc/src/l3/mimc_nfcs.c:818-858):

- Before any claim, `mimc_nfcs_write_check()` refuses what needs no card: a partial file, a
  family that cannot be written, missing keys (mimc/src/l3/mimc_nfcs.c:850).
- `writer_target` calls `mimc_nfcs_write()` (mimc/src/l3/mimc_nfcs.c:770). A transient error
  runs **the whole write again** on the next activation (:788).
- An `-EIO` whose reason is VERIFY or COMMIT is the family's verdict on the card, not a chip
  fault. It is reported and not retried (:774-781).
- The one event carries a report: unit, first, last, done, at, reason, verified
  (mimc/src/l3/mimc_nfcs.c:728-750).
- When the budget runs out the reason is CARD_LOST (:785, :806).

## The life of one emulation

`mimc_listener_start(radio, dev, cb, ctx)`.

```text
caller thread
  mimc_listener_start_auth                        mimc/src/l3/mimc_listener.c:32
    mimc_nfcs_listener_start                      mimc/src/l3/mimc_nfcs_listen.c:167
      open the listen claim                       :189
      copy MIFARE Plus key rows if given          :191
      mimc_nfcs_listen_profile_opts(dev)          :198   build the stack profile:
        the listener gets a COPY of the model     mimc/src/protocols/mimc_nfcs_emul.c:661
      mimc_run_start(job.listen = profile)        :209
        waits until the runner's nfcs_start()     mimc/src/l3/mimc_run.c:767
        answered; a refusal is returned here
  returns 0 or the stack's refusal

runner thread
  nfcs_start(listen profile)                      mimc/src/l3/mimc_run.c:385
  loop nfcs_process
    inside it: reader frame -> profile handler -> family listener step -> reply
    events -> listen_event                        mimc/src/l3/mimc_nfcs_listen.c:117
      protocol layer sees every event first; field-off and deactivation
      flush the copy back to dev and set dev->dirty
                                                  mimc/src/protocols/mimc_nfcs_emul.c:604, :723
      CE_ACTIVATED          -> app: ACTIVATED
      field off             -> app: FIELD_OFF
  an end other than the callback's STOP -> app: ABORTED (also after a stop)
                                                  mimc/src/l3/mimc_nfcs_listen.c:139

caller thread (later)
  mimc_listener_stop                              mimc/src/l3/mimc_nfcs_listen.c:222
    mimc_run_stop: nfcs_stop, join
    mimc_nfcs_listen_stopped(dev): last flush, wipe the listener context
    release the claim
  now dev may be read; if dev->dirty, save it and clear the flag
```

Rules that follow:

- While the session runs the reader's writes live in the emulator's copy. The header says to
  read `dev` only after the stop. The flush on field-off writes `dev` from the runner while the
  session is still running, so the rule matters.
- The listener callback must not touch the card and must return at once.
- A start error (the radio cannot present this card) comes back from `mimc_listener_start()`
  itself, not as an event.
- A stop delivers ABORTED to the listener callback. A stop of a detect session delivers nothing
  (mimc/src/l3/mimc_nfcs.c:275). The two behaviours differ on purpose in the code; the reason is
  not stated.

## Services on top

| Service | Blocks the caller on | Notes |
|---|---|---|
| `mimc_svc_read_card` / `_uid` | two semaphores, one deadline | above |
| `mimc_svc_clone` / `_clone_card` | the read, then `mimc_card_save` | a bad name fails before any radio use (mimc/src/svc/mimc_svc_clone.c:37) |
| `mimc_svc_verify` | the read into a scratch card | compares with `mimc_card_is_equal`; saves nothing (mimc/src/svc/mimc_svc_verify.c:24) |
| `mimc_svc_list` | one semaphore, relative timeout | a list session activates no card (mimc/src/l3/mimc_nfcs.c:383) |
| `mimc_svc_replay_start` | `nfcs_start()` of the listener | loads the file, starts a listener with no callbacks (mimc/src/svc/mimc_svc_replay.c:108) |
| `mimc_svc_replay_stop` | the join, then a save if dirty | mimc/src/svc/mimc_svc_replay.c:173, :128 |

svc has no thread and no guard of its own against being called from a runner. It relies on the
L3 guards above.

## Latency notes

- `run_lock` is global and held during every join and during a listen start. A slow stop on one
  radio delays starts and stops on the others (mimc/src/l3/mimc_run.c:747-776, :791-820).
- The shell holds `app_lock` for the whole of a blocking command, so `nfc stop` cannot interrupt
  a running `nfc read`. See [shell](shell.md).
