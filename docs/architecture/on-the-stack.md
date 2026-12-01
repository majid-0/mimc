<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# mimc on zephyr-nfc-stack

How mimc drives the stack: what it starts, what it asks for, what it does itself and what it
leaves to the stack. The stack's internals are not described here.

## The boundary

mimc includes only public headers of the stack. Rule R18 of the layer checker enforces it: only
`<nfc_stack/{stack,rw,xfer,ce,rf,ndef,ndef_wkt,errors,types}.h>`, plus
`<nfc_stack/test/card_model.h>` in test code (scripts/check_nfc_layers.py:1025, :1077).

Headers actually used (grep of mimc/src):

| Header | Used for | Main users |
|---|---|---|
| `stack.h` | start, process, stop, targets, events | mimc/src/l3/mimc_run.c:29 |
| `rw.h` | exchange with an activated target, release, re-activate, vendor command | mimc/src/protocols/mimc_nfcs_io.c:20 |
| `xfer.h` | the exchange descriptor (bits, timeouts) | mimc/src/protocols/mimc_nfcs_io.c:22 |
| `ce.h` | card-emulation profiles and handler actions | mimc/src/protocols/mimc_nfcs_emul.c:57 |
| `rf.h` | capability queries; the raw RF link for Classic | mimc/src/l3/mimc_run.c:27, mimc/src/protocols/mf_classic/mf_classic_nfcs_rf.c |
| `errors.h`, `types.h` | codes and enums | mimc/src/l3/mimc_run.c:26 |

`ndef.h` and `ndef_wkt.h` are allowed by R18 but included nowhere in mimc/src, apps or samples.

## Stack calls and who makes them

| Stack call | Called from | Thread |
|---|---|---|
| `NFCS_STACK_DT_DEFINE` | one per radio slot (mimc/src/l3/mimc_run.c:129) | build time |
| `nfcs_start` | `run_begin` (mimc/src/l3/mimc_run.c:385, :387, :392) | runner |
| `nfcs_process` | the pump (mimc/src/l3/mimc_run.c:485) | runner |
| `nfcs_stop` | `mimc_run_stop` (mimc/src/l3/mimc_run.c:802); `run_stop_stack` (:357) | caller; runner |
| `nfcs_targets`, `nfcs_select` | manual selection (mimc/src/l3/mimc_run.c:295, :271) | runner |
| `nfcs_last_fault` | fault detection (mimc/src/l3/mimc_run.c:345) | runner |
| `nfcs_rw_release` | after every target (mimc/src/l3/mimc_run.c:251) | runner |
| `nfcs_rw_exchange`, `nfcs_rw_reactivate` | the io helper (mimc/src/protocols/mimc_nfcs_io.c:39, :44) | runner |
| `nfcs_rw_vendor` | Classic on the PN7160 (mimc/src/protocols/mf_classic/mf_classic_nfcs_vendor.c:55) | runner |
| `nfcs_target_nfca/_nfcb/_iso_dep/_vendor` | identity of a target (mimc/src/protocols/mimc_protocol_nfcs.c:63, :94) | runner |
| `nfcs_rf_tiers/_has/_limit` | capabilities (mimc/src/l3/mimc_run.c:596-630) | any |
| `nfcs_rf_claim/_release` | radio job (mimc/src/l3/mimc_run.c:425, :431) | runner |
| `nfcs_rf_abort` | stop of a radio job (mimc/src/l3/mimc_run.c:798) | caller |
| `nfcs_rf_field/_set_mode/_transceive` | Classic RF link (mimc/src/protocols/mf_classic/mf_classic_nfcs_rf.c:50, :57, :348) | runner |
| `NFCS_CE_*_DEFINE` | eight emulation profiles (below) | build time |

There are no calls to `nfcs_ce_*` functions. Emulation is driven entirely by profiles and their
handler return values.

## Radios

A radio is a devicetree alias `nfc-radio0..3` whose node is an enabled chip of the stack. The
list of compatibles is repeated in mimc because the stack has no public query for "this node has
a provider" (mimc/src/l3/mimc_run.c:63-74):

| Table | Compatibles | Meaning |
|---|---|---|
| `RUN_IS_RADIO(n)` (mimc/src/l3/mimc_run.c:69) | `st,st25r3916b`, `st,st25r3916`, `nxp,pn7160`, `nordic,nrf-nfct-v2`, `nordic,nrf-nfct` | a slot exists |
| `RUN_HAS_RF(n)` (mimc/src/l3/mimc_run.c:79) | the same without `nxp,pn7160`, and only with `CONFIG_NFC_STACK_RF` | the slot has an `rf.h` handle |
| `RUN_NO_ACK(n)` (mimc/src/l3/mimc_run.c:88) | `false` for every radio | the radio cannot send a 4-bit frame as a card |

So there are two kinds of radio:

- **RF radio** (ST25R3916/B, NFCT): `slot.rf != NULL`. Capabilities come from the stack's own
  queries.
- **NCI radio** (PN7160): `slot.rf == NULL`. The stack states no capabilities for it, so mimc
  holds one table of what the backend does at the pin (mimc/src/l3/mimc_run.c:657).

`mimc_radio_get(i)` returns the device of alias `i` or NULL (mimc/src/l3/mimc_radio.c:35).

### Capabilities

`mimc_radio_caps()` fills, per technology (A, B, F, V) and per role, a mask of levels
(mimc/include/mimc/mimc_types.h:48):

| mimc level | Stack tier | Meaning |
|---|---|---|
| RAW | RF | bit-exact frames, own CRC and parity |
| FRAME | FRAME | frames after activation, CRC by the stack |
| APDU | ISO_DEP | whole APDUs, block protocol by the stack |
| CLASSIC_CMD | - | the chip runs Crypto1 (PN7160 TAG-CMD) |

For an RF radio the mapping is one to one (mimc/src/l3/mimc_run.c:544). Features come from
`nfcs_rf_has()`: automatic collision resolution gives SET_UID and HW_ANTICOLL; caller parity on
poll and on listen; LPCD (mimc/src/l3/mimc_run.c:605-610).

For the NCI radio the table says (mimc/src/l3/mimc_run.c:661-690):

- poll A: FRAME and APDU, plus CLASSIC_CMD with `CONFIG_NFC_STACK_PN7160_TAGCMD`;
- poll B: FRAME and APDU; poll F and V: FRAME;
- listen A and B: APDU only; no listen on F or V;
- features SET_UID, HW_ANTICOLL, SET_ATS; UID sizes 4, 7, 10.

### Can this radio do this family?

`mimc_protocol_supported(radio, protocol, role)` (mimc/src/l3/mimc_radio.c:125):

1. The protocol must be built; its row gives the levels it can use per technology
   (mimc/src/protocols/mimc_protocols.c:59-220).
2. `common = radio levels & protocol levels` for the role (mimc/src/l3/mimc_radio.c:72).
3. Listen at APDU needs the radio's SET_ATS feature, else APDU is dropped.
4. Poll at RAW needs the protocol's `poll_raw_features` (only Classic: caller parity), else RAW
   is dropped.
5. The technology passes when `common != 0` and, for a listen, the radio has SET_UID plus the
   features the protocol needs (mimc/src/l3/mimc_radio.c:75-93).
6. On an NCI radio a listen also needs a hosted profile for the protocol
   (mimc/src/l3/mimc_radio.c:115).

No chip name appears in that decision.

## Poll

`run_begin()` starts the stack with a set of technologies (mimc/src/l3/mimc_run.c:375):

- RF radio: `mimc_nfcs_poll_techs()`: NFC-A always; B, F, V when the family is built **and** the
  stack option `CONFIG_NFC_STACK_POLL_B/F/V` is on (mimc/src/protocols/mimc_protocol_nfcs.c:395).
- NCI radio: `mimc_nfcs_poll_techs_nci()`: all technologies whose family is built.
- If the backend answers `-ENOTSUP`, the runner starts again with NFC-A alone
  (mimc/src/l3/mimc_run.c:388).

Two selection modes:

- **Automatic** (no `on_choose`): the stack activates the first target it resolves and reports
  TARGET_FOUND. ISO-DEP is activated when the card offers it, else Type 2.
- **Manual** (`on_choose` set, flag `NFCS_DISCOVERY_SELECT_MANUAL`): the stack reports the
  candidates; the job picks one; the runner calls `nfcs_select()`. Used by the list session and
  by "only the card with this UID" sessions (mimc/src/l3/mimc_nfcs.c:463).

After every target the runner releases it with `NFCS_RELEASE_DROP`, so a later round finds the
same card again (mimc/src/l3/mimc_run.c:251).

### What the stack does on poll, what mimc does

| Step | Who |
|---|---|
| field, REQA/WUPA, anticollision, SELECT | stack |
| RATS, ATS, PPS | stack |
| ISO-DEP blocks, chaining, WTX, R(NAK), DESELECT | stack |
| REQB, ATTRIB; SENSF_REQ; NFC-V inventory | stack |
| CRC and parity of normal frames | stack |
| a refused or unanswered Type 2 READ/WRITE: re-activate and send once more | stack |
| which family is this card (probes) | mimc (mimc/src/protocols/mimc_protocol_nfcs.c:309) |
| every card command after activation | mimc family readers |
| Classic on an RF radio: activation, Crypto1, parity | mimc, on the claimed radio |
| FeliCa: a second POLL to get PMm | mimc (mimc/src/protocols/felica/felica_nfcs.c:425) |

mimc has its own ISO-DEP reader engine in `util/mimc_isodep_link.c`. No product code calls it;
every exchange goes through `nfcs_rw_exchange()` (mimc/src/protocols/mimc_nfcs_io.c:39, :56). See
[isodep-type4](isodep-type4.md).

### The three exchange paths

```text
1. ISO-DEP / frame path (most families)
   family reader -> struct mimc_nfcs_io.xchg -> nfcs_rw_exchange(stack, xfer)
                                  .recover  -> nfcs_rw_reactivate(stack)
   (mimc/src/protocols/mimc_nfcs_io.c:47)

2. Raw RF path (Classic on ST25R)
   runner claims the radio (nfcs_rf_claim) -> mf_classic_nfcs_rf.c:
   nfcs_rf_set_mode, nfcs_rf_field, nfcs_rf_transceive with caller parity
   (mimc/src/protocols/mf_classic/mf_classic_nfcs_rf.c:137, :211)

3. NCI vendor path (Classic on PN7160)
   nfcs_rw_vendor(op 0x40) for authentication, then nfcs_rw_exchange;
   the chip runs the cipher
   (mimc/src/protocols/mf_classic/mf_classic_nfcs_vendor.c:40, :68)
```

`struct mimc_nfcs_io` is the seam: `xchg`, `ctx`, `max_xfer`, `recover`
(mimc/src/protocols/mimc_nfcs_io.h:35). Tests replace it with a scripted card.

### Stack errors as mimc sees them

| Error | Meaning for a family | What the session does |
|---|---|---|
| `-ECANCELED`, `-EIO`, `-EBUSY` | "ends" (mimc/src/protocols/mimc_nfcs_io.h:59): return untouched | runner ends or restarts |
| `-ETIMEDOUT`, `-EBADMSG`, `-EPROTO`, `-ENOTCONN` | "transient" (mimc/src/protocols/mimc_protocol_nfcs.c:58) | next activation, against the budget |
| `-EIO` from `nfcs_process` | stack is in FAULT | one restart: `nfcs_stop` + `nfcs_start`; a second `-EIO` in a row ends the session (mimc/src/l3/mimc_run.c:508) |

## Listen (card emulation)

A listen job starts the stack with a profile instead of poll technologies
(mimc/src/l3/mimc_run.c:377, :385). mimc defines eight profiles:

| Profile | Stack macro | Used for | Defined at |
|---|---|---|---|
| APDU card, type A, with ATS | `NFCS_CE_APDU_A_ATS_DEFINE` | 4A, Type 4, MIFARE DESFire, EMV, Aliro, Plus | mimc/src/protocols/mimc_nfcs_emul.c:216 |
| frame card, type A | `NFCS_CE_FRAME_A_DEFINE` | bare 3A, MIFARE Ultralight/NTAG | mimc/src/protocols/mimc_nfcs_emul.c:278 |
| frame card, type B | `NFCS_CE_FRAME_B_DEFINE` | 3B; 4B on an RF radio | mimc/src/protocols/mimc_nfcs_emul.c:359 |
| frame card, type F | `NFCS_CE_FRAME_F_DEFINE` | FeliCa | mimc/src/protocols/mimc_nfcs_emul.c:362 |
| frame card, type V | `NFCS_CE_FRAME_V_DEFINE` | ISO 15693, SLIX | mimc/src/protocols/mimc_nfcs_emul.c:365 |
| APDU card, type B | `NFCS_CE_APDU_B_DEFINE` | 4B on a controller | mimc/src/protocols/mimc_nfcs_emul.c:371 |
| raw card, type A | `NFCS_CE_RAW_A_DEFINE` | Classic | mimc/src/protocols/mf_classic/mf_classic_nfcs_listen.c:30 |
| APDU card, type A, stack's ATS | `NFCS_CE_APDU_A_DEFINE` | NTAG 424 | mimc/src/protocols/ntag424/ntag424_nfcs_listen.c:71 |

mimc does **not** use the stack's own Type 2 or Type 4 tag emulation. It always hosts its own
listener behind a frame, raw or APDU profile, so that the card behaves like the stored card
(counters, passwords, files) and not like a generic tag.

### What the stack does on listen, what mimc does

| Step | APDU profile | frame profile | raw profile (Classic) |
|---|---|---|---|
| collision resolution with the card's UID | stack / chip | stack / chip | stack / chip |
| RATS, ATS, PPS, blocks, chaining | stack (controller on PN7160) | - | - |
| CRC | stack | stack strips and adds | mimc |
| parity | stack | stack | mimc (caller parity) |
| answer to each command | mimc listener | mimc listener | mimc Classic engine |
| reply timing (FDT) | stack and radio; the handler must be fast | same | same |

Handler return values are the stack's actions: send, stay silent, go idle, go to sleep. There is
no "send then idle" action, so after a NAK the host sends it and returns "go idle" on the next
frame (mimc/src/protocols/mimc_nfcs_emul.c:243-275).

### The ATS of an emulated type A card

mimc hands the stack only part of the stored ATS (mimc/src/protocols/mimc_nfcs_emul.c:445):

- TA(1): given, or 0 for "the stack's own";
- historical bytes: given; the stack refuses more than 15;
- FSCI: given only when 2..12, else the stack's own (mimc/src/protocols/mimc_nfcs_emul.c:399);
- TB(1): FWI and SFGI each clamped to 8 (mimc/src/protocols/mimc_nfcs_emul.c:421);
- TC(1) and the rest of T0: always the stack's.

On the PN7160 the controller builds its own T0, FSCI and TC(1) and ignores the FSCI given.

### Which radio can listen to what

| Profile | ST25R3916B | NFCT | PN7160 |
|---|---|---|---|
| APDU A | yes | yes | yes |
| frame A | yes | yes | no (a controller takes no frame kind) |
| raw A with caller parity | no | yes | no |
| frame B | no | no | no |
| APDU B | no | no | yes |
| frame F | only with `CONFIG_NFC_STACK_ST25R3916_LISTEN_F` | no | no |
| frame V | no | no | no |

Sources: the stack's capability tables as read by mimc at run time
(mimc/src/l3/mimc_run.c:586-632), the NCI table (mimc/src/l3/mimc_run.c:682-689), and the
comments in mimc/src/protocols/mimc_nfcs_emul.c:38-48. mimc holds no table for the RF radios;
a test pins what they state (mimc/tests/nfcs_families/src/sess_listen_kinds.c:142-181):

- ST25R: listen on NFC-A at RAW, NFC-F at RAW only with the listen-F option, nothing on B and
  V, no caller parity on listen, UID sizes 4 and 7;
- NFCT: listen on NFC-A at RAW with caller parity, nothing else.

So in capability terms both RF radios listen at RAW only. A family hosted behind the stack's
APDU or frame card still passes `mimc_protocol_supported()` because its row lists RAW among its
listen levels; the stack's card emulation then does the upper part. A 10-byte UID cannot be
emulated on the ST25R.

## The stack pin

- west.yml names the stack as a project with a full 40-hex revision (west.yml:33-36).
- Stack facts in this set were read at stack revision 25d78b0a and compared with the pin of
  that day, f7c700d7: the public `include/` trees are identical; six internal files
  differ by 2 to 8 lines each (ST25R listen, NCI backend source and header, a CE header, the
  stack's own shell, the stack's CMake), and the radio layer directory is identical. So the
  public API and the capability facts described here held at that pin.

How the scripts build against the pin:

| Script | Mechanism |
|---|---|
| scripts/hw_bench.sh | reads `revision` and `url` from west.yml (scripts/hw_bench.sh:269); makes a detached git worktree `~/.cache/nfc-hw-bench/zephyr-nfc-stack-<sha>` (:286); passes it as `ZEPHYR_EXTRA_MODULES`; prints a loud warning if the checkout is not the pin or is dirty, but does not stop (:326) |
| scripts/run_suites.sh, scripts/run_all_suites.sh | same worktree by default (cache override `NFC_HW_BENCH_CACHE`), or `NFC_STACK_MODULE`; they print the tree's commit and warn when it is not the pin or has changes |
| all three | pass `ZEPHYR_MODULES` = the NCS module list **without** `nfc-st25r3916` and `zephyr-pn7160`, because those older driver modules define the same devicetree compatibles as the stack (scripts/hw_bench.sh:353) |

`--driver <path>` on hw_bench.sh overrides the pin for one build. The pin logic still exists three
times; see [code review](code-review.md) F-24.

## Start and stop, exactly

```text
mimc_run_start(radio, job)                         mimc/src/l3/mimc_run.c:729
  validate the job; refuse on a runner; device ready?
  lock run_lock
    slot busy? -> -EBUSY
    reset stopping, begun, result fields; running = true
    k_thread_create(run_thread)
    listen job: wait for begun; on refusal join and clear the slot
  unlock

mimc_run_stop(radio)                               mimc/src/l3/mimc_run.c:780
  refuse on a runner (-EDEADLK)
  lock run_lock
    stopping = 1
    radio job: nfcs_rf_abort     else: nfcs_stop
    join the thread
    result = this stop's, or the runner's own stop result, or the owed release error
    running = false
  unlock
```

Every way a session ends goes through `nfcs_stop()`, because the stack lets a radio sleep only
while it is stopped (mimc/src/l3/mimc_run.c:10, :516).
