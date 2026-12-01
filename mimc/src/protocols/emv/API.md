# protocols/emv

## Boundary (a requirement)
- **Read and replay only; no cryptogram, ever.** The reader reads only what any reader gets
  (SELECT PPSE, SELECT AID, GET PROCESSING OPTIONS, READ RECORD) and sends no other instruction:
  never GENERATE AC, INTERNAL AUTHENTICATE, GET CHALLENGE or COMPUTE CRYPTOGRAPHIC CHECKSUM. The
  listener replays the stored read model verbatim; GENERATE AC (`80 AE`) and every other command
  answer `6D 00` with no data. No cryptogram, signature or key is ever computed, held or linked.
  A real terminal is expected to decline the emulated card after GPO and the records: that is
  the product, not a bug.
- **The stored model never holds a cryptogram tag: it never holds `9F26` (cryptogram), `9F4B` (signed dynamic data),
  `9F10` (IAD), `9F36` (ATC) or `9F27` (CID), at any depth.** `emv_tlv_has_cryptogram` walks a
  value with the same iterator as `emv_tlv_find` and **fails closed**: a value that does not walk
  counts as holding one. Applied everywhere data enters or leaves the model:
  - a format-2 GPO response (`77`): its direct children of those tags are dropped; if one is
    nested deeper, or the kept children pass `EMV_GPO_MAX`, it is stored as format 1
    (`80 L AIP AFL`);
  - a record: skipped by the reader (the read goes on), `-EBADMSG` on load;
  - an FCI: not stored by the reader (length 0, the read goes on with its AID), `-EBADMSG` on
    load;
  - `emv_listener_begin` refuses (`-EINVAL`) a model holding one anywhere, so a hand-built
    model is never replayed either.

  The listener answers GPO in format 1 only (`80` AIP + AFL).
- **Track discretionary data is zeroed in replay.** By default the listener replaces, in
  what it replays: the discretionary data of every tag `57` (Track 2 Equivalent Data) and `9F6B`
  (Track 2 Data) with zero nibbles (everything after the separator `D`, the expiry `YYMM` and the
  service code, a final `F` filler kept; a value without a `D` is zeroed whole); that of tag `56`
  (Track 1 Equivalent Data) with `0` characters (after the second `^`, YYMM and the service code;
  a value without two `^` becomes all `0`); all of `9F1F` (Track 1 Discretionary Data, `0`
  characters) and all of `9F20` (Track 2 Discretionary Data, zero nibbles). This is done on
  the response copy; the stored model keeps the original bytes. There is no option to replay them verbatim:
  replaying discretionary data (a dCVV on older magstripe-mode cards) could let a legacy
  magstripe-mode terminal accept the replay.
- Standing gate: `scripts/check_nfc_layers.py` rule R8 fails CI on any crypto
  library or primitive name in this module's code (comments removed; `cryptogram` allowed), beside
  the suite's link-time symbol check (`mimc/tests/nfcs_apps/no_crypto_check.cmake`).
- Proven by `mimc/tests/nfcs_apps`: `test_listener_never_computes_crypto`,
  `test_emv_never_sends_generate_ac`, `test_emv_format2_gpo_response_loses_its_cryptogram_tags`,
  `test_gpo_store_inner_cryptogram_stores_format1`, `test_emv_record_with_a_cryptogram_tag_ends_the_entry`,
  `test_emv_ppse_fci_with_a_cryptogram_tag_is_not_stored`,
  `test_load_rejects_cryptogram_record_and_fci`, `test_begin_rejects_cryptogram_model`,
  `test_load_strips_cryptogram_tags`, `test_gpo_format2_model_answers_format1`,
  `test_track2_discretionary_data_masked`, `test_track1_and_discretionary_tags_masked`, the fuzz tests in `test_emv_store.c`, a link check
  (`no_crypto_check.cmake`: the build fails if `libmimc_emv.a` names any PSA, mbedTLS,
  TinyCrypt, `mimc_des`, AES, SHA, ECDSA, ECDH, HKDF, CMAC or HMAC symbol) and
  `git grep -niwE 'psa/crypto|mbedtls|tinycrypt|mimc_des|ecdsa|ecdh|hkdf|aes|sha256' --
  'mimc/src/protocols/emv/*.[ch]' 'mimc/include/mimc/protocols/emv.h'` (prints nothing).
- Card data (PAN, track 2, name) is never logged by this module.

## Purpose
L2, child of ISO14443-4A. The EMV contactless read model (`<mimc/protocols/emv.h>`),
its `.nfc` keys, the reader and the replaying card. Written from EMV Book 1 v4.4 §11.3 (SELECT),
Book 3 v4.4 §5.4 (DOL), §6.5.8 (GPO formats 1 and 2), §6.5.11 (READ RECORD), §10.2 (AFL), Annex A
(data elements), Annex B (BER-TLV), EMV Book B (Entry Point) §3.3 (PPSE), ISO/IEC 7816-4 §5.2
(BER-TLV padding) and ISO/IEC 7816-5 (AID length). The Flipper Zero firmware's tree has no EMV protocol (only an AID
name list in `applications/main/nfc/helpers/nfc_emv_parser.c`), so there is no behavioural
reference; the model stores what was read, and there is no synthetic FCI builder.

Headers: public `<mimc/protocols/emv.h>` (model, TLV finder, view); private `emv_file.h`,
`emv_nfcs.h`, `emv_listener.h`, `emv_priv.h` (TLV header, GPO store). Includes only
`iso14443_4a` (its parent), `util/`, and the public `<mimc/...>` headers for types.

Per-function contracts (parameters, ownership, errors, thread) are in the headers
(`<mimc/protocols/emv.h>` and the private `emv_*.h`).

## Private helpers
Private helpers (`emv_priv.h`): `emv_tlv_head` (one header), `emv_tlv_iter_init`/`_next` (the pre-order
walk behind `emv_tlv_find`), `emv_tlv_has_cryptogram` (fail closed), `emv_gpo_store`,
`emv_record_store` (`-ENOSPC` model full, `-EMSGSIZE` over `RECORD_MAX`, `-EBADMSG` a cryptogram tag
or malformed).

## Model and file
`struct emv_data`: the 4A model, then what was read, byte for byte (no SW): `ppse_fci`, `aid`
(the first `4F` of the PPSE FCI), `app_fci`, `gpo_data` (the GPO command data we sent:
`83 L <L zeros>`), `gpo_rsp`, `aip`/`afl_data` (from `gpo_rsp`), `record[]` (SFI, number,
data). The AFL field is `afl_data`, not `afl`: cppcheck's rule 7.3 check reads the
identifier `afl` as a literal with an `l` suffix (the check is a tool limitation, not a code defect).
- An FCI longer than `EMV_FCI_MAX` is not stored (length 0: never half an FCI); its AID is still
  used. Replaying such a card answers that SELECT with `6A 82` (an empty stored FCI).
- The GPO response: a format 1 is kept as is when its AFL fits `EMV_AFL_MAX` (four entries);
  with more entries it is rebuilt as `80 L AIP AFL` from the kept AIP and first four entries, so
  the replayed AFL names only records the model can have. A format 2 is re-encoded
  without the cryptogram tags (`00`/`FF` padding dropped); if one is nested, the kept children
  pass `EMV_GPO_MAX`, or a child does not walk, it is stored as format 1.
- The view (`pan`, `expiry`, `track2`, `name`) is parsed from `gpo_rsp` and each record as it
  lands, in the same order on read and on load. It is the stored bytes, not the masked
  replay.

`.nfc` (ours; Flipper has no EMV file): `Device type: EMV`, the 3A and 4A sections, then
`# EMV specific data`, `PPSE FCI`, `Application AID`, `Application FCI`, `GPO Data`,
`GPO Response`, `Record Count`, and per record n (0-based) `Record n SFI` (1..30),
`Record n Number` (1..255), `Record n` (hex). All are required and come in this order (reset the
model with `emv_reset` before the first line). One optional key follows the records:
`Records cut short: 1`, written only when the read stopped at `MIMC_EMV_MAX_RECORDS` with
records of the AFL left unread (`records_cut`); twice, before the records or another value is
`-EBADMSG`. `emv_is_equal()` does not compare the mark. The FCIs and records stream when their line
passes 255 B. A value over its field is `-ENOTSUP` (a card larger than this
build: refused, as MIFARE Ultralight), as is a `Record Count` over `MIMC_EMV_MAX_RECORDS`. An FCI or a
record holding a cryptogram tag, or one that does not walk, is `-EBADMSG`, and its slot is
zeroed (no byte of a refused line stays in the model). On load the GPO
response goes through the same store as a read. Text size: `EMV_FILE_TEXT_MAX` (`emv_file.h`,
DEFAULTS.md).

## BER-TLV walk (hostile card data)
`emv_tlv_find` and `emv_tlv_has_cryptogram` share one pre-order iterator without recursion: an
explicit stack of `EMV_TLV_DEPTH_MAX` (8) end offsets. Tags of 1 or 2 bytes (a third byte is
`-EBADMSG`); lengths `00..7F` or `81 xx` (`80`, `82`, `83`, `84` and more are `-EBADMSG`); `00`/`FF`
padding between objects is skipped. Every object must end inside its parent and the buffer, so
nothing outside `buf[0..n)` is read. `strip_fmt2` never copies past its buffer (it once
did, on a card's data). Tested with known answers, malformed inputs (cut tags and lengths, length
forms 80/82/83/84, zero-length constructed objects, a 2-byte tag cut at its parent's end, and the
hand-written PPSE FCI, whose `BF0C` passes the end of `A5`), the depth limit
at 8 and 9, 4000 pseudo-random buffers through the finder, 3000 rounds of TLV-shaped and raw
input through the GPO store, the record store and the view, and 1500 mutated `Emv_visa.nfc`
files through the loader. The fuzzed model sits between guard canaries and the suite builds with
`CONFIG_STACK_CANARIES_STRONG` (`test_emv_store.c`).

## State machines
### Reader (`emv_nfcs_read`, one exchange per step)
```
start  the EMV part of the model reset, the 4A identity the caller filled kept, PPSE
PPSE   00 A4 04 00 0E 2PAY.SYS.DDF01 00   SW != 9000 -> -ENODEV
       FCI stored unless over 128 B or holding a cryptogram tag (then length 0);
       first 4F (5..16 B), none -> -ENODEV                                      -> AID
AID    00 A4 04 00 L aid 00                SW != 9000 -> -ENODEV
       FCI as above; PDOL 9F38 -> L = sum of its lengths: malformed -> -EBADMSG,
       > 64 -> -EACCES; none -> L = 0; gpo_data = 83 L <L zeros>               -> GPO
GPO    80 A8 00 00 Lc gpo_data 00          SW != 9000 -> -EACCES (records: none)
       store; no AIP/AFL -> -EBADMSG                             -> RECORD
RECORD per AFL entry (SFI 1..30, 1 <= first <= last; others skipped), records first..last:
       00 B2 rec (SFI << 3 | 4) 00
       9000 -> emv_record_store, next record
       any other SW (6A83 included) -> the entry ends (Book 3 §10.2)
       a skipped record (9000 but over RECORD_MAX or holding a cryptogram tag, or
       -EMSGSIZE: longer than our buffer) -> the entry ends too
       record_count == MAX_RECORDS -> done (a partial card; records_cut set when the
       AFL names a record not read)
done   -> result 0
an exchange error -> returned as it is, what was read stays (no retry, no read again)
```
### Listener (sessions IDLE, PPSE, APP, GPO)
```
00 A4 04 00 (P2 00) 2PAY.SYS.DDF01 -> ppse_fci 9000, PPSE       (ppse_len 0: 6A82)
00 A4 04 00 (P2 00) <aid>          -> app_fci 9000, APP         (app_fci_len 0: 6A82)
00 A4 other                        -> 6A82, IDLE
80 A8 in APP, gpo_rsp_len 0        -> 6985 (what the card answered us), still APP
80 A8 in APP                       -> gpo_rsp 9000 when it is format 1, else 80 L AIP AFL; GPO
80 A8 otherwise                    -> 6985
00 B2 in GPO                       -> P2 b3..b1 != 100: 6A86; the record (SFI, number): 9000;
                                      none: 6A83
00 B2 otherwise                    -> 6985
a C-APDU that does not parse      -> 6D00 (the Aliro listener answers 6700 here)
anything else (80 AE GENERATE AC, 00 88, 00 84, 80 2A, ...) -> 6D00, no data, session unchanged
a reply over iso14443_4a_listener_apdu_max -> 6700
FCI and record replies: tags 57 / 9F6B with the discretionary data zeroed (always)
4A IDLE (DESELECT, HLTA, field off) -> IDLE
```


## On zephyr-nfc-stack
`emv_nfcs.h`: the reader above, run straight through on one ISO-DEP target over `struct
mimc_nfcs_io` (`emv_nfcs_read()`), and the scan's probe (`emv_nfcs_detect()`). The commands
are the ones above, the stores are `emv_priv.h`'s and the boundary is the one at the top: A4, A8 and
B2 are the only instructions sent, and no cryptogram tag reaches the model. The activation, ISO-DEP
framing and CRCs are the stack's, so there is no activation state machine here.
- The caller fills the 4A identity of the model (from the target); the read keeps it and resets
  the rest.
- One call per target. An error of the exchange ends the call with that error as it is (the stack
  leaves an ISO-DEP target out of step after a failed exchange until it is released); there is no
  field cycle or retry here, the session takes the next target. An answer over the buffer
  (`-EMSGSIZE`, the target stays usable) ends only its AFL entry. A refused PPSE or application
  is `-ENODEV`, a refused GPO or a PDOL over `EMV_PDOL_MAX` is `-EACCES`.
- `emv_nfcs_detect()` answers 1, 0, or an error that ends the session; a silent card is 0.
- The listener (replay) is not part of this: `emv_listener.c` answers through the 4A listener.
- Buffers: the command and the response of one exchange are the caller's `struct emv_nfcs`; the
  probe keeps one of its own (the runner thread's, one probe at a time).

## Does not do
- Any cryptographic command or terminal role: no GENERATE AC, no CDA/DDA/SDA, no PIN.
- Multiple applications: the first AID of the PPSE only; no PSE (contact) directory, no
  SELECT next occurrence. A card whose GPO needs real terminal data (TTQ, amount, unpredictable
  number) may refuse the zero PDOL: the read then ends `-EACCES` with the FCIs kept.
- More than 4 AFL entries (`EMV_AFL_MAX`).

## MISRA deviations
| Rule | Where | Why | Approved |
|---|---|---|---|
| 15.5 | `emv_tlv_head`, `emv_tlv_find` (argument check), `emv_gpo_store`, `record_key`, `load_record`, `load_emv_key`, `emv_load_check`, `emv_save`, `emv_listener_begin`, the listener's `on_*` handlers, the reader's `read_*` steps in `emv_nfcs.c` | Early return on argument/state checks keeps each function flat (as 3A/4A). | pending project-level approval |
| 20.7 / 20.4 / 10.4 | Zephyr macros (`ARRAY_SIZE`, `DIV_ROUND_UP`, `MIN`) | DEV-ZEP-013 family, as 4A. | approved 2026-11-09 |

## Design notes

- The scanner sends the ISO-DEP detects in a fixed order (MIFARE DESFire, Type 4, EMV, Aliro); `emv_nfcs_detect` sends SELECT PPSE only.
- The reader reads only what any reader gets and the listener replays the read model verbatim; no cryptogram, signature or key is computed, held or linked.
- The EMV boundary is a tested requirement: no GENERATE AC is sent or answered with data, and nothing in this module produces a cryptogram.
- The cryptogram and signature tags `9F26`, `9F4B`, `9F10`, `9F36`, `9F27` are never stored, at any depth, and a value that does not walk fails closed.
- A long `.nfc` line is assembled nowhere: `mimc_card_parse_part` hands it over in parts and the loader streams them into the model.
- `emv_load_hex_begin` streams `PPSE FCI`, `Application FCI` and the next `Record n` into the model; any other EMV key is never long.
- Card data (PAN, track 2, name) is never logged by this module.
- The listener zeroes the discretionary data of tags 57, 9F6B, 56, 9F1F and 9F20 in what it replays, always.
- The model is bounded (`MIMC_EMV_MAX_RECORDS`, `MIMC_EMV_RECORD_MAX`); the read stops at the ceiling with a partial card.
- A `.nfc` value over 255 B (the FCIs and records) streams as several line parts.
- The Zephyr-macro MISRA deviations (rules 20.7 / 20.4 / 10.4) are approved.
- A SELECT PPSE counts as EMV only if its body is a PPSE FCI holding a `4F` AID of 5..16 bytes, because a DESFire EV2 answers any SELECT by name with a bare `90 00`.
