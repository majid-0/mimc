<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# EMV

Directory: mimc/src/protocols/emv. Public model: mimc/include/mimc/protocols/emv.h. Parent:
ISO 14443-4A. NFC-A only.

What this family is: a reader of the **static** data a contactless payment card gives away
freely, and a replay of that data. It holds no cryptography. Rule R8 of the layer checker and a
link-time check in the tests keep it that way (scripts/check_nfc_layers.py:280,
mimc/tests/nfcs_apps/no_crypto_check.cmake).

No card number or card data appears in this document.

## Data model

`struct emv_data` (mimc/include/mimc/protocols/emv.h:61):

- the 4A identity;
- `ppse_fci`: the answer to the directory SELECT;
- `aid`, `app_fci`: the first application and its SELECT answer;
- `gpo_data`: the GET PROCESSING OPTIONS data that was sent;
- `gpo_rsp`, `aip`, `afl_data`: the answer and its two parts;
- `record[CONFIG_MIMC_EMV_MAX_RECORDS]`: SFI, number, bytes;
- a display view parsed from the above: PAN, expiry, track 2, name. The view is not compared
  and not saved as separate keys.

File keys, all required, in this order (mimc/src/protocols/emv/emv_file.c:22-30): `PPSE FCI`,
`Application AID`, `Application FCI`, `GPO Data`, `GPO Response`, `Record Count`, then per
record `Record n SFI`, `Record n Number`, `Record n`.

**Privacy fact:** nothing is masked in the model or in the file. The records are stored as
read, so a saved file is a dump of the card's static data, including the card number when the
card gave it. The only protection is that nothing is logged or printed. The shell's `nfc info`
prints the AID only.

## Detection

SELECT by name of the proximity payment directory. The answer counts only when it is a
well-formed FCI that holds an application identifier of 5 to 16 bytes
(mimc/src/protocols/emv/emv_nfcs.c:332, :126). A bare "success" is not enough, because a
MIFARE DESFire answers any SELECT with success.

EMV is the fourth probe on an ISO-DEP target and is skipped after a DESFire or Plus verdict.

A payment card on NFC-B is listed as 4B, never as EMV.

## READ

`emv_nfcs_read()` (mimc/src/protocols/emv/emv_nfcs.c:312):

```text
SELECT directory            keep the FCI; take the FIRST application identifier      (:137)
SELECT application          keep the FCI; find the PDOL and sum its lengths          (:185)
GET PROCESSING OPTIONS      terminal data = all zeros of the PDOL's length           (:218)
                            refused -> -EACCES, the FCIs stay in the model
READ RECORD                 per entry of the file locator, up to the record ceiling  (:277)
```

Only three instructions are ever sent: SELECT, GET PROCESSING OPTIONS, READ RECORD. Tests pin
that (`test_emv_sends_only_select_gpo_and_read_record`, `test_emv_never_sends_generate_ac`).

Deliberately not done:

- no GENERATE AC, no cryptogram request;
- no real terminal data: the PDOL is answered with zeros;
- only the first application;
- no GET DATA.

Fail-closed storage rules (mimc/src/protocols/emv/emv.c):

- An FCI or record that contains a cryptogram tag at any depth is not stored.
- A format 2 processing-options answer is re-encoded without the cryptogram tags; if that is not
  cleanly possible it is rebuilt as format 1 from the two fields mimc needs.
- A record larger than `CONFIG_MIMC_EMV_RECORD_MAX` is skipped.
- TLV parsing is iterative with a depth limit of 8 and strict length forms, to bound a hostile
  card.

Reaching the record ceiling (default 4) gives a partial card with result success; the model and
the file carry a `Records cut short` mark when records of the file list were left unread. See
[code review](code-review.md) F-28.

## WRITE

Not supported. There is no write branch for this family
(mimc/src/protocols/mimc_protocol_nfcs.c:686-710).

## EMULATE

mimc/src/protocols/emv/emv_listener.c, on the 4A listener behind the stack's APDU card.
"Nothing is computed: no cryptogram, signature or key" (:6-11).

Begin refuses a model that is inconsistent or holds a cryptogram tag anywhere (:56, :171).

| Command | Answer |
|---|---|
| SELECT the payment directory | the stored directory FCI |
| SELECT the stored application | the stored application FCI |
| other SELECT | file not found |
| GET PROCESSING OPTIONS after the application SELECT | a stored format 1 answer verbatim; a stored format 2 answer is rebuilt as format 1 from AIP and AFL; nothing stored: "conditions not satisfied". The command's data is ignored |
| READ RECORD after processing options | the stored record, or "record not found"; a P2 that is not the SFI form: "wrong P1-P2" |
| GENERATE AC and anything else | "instruction not supported" |

The session walks IDLE -> directory -> application -> processing options. Out-of-order commands
get "conditions not satisfied".

**Track masking on replay** (:106-150, :192): in every data reply the track tags are masked on
the reply copy. Track 2 forms: everything after separator, expiry and service code is zeroed;
the **whole** value when there is no separator. Track 1 form: the same after the second field
separator; the whole value when there are fewer than two. The two track discretionary-data
tags: the whole value. The stored model keeps the original.
The reason: replaying discretionary data could let a terminal in legacy magnetic-stripe mode
accept the replay. The masking cannot be turned off.

A real terminal is expected to decline after reading the records. The module docs state that
this is the product, not a defect.

## Per-radio

Radio-neutral. Read on ST25R and PN7160; replay on any radio with the APDU card of type A.

## Kconfig

| Symbol | Default | Range |
|---|---|---|
| `MIMC_EMV` | y | |
| `MIMC_EMV_MAX_RECORDS` | 4 | 1..16 |
| `MIMC_EMV_RECORD_MAX` | 128 | 32..256 |

Model 1064 B, asserted not to exceed the MIFARE Ultralight model.

## Tests

mimc/tests/nfcs_apps: reader through both emulated readers against mimc's own listener;
scripted hostile cards (cryptogram tags, bad TLVs, fuzz); file round trip; the listener's
answers. No test with a real payment card exists in the tree.
