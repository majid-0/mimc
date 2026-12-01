<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Aliro

Directory: mimc/src/protocols/aliro. Public model: mimc/include/mimc/protocols/aliro.h. Parent:
ISO 14443-4A. NFC-A only.

What this family is: a recorder of the first two exchanges of an Aliro credential (SELECT and
AUTH0) and a byte-for-byte replay of them. It holds no cryptography (rule R8). It cannot open a
lock and is built so that it never could.

## Data model

`struct aliro_data` (mimc/include/mimc/protocols/aliro.h:88): the 4A identity; `select_rsp`
(the SELECT answer with status); `auth0_req` and `auth0_rsp`; a `transcript` of the exchanges.

File keys, required once each, in order (mimc/src/protocols/aliro/aliro_file.c:21-24): `Select
Response`, `AUTH0 Request`, `AUTH0 Response`, `Transcript`. A comment line names the framing
source.

## Detection

SELECT the expedited-phase application by name. The answer counts only when it is a
well-formed FCI whose application identifier equals the one asked for
(mimc/src/protocols/aliro/aliro_nfcs.c:203, mimc/src/protocols/aliro/aliro_rsp.c:93).

Aliro is the last probe on an ISO-DEP target and is skipped after a MIFARE DESFire or Plus verdict.

## READ

`aliro_nfcs_read()` (mimc/src/protocols/aliro/aliro_nfcs.c:188):

1. SELECT. Store the answer.
2. AUTH0 with a fixed 135-byte command (:166). Its fields: standard expedited mode, protocol
   version 1.0, a **constant** reader ephemeral public key (the curve's generator point), a
   transaction identifier of zeros, a reader identifier of zeros.
3. Check the shape of the answer (mimc/src/protocols/aliro/aliro_rsp.c:125): success status, a
   65-byte public key first, well-formed TLVs after it, no tag of the non-standard mode. Store
   request and answer. On a failed check nothing of AUTH0 is stored; the SELECT answer stays.
4. Stop. No AUTH1, no EXCHANGE.

The fixed key and the zero identifiers knowingly break the specification's requirement of fresh
random values. The module docs say why: no lock can ever complete a transaction with this
reader, and that is the intent. The reader also cannot compute any key from what it stores.

Tests pin that only SELECT and AUTH0 are sent (`test_aliro_sends_select_then_auth0_only`).

## WRITE

Not supported.

## EMULATE

mimc/src/protocols/aliro/aliro_listener.c, on the 4A listener behind the stack's APDU card.

| Command | Answer |
|---|---|
| SELECT the expedited application | the stored SELECT answer, verbatim |
| SELECT the step-up application | "function not supported" |
| other SELECT | file not found |
| AUTH0 after SELECT | the stored AUTH0 answer, verbatim; the request is not read |
| AUTH0 before SELECT | "conditions not satisfied" |
| AUTH1, EXCHANGE, LOAD CERT | "security status not satisfied" |
| other | the matching ISO status word |

States: IDLE, SELECTED, AUTH0_DONE (:85-147). Nothing is computed from a reader's command. A
real lock rejects the emulation at AUTH1.

`aliro_rsp.c` holds the answer-shape checks. The reader uses them to decide what to accept and
the file loader uses them for the AUTH0 answer. The listener does not run them.

## Per-radio

Radio-neutral. The read needs a link that carries a 135-byte command.

## Kconfig

| Symbol | Default | Range |
|---|---|---|
| `MIMC_ALIRO` | y | |
| `MIMC_ALIRO_TRANSCRIPT_MAX` | 512 | 128..2048 |

Model 1012 B.

## Tests

mimc/tests/nfcs_apps: model, file, listener, reader through both emulated readers; a
configure-time check that the module names no crypto symbol. No test with a real credential.

## Known limits

See [code review](code-review.md) F-36: a SELECT answer over 128 bytes is stored cut; the SELECT
answer is not shape-checked on load; the transcript duplicates the other fields.
