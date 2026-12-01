# protocols/aliro

## Boundary — read this first
- **The reader stops after AUTH0.** It sends SELECT (expedited AID) and AUTH0 and records the
  answers, then halts. It never sends AUTH1 (`81`), EXCHANGE (`C9`), LOAD CERT (`D1`), CONTROL
  FLOW (`3C`) or the step-up SELECT.
- **AUTH0 uses fixed, public values.** The reader key is `aliro_reader_ephemeral_pub` = `04 || G`,
  the P-256 generator point (a valid public point whose private key is 1); `transaction_identifier`
  (`4C`) is 16 zero bytes and `reader_identifier` (`4D`) is 32 zero bytes. These are constant
  tables: no key is generated, no random value is drawn, and nothing secret exists. They knowingly
  break the Aliro 1.0 §8.3.3.2.5 SHALLs (a new random key pair and a new random transaction
  identifier per AUTH0), so no lock ever completes a transaction with this reader. That is the
  intent.
- **Standard mode only.** `command_parameters` (`41`) is `00`: expedited-standard (Table 8-4). In
  standard mode no `9D` field is ever expected (§8.3.3.2.8), so a reply carrying one is refused
  (`-EPROTO`) and never stored.
- **The card replays the read model verbatim.**
  - SELECT expedited → the stored SELECT R-APDU.
  - AUTH0 → the stored AUTH0 R-APDU. The request body is not read.
  - **AUTH1 `81`, EXCHANGE `C9`, LOAD CERT `D1`** (and the pre-spec `82`) → **`69 82`**, with no
    data, in every state.
  - **Step-up AID → `6A 81`.**
- **No cryptography exists in this module.** There is no key agreement, signature, key
  derivation, cipher or hash, and nothing links one. A real lock rejects the emulation at AUTH1;
  that is the product, not a bug.
- **Tests enforce the boundary:**
  - `test_aliro_sends_select_then_auth0_only` (`mimc/tests/nfcs_apps`): the commands sent are
    exactly SELECT then AUTH0 (byte for byte), with none of `81 82 C9 D1 3C`.
  - `test_listener_auth1_exchange_never_answer_data`.
  - `test_listener_never_computes_crypto`.
  - `test_aliro_9d_answer_is_eproto_and_stores_nothing_of_auth0`.
  - A configure-time check in `mimc/tests/nfcs_apps/CMakeLists.txt`. It lowercases every
    module source and fails the suite's build on a match of
    `crypto|ocrypto|cc3xx|cc31[0-9]|cipher_|psa_[a-z]|mbedtls|tinycrypt|mimc_des|sha[0-9]|25519|secp|(^|[^a-z0-9])(ecdsa|ecdh|hkdf|aes|hmac|cmac|gcm|ccm|uecc|p256|ecc|kdf|chacha|poly1305)`
    The match is anchored at the start of a word only, so `ecdh_compute(` and `aes_gcm_*` hit;
    this was proven with a planted `ecdh_compute(` call. The check re-runs whenever a module source
    changes (`CMAKE_CONFIGURE_DEPENDS`). The standing gate is
    `scripts/check_nfc_layers.py` rule R8: the same pattern (with `cryptogram` allowed) over the
    Aliro and EMV sources, headers, public model header, Kconfig and CMakeLists.txt, comments
    removed, on every CI run (`twister.yaml` step "NFC layer checks").
- **Not provided:**
  - the deterministic-vector AUTH1/EXCHANGE path (`aliro_vectors.h`);
  - `NFC_ALIRO_PROTOCOL_VERIFIED` and its PSA path;
  - the `k_work` deferral in the listener;
  - the `aliro_serialize` blob;
  - the in-house AIDs and AUTH0 layout;
  - reply forms without a status word (`00 00 || …`).

## Framing source: CSA Aliro 1.0
The framing follows the **Aliro Specification v1.0, Connectivity Standards Alliance document
26-42802-001, 2026-02-18**
(`https://csa-iot.org/wp-content/uploads/2026/02/26-42802-001_Aliro_1.0_specification.pdf`). The
text was checked against that PDF on 2026-11-02. `ALIRO_FRAMING_SOURCE` =
`"CSA Aliro 1.0 (26-42802-001)"`.

| Item | Value | Clause |
|---|---|---|
| Expedited AID | `A0 00 00 09 09 AC CE 55 01` | Table 10-3 |
| Step-up AID (card answers `6A 81`) | `A0 00 00 09 09 AC CE 55 02` | Table 10-3 |
| SELECT | `00 A4 04 00 09 <AID> 00` | §10.2.1.1, Table 10-1 |
| SELECT response | `6F{84 09 AID, A5{80 type, 5C versions, 7F66, B3, B7}}` `90 00`; accepted only with a 6F that fills the body and an `84` equal to the expedited AID | §10.2.1.2, Table 10-2 |
| CLA of AUTH0/AUTH1/… | `80` | §8.3.2.1 |
| AUTH0 header | INS `80`, P1 `00`, P2 `00` | Table 8-3 |
| AUTH0 data (in this order, DER-TLV) | `41 01 00` command_parameters (bit 0 = 0: expedited-standard) · `42 01 01` authentication_policy "user device setting" · `5C 02 01 00` protocol version 1.0 · `87 41 04‖G` reader_ePubK · `4C 10 00×16` transaction_identifier · `4D 20 00×32` reader_identifier; no `B1` | Table 8-4, Table 8-1, §8.3.2.4, §8.3.3.2.5 |
| AUTH0 C-APDU | `80 80 00 00 81 ‖ data(129) ‖ 00` = 135 B | Tables 8-3, 8-4 |
| AUTH0 response | `86 41 04‖x‖y` credential_ePubK, then optional `B2`; `9D` only in fast mode, so it is refused here | Table 8-5, §8.3.3.2.8 |
| Unknown TLVs in a reply | accepted, kept verbatim, not interpreted | §1.4.3 |
| AUTH1 / LOAD CERT / EXCHANGE / CONTROL FLOW INS | `81` / `D1` / `C9` / `3C` | Tables 8-9, 8-8, 8-14, 10-5 |

**Left open by the spec, in-house choices:**
- `authentication_policy` `01`. Any Table 8-1 value would do for a read.
- Protocol version `0100` is sent without checking the card's `5C` list. A card that does not
  offer 1.0 fails AUTH0 (§8.3.3.2.6), which ends the read with `-EACCES`.
- The SELECT `Le` is `00`.

## Purpose
L2. The Aliro expedited-transaction read model, its `.nfc` keys, the reader (PCD) and the
replaying card (PICC).
- Child of `iso14443_4a`. It sees whole APDUs only: the reader sends them over the stack's
  ISO-DEP exchange (`aliro_nfcs.c`), the card receives and answers them through
  `iso14443_4a_listener_rx`/`_send`.
- Includes only its own dir, `iso14443_4a` (and through it 3A) and `util/` (`mimc_apdu`,
  `mimc_buf`, `mimc_kv`), plus the public `<mimc/...>` headers for types (as MIFARE Ultralight does). No
  logging.
- Headers: public `<mimc/protocols/aliro.h>` (model, AIDs, reader key, `ALIRO_FRAMING_SOURCE`);
  private `aliro_file.h`, `aliro_nfcs.h`, `aliro_listener.h` and `aliro_rsp.h` (the
  bounds-checked DER walk and the SELECT/AUTH0 reply-shape checks, shared by the reader and the
  loader).

## Model
`struct aliro_data` holds:
- the 4A model;
- `select_rsp[128]`: the SELECT R-APDU as read, SW included;
- `auth0_req[160]`: the AUTH0 C-APDU as sent, 135 B;
- `auth0_rsp[160]`: the AUTH0 R-APDU as read (`86 …`, never `9D`, `90 00`);
- `transcript[MIMC_ALIRO_TRANSCRIPT_MAX]`: SELECT R-APDU ‖ AUTH0 C-APDU ‖ AUTH0 R-APDU, each
  whole as exchanged.

Partial reads are not errors:
- A response longer than its array keeps its first `MAX − 2` bytes and its status word, so the
  replay is still an R-APDU ending `90 00`.
- The transcript keeps its first `TRANSCRIPT_MAX` bytes and drops the rest.

A refused SELECT or AUTH0 stores nothing of that exchange.

`is_equal` compares the 4A model and the four (length, bytes) pairs. A length past its array is
never equal.

Per-function contracts (parameters, ownership, errors, thread) are in the headers
(`<mimc/protocols/aliro.h>` and the private `aliro_*.h`).

## State machines
### Reader (`aliro_nfcs_read`)
```
SELECT: 00 A4 04 00 09 <A0 00 00 09 09 AC CE 55 01> 00
        a target that takes no command of 135 bytes -> -EMSGSIZE, nothing sent
        other exchange error -> returned as it is
        "6F{.. 84 09 <AID> ..} 90 00", bounds-checked DER -> select_rsp, transcript; AUTH0
        else -> -ENODEV
AUTH0:  80 80 00 00 81 | 41 01 00 | 42 01 01 | 5C 02 01 00 | 87 41 04||G | 4C 10 00x16 | 4D 20 00x32 | 00
        exchange error -> returned as it is
        SW != 90 00 -> -EACCES; body not "86 41 04 .." + TLVs -> -EBADMSG;
        a 9D TLV -> -EPROTO; none of it stored
        else -> auth0_req, auth0_rsp, transcript; 0
The read ends after AUTH0 (the stack activates, deselects and halts the card). Nothing else is ever sent.
DER rules (§8.3.2.4): one- or two-byte tags; definite lengths in the minimal form (short,
81 xx >= 80, 82 xxxx >= 0100); no value past its parent. Anything else is malformed.
```
### Listener
```
States IDLE, SELECTED, AUTH0_DONE. The 4A filter leaving ACTIVE (DESELECT, HLTA, field off) -> IDLE.
C-APDU that does not parse                       -> 67 00
00 A4 04 xx <expedited AID>                      -> select_rsp verbatim (90 00 if none), SELECTED
00 A4 04 xx <step-up AID>                        -> 6A 81, IDLE
00 A4 04 xx <other>                              -> 6A 82, IDLE
80 81 / C9 / D1 / 82, any body, any state        -> 69 82
IDLE: 80 80 -> 69 85; anything else -> 6D 00
SELECTED/AUTH0_DONE: CLA != 80 -> 6E 00; INS != 80 -> 6D 00
  80 80 in SELECTED (auth0_rsp stored) -> auth0_rsp verbatim, AUTH0_DONE; else 69 85
```
The two out-of-order answers (`69 85`) and the `67 00` for an unparseable C-APDU were accepted in
the card-emulation design (§8.2 sequencing, §8.3.2.3 error codes).

## `.nfc` keys (`Device type: Aliro`, ours)
- After the 4A section come the comments `# Aliro specific data` and
  `# Aliro framing: CSA Aliro 1.0 (26-42802-001)`.
- Then the keys `Select Response`, `AUTH0 Request`, `AUTH0 Response` and `Transcript` (hex).
  They come in this order and each appears once. Each is required, and each may be empty.
- Any of the four may pass 255 B and is streamed (`mimc_kv_write_hex_parts` on save).
  A 128 B SELECT response is a 400 B line.
- `ALIRO_FILE_TEXT_MAX` (`aliro_file.h`) bounds the whole file: 3968 B at the defaults. The
  largest card measured 3440 B. It is build-asserted against `MIMC_STORAGE_RAM_SLOT_SIZE`.
- Fixture: `mimc/tests/fixtures/aliro/Aliro_sample.nfc`, synthesised in the spec shape:
  - SELECT `6F 15 {84 09 AID, A5 08 {80 02 00 00, 5C 02 01 00}} 90 00` (25 B);
  - our 135 B AUTH0;
  - AUTH0 response `86 41 04‖2G 90 00` (69 B), where 2G is a valid P-256 point and not the
    reader's G;
  - transcript 229 B.

The protocol is wired into the rest of the stack:
- `mimc_protocols.c` `built()`;
- the device union (`struct aliro_data` 1012 B ≤ 1104 B; TRANSCRIPT_MAX ≤ 604 keeps it so);
- the device model's text bound (`mimc_device_text_max.h`);
- the scanner (detect order MIFARE DESFire, Type 4, EMV, Aliro).

The shell prints `ALIRO_FRAMING_SOURCE`, the constant and never a literal.

A stored response cut to `ALIRO_AUTH0_MAX` may end in a cut TLV; the loader accepts
that, but still refuses any `9D` tag byte. The listener's begin does not re-check: it replays
what the loader or the reader admitted. The SELECT response is not shape-checked on load (a cut
128 B FCI would fail), and the 4A APDU bound ≥ 135 B that the read needs is not asserted
(a smaller bound fails closed, the AUTH0 exchange errors and the read stops).

## On zephyr-nfc-stack
`aliro_nfcs.h`: the reader above, run straight through on one ISO-DEP target over `struct
mimc_nfcs_io` (`aliro_nfcs_read()`), and the scan's probe (`aliro_nfcs_detect()`). The same SELECT,
AUTH0 and reply checks (`aliro_rsp.h`) and the same boundary: the commands are SELECT and AUTH0
byte for byte, and nothing after. The activation, ISO-DEP framing and CRCs are the stack's.
- The caller fills the 4A identity of the model (from the target); the read keeps it and resets
  the rest.
- One call per target. An error of the exchange ends the call with that error as it is (the stack
  leaves an ISO-DEP target out of step after a failed exchange until it is released); there is no
  field cycle or retry here, the session takes the next target. A target that takes no command of
  135 bytes (`max_xfer`) is `-EMSGSIZE`, with the SELECT done and AUTH0 not sent.
- `aliro_nfcs_detect()` answers 1, 0, or an error that ends the session; a silent card is 0.
- The listener (replay) is not part of this: `aliro_listener.c` answers through the 4A listener.
- Buffers: the command and the response of one exchange are the caller's `struct aliro_nfcs`; the
  probe keeps one of its own (the runner thread's, one probe at a time).

## Does not do
- AUTH1, EXCHANGE, LOAD CERT, CONTROL FLOW, step-up, any key or signature.
- Expedited-fast mode, Bluetooth LE or UWB transports, command chaining at the Aliro layer
  (CLA `90`; 4A chains blocks).

## MISRA deviations
| Rule | Where | Why | Approved |
|---|---|---|---|
| 15.5 | `aliro_nfcs.c` (`do_select`, `do_auth0`), `aliro_file.c` (`aliro_load_line_req`, `aliro_save`), `aliro_listener.c` (`aliro_listener_begin`, `answer`) | Early returns on argument/state checks keep each function flat (as 3A/4A). Folded into the project's deviation register entry. | pending project-level approval |

## Design notes

- The reader sends only what any reader sends (SELECT, AUTH0) and the listener replays the read model verbatim; no cryptogram, key or signature is ever computed.
- The Aliro read stops after AUTH0, and a test checks that no AUTH1, EXCHANGE, LOAD CERT or CONTROL FLOW is ever sent or answered with data.
- The framing (AIDs, SELECT, AUTH0) is checked against the published CSA Aliro 1.0 specification, in standard (non-fast) mode.
- The Aliro AIDs, SELECT and AUTH0 follow CSA Aliro 1.0, document 26-42802-001, and the `.nfc` file names that source (`ALIRO_FRAMING_SOURCE`).
- The model is bounded (`MIMC_ALIRO_TRANSCRIPT_MAX`, fixed arrays); a longer exchange keeps its first bytes and the read is partial, not an error.
- A `.nfc` value longer than 255 B is written and read as several line parts.
- `aliro_load_hex_begin` streams the four Aliro keys into the model arrays; a 3A or 4A key is `-EMSGSIZE` there.
- The scanner sends the ISO-DEP detects in the order DESFire, Type 4, EMV, Aliro.
