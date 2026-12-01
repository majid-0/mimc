# util

## Purpose
Static bit/byte frame buffer (`mimc_buf`) that every layer uses to carry frames. Util layer, no dependencies on other layers. Replaces the Flipper Zero firmware's malloc'd BitBuffer.

## Layers and threading
The per-function contract (parameters, ownership, errors, thread) of every util function is in its header, `mimc/src/util/*.h`.

Header: `mimc/src/util/mimc_buf.h` (private to the mimc layers). A buffer is exclusively owned by its caller, so every function is thread `any`. A failing call leaves the buffer unchanged.

- `set` and `reset` clear all parity bits; `append` clears the parity bits of the bytes it adds.
- `copy` copies size, data and parity; parity of `dst` beyond the copied bytes is cleared; `copy(b, b)` is a no-op returning 0.
- Writing into `mimc_buf_data()` does not change the size; call `mimc_buf_set_size_bits()` afterwards.
- Secrets: `mimc_wipe(p, n)` zeroes `n` bytes with a volatile store the compiler cannot drop (key
  material after use); `mimc_mem_equal_ct(a, b, n)` compares `n` bytes in a time that depends on
  `n` only (a PWD_AUTH password, the MIFARE Ultralight C RndB'). Both are declared in `mimc_buf.h`.

## Does not do
- No heap allocation and no resizing; capacity is fixed per `MIMC_BUF_DEFINE`.
- No locking; sharing one buffer between threads is the caller's job.
- CRC and parity computation: the protocols layer at RAW level, or the chip at FRAME/APDU level. Not here.

## MISRA deviations
None.

## mimc_crc (CRC_A)

Header: `mimc/src/util/mimc_crc.h`. ISO/IEC 14443-3 type A CRC: init `0x6363`, no final XOR, low byte first on air. Buffer helpers need a byte-aligned frame; a failing call leaves the buffer unchanged. All functions thread `any`.

- `trim` only shrinks the size; it does not verify the CRC (use `check` first).

CRC_B and CRC_F follow the same contract, with the differences below. Constants `MIMC_CRC_B_SIZE` / `MIMC_CRC_F_SIZE` = 2.

- Unlike `mimc_crc_a_trim`, the B and F `trim` verify the CRC first.
- Check values: `"123456789"` gives `0x906E` (CRC_B) and `0x31C3` (CRC_F); `05 00 08` gives CRC_B bytes `39 73` (ISO/IEC 14443-3 Annex B).

CRC-32 (MIFARE DESFire EV1 enciphered mode) is a plain function, no buffer helpers: reflected polynomial `0xEDB88320`, init `0xFFFFFFFF`, no final XOR; the four trailer bytes are little-endian.

## mimc_des (DES / 2-key 3DES-CBC)

Header: `mimc/src/util/mimc_des.h` (private to the mimc layers). Single DES ECB and 2-key 3DES-EDE-CBC for Ultralight-C mutual authentication. All functions are thread `any`. The key schedule (128 B) is built on the caller's stack and wiped before return; there are no statics other than const tables.

- Key layout is `K1 || K2` (`|| K3` for 3K3DES); a block is `E(K1) D(K2) E(K1)` (`E(K1) D(K2) E(K3)`).
- The 3K3DES CMAC's `iv` is the running DESFire chain; the caller stores `mac` as the next `iv`. A fresh CMAC starts at zero.
- Check values: Elmue/libnxpsc 3K3DES zero-key authentication trace (`RndB`, `RndA || rol1(RndB)`, `TI || rol1(RndA)`), and an independent OpenSSL reference for 3K3DES-CBC, 0x0A legacy send and CBC-MAC/4 (`util_des` suite).
- `in == out` is allowed for the CBC calls. `out` is not written on `-EINVAL`.

### Does not do
- No DES decrypt in the public API, no single-key 3DES, no AES CMAC, no padding beyond the fixed zero-padded MAC (the caller supplies whole blocks), no key-parity checks.
- Not constant-time (table lookups); acceptable for the card-auth use here.

### MISRA deviations
Advisory rules only (found by the cppcheck 2.22 MISRA addon (`scripts/misra-check.sh`); no mandatory or required findings remain).

| Rule | Where (scope) | Why | Risk | Approved |
|---|---|---|---|---|
| 15.5 | `mimc_des.c`: `cbc_args_invalid`, `mimc_3des_cbc_encrypt`, `mimc_3des_cbc_decrypt` | Early return on argument checks (`len` not a block multiple, NULL buffers) and on `len` 0, before the IV is read (MISRA 1.3: no `memcpy` from a NULL `iv`). Keeps the cipher loop at one nesting level. | Low: each return is at the top of the function, before any state, buffer or key schedule is touched; `out` is never written on an error. | pending project-level approval |
| 8.7 | `mimc_des.c`: `mimc_des_ecb_encrypt`, `mimc_3des_cbc_encrypt`, `mimc_3des_cbc_decrypt` | Public util API used across layers: the 3DES calls by the Ultralight poller and listener, `mimc_des_ecb_encrypt` (the single-DES building block) by the known-answer tests and by later protocols; in a given build one translation unit may be the only caller, or none outside the file, which the rule flags. Making them `static` would break the layer API. | Low: external linkage is the declared contract of `mimc_des.h`; no unused definitions (dead code is caught by 2.x rules and `--gc-sections`). | pending project-level approval |
| 8.9 | `mimc_des.c`: S-boxes `SB1`..`SB8`, `LHs`, `RHs` | Const tables at file scope, each laid out as in FIPS 46-3 / mbed TLS, so they can be checked against the standard by eye and diff; moving each into its single using function would hide them in function bodies. | Low: `static const`, file-local, read-only (in flash); no mutable state. | pending project-level approval |

## mimc_kv (`.nfc` key/value tokenizer)

Header: `mimc/src/util/mimc_kv.h` (private to the mimc layers). No heap, no copies: `struct mimc_kv_line` holds views (not NUL-terminated) into the caller's text, valid while that text is. All functions are thread `any`. Lines may end in `\n` or `\r\n`; key and value are trimmed of spaces and tabs; the key ends at the first `:`.

- Hex bytes are exactly two digits (either case) separated by one or more blanks; `0A0B` is rejected. `mimc_kv_hex` validates before writing, so a failing call writes nothing.
- Writers: Flipper FlipperFormat spelling. `mimc_kv_sink` is `int (*)(void *ctx, const char *part, size_t len, bool eol)`, the same type as `<mimc/mimc_file.h>` `mimc_line_sink` (util includes nothing above it, so the twin typedef changes with it): a line in one or more parts of at most 255 B, no `\n` and no NUL, valid during the call, `eol` on the last. The one-line writers (`write_hex`, `_u32`, `_str`, `_comment`) call the sink once with `eol` true; `write_hex_parts` is the only multi-part writer. Each writer builds the line (or one part) in a 255 B buffer on its own stack (one at a time), never on the heap.
- Long values: `write_hex_parts` is the writer for a hex value longer than one line (the Flipper Zero firmware's one-line DESFire `File N` data; EMV records, the Aliro transcript). The reading side is `device/`'s `mimc_card_parse_part`, which streams such a value into the model (`device/API.md` "Long lines"). This task proves the parts themselves (`test_write_hex_parts_splits_on_pairs`); the save → cat → load round trip of a streamed value is proven through `device/`'s test-only `Test stream` key (`storage_api` on RAM and FS, `device_file`, the shell), before the first protocols that write one: DESFire, EMV and Aliro. Type 4 does not need it (the Flipper Zero firmware's `NDEF Data` is 16 bytes a line).

### Does not do
- No file I/O and no line buffering: the caller hands in text (a whole file in RAM, or one line at a time); streaming from storage is `storage/`, assembling and streaming a line given in parts is `device/`.
- No `.nfc` key meaning: each protocol's `*_load_line()` interprets keys and each `*_save()` chooses them; the writers only format one line.
- No quoting, escapes, multi-line values or signed / hex integers.

### MISRA deviations
Advisory rules only (found by the cppcheck 2.22 MISRA addon (`scripts/misra-check.sh`); 21.14/21.16 in `mimc_kv_key_is` were fixed with a byte loop).

| Rule | Where (scope) | Why | Risk | Approved |
|---|---|---|---|---|
| 15.5 | `mimc_kv.c`: `mimc_kv_parse_line`, `mimc_kv_next`, `mimc_kv_key_is`, `mimc_kv_hex`, `mimc_kv_u32` and their static helpers | Early return on argument checks (NULL pointers) and on each parse rejection (blank/comment line, missing `:`, bad digit, overflow), so every rejection is one visible line. | Low: no return leaves partial output: `out`/`*n` are written only after validation succeeds (`mimc_kv_hex` validates in a first pass). | pending project-level approval |
| 8.7 | `mimc_kv.c`: `mimc_kv_reader_init`, `mimc_kv_next`, `mimc_kv_key_is`, `mimc_kv_value_is`, `mimc_kv_hex`, `mimc_kv_u32`, `mimc_kv_hex_digit`, `mimc_kv_write_*` (`write_hex_parts` included) | Public util API used across layers: `mimc_kv_key_is`/`mimc_kv_hex`/`mimc_kv_u32` by each protocol's `*_load_line()`, the reader (`mimc_kv_reader_init`/`mimc_kv_next`) by the test fixtures and by `device/`/`storage/`; in a given build one translation unit may be the only caller, which the rule flags. | Low: external linkage is the declared contract of `mimc_kv.h`. | pending project-level approval |

## mimc_apdu

ISO/IEC 7816-4 C-APDU / R-APDU codec (`mimc_apdu.h`), short and extended length. Pure functions over caller memory, no heap, thread: any; a failing call leaves its output unchanged.

`MIMC_SW_*` constants: OK 9000, WRONG_LENGTH 6700, SECURITY_STATUS 6982, CONDITIONS_NOT_SAT 6985, NO_EF 6986, FUNC_NOT_SUPPORTED 6A81, FILE_NOT_FOUND 6A82, RECORD_NOT_FOUND 6A83, WRONG_P1P2 6A86, WRONG_OFFSET 6B00, INS_NOT_SUPPORTED 6D00, CLA_NOT_SUPPORTED 6E00.

`build` honours `c->extended` as an extra trigger so that `build(parse(x)) == x` for 2E/3E/4E inputs that would fit short form. `lc` is `uint16_t`, so the 65535 limit holds by type. The suite does not test a 65535-byte body: qemu_cortex_m3 has 64 KB of RAM.

MISRA: Advisory only (cppcheck 2.22): 15.5 early returns on argument checks and rejections, 8.7 public API, 13.3 `hdr[hl++]` in the header writer, 2.5 unused `MIMC_SW_*` in a build without callers; no Required or Mandatory finding.

`mimc_apdu_native_wrap` and `mimc_apdu_native_reply` build and check the ISO-wrapped native commands of DESFire and NTAG 424 DNA (`90 cmd 00 00 [Lc args] 00`, answer `data 91 xx`).

Does not do: command chaining (CLA bit 5), secure messaging, GET RESPONSE (61xx) handling: protocol layers own those.

## mimc_isodep

Header: `mimc/src/util/mimc_isodep.h` (private to the mimc layers). ISO-DEP (ISO/IEC 14443-4:2018) block codec, FSDI/FSCI coding, FWT and the RATS/ATS codec. Pure and I/O-free: used by `protocols/iso14443_4a`. Frames carry no CRC_A. All functions are thread `any`; no statics other than a const table.

- `struct mimc_isodep_ats`: `tl`, `t0` (0 when TL is 1), `ta1`/`tb1`/`tc1` with `has_*`, `hist`/`hist_len` (T1..Tk; `hist` NULL when empty).
- Clauses (ISO/IEC 14443-4:2018): RATS and the FSDI→FSD coding §5.1; ATS §5.2 (TL §5.2.2, T0 §5.2.3, TA(1)/TB(1)/TC(1) §5.2.4–§5.2.6); PCB codings are the I-, R- and S-block figures of §7.1.1; FWT §7.2; WTX §7.3. Table and figure numbers are not cited until checked against the 2018 text.
- `struct mimc_isodep_block`: `kind` (`I`, `R_ACK`, `R_NAK`, `S_WTX`, `S_DESELECT`, `INVALID`), `block_num` (I/R; 0 for S), `chaining` (I only), `cid_present`/`cid` (the CID byte's low nibble; its power-level bits are ignored on decode and written 0 on encode), `inf`/`inf_len`. For `S_WTX`, `inf[0] & 0x3F` is the WTXM; the codec does not range-check it (WTXM 0 or > 59 is the 4A poller's `-EBADMSG`).
- Frame sizes: FSD/FSC count PCB, CID, NAD, INF **and** the two CRC_A bytes, so a link size that includes the CRC maps straight to an FSDI with `mimc_isodep_fsxi_for()` (no CRC subtraction); an I-block carries at most `fsx − 3` INF bytes (`− 4` with a CID).
- Behavioural reference: Flipper `lib/nfc/helpers/iso14443_4_layer.c:5-56` (PCB masks), `lib/nfc/protocols/iso14443_4a/iso14443_4a.c:222-255` (FSCI table, FWT), `iso14443_4a_i.c:3-50` (ATS parse). Two deliberate differences: an absent TC(1) means CID supported (Flipper reports no CID), and FSCI 13..15 read as 4096 (Flipper returns 0).

### Does not do
- No NAD (decode flags it `INVALID`, encode cannot set it), no S(PARAMETERS), no PPS, no CRC.
- No block-number state, chaining, WTX timing or retransmission: that is the 4A protocol's engine.
- No ATS/RATS policy: which FSCI or TA(1) to present and clamping a stored FSCI are the 4A protocol's.
- Lenient on receive: RFU bits in T0 b8, TA(1) b4 and the CID byte's b6b5 are not checked.

### Known deviations
- An ATS longer than 32 bytes is refused (`ats_parse` `-EBADMSG`, `ats_build` `-EMSGSIZE`). The standard bounds TL only by FSD − 2; 32 is the model limit shared with `MIMC_EMUL_ATS_MAX` and `ISO14443_4A_ATS_MAX`.

### MISRA deviations
Advisory rules only (`scripts/misra-check.sh`, cppcheck 2.22 MISRA addon; no mandatory or required findings). Every function has a single exit, so no 15.5.

| Rule | Where (scope) | Why | Risk | Approved |
|---|---|---|---|---|
| 8.7 | `mimc_isodep.c`: every `mimc_isodep_*` function | Public util API used across layers (`protocols/iso14443_4a`, `protocols/iso14443_3b`); a function only the unit test calls is flagged by the rule. | Low: external linkage is the declared contract of `mimc_isodep.h`. | pending project-level approval |
| 2.5 | `mimc_isodep.h`: `MIMC_ISODEP_WTXM_MAX` | Interface constant for the 4A poller's WTXM check; unused in `util/` itself. | None: a constant. | pending project-level approval |

## mimc_ndef_build

Header: `mimc/include/mimc/mimc_ndef_build.h` (public, for the shell app; `mimc/src/util/mimc_ndef_build.h` includes it). Pure functions, thread `any`, no allocation. Each builder writes one complete NDEF Message TLV (`03`, length, one record with MB+ME, `FE`) into the caller's buffer. The total size is checked first: on any error nothing is written and `*n` is unchanged. Port of the behaviour of Flipper PR 4372 `ndef_builder.c` (reference only, no code copied) with two additions (long TLV form, non-SR records) and the PR's two length defects fixed: an unguarded `uint8_t` URI payload length (corrupt above 254 bytes; pinned by the long-URI test) and a capacity check that always reserved a 4-byte TLV header (pinned by the exact-fit tests; the `https://example.com` known answer is `03 10 ...`).

Format (clauses): record header per NFC Forum NDEF 1.0 s3.2 (flags MB `80`, ME `40`, SR `10`, TNF); SR set when payload <= 255, else a 4-byte big-endian payload length and no SR. TLV per Type 2 Tag 1.0 s2.3: length < 0xFF is one byte, else `FF hi lo` (message limit 0xFFFE). URI RTD s3.2.2: identifier codes `0x01..0x1D` (list in the PR's order, `http://www.` before `http://`; first match wins, `0x00` = none; `0x1E..0x23` `urn:epc:*`/`urn:nfc:` are not compressed). Text RTD s3.2: status byte = language length, bit 7 clear = UTF-8. Wi-Fi: TNF 2, type `application/vnd.wfa.wsc`; payload is one Credential attribute `10 0E` holding network index `1`, SSID, authentication `0x0020` (WPA2-Personal), encryption `0x0008` (AES), network key, MAC `FF*6` (known deviation, as in the PR: the WSC Version attribute 0x104A and the WSC 2.0 Version2 extension are not emitted; common phones accept the token without them). `mimc_ndef_tlv_message` skips `00` NULL TLVs and other tag TLVs; a Type 4 NDEF file holds the bare message (NLEN + message) and does not use it.

Does not do: write to a tag, parse records, UTF-16 text, open/WPA3 Wi-Fi.

Test support: `mimc_ndef_build_wifi_wpa2` (the Wi-Fi WPA2 credential record) has no product caller; it is declared in `util/mimc_util_test_support.h` and compiled under `MIMC_UTIL_TEST_SUPPORT` (depends on `ZTEST`), so a product image has no Wi-Fi builder.

## mimc_crypto1

Header: `mimc/src/util/mimc_crypto1.h`. The Crypto1 cipher of MIFARE Classic, cipher only. All functions thread `any`; the 8-byte state `struct mimc_crypto1` is caller-owned, there is no static state.

- **No state recovery, ever.** No stepping the LFSR backwards, no state enumeration, no function that takes more than one nonce, no key search; nothing here helps recover a key. Enforced by checker R10 (names) and by the shape of the API.
- Includers (checker R9): `protocols/mf_classic` and `util/mimc_crypto1.c` only.
- Sources: Garcia et al., "Dismantling MIFARE Classic" (ESORICS 2008) s3 (48-bit LFSR, feedback taps, filter fa/fb/fc, PRNG x^16+x^14+x^13+x^11+1); Nohl et al. (USENIX Security 2008). Known answers: `scripts/tests/crypto1_ref.py` and `mimc/tests/fixtures/classic/crypto1_kat.md` (which also records why some recorded Classic bytes are not Crypto1).
- Order: bytes in air order, bits LSB first; a `uint32_t` word is big-endian (its top byte is air byte 0), so `nt`, `nr`, `ar`, `at` and the uid are the numbers printed in traces.

- Pointer arguments must be non-NULL except where a function returns `-EINVAL` for them (the int-returning ones).
- `mimc_crypto1_cuid` is needed by the 7-byte-uid test and by Classic callers.
- The comparisons in `reader_check_at` / `card_check_ar` accumulate a difference byte (no early exit).

### MISRA deviations
None. Fixed-width types, bounded loops, no recursion, every `mimc_buf` return checked (a failure empties the output buffer).

## mimc_isodep_link

Header: `mimc/src/util/mimc_isodep_link.h`. The ISO-DEP block engine: the PCD and PICC block rules of ISO/IEC 14443-4:2018 §7.5 (block numbering rules A-E, PCD rules 1-6, PICC rules 7-13, chaining §7.5.5, error recovery §7.5.6), moved here from `iso14443_4a` so 4B can use them over 3B. I/O free: the caller sends the block the engine put in `tx`, receives into its own buffer, strips and checks the CRC (CRC_A or CRC_B) and passes the block (PCB first, no CRC) back; `rx == NULL` is silence or a bad CRC. The rules are the ISO/IEC 14443-4 ones named above. All functions thread `any`; contexts are caller-owned; frame bytes stay in caller buffers (the PICC keeps one borrowed pointer to the R-APDU being sent).

Positive returns are `enum mimc_isodep_link_act`: `MIMC_ISODEP_LINK_SEND` = 1 (transmit `tx`; the PCD also waits `*wait_us`), `MIMC_ISODEP_LINK_DONE` = 2 (PCD: R-APDU complete, `*len` bytes; PICC: C-APDU complete in `capdu[0..*len)`), `MIMC_ISODEP_LINK_DESELECTED` = 3 (PICC: `tx` holds the S(DESELECT) answer). The builders (`begin`, `deselect`, `picc_send`, `picc_wtx`) return `SEND` on success.

`struct mimc_isodep_link_cfg` (16 B): `fwt_us`, `wtx_max_ms`, `fsx` (the frame size to use, CRC included: the peer's FSC / FSD already clamped to the caller's buffers and radio), `apdu_max` (PICC), `cid_present`, `cid`, `retries`, `cid_supported` (PICC). The caller refreshes `cfg` before a call when something changed.

- Retry budgets: `cfg.retries` R(NAK)/R(ACK) repeats and, apart, `cfg.retries` rule-6 I-block resends per block exchange; the S(WTX) allowance is `wtx_max_ms` per exchange and one grant is `MIN(fwt_us * WTXM, wtx_max_ms)` (kept in microseconds so the bound stays exact).
- The PICC answers with the CID field as the last accepted block had it (`cfg.cid_present` follows the reader); blocks for another CID, or with a CID field when `cid_supported` is false, are dropped.
- Sizes: `struct mimc_isodep_pcd` 32 B, `struct mimc_isodep_picc` 36 B; no static state.

### MISRA deviations
None.


## mimc_aes

Header: `mimc/src/util/mimc_aes.h` (private to the mimc layers). AES-128 (FIPS 197) in ECB and CBC mode plus CMAC-16 (RFC 4493), for the secure messaging of MIFARE DESFire and MIFARE Plus. All functions are thread `any`: the 176-byte expanded key lives in the caller-owned `struct mimc_aes_ctx`, there is no heap and no mutable static, and the S-box tables are `const` in flash. A context is written only by `init`; once expanded it may be read by several threads. The context is caller-owned and the caller wipes it with `mimc_wipe` when done; there is no AES wipe helper.

- `iv` is in/out: after a successful CBC call it holds the last ciphertext block, the next IV. A caller that needs the original copies it first. Decryption copies each ciphertext block before writing plaintext, so `in == out` keeps the next IV correct.
- CMAC is RFC 4493: `L = AES(K, 0^128)`, `K1 = dbl(L)`, `K2 = dbl(K1)`; a complete last block is XORed with `K1`, a partial (or empty) last block is padded with `10*` and XORed with `K2`. The subkeys are wiped before return. `msg == NULL` is accepted only with `len == 0`.
- Known answers: FIPS 197 C.1/C.2; NIST SP 800-38A F.2.1/F.2.2; RFC 4493 section 4 (0/16/40/64 B), in `mimc/tests/util_aes`.
- Behavioural reference: FIPS 197 for the cipher, NIST SP 800-38A for CBC and RFC 4493 for CMAC. No third-party code.

### Does not do
- No padding, no CTR/GCM/CCM, no key derivation, no CMAC-8 or truncation. EV1 3K3DES CMAC-8 stays in `mimc_des`; EV2 MAC/IV construction is `mimc_ev2`.
- Not constant-time (S-box table lookups); acceptable for the card-authentication use here, as with `mimc_des`.

### MISRA deviations
Advisory rules only; no Mandatory or Required finding identified by inspection. Rows follow the `mimc_des` pattern and are pending project-level approval.

| Rule | Where (scope) | Why | Risk | Approved |
|---|---|---|---|---|
| 15.5 | `mimc_aes.c`: `mimc_aes128_cbc_encrypt`, `mimc_aes128_cbc_decrypt`, `mimc_aes128_cmac` | Early return on argument checks (`len` not a block multiple, NULL buffers) and on `len` 0 before the IV is read (MISRA 1.3: no `memcpy` from a NULL `iv`). Keeps the cipher loops at one nesting level. | Low: each return is at the top of the function, before state or output is touched; `out`/`tag` are never written on an error. | pending project-level approval |
| 8.7 | `mimc_aes.c`: every public `mimc_aes128_*` function | Public util API used across layers; in a given build the unit test may be the only caller, which the rule flags. Making them `static` would break the declared header contract. | Low: external linkage is the contract of `mimc_aes.h`. | pending project-level approval |
| 8.9 | `mimc_aes.c`: `sbox`, `rsbox`, `rcon` | Const tables at file scope, laid out as in FIPS 197, so they can be checked against the standard by eye and diff. | Low: `static const`, file-local, read-only (in flash); no mutable state. | pending project-level approval |

## mimc_ev2

Header: `mimc/src/util/mimc_ev2.h` (private to the mimc layers). MIFARE DESFire EV2/EV3/Light/424 secure messaging: Kenc/Kmac derivation, command and response MACs, Full-mode IVs, MAC truncation, ISO/IEC 9797-1 method-2 padding and constant-time MAC compare. All functions are thread `any`: the session is caller-owned, there is no heap and no mutable static. EV1 is not a mode of this API.

- `mimc_ev2_keys_derive` builds the 32-byte SV in the session's key storage and uses the other schedule as temporary master-key storage, so its frame stays under the 192-byte limit. SV1 is `A5 5A 00 01 00 80 || (RndA[0:8] xor (00 00 || RndB[0:6])) || RndB[6:16] || RndA[8:16]`; SV2 is the same with `5A A5`. Kenc and Kmac are two independent CMACs over SV1 and SV2 under the original key, never the halves of one CMAC. `valid` is set on success and is required by `cmd_mac`/`rsp_mac`/`cmd_iv`/`rsp_iv`; they return `-EINVAL` after a wipe. TI is not changed: call `mimc_ev2_session_set_ti` after derivation. If derivation fails the session is wiped; bad arguments leave it unchanged.
- Command MAC input is `cmd || C(LE16) || TI || hdr || data`; response input is `SW2 || (C+1)(LE16) || TI || data`. `hdr` is the wire header after the command byte (ReadData: file, offset LE24, length LE24), copied verbatim; `hdr_len` may be 0. `rc` is one status byte (`00`/`AF`), not `0x9100`. `rsp_mac` takes the command's counter and uses `ctr + 1` (LE16, modulo 65536). Error responses carry no MAC.
- In Full mode the MAC input is the ciphertext (encrypt-then-MAC); `cmd_mac` and `rsp_mac` do not encrypt. `hdr` stays plaintext.
- IVs are AES-ECB under Kenc of `A55A || TI || C || 0^8` (command) and `5AA5 || TI || (C+1) || 0^8` (response); the two label bytes are written in that order. There is no IV chain: every exchange derives its IV from the counter.
- `mimc_ev2_mac_truncate_odd8` copies CMAC bytes 1, 3, ..., 15 (0-based), the NXP "even-numbered bytes". The 8-byte MAC is appended before Le/SW; EV2 never sends 16 bytes. EV1 first-8 truncation is not here.
- `mimc_ev2_pad` and `mimc_ev2_unpad` are ISO/IEC 9797-1 method 2 (0x80 then zeros to the next 16-byte boundary; a complete block gains a whole block). They apply to Full-mode data only. The card pads a non-empty Full response; the caller decrypts first, then unpads. An empty Full response is MAC-only and must not be unpadded.
- `mimc_ev2_mac_verify` is constant-time: it compares all `n` bytes with no early exit, so the time depends on `n` only.
- Type gate: only `0x71` EV2First is routed here, and only with AES keys. 2K3DES/3K3DES use `0xAA` (EV1-style AES), which stays in `mf_desfire`; `0x77` EV2NonFirst reuses the session and preserves TI/CmdCtr. This module has no key-type argument and never selects an authentication command. A wrong command choice burns an AUTHLIM attempt.
- Tests: `mimc/tests/util_ev2`. Published KATs: K1/K2 derive Kenc/Kmac (AN12196 auth, AN12343 auth), K3 command/response MAC and truncation (AN12196 4.3), K4 IV (AN12196 5.8.2), K5 IV at CmdCtr 0000 (AN12343), K6 command/response MAC (AN12343 table 23), GetCardUID response IV and decrypt/unpad (AN12196 6.3). Negative tests: flipped MAC, bad padding, bad length, NULL arguments, small output capacity.

### Does not do
- No authentication command, no CBC encrypt/decrypt and no card I/O: the protocol builds/parses frames, encrypts/decrypts Full-mode data with `mimc_aes` and owns the command counter.
- No EV1 key derivation, first-8 CMAC truncation or chained IVs; those stay in `mf_desfire`.
- No heap, no session storage and no locking. One caller serialises a session.

### MISRA deviations
Advisory rules only; no Mandatory or Required finding identified by inspection. Rows follow the `mimc_aes` pattern and are pending project-level approval.

| Rule | Where (scope) | Why | Risk | Approved |
|---|---|---|---|---|
| 15.5 | `mimc_ev2.c`: public functions | Early return on argument checks and on empty input before any buffer is read. Keeps the crypto loops at one nesting level; outputs are not written on error. | Low: each return is at the top of the function. | pending project-level approval |
| 8.7 | `mimc_ev2.c`: every public `mimc_ev2_*` function | Public util API used across layers; a unit test may be the only caller in a given build. Making them `static` would break the declared header contract. | Low: external linkage is the contract of `mimc_ev2.h`. | pending project-level approval |

## Design notes
- The ISO-DEP codec is pure and I/O-free, so it can be shared by the protocols.
- A failing `mimc_apdu` call leaves its output unchanged.
- FSD/FSC count PCB, CID, NAD, INF and the two CRC_A bytes; an ATS is limited to 32 bytes, the model limit shared with `MIMC_EMUL_ATS_MAX` and `ISO14443_4A_ATS_MAX`.
- Block chaining, WTX timing and retransmission are the 4A engine's, not the codec's; the codec does not range-check WTXM.
- A `.nfc` value of any length is written as parts of at most `MIMC_KV_LINE_MAX` bytes (`mimc_kv_write_hex_parts`).
- The listener's S(WTX) is sent only on the caller's request, and the reader's S(WTX) answer re-delivers the pending C-APDU (`mimc_isodep_link`).
- `mimc_kv_sink` is the same type as `mimc_line_sink` in `<mimc/mimc_file.h>`.
- `mimc_isodep_ats_build` encodes what it is given; the FSCI clamp and TA(1) `0x80` are the 4A protocol's policy.
- `mimc_isodep_fsx` and the RATS/ATS codec: FSDI 13 and above clamp to 4096 on receive only.
- The save, cat, load round trip of a streamed value is proven through `device/`'s test-only `Test stream` key.
- CRC_B and CRC_F follow the CRC_A contract.
- The ISO-DEP block engine lives in `mimc_isodep_link`, used by both 4A and 4B.
