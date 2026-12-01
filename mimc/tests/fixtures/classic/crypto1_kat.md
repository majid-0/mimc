# Crypto1 known answers

Used by `mimc/tests/util_crypto1` (`main.c`, `vectors.h`) and `scripts/tests/test_crypto1_ref.py`.

## Sources

1. `scripts/tests/crypto1_ref.py`: a bit-per-element model written from Garcia et al., "Dismantling
   MIFARE Classic" (ESORICS 2008) section 3 and Nohl et al. (USENIX Security 2008). It shares no
   structure with the C code (no odd/even split, the PRNG is a sliding window over the bit stream).
   `vectors.h` is its output (`python3 scripts/tests/crypto1_ref.py --emit-header`, seed `0x43523150`);
   a pytest fails if the committed header is stale. Five random key / uid / nt / nr rows, each with
   `{nr}{ar}` + parity, `{at}` + parity and an encrypted `READ` + parity.
2. The inputs of a Classic 1K (4-byte UID) exchange: key
   `FF FF FF FF FF FF`, uid `04 DE AD BE` (the UID of `MfClassic_1K_4b.nfc`), `nt = 10 00 00 00`,
   `nr = 01 02 03 04`. Only these inputs are kept, no recorded trace.
3. Filter tables: `fa = 0xB48E`, `fb = 0x9E98`, `fc = 0xEC57E80A` (index bit 0 = first argument), checked
   in `test_filter_truth_tables` against the boolean forms of the paper.

4. External trace: key `FF FF FF FF FF FF`, uid `9c599b32`, nt `82a4166c`; on the wire {nr} `a1e458ce`,
   {ar} `6eea41e0`, {at} `5cadf439`; ar = suc^64(nt) = `8d65734b`, at = suc^96(nt) = `9a427b20`. Source: the
   reader/card authentication trace of the mfkey64 example in Proxmark3
   `tools/mfc/card_reader/mfkey_examples.md` (commit `0bf02faa4964`, GPL-3.0-or-later), used as
   data; ar and at are computed from it. Cross-checked by an independent second model.
   Tests: `test_external_authentication_trace` (C) and the same name in `test_crypto1_ref.py`.

A Crypto1 with a truncated parity fold is known wrong and must not be used as a reference; the
reference here is `scripts/tests/crypto1_ref.py` and `mimc/src/util/mimc_crypto1.c`.

## Recorded values for the fixture inputs (standard Crypto1, what the C code and the reference produce)

| Frame | Bytes | Parity bits (bit i = byte i) |
|---|---|---|
| `{nr}{ar}` | `B7 B3 80 B8 FF C6 C7 DD` | `0x9F` |
| `{at}` (suc^96(nt) xor keystream) | `54 49 F2 C3` | `0x0A` |
| READ block 0 `30 00 02 A8`, encrypted | `88 AD 2D 75` | `0x0C` |

## Why some recorded Classic bytes are not Crypto1

Recorded bytes such as `{nr}{ar} = 91 07 BD 3A FF F9 F4 82` and an encrypted READ `2C 7A FB B1` are
not Crypto1. A Crypto1 whose parity function folds the feedback word by 16 and by 8 bits but then
looks up only a 4-bit table drops half of the LFSR taps, and produces them. That is not the cipher
in the paper. Evidence (scratch files only): the same LFSR with the correct parity prints
`B7 B3 80 B8 FF C6 C7 DD`; with only the parity truncated that way it prints that `{nr}{ar}`,
`{at} = 73 FC AC 5F` and the READ `2C 7A FB B1`. So the filter, the key and word order, the PRNG and
the frame construction agree; the single difference is the parity of the feedback.

- The rx `FF F9 F4 82` of that recording was the tail of the reader's own transmission, not a card
  `{at}`: the recorded data was never produced by a card.
- `nt = 10 00 00 00` is a degenerate nonce (suc^n of it is 0 for n >= 32), so `ar` and `at` there carry
  no PRNG information; the random vectors cover that.

Consequence: such recorded Classic traces cannot be replayed against a correct Crypto1 on the reader
side. A test that runs both ends on `util/mimc_crypto1` is unaffected.
