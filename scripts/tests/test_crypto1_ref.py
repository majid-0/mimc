# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later
"""Tests for scripts/tests/crypto1_ref.py (the Crypto1 reference model)."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import crypto1_ref as ref  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
FF_KEY = bytes([0xFF] * 6)
# Inputs of the old Classic 1K 4-byte-UID fixture exchange (see crypto1_kat.md).
FX_UID, FX_NT, FX_NR = 0x04DEADBE, 0x10000000, 0x01020304


def suc_shift_form(nt, n):
    """Independent form of the successor: a 32-bit register of the byte-swapped nonce."""
    x = int.from_bytes(nt.to_bytes(4, "big"), "little")
    for _ in range(n):
        x = (x >> 1) | ((((x >> 16) ^ (x >> 18) ^ (x >> 19) ^ (x >> 21)) & 1) << 31)
    return int.from_bytes(x.to_bytes(4, "little"), "big")


def test_prng_suc32_round_trips_through_two_suc16():
    for nt in (0x01200145, 0xDEADBEEF, 0x12345678, 0x00010000):
        assert ref.suc(ref.suc(nt, 16), 16) == ref.suc(nt, 32)
        assert ref.suc(ref.suc(nt, 32), 32) == ref.suc(nt, 64)


def test_prng_bit_stream_form_equals_register_form():
    for nt in (0x01200145, 0xDEADBEEF, 0x12345678, 0xFFFFFFFF):
        for n in (1, 8, 16, 32, 64, 96):
            assert ref.suc(nt, n) == suc_shift_form(nt, n)


def test_prng_has_period_65535_on_a_nonzero_nonce():
    nt = 0x01200145
    assert ref.suc(nt, 65535) == nt
    assert ref.suc(nt, 1) != nt


def test_filter_truth_tables():
    """fa/fb/fc as 16/16/32-entry tables, input a = index bit 0."""

    def table(f, n):
        return sum(f(*[(i >> k) & 1 for k in range(n)]) << i for i in range(1 << n))

    assert table(ref.fa, 4) == 0xB48E
    assert table(ref.fb, 4) == 0x9E98
    assert table(ref.fc, 5) == 0xEC57E80A


def test_key_loads_lsb_first_per_byte():
    c = ref.Crypto1(bytes([0x01, 0, 0, 0, 0, 0x80]))
    assert c.s[0] == 1 and sum(c.s) == 2 and c.s[47] == 1


def test_keystream_is_consumed_once_per_bit():
    a, b = ref.Crypto1(FF_KEY), ref.Crypto1(FF_KEY)
    ks = [a.bit(0) for _ in range(16)]
    b0, b1 = b.byte(0), b.byte(0)
    assert [(b0 >> k) & 1 for k in range(8)] == ks[:8]
    assert [(b1 >> k) & 1 for k in range(8)] == ks[8:]


def test_card_side_agrees_with_reader_side():
    nr_ar, _, at, _, _ = ref.reader_auth(FF_KEY, FX_UID, FX_NT, FX_NR)
    c = ref.Crypto1(FF_KEY)
    c.word(FX_UID ^ FX_NT)
    nr = bytes(nr_ar[i] ^ c.byte(nr_ar[i], True) for i in range(4))
    assert nr == FX_NR.to_bytes(4, "big")
    ar = bytes(nr_ar[4 + i] ^ c.byte(0) for i in range(4))
    assert ar == ref.suc(FX_NT, 64).to_bytes(4, "big")
    at_card = bytes(b ^ c.byte(0) for b in ref.suc(FX_NT, 96).to_bytes(4, "big"))
    assert at_card == at


def test_fixture_inputs_give_the_recorded_frames():
    """The values recorded in mimc/tests/fixtures/classic/crypto1_kat.md."""
    nr_ar, par, at, at_par, c = ref.reader_auth(FF_KEY, FX_UID, FX_NT, FX_NR)
    assert nr_ar.hex() == "b7b380b8ffc6c7dd" and ref.pbits(par) == 0x9F
    assert at.hex() == "5449f2c3" and ref.pbits(at_par) == 0x0A
    read = bytes([0x30, 0x00]) + ref.crc_a(bytes([0x30, 0x00])).to_bytes(2, "little")
    assert read.hex() == "300002a8"
    enc, enc_par = ref.emit(c, read)
    assert enc.hex() == "88ad2d75" and ref.pbits(enc_par) == 0x0C


def test_parity_bit_is_encrypted_with_the_next_keystream_bit():
    c, d = ref.Crypto1(FF_KEY), ref.Crypto1(FF_KEY)
    out, par = ref.emit(c, bytes([0x30]))
    d.byte(0)
    assert par == [ref.odd_parity(0x30) ^ d.peek()]
    assert out[0] == 0x30 ^ ref.Crypto1(FF_KEY).byte(0)


def test_committed_vectors_header_is_current():
    path = ROOT / "mimc/tests/util_crypto1/src/vectors.h"
    assert path.read_text() == ref.header()


def test_vectors_are_varied():
    rows = ref.vectors()
    assert len(rows) == 5
    assert len({r["key"] for r in rows}) == 5
    assert len({r["nr_ar"] for r in rows}) == 5


def test_external_authentication_trace():
    """Public reader/card authentication trace; cross-checked by an independent second model
    (review 2026-11-06). The plain nr is what the wire {nr} decrypts to."""
    key, uid, nt = FF_KEY, 0x9C599B32, 0x82A4166C
    assert ref.suc(nt, 64) == 0x8D65734B and ref.suc(nt, 96) == 0x9A427B20
    c = ref.Crypto1(key)
    c.word(uid ^ nt)
    wire_nr = bytes.fromhex("a1e458ce")
    nr = bytes(
        w ^ c.byte(w, True) for w in wire_nr
    )  # feed the ciphertext, recover the plain
    assert nr.hex() == "efea1cda"
    nr_ar, _, at, _, _ = ref.reader_auth(key, uid, nt, int.from_bytes(nr, "big"))
    assert nr_ar.hex() == "a1e458ce6eea41e0"
    assert at.hex() == "5cadf439"
