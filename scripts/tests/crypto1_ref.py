# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later
"""Reference model of the Crypto1 stream cipher, used to generate and check the
known-answer vectors of mimc/src/util/mimc_crypto1.

Written from the published description only: Garcia et al., "Dismantling MIFARE
Classic" (ESORICS 2008), section 3 (48-bit LFSR, feedback polynomial, the two-layer
filter fa/fb/fc, the 16-bit card PRNG x^16+x^14+x^13+x^11+1), and Nohl et al.,
"Reverse-Engineering a Cryptographic RFID Tag" (USENIX Security 2008). Deliberately
a different shape from the C code: one list element per LFSR bit, no odd/even split.

Cipher only. Nothing here recovers keys or states.

    python3 crypto1_ref.py --emit-header   # prints mimc/tests/util_crypto1/src/vectors.h
"""

import random
import sys

# Feedback taps x_i of the LFSR (x_0 is the oldest bit, shifted out first).
TAPS = (0, 5, 9, 10, 12, 14, 15, 17, 19, 24, 25, 27, 29, 35, 39, 41, 42, 43)


def fa(a, b, c, d):
    return ((a | b) ^ (a & d)) ^ (c & ((a ^ b) | d))


def fb(a, b, c, d):
    return ((a & b) | c) ^ ((a ^ b) & (c | d))


def fc(a, b, c, d, e):
    return (a | ((b | e) & (d ^ e))) ^ ((a ^ (b & d)) & ((c ^ d) | (b & e)))


def odd_parity(byte):
    """Parity bit that makes the 9-bit (byte + parity) group odd."""
    return 1 - (bin(byte).count("1") & 1)


class Crypto1:
    def __init__(self, key):
        # Key bytes in label order, each byte least significant bit first.
        self.s = [(key[i // 8] >> (i % 8)) & 1 for i in range(48)]

    def peek(self):
        x = self.s
        return fc(
            fa(x[9], x[11], x[13], x[15]),
            fb(x[17], x[19], x[21], x[23]),
            fb(x[25], x[27], x[29], x[31]),
            fa(x[33], x[35], x[37], x[39]),
            fb(x[41], x[43], x[45], x[47]),
        )

    def bit(self, inb, enc=False):
        ks = self.peek()
        new = inb ^ (ks if enc else 0)
        for t in TAPS:
            new ^= self.s[t]
        self.s = self.s[1:] + [new]
        return ks

    def byte(self, inb, enc=False):
        out = 0
        for k in range(8):
            out |= self.bit((inb >> k) & 1, enc) << k
        return out

    def word(self, w, enc=False):
        """w: 32-bit value whose most significant byte is sent first."""
        out = 0
        for sh in (24, 16, 8, 0):
            out = (out << 8) | self.byte((w >> sh) & 0xFF, enc)
        return out


def suc(nt, n):
    """Card PRNG successor, as a window sliding over the bit stream of nt (air order)."""
    bits = [(b >> k) & 1 for b in nt.to_bytes(4, "big") for k in range(8)]
    for _ in range(n):
        w = len(bits) - 32
        bits.append(bits[w + 16] ^ bits[w + 18] ^ bits[w + 19] ^ bits[w + 21])
    v = bits[n : n + 32]
    return int.from_bytes(
        bytes(sum(v[8 * j + k] << k for k in range(8)) for j in range(4)), "big"
    )


def emit(c, plain):
    """Encrypt bytes with the next keystream (no feed-in); returns (bytes, parity bits)."""
    out, par = [], []
    for p in plain:
        out.append(p ^ c.byte(0))
        par.append(odd_parity(p) ^ c.peek())
    return bytes(out), par


def reader_auth(key, uid, nt, nr):
    """-> (8 bytes {nr}{ar}, 8 parity bits, 4 bytes {at}, 4 parity bits, cipher state)."""
    c = Crypto1(key)
    c.word(uid ^ nt)
    out, par = [], []
    for b in nr.to_bytes(4, "big"):
        out.append(b ^ c.byte(b))
        par.append(odd_parity(b) ^ c.peek())
    ar, ar_par = emit(c, suc(nt, 64).to_bytes(4, "big"))
    at, at_par = emit(c, suc(nt, 96).to_bytes(4, "big"))
    return bytes(out) + ar, par + ar_par, at, at_par, c


def crc_a(data):
    crc = 0x6363
    for b in data:
        b ^= crc & 0xFF
        b ^= (b << 4) & 0xFF
        crc = (crc >> 8) ^ (b << 8) ^ (b << 3) ^ (b >> 4)
    return crc & 0xFFFF


def vectors(count=5):
    """Deterministic random vectors: key, uid, nt, nr and the expected frames."""
    rng = random.Random(0x43523150)
    rows = []
    for _ in range(count):
        key = bytes(rng.randrange(256) for _ in range(6))
        uid, nt, nr = (rng.getrandbits(32) for _ in range(3))
        nr_ar, nr_ar_par, at, at_par, c = reader_auth(key, uid, nt, nr)
        read = bytes([0x30, rng.randrange(64)])
        read += crc_a(read).to_bytes(2, "little")
        enc, enc_par = emit(c, read)
        rows.append(
            dict(
                key=key,
                uid=uid,
                nt=nt,
                nr=nr,
                nr_ar=nr_ar,
                nr_ar_par=nr_ar_par,
                at=at,
                at_par=at_par,
                read=read,
                enc=enc,
                enc_par=enc_par,
            )
        )
    return rows


def pbits(par):
    return sum(p << i for i, p in enumerate(par))


def hexs(b):
    return ", ".join("0x%02XU" % x for x in b)


def header():
    # REUSE-IgnoreStart
    out = [
        "/*",
        " * Copyright 2026 Majid Ahmed",
        " * SPDX-License-Identifier: GPL-3.0-or-later",
        " */",
        "",
        "/* Generated by scripts/tests/crypto1_ref.py --emit-header; do not edit. */",
        "#ifndef MIMC_TESTS_UTIL_CRYPTO1_VECTORS_H_",
        "#define MIMC_TESTS_UTIL_CRYPTO1_VECTORS_H_",
        "",
        "struct c1_vector {",
        "\tuint8_t key[6];",
        "\tuint32_t uid;",
        "\tuint32_t nt;",
        "\tuint32_t nr;",
        "\tuint8_t nr_ar[8];",
        "\tuint8_t nr_ar_par;",
        "\tuint8_t at[4];",
        "\tuint8_t at_par;",
        "\tuint8_t read[4];",
        "\tuint8_t enc[4];",
        "\tuint8_t enc_par;",
        "};",
        "",
        "static const struct c1_vector c1_vectors[] = {",
    ]
    # REUSE-IgnoreEnd
    for r in vectors():
        out.append(
            "\t{ { %s }, 0x%08XU, 0x%08XU, 0x%08XU,"
            % (hexs(r["key"]), r["uid"], r["nt"], r["nr"])
        )
        out.append(
            "\t  { %s }, 0x%02XU, { %s }, 0x%02XU,"
            % (
                hexs(r["nr_ar"]),
                pbits(r["nr_ar_par"]),
                hexs(r["at"]),
                pbits(r["at_par"]),
            )
        )
        out.append(
            "\t  { %s }, { %s }, 0x%02XU },"
            % (hexs(r["read"]), hexs(r["enc"]), pbits(r["enc_par"]))
        )
    out += ["};", "", "#endif", ""]
    return "\n".join(out)


if __name__ == "__main__":
    if "--emit-header" in sys.argv:
        sys.stdout.write(header())
