# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later
"""Every NFC-A fixture carries an ATQA a reader can accept (ISO/IEC 14443-3 6.5.2.1).

The first SENS_RES byte on air has exactly one bit-frame SDD bit (b5..b1) and UID-size bits
(b8b7) that match the UID length. Files of Version > 2 store the ATQA MSB first (`00 44` is
44 00 on air; mimc/src/protocols/iso14443_3a/iso14443_3a_file.c). A fixture without an SDD bit
is presented as is by the NFCT and the ST25R and read by our RAW poller, but the PN7160 neither
accepts it as a card identity (the driver checks it) nor, as a reader, finds such a card: on the
bench Emv_visa.nfc (ATQA `04 00`, air 00 04) was "No card found" both ways (2026-11-17).
"""

from pathlib import Path

import pytest

FIX = Path(__file__).resolve().parents[2] / "mimc" / "tests" / "fixtures"
SIZE_BITS = {4: 0x00, 7: 0x40, 10: 0x80}


def header(path):
    v, uid, atqa, dev = None, None, None, None
    for ln in path.read_text(errors="replace").splitlines():
        k, _, val = ln.partition(":")
        val = val.strip()
        if k == "Device type" and dev is None:
            dev = val
        if k == "Version" and v is None:
            v = int(val)
        elif k == "UID" and uid is None:
            uid = val.split()
        elif k == "ATQA" and atqa is None:
            atqa = [int(x, 16) for x in val.split()]
    return v, uid, atqa, dev


FILES = sorted(p for p in FIX.rglob("*.nfc") if header(p)[2] is not None)


@pytest.mark.parametrize("path", FILES, ids=lambda p: str(p.relative_to(FIX)))
def test_fixture_atqa_is_valid_on_air(path):
    rel = str(path.relative_to(FIX))
    v, uid, atqa, _dev = header(path)
    air0 = atqa[1] if (v or 0) > 2 else atqa[0]
    sdd = air0 & 0x1F
    ok = (
        sdd != 0
        and (sdd & (sdd - 1)) == 0
        and (
            uid is None
            or len(uid) not in SIZE_BITS
            or (air0 & 0xC0) == SIZE_BITS[len(uid)]
        )
    )
    assert ok, f"{rel}: first SENS_RES byte on air {air0:02X} (SDD bits {sdd:05b})"
