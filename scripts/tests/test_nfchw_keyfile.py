# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later
"""The local key file is read and written safely, and personal numbers are masked.

Every value here is fake: made-up key patterns, the fixture's all-9 PAN and the public
test-range number 4111 1111 1111 1111.
"""

import importlib
import logging
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from nfchw.rules import Rules, load_toml  # noqa: E402

REPO = Path(__file__).resolve().parents[2]
CFG_DIR = REPO / "scripts" / "hw_replay"
FX = REPO / "mimc" / "tests" / "fixtures"
R = Rules(load_toml(CFG_DIR / "rules.toml"))
EMV = (FX / "emv" / "Emv_visa.nfc").read_text()
REC0 = (
    "Record 0: 70 1C 5A 08"
    + " 99" * 8
    + " 57 10"
    + " 99" * 8
    + " D9 12 31 00 00 00 00 0F"
)
MASKED0 = (
    "Record 0: 70 1C 5A 08 00 00 00 00 00 00 99 99 57 10 00 00 00 00 00 00 99 99"
    " D9 12 31 00 00 00 00 0F"
)
BADGE = {"classic": {"3": "A0A1A2A3A4A5:FFFFFFFFFFFF"}, "pack": "8080"}
ULC = "00112233445566778899AABBCCDDEEFF"
PAN = "4111111111111111"
# Public test-range numbers: 4000 1234 5678 9010 and 4000 0000 0000 0002 (Visa test cards).
P1 = "40 00 12 34 56 78 90 10"
P2 = "40 00 00 00 00 00 00 02"
SECRET = "A1B2C3D4E5F6"


def cards():
    """Imported per test, so a missing function fails each test by name."""
    return importlib.import_module("nfchw.cards")


def git(d: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(d), *args], check=True, capture_output=True)


def repo(d: Path, ignore: bool = True, tmp: bool = True) -> Path:
    """A fresh git repo in `d`; its `.gitignore` holds `keys.local.toml` when `ignore` and
    the temporary name `.keys.local.toml.tmp` when `tmp` too."""
    d.mkdir(parents=True)
    git(d, "init", "-q")
    if ignore:
        names = ["keys.local.toml"] + ([".keys.local.toml.tmp"] if tmp else [])
        (d / ".gitignore").write_text("".join(n + "\n" for n in names))
    return d / "keys.local.toml"


def raises(fn, *args, cls=ValueError, **kw):
    with pytest.raises(cls) as e:
        fn(*args, **kw)
    return e.value


def emv(record: str, gpo: str = "80 06 00 00 08 01 01 00") -> str:
    out = EMV.replace(REC0, record).replace(
        "GPO Response: 80 06 00 00 08 01 01 00", "GPO Response: " + gpo
    )
    assert (record in out) and ("GPO Response: " + gpo in out)
    return out


def gpo_data(value: str) -> str:
    out = EMV.replace("GPO Data: 83 00", "GPO Data: " + value)
    assert "GPO Data: " + value in out
    return out


def nested(n: int) -> str:
    """A `Record 0` line: the fixture PAN in tag 5A under `n` nested 70 templates."""
    body = ["5A", "08"] + ["99"] * 8
    for _ in range(n):
        body = ["70", f"{len(body):02X}"] + body
    return "Record 0: " + " ".join(body)


def o1_record() -> str:
    """The Amex test number 3714 496353 98431: a 6F template
    holding `80` (was 57) with the track 2 data, and a 5A whose digits 8 and 9 are
    swapped."""
    track = "371449635398431" + "D" + "2512201" + "0"
    damaged = "371449653398431" + "F"
    body = "80 0C " + " ".join(track[i : i + 2] for i in range(0, 24, 2))
    body += " 5A 08 " + " ".join(damaged[i : i + 2] for i in range(0, 16, 2))
    return "6F 18 " + body


def record0(text: str) -> str:
    return next(ln for ln in text.split("\n") if ln.startswith("Record 0:"))


def test_keys_file_roundtrip_mode_and_refusals(tmp_path):
    c = cards()
    p = repo(tmp_path / "r")
    c.save_keys(p, "badge", BADGE)
    c.save_keys(p, "other", {"ulpwd": "953F52FF"})
    assert p.stat().st_mode & 0o777 == 0o600
    assert c.load_keys(p) == {"badge": BADGE, "other": {"ulpwd": "953F52FF"}}
    q = repo(tmp_path / "plain", ignore=False)
    e = raises(c.save_keys, q, "badge", BADGE, cls=c.KeysFileError)
    assert str(e) == f"keys file {q} is not ignored by git" and not q.exists()
    git(p.parent, "add", "-f", p.name)
    e = raises(c.save_keys, p, "third", {"pack": "8080"}, cls=c.KeysFileError)
    assert str(e) == f"keys file {p} is tracked by git"
    assert c.load_keys(p) == {"badge": BADGE, "other": {"ulpwd": "953F52FF"}}
    out = tmp_path / "keys.local.toml"
    e = raises(c.save_keys, out, "badge", BADGE, cls=c.KeysFileError)
    assert str(e) == f"keys file {out} is not ignored by git" and not out.exists()
    q2 = repo(tmp_path / "r2")
    assert str(raises(c.save_keys, q2, "Bad Label", BADGE)) == "bad label"
    assert not q2.exists()


def test_save_keys_merges_fields_of_a_label(tmp_path):
    c = cards()
    p = repo(tmp_path / "r")
    c.save_keys(p, "badge", BADGE)
    c.save_keys(p, "badge", {"classic": {"7": ":B0B1B2B3B4B5"}, "ulpwd": "953F52FF"})
    c.save_keys(p, "badge", {})
    want = {"classic": {"3": "A0A1A2A3A4A5:FFFFFFFFFFFF", "7": ":B0B1B2B3B4B5"}}
    assert c.load_keys(p) == {"badge": {**want, "pack": "8080", "ulpwd": "953F52FF"}}
    assert "??" not in p.read_text()


def test_load_keys_refusals(tmp_path):
    c = cards()
    p = repo(tmp_path / "r")
    c.save_keys(p, "badge", BADGE)
    os.chmod(p, 0o644)
    e = raises(c.load_keys, p, cls=c.KeysFileError)
    assert str(e) == f"keys file {p}: mode must be 0600"
    os.chmod(p, 0o600)
    p.write_text('[badge]\nclassic = { "3" = "zz" }\n')
    e = raises(c.load_keys, p, cls=c.KeysFileError)
    assert str(e) == f"keys file {p}: label 'badge': bad value for 'classic'"
    assert "zz" not in str(e)
    assert c.load_keys(tmp_path / "absent.toml") == {}


def test_load_keys_upper_case_regular_file_and_size(tmp_path):
    c = cards()
    p = tmp_path / "keys.local.toml"
    body = '[badge]\nclassic = { "3" = "a0a1a2a3a4a5:" }\nulc = "%s"\npack = "80ab"\n'
    p.write_text(body % ULC.lower())
    os.chmod(p, 0o600)
    assert c.load_keys(p) == {
        "badge": {"classic": {"3": "A0A1A2A3A4A5:"}, "ulc": ULC, "pack": "80AB"}
    }
    pad = 64 * 1024 - len(p.read_bytes())
    p.write_text(body % ULC + "#" * (pad - 1) + "\n")
    assert len(p.read_bytes()) == 64 * 1024 and c.load_keys(p)["badge"]["ulc"] == ULC
    p.write_text(body % ULC + "#" * pad + "\n")
    e = raises(c.load_keys, p, cls=c.KeysFileError)
    assert str(e) == f"keys file {p}: larger than 64 KiB"
    p.write_text(body % ULC)
    link = tmp_path / "link.toml"
    link.symlink_to(p)
    e = raises(c.load_keys, link, cls=c.KeysFileError)
    assert str(e) == f"keys file {link}: not a regular file"
    dangling = tmp_path / "dangling.toml"
    dangling.symlink_to(tmp_path / "nowhere")
    e = raises(c.load_keys, dangling, cls=c.KeysFileError)
    assert str(e) == f"keys file {dangling}: not a regular file"
    e = raises(c.load_keys, tmp_path, cls=c.KeysFileError)
    assert str(e) == f"keys file {tmp_path}: not a regular file"


def test_save_keys_replace(tmp_path):
    c = cards()
    p = repo(tmp_path / "r")
    line = "desfire 00112233445566778899AABBCCDDEEFF app=000001 key=0 type=aes"
    full = {
        "classic": {"3": "A0A1A2A3A4A5:FFFFFFFFFFFF", "7": "B0B1B2B3B4B5:"},
        "ulpwd": "11223344",
        "keys_file": [line],
    }
    c.save_keys(p, "badge", full)
    c.save_keys(p, "other", {"ulpwd": "953F52FF"})
    other = c.load_keys(p)["other"]

    def section(name):  # the text of one label's table
        return re.search(rf"(?ms)^\[{name}\]\n.*?(?=^\[|\Z)", p.read_text())[0]

    other_text = section("other")
    new = {"classic": {"3": "A1B2C3D4E5F6:"}, "keys_file": [line]}
    c.save_keys(p, "badge", new, replace=True)
    assert section("other") == other_text and "A0A1A2A3A4A5" not in p.read_text()
    assert c.load_keys(p) == {"badge": {**new}, "other": other}
    assert p.stat().st_mode & 0o777 == 0o600
    # without `replace` the merge behaviour holds: the stored fields stay
    c.save_keys(p, "badge", {"ulpwd": "55667788"})
    assert c.load_keys(p)["badge"] == {**new, "ulpwd": "55667788"}
    # an unsupported line travels with the entry like in a merge
    kept = "mfp 0011"
    c.save_keys(p, "badge", {"pack": "8080", "unsupported": [kept]}, replace=True)
    assert c.load_keys(p)["badge"] == {"pack": "8080", "unsupported": [kept]}
    assert c.load_keys(p)["other"] == other
    before = p.read_bytes()
    c.save_keys(p, "badge", {}, replace=True)  # an empty entry removes the label
    assert c.load_keys(p) == {"other": other} and p.stat().st_mode & 0o777 == 0o600
    c.save_keys(p, "gone", {}, replace=True)  # nothing to remove: other labels intact
    assert c.load_keys(p) == {"other": other}
    c.save_keys(p, "other", {"classic": {}}, replace=True)  # no content is empty too
    assert c.load_keys(p) == {}
    assert before != p.read_bytes()
    q = tmp_path / "nowhere" / "keys.local.toml"
    q2 = repo(tmp_path / "none")
    c.save_keys(q2, "badge", {}, replace=True)
    assert not q2.exists() and not q.exists()  # replacing nothing creates no file


def test_save_keys_replace_refusals_write_nothing(tmp_path):
    c = cards()
    p = repo(tmp_path / "r")
    c.save_keys(p, "badge", BADGE)
    c.save_keys(p, "other", {"ulpwd": "953F52FF"})
    before = p.read_bytes()
    tmp = p.with_name(".keys.local.toml.tmp")
    bad = [
        {"classic": {"3": ":"}},
        {"classic": {"3": "A0A1A2A3A4A5"}},
        {"classic": {"x": "A0A1A2A3A4A5:"}},
        {"ulpwd": ""},
        {"ulpwd": "1122"},
        {"pack": "zz"},
        {"ulc": "00"},
        {"keys_file": ["bad line"]},
        {"keys_file": "desfire 00"},
        {"nonsense": "1"},
        {"classic": ["3"]},
    ]
    for entry in bad:
        e = raises(c.save_keys, p, "badge", entry, replace=True, cls=c.KeysFileError)
        assert "A0A1A2A3A4A5" not in str(e) and "11223344" not in str(e)
        assert p.read_bytes() == before and not tmp.exists()
    assert str(raises(c.save_keys, p, "Bad Label", {}, replace=True)) == "bad label"
    git(p.parent, "add", "-f", p.name)
    e = raises(c.save_keys, p, "badge", {}, replace=True, cls=c.KeysFileError)
    assert str(e) == f"keys file {p} is tracked by git" and p.read_bytes() == before
    git(p.parent, "rm", "-q", "--cached", p.name)
    tmp.write_text("stale\n")
    e = raises(c.save_keys, p, "badge", {}, replace=True, cls=c.KeysFileError)
    assert str(e) == f"a previous save did not finish: {tmp}"
    assert p.read_bytes() == before and tmp.read_text() == "stale\n"
    tmp.unlink()
    os.chmod(p, 0o644)
    e = raises(c.save_keys, p, "badge", {}, replace=True, cls=c.KeysFileError)
    assert str(e) == f"keys file {p}: mode must be 0600" and p.read_bytes() == before


def test_save_keys_temporary_file(tmp_path):
    c = cards()
    p = repo(tmp_path / "r", tmp=False)
    tmp = p.with_name(".keys.local.toml.tmp")
    e = raises(c.save_keys, p, "badge", BADGE, cls=c.KeysFileError)
    assert str(e) == f"temporary file {tmp} is not ignored by git"
    assert not p.exists() and not tmp.exists()
    q = repo(tmp_path / "s")
    c.save_keys(q, "badge", BADGE)
    before = q.read_bytes()
    qt = q.with_name(".keys.local.toml.tmp")
    qt.write_text("stale\n")
    e = raises(c.save_keys, q, "other", {"ulpwd": "953F52FF"}, cls=c.KeysFileError)
    assert str(e) == f"a previous save did not finish: {qt}"
    assert q.read_bytes() == before and qt.read_text() == "stale\n"


@pytest.mark.parametrize(
    "body, tail",
    [
        ("[badge\n", "not valid TOML"),
        ('["Bad Label"]\npack = "8080"\n', "bad label"),
        ("badge = 3\n", "label 'badge': not a table"),
        ('[badge]\nkey = "8080"\n', "label 'badge': unknown field"),
        ('[badge]\nunsupported = ["mfp 22 33"]\n', "label 'badge': unknown field"),
        ('[badge]\nulc = "0011"\n', "label 'badge': bad value for 'ulc'"),
        ('[badge]\nulpwd = "953F52F"\n', "label 'badge': bad value for 'ulpwd'"),
        ("[badge]\npack = 8080\n", "label 'badge': bad value for 'pack'"),
        (
            '[badge]\nclassic = { "x" = "A0A1A2A3A4A5:" }\n',
            "label 'badge': bad value for 'classic'",
        ),
        (
            '[badge]\nclassic = { "3" = ":" }\n',
            "label 'badge': bad value for 'classic'",
        ),
        (
            '[badge]\nclassic = { "3" = "??:FFFFFFFFFFFF" }\n',
            "label 'badge': bad value for 'classic'",
        ),
        (
            '[badge]\nkeys_file = ["classic A0A1A2A3A4A5"]\n',
            "label 'badge': bad value for 'keys_file'",
        ),
        (
            '[badge]\nkeys_file = ["foo 00"]\n',
            "label 'badge': bad value for 'keys_file'",
        ),
        (
            '[badge]\nkeys_file = ["desfire"]\n',
            "label 'badge': bad value for 'keys_file'",
        ),
        (
            '[badge]\nkeys_file = "desfire 00"\n',
            "label 'badge': bad value for 'keys_file'",
        ),
    ],
)
def test_load_keys_shape_refusals(tmp_path, body, tail):
    c = cards()
    p = tmp_path / "keys.local.toml"
    p.write_text(body)
    os.chmod(p, 0o600)
    assert str(raises(c.load_keys, p, cls=c.KeysFileError)) == f"keys file {p}: {tail}"


def test_keys_file_unsupported_kinds(tmp_path):
    c = cards()
    p = repo(tmp_path / "r")
    lines = ["desfire 00 11", "mfp 22 33", "ulaes 44 55", "desfire 66 77"]
    c.save_keys(p, "card", {"keys_file": lines})
    c.save_keys(p, "card", {"ulc": ULC})
    entry = c.load_keys(p)["card"]
    assert entry == {
        "ulc": ULC,
        "keys_file": ["desfire 00 11", "desfire 66 77"],
        "unsupported": ["mfp 22 33", "ulaes 44 55"],
    }
    assert re.findall(r'"([a-z]+ [0-9 ]+)"', p.read_text()) == lines
    c.save_keys(p, "card", entry)  # a loaded entry saved back keeps every line
    assert c.load_keys(p)["card"] == entry
    for bad in (['desfire 00 "11'], ["classic A0A1A2A3A4A5"], ["desfire 00\n11"]):
        e = raises(c.save_keys, p, "card", {"keys_file": bad}, cls=c.KeysFileError)
        assert str(e) == f"keys file {p}: label 'card': bad value for 'keys_file'"
    e = raises(c.save_keys, p, "card", {"key": "00"}, cls=c.KeysFileError)
    assert str(e) == f"keys file {p}: label 'card': unknown field"
    assert c.load_keys(p)["card"] == entry


def test_mask_personal_emv():
    c = cards()
    masked = c.mask_personal(EMV, R)
    old, new = EMV.split("\n"), masked.split("\n")
    assert len(new) == len(old)
    assert [(a, b) for a, b in zip(old, new) if a != b] == [(REC0, MASKED0)]
    assert c.mask_personal(masked, R) == masked
    classic = (FX / "classic" / "MfClassic_1K_4b.nfc").read_text()
    assert c.mask_personal(classic, R) == classic
    # The check `join(*strip(masked, R), R) == masked` was a
    # spec fact error. strip drops line 3, the device-type comment, because it names ST25TB,
    # which is not in rules.toml [keys.comments].device_type_names: the strip rule drops an
    # unknown comment and join never brings it back. Exactly that line goes, nothing else.
    joined = c.join(*c.strip(masked, R), R).split("\n")
    assert new[2].startswith("# Device type can be ") and ", ST25TB, " in new[2]
    assert joined == new[:2] + new[3:]
    assert record0(c.join(*c.strip(masked, R), R)) == MASKED0


def test_mask_personal_bad_tlv_and_long_length():
    c = cards()
    assert (
        str(raises(c.mask_personal, emv("Record 0: 70 1C 5A"), R))
        == "Record 0: bad TLV"
    )
    long = (
        "Record 0: 70 81 1C 5A 08"
        + " 99" * 8
        + " 57 10"
        + " 99" * 8
        + " D9 12 31 00 00 00 00 0F"
    )
    assert record0(c.mask_personal(emv(long), R)) == (
        "Record 0: 70 81 1C 5A 08 00 00 00 00 00 00 99 99 57 10 00 00 00 00 00 00 99 99"
        " D9 12 31 00 00 00 00 0F"
    )


def test_mask_personal_odd_pan_and_two_byte_tags():
    c = cards()
    rec = (
        "Record 0: 70 1D 9F 08 02 00 01 5A 08"
        + " 99" * 7
        + " 9F 57 0C"
        + " 99" * 7
        + " 9D 12 31 20 1F"
    )
    assert record0(c.mask_personal(emv(rec), R)) == (
        "Record 0: 70 1D 9F 08 02 00 01 5A 08 00 00 00 00 00 09 99 9F"
        " 57 0C 00 00 00 00 00 09 99 9D 12 31 20 1F"
    )


@pytest.mark.parametrize(
    "text, msg",
    [
        (emv("Record 0: 70 05 56 03 42 34 31"), "Record 0: tag 56 is not masked"),
        (emv("Record 0: 70 06 9F 6B 03 41 11 1D"), "Record 0: tag 9F6B is not masked"),
        (emv("Record 0: 70 06 5F 20 03 41 42 43"), "Record 0: tag 5F20 is not masked"),
        (
            emv(REC0, "77 0C 57 0A" + " 99" * 8 + " D9 12"),
            "GPO Response: tag 57 is not masked",
        ),
        (emv(REC0, "80 06 00 00"), "GPO Response: bad TLV"),
        (
            emv("Record 0: 70 0A 57 08" + " 99" * 8),
            "Record 0: tag 57 is not a valid PAN",
        ),
        (
            emv("Record 0: 70 0A 5A 08" + " 99" * 7 + " 9A"),
            "Record 0: tag 5A is not a valid PAN",
        ),
        (
            emv("Record 0: 70 0A 5A 08 9F" + " 99" * 7),
            "Record 0: tag 5A is not a valid PAN",
        ),
        (emv("Record 0: 70 04 5A 02 99 99"), "Record 0: tag 5A is not a valid PAN"),
        # Round 2 (N1, N2): a damaged capture refuses, whatever the fault did to 5A / 57.
        (
            emv("Record 0: 70 0D 5A 0B" + " 99" * 11),
            "Record 0: tag 5A is not a valid PAN",
        ),
        (
            emv("Record 0: 70 08 5A 06" + " 99" * 5 + " 9F"),
            "Record 0: tag 5A is not a valid PAN",
        ),
        (
            emv("Record 0: 70 0D 57 0B" + " 99" * 10 + " D1"),
            "Record 0: tag 57 is not a valid PAN",
        ),
        (emv(f"Record 0: 70 0C 82 0A {P1} 00 00"), "no PAN found to mask"),
        (emv(f"Record 0: 70 0A 80 08 {P1}"), "no PAN found to mask"),
        (emv(f"Record 0: 70 0A 83 08 {P1}"), "no PAN found to mask"),
        (
            emv(REC0.replace("Record 0: 70 1C", "Record 0: 93 1C")),
            "no PAN found to mask",
        ),
        (
            emv("Record 0: 70 0A 5A 03 40 00 12 88 03 34 56 78"),
            "Record 0: tag 5A is not a valid PAN",
        ),
        (
            emv(
                "Record 0: 70 13 57 11 40 00 12 34 D6 78 90 10 D2 51 22 01 00 00 00 00 0F"
            ),
            "Record 0: tag 57 is not a valid PAN",
        ),
        (
            emv(
                f"Record 0: 70 1C 5A 08 {P1} 57 10"
                + " 99" * 8
                + " D9 12 31 00 00 00 00 0F"
            ),
            "tag 57 does not match tag 5A",
        ),
        (
            emv(f"Record 0: 70 16 5A 08 {P1} 82 0A {P1} 00 00"),
            "line 24: PAN digits remain after masking",
        ),
        (
            emv(
                f"Record 0: 70 16 5A 08 {P1} 9F 12 09 "
                + " ".join(f"3{d}" for d in "123456789")
            ),
            "line 24: PAN digits remain after masking",
        ),
        (
            gpo_data("83 04 01 23 45 67").replace(REC0, f"Record 0: 70 0A 5A 08 {P1}"),
            "line 19: PAN digits remain after masking",
        ),
        (
            gpo_data("83 04 12 34 56 78").replace(REC0, f"Record 0: 70 0A 5A 08 {P1}"),
            "line 19: PAN digits remain after masking",
        ),
        (emv("Record 0: 70 80 5A 03 99 99 99 00 00"), "Record 0: bad TLV"),
        (emv("Record 0: 70 1C 5A 08 99 ZZ"), "Record 0: bad TLV"),
        (EMV.replace(REC0, REC0 + " 00"), "Record 0: bad TLV"),
        (
            EMV.replace(REC0, REC0.replace("Record 0", "Record  0")),
            "line 24 is not in the dump format",
        ),
        (
            EMV.replace(REC0, REC0.replace("Record 0", "record 0")),
            "line 24 is not in the dump format",
        ),
        (EMV.replace("Device type: EMV\n", ""), "missing line 'Device type'"),
        (EMV + "Device type: EMV\n", "line 'Device type' appears twice"),
        (
            EMV.replace("Record 0 SFI", "Record 0 SFI\x0b"),
            "character not allowed in a dump",
        ),
        # M1: a tag outside [mask.emv_pan] refuses, a refused tag refuses, a text tag
        # holding 13 digits refuses.
        (
            emv("Record 0: 70 0A 5B 08" + " 99" * 8),
            "Record 0: tag 5B not supported for masking",
        ),
        (
            emv("Record 0: 70 0A D7 08" + " 99" * 8),
            "Record 0: tag D7 not supported for masking",
        ),
        (
            emv("Record 0: 70 0C E1 0A 5A 08" + " 99" * 8),
            "Record 0: tag E1 not supported for masking",
        ),
        (
            emv("Record 0: 70 0C 53 0A 5A 08" + " 99" * 8),
            "Record 0: tag 53 not supported for masking",
        ),
        (
            emv("Record 0: 70 0F 50 0D" + " 39" * 13),
            "Record 0: tag 50 holds a long digit run",
        ),
        (
            emv("Record 0: 70 0B 9F 1F 08" + " 39" * 8),
            "Record 0: tag 9F1F is not masked",
        ),
        (
            emv("Record 0: 70 0B 9F 20 08" + " 99" * 8),
            "Record 0: tag 9F20 is not masked",
        ),
        (
            gpo_data("83 00 5B 08" + " 99" * 8),
            "GPO Data: tag 5B not supported for masking",
        ),
        (
            EMV.replace("50 04 56 49 53 41", "5B 04 99 99 99 99"),
            "Application FCI: tag 5B not supported for masking",
        ),
        (
            EMV.replace(
                "4F 07 A0 00 00 00 03 10 10 87", "5A 07 99 99 99 99 99 99 9F 87"
            ),
            "PPSE FCI: tag 5A is not masked",
        ),
        (emv(nested(17)), "Record 0: bad TLV"),
        (
            emv(f"Record 0: 70 0A 5A 08 {P1}").replace(
                "UID: 08 B2 C4 D6", "UID: 12 34 56 78"
            ),
            "line 6: PAN digits remain after masking",
        ),
        (
            emv(f"Record 0: 70 0A 5A 08 {P1}") + "# note 0123456789\n",
            "line 25: PAN digits remain after masking",
        ),
        (
            gpo_data("83 03 12 34 56").replace(REC0, f"Record 0: 70 0A 5A 08 {P1}"),
            "line 19: PAN digits remain after masking",
        ),
        # With the test number's digits: a damaged
        # 57 whose first D comes early; the 6-digit probe finds the PAN digits after it.
        (
            emv("Record 0: 70 11 57 0F 40 00 12 34 56 78 D9 01 23 45 62 81 00 00 0F"),
            "line 24: PAN digits remain after masking",
        ),
        # Round 3 (O1): the 57 tag byte damaged into a kept tag (80) while the 5A value
        # is damaged too (two digits swapped, so no 8-digit window of it is the real PAN):
        # (f) track 2 data outside tag 57 refuses.
        (
            emv("Record 0: " + o1_record()),
            "Record 0: track 2 data outside tag 57",
        ),
        # (e) after the first D, a 57 holds YYMM and a three-digit service code.
        (
            emv("Record 0: 70 0F 57 0D" + " 99" * 8 + " D2 51 2F 00 00"),
            "Record 0: tag 57 is not a valid track 2",
        ),
        (
            emv("Record 0: 70 0F 57 0D" + " 99" * 8 + " D2 51 2A 01 00"),
            "Record 0: tag 57 is not a valid track 2",
        ),
        # (f) at the odd nibble alignment in a kept value, in a header line, in a comment.
        (
            emv("Record 0: 70 0F 8C 0D F4 00 01 23 45 67 89 01 0D 25 12 20 1F"),
            "Record 0: track 2 data outside tag 57",
        ),
        (
            EMV.replace(
                "Application AID: A0 00 00 00 03 10 10",
                "Application AID: 40 00 12 34 56 78 90 10 D2 51 22 01",
            ),
            "line 17: track 2 data outside tag 57",
        ),
        (EMV + "# 4000123456789010D2512\n", "line 25: track 2 data outside tag 57"),
        # M2: a line or Device type the EMV serializer does not write refuses.
        (
            EMV + "Record 0 Data: 5A 08" + " 99" * 8 + "\n",
            "line 25 is not in the dump format",
        ),
        (
            EMV + "Records 0: 5A 08" + " 99" * 8 + "\n",
            "line 25 is not in the dump format",
        ),
        (
            EMV + "Record A: 5A 08" + " 99" * 8 + "\n",
            "line 25 is not in the dump format",
        ),
        (EMV + "70 0A 5A 08" + " 99" * 8 + "\n", "line 25 is not in the dump format"),
        (
            EMV.replace("UID: 08 B2 C4 D6", "UID: 08 B2 Record 0: 5A 08" + " 99" * 8),
            "line 6 is not in the dump format",
        ),
        (
            EMV.replace("Device type: EMV", "Device type: emv"),
            "line 'Device type' is not in the dump format",
        ),
        (
            EMV.replace("Device type: EMV", "Device type: EMV2"),
            "line 'Device type' is not in the dump format",
        ),
        (
            EMV.replace("Device type: EMV", "Device type: E MV"),
            "line 'Device type' is not in the dump format",
        ),
    ],
    ids=lambda v: v if "\n" not in v else "dump",
)
def test_mask_personal_refusals(text, msg):
    assert str(raises(cards().mask_personal, text, R)) == msg


def test_mask_personal_limits_that_pass():
    """12 digits in a text tag, 16 nested templates, a kept text tag, comment and blank
    lines (left to strip) all pass; only the PAN changes."""
    c = cards()
    rec = "Record 0: 70 18 50 0C" + " 31" * 12 + " 5A 08" + " 99" * 8
    out = "Record 0: 70 18 50 0C" + " 31" * 12 + " 5A 08" + " 00" * 6 + " 99" * 2
    assert record0(c.mask_personal(emv(rec), R)) == out
    # The masked digits themselves are not a leak: a PAN with six zeros in a row masks
    # when no other run of six zeros is in the dump. Every A0 00 00 00 0x AID holds one, so
    # beside it such a PAN (the test number 4000 0000 0000 0002) is refused: accepted as
    # fail closed. Here an AID with no such run.
    rec = f"Record 0: 70 0A 5A 08 {P2}"
    text = emv(rec).replace("A0 00 00 00 03 10 10", "A0 00 01 52 30 10 10")
    out = "Record 0: 70 0A 5A 08" + " 00" * 7 + " 02"
    assert record0(c.mask_personal(text, R)) == out
    msg = "line 16: PAN digits remain after masking"
    assert str(raises(c.mask_personal, emv(rec), R)) == msg
    # A track 2 shape inside a kept value (not at its start) passes: a certificate holds
    # one at some offset in about 3 % of cards.
    rec = (
        REC0.replace("Record 0: 70 1C", "Record 0: 70 2A")
        + " 90 0C AB CD "
        + P1
        + " D2 51"
    )
    out = (
        MASKED0.replace("Record 0: 70 1C", "Record 0: 70 2A")
        + " 90 0C AB CD "
        + P1
        + " D2 51"
    )
    assert record0(c.mask_personal(emv(rec), R)) == out
    # 12 and 19 digits are PANs (5A: 6 bytes; 10 bytes with the F pad; 57 before its D).
    for rec, out in (
        ("70 08 5A 06" + " 99" * 6, "70 08 5A 06" + " 00" * 4 + " 99" * 2),
        ("70 0C 5A 0A" + " 99" * 9 + " 9F", "70 0C 5A 0A" + " 00" * 7 + " 09 99 9F"),
        (
            "70 10 57 0E" + " 99" * 9 + " 9D 25 12 20 1F",
            "70 10 57 0E" + " 00" * 7 + " 09 99 9D 25 12 20 1F",
        ),
    ):
        assert (
            record0(c.mask_personal(emv("Record 0: " + rec), R)) == "Record 0: " + out
        )
    # 5 digits of the PAN elsewhere are below the 6-digit probe.
    rec = f"Record 0: 70 0A 5A 08 {P1}"
    text = gpo_data("83 03 12 34 5F").replace(REC0, rec)
    assert (
        record0(c.mask_personal(text, R))
        == "Record 0: 70 0A 5A 08" + " 00" * 6 + " 90 10"
    )
    masked = nested(16).replace(" 99" * 8, " 00" * 6 + " 99" * 2)
    assert record0(c.mask_personal(emv(nested(16)), R)) == masked
    text = EMV + "# a note\n\n"
    assert c.mask_personal(text, R) == c.mask_personal(EMV, R) + "# a note\n\n"


def test_mask_personal_rules_table():
    t = R.data["mask"]["emv_pan"]
    assert list(R.data["mask"]) == ["emv_pan"]
    assert (t["device_types"], t["key_regex"], t["tags"], t["keep_last"]) == (
        ["EMV"],
        ["Record \\d+"],
        ["5A", "57"],
        4,
    )
    assert t["refuse"] == ["56", "9F6B", "9F1F", "9F20", "5F20"]
    assert t["tlv_lines"] == ["PPSE FCI", "Application FCI", "GPO Data", "GPO Response"]
    assert (t["text"], t["text_digits_max"]) == (["50", "9F12", "5F2D"], 12)
    assert t["probe_digits"] == 6


@pytest.mark.parametrize(
    "change",
    [
        None,
        {"tags": ["5A", "5B"]},
        {"keep_last": -1},
        {"text_digits_max": True},
        {"x": 1},
        {"text": ["50", "9F99"]},
        {"keep": R.data["mask"]["emv_pan"]["keep"] + ["56"]},
        {"refuse": ["5A"]},
        {"keep": R.data["mask"]["emv_pan"]["keep"] + ["5"]},
        {"line_regex": ["("]},
        {"lines": "UID"},
    ],
)
def test_mask_personal_rules_refusals(change):
    data = {k: v for k, v in R.data.items() if k != "mask"}
    msg = "rules.toml has no [mask] table"
    if change is not None:
        data["mask"] = {"emv_pan": {**R.data["mask"]["emv_pan"], **change}}
        msg = "rules.toml [mask.emv_pan] is malformed"
    assert str(raises(cards().mask_personal, EMV, Rules(data))) == msg


def test_no_secret_in_messages_or_output(tmp_path, capsys, caplog):
    caplog.set_level(logging.DEBUG)
    c = cards()
    errs = []

    def catch(fn, *args):
        with pytest.raises(ValueError) as e:
            fn(*args)
        errs.append(e.value)

    p = repo(tmp_path / "r")
    for body in (
        f'[badge]\nclassic = {{ "3" = "{SECRET}:zz" }}\n',
        f'[badge]\nkeys_file = ["classic {SECRET}"]\n',
        f'[badge]\nulpwd = "{SECRET}"\n',
        f'["{SECRET}"]\npack = "8080"\n',
        f'[badge]\n{SECRET} = "8080"\n',
        f"{SECRET} = [\n",
    ):
        p.write_text(body)
        os.chmod(p, 0o600)
        catch(c.load_keys, p)
    os.chmod(p, 0o644)
    catch(c.load_keys, p)
    p.unlink()
    catch(c.save_keys, p, "badge", {"ulpwd": SECRET})
    catch(c.save_keys, p, SECRET, {"ulpwd": "953F52FF"})
    catch(c.save_keys, p, "badge", {SECRET: "00"})
    t = repo(tmp_path / "t", tmp=False)
    catch(c.save_keys, t, "badge", {"classic": {"3": SECRET + ":"}})
    t.with_name(".keys.local.toml.tmp").write_text(SECRET)
    catch(c.save_keys, t, "badge", {"classic": {"3": SECRET + ":"}})
    catch(
        c.save_keys,
        tmp_path / "keys.local.toml",
        "badge",
        {"classic": {"3": SECRET + ":"}},
    )
    c.save_keys(p, "badge", {"classic": {"3": SECRET + ":" + SECRET}})
    assert c.load_keys(p)["badge"]["classic"]["3"] == SECRET + ":" + SECRET
    git(p.parent, "add", "-f", p.name)
    catch(c.save_keys, p, "badge", {"classic": {"3": SECRET + ":"}})
    sp = " ".join(PAN[i : i + 2] for i in range(0, 16, 2))
    for rec, gpo in (
        (f"Record 0: 70 1C 5A 08 {sp[:11]}", None),
        (f"Record 0: 70 0B 9F 6B 08 {sp}", None),
        (f"Record 0: 70 0A 57 08 {sp}", None),
        (f"Record 0: 70 0A 5A 08 {sp[:-2]}AB", None),
        (REC0, f"77 0A 57 08 {sp}"),
        (f"Record 0: 70 0A 5B 08 {sp}", None),
        (f"Record 0: 70 0C 53 0A 5A 08 {sp}", None),
        ("Record 0: 70 12 50 10 " + " ".join(f"3{d}" for d in PAN), None),
        (f"Record 0: 70 0C 82 0A {sp} 00 00", None),
        (f"Record 0: 70 16 5A 08 {sp} 82 0A {sp} 00 00", None),
        (f"Record 0: 70 1C 5A 08 {sp} 57 10 {P1} D9 12 31 00 00 00 00 0F", None),
        (
            f"Record 0: 70 13 57 11 {sp[:11]} D1 11 11 11 D2 51 22 01 00 00 00 00 0F",
            None,
        ),
    ):
        catch(c.mask_personal, emv(rec, gpo) if gpo else emv(rec), R)
    good = f"Record 0: 70 1C 5A 08 {sp} 57 10 {sp} D9 12 31 00 00 00 00 0F"
    assert record0(c.mask_personal(emv(good), R)) == (
        "Record 0: 70 1C 5A 08 00 00 00 00 00 00 11 11 57 10 00 00 00 00 00 00 11 11"
        " D9 12 31 00 00 00 00 0F"
    )
    assert len(errs) == 26
    out = capsys.readouterr()
    texts = [t for e in errs for t in (str(e), repr(e))] + [
        out.out,
        out.err,
        caplog.text,
    ]
    runs = {PAN[i : i + 4] for i in range(len(PAN) - 3)}
    for t in texts:
        t = t.replace(str(tmp_path), "<tmp>")
        flat = re.sub(r"\s", "", t)
        assert "A1B2" not in flat.upper(), t
        assert not any(r in flat for r in runs), t
    for e in errs:
        assert e.__cause__ is None and e.__context__ is None, e
