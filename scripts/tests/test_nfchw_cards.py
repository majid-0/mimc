# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later
"""Key bytes are stripped from a card dump and joined back.

Every key in this file is a fake or a documented sample value: the FF.. transport key of the
shipped fixtures, the fixture's own sample password, or a made-up pattern.
"""

import hashlib
import importlib
import logging
import re
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from nfchw.diff import parse_nfc  # noqa: E402
from nfchw.rules import Rules, load_toml  # noqa: E402

REPO = Path(__file__).resolve().parents[2]
CFG_DIR = REPO / "scripts" / "hw_replay"
FX = REPO / "mimc" / "tests" / "fixtures"
R = Rules(load_toml(CFG_DIR / "rules.toml"))


def cards():
    """Imported per test, so a missing module fails each test by name."""
    return importlib.import_module("nfchw.cards")


def read(rel: str) -> str:
    return (FX / rel).read_text()


def set_line(text: str, key: str, value: str) -> str:
    out, n = re.subn(rf"(?m)^{re.escape(key)}: .*$", f"{key}: {value}", text)
    assert n == 1, key
    return out


def line(text: str, key: str) -> str:
    m = re.search(rf"(?m)^{re.escape(key)}: (.*)$", text)
    assert m, key
    return m.group(1)


FF_KEYS = "FFFFFFFFFFFF:FFFFFFFFFFFF"


def known_only(text: str) -> str:
    """`text` without the comment lines this stack's serializers do not write (review E3:
    strip drops them; join does not bring them back)."""
    kc = R.keys_cfg["comments"]
    names = "|".join(re.escape(n) for n in kc["device_type_names"])
    dev = re.compile(rf"# Device type can be (?:{names})(?:, (?:{names}))*")
    exact = {"# " + c for c in kc["exact"]}
    lines = re.split(r"\r\n|\r|\n", text)
    # Review F2: a FeliCa `Directory Tree:` block (the line and the colon-less lines after it,
    # up to a blank or `key: value` line) is dropped too.
    tree, inside = set(), False
    if re.search(r"(?m)^Device type: FeliCa$", text):
        for i, ln in enumerate(lines):
            s = ln.strip()
            if s.startswith("#"):
                continue
            if not s:
                inside = False
            elif ":" in s:
                inside = s.split(":", 1)[0].strip() == "Directory Tree"
            if inside:
                tree.add(i)
    return "\n".join(
        ln
        for i, ln in enumerate(lines)
        if i not in tree
        and (
            not ln.strip().startswith("#")
            or ln.rstrip() in exact
            or dev.fullmatch(ln.rstrip())
        )
    )


def test_keys_for_unchanged_by_data_layout():
    want = {
        "classic/MfClassic_1K_4b.nfc": [("classic", "FFFFFFFFFFFF")],
        "classic/MfClassic_4K_4b.nfc": [("classic", "FFFFFFFFFFFF")],
        "classic/MfClassic_Mini_4b.nfc": [("classic", "FFFFFFFFFFFF")],
        "ultralight/Ntag213_locked.nfc": [("ulpwd", "953F52FF")],
        "ultralight/Ultralight_C.nfc": [("ulc", "0" * 32)],
    }
    for rel, keys in want.items():
        assert R.keys_for(parse_nfc(read(rel))) == keys, rel
    got = tuple(R.trailer_block(s) for s in (0, 1, 31, 32, 33, 39))
    assert got == (3, 7, 127, 143, 159, 255)


def test_strip_classic_1k():
    c = cards()
    text = read("classic/MfClassic_1K_4b.nfc")
    public, secrets = c.strip(text, R)
    assert line(public, "Block 3") == (
        "?? ?? ?? ?? ?? ?? FF 07 80 69 ?? ?? ?? ?? ?? ??"
    )
    a, b = known_only(text).split("\n"), public.split("\n")
    assert len(a) == len(b)
    changed = [a[i].split(":")[0] for i in range(len(a)) if a[i] != b[i]]
    assert changed == [f"Block {4 * s + 3}" for s in range(16)]
    assert secrets == {"classic": {str(4 * s + 3): FF_KEYS for s in range(16)}}

    _, s4k = c.strip(read("classic/MfClassic_4K_4b.nfc"), R)
    assert len(s4k["classic"]) == 40
    assert "143" in s4k["classic"] and "255" in s4k["classic"]
    assert set(s4k) == {"classic"}
    _, smini = c.strip(read("classic/MfClassic_Mini_4b.nfc"), R)
    assert smini == {"classic": {b: FF_KEYS for b in ("3", "7", "11", "15", "19")}}


def test_strip_ntag_password_and_pack():
    c = cards()
    text = set_line(read("ultralight/Ntag213_locked.nfc"), "Page 44", "80 80 12 34")
    public, secrets = c.strip(text, R)
    assert line(public, "Page 43") == "00 00 00 00"
    assert line(public, "Page 44") == "00 00 12 34"
    assert secrets == {"ulpwd": "953F52FF", "pack": "8080"}
    plain = read("ultralight/Ntag215.nfc")
    assert c.strip(plain, R) == (known_only(plain), {})


def test_strip_ulc_key_pages():
    c = cards()
    text = read("ultralight/Ultralight_C.nfc")
    for i, v in enumerate(["00 11 22 33", "44 55 66 77", "88 99 AA BB", "CC DD EE FF"]):
        text = set_line(text, f"Page {44 + i}", v)
    public, secrets = c.strip(text, R)
    assert secrets == {"ulc": "00112233445566778899AABBCCDDEEFF"}
    for p in range(44, 48):
        assert line(public, f"Page {p}") == "00 00 00 00"


NOT_STRIPPED = {
    "classic/MfClassic_1K_4b.nfc",
    "classic/MfClassic_1K_7b.nfc",
    "classic/MfClassic_1K_partial.nfc",
    "classic/MfClassic_4K_4b.nfc",
    "classic/MfClassic_Mini_4b.nfc",
    "flipper_ours/MfClassic_1K_4b.nfc",
    "flipper_ours/MfClassic_1K_7b.nfc",
    "flipper_ours/MfClassic_2K_4b.nfc",
    "flipper_ours/MfClassic_2K_7b.nfc",
    "flipper_ours/MfClassic_4K_4b.nfc",
    "flipper_ours/MfClassic_4K_7b.nfc",
    "flipper_ours/MfClassic_Mini_4b.nfc",
    "flipper_ours/MfClassic_Mini_7b.nfc",
    "ultralight/Ntag213_locked.nfc",
    "flipper_ours/Ntag213_locked.nfc",
    # UL EV1 and NTAG I2C Plus carry a PWD / PACK too.
    "ultralight/Ultralight_11.nfc",
    "ultralight/Ultralight_21.nfc",
    "flipper_ours/Ultralight_11.nfc",
    "flipper_ours/Ultralight_21.nfc",
    "flipper_ours/MfUltralight_NTAG_I2C_Plus_2K.nfc",
}


# Review C2 (2026-11-21): fixtures strip refuses (the secret kind is not stripped here).
SLIX_MSG = "SLIX passwords are not supported for stripping"
CK_MSG = "FeliCa card key is not supported for stripping"
REFUSED = {
    "slix/Slix_protected.nfc": SLIX_MSG,
    "slix/Slix2_privacy.nfc": SLIX_MSG,
    "flipper_ours/Slix_cap_accept_all_pass.nfc": SLIX_MSG,
    "flipper_ours/Slix_cap_default.nfc": SLIX_MSG,
    "flipper_ours/Slix_cap_missed.nfc": SLIX_MSG,
    "felica/Felica_lite_v4.nfc": CK_MSG,
    "flipper_ours/Felica.nfc": CK_MSG,
}


def test_strip_join_roundtrip_all_fixtures():
    c = cards()
    files = sorted(FX.rglob("*.nfc"))
    assert len(files) >= 50
    unstripped = set()
    for f in files:
        rel = f.relative_to(FX).as_posix()
        t = f.read_text()
        if rel in REFUSED:
            with pytest.raises(ValueError) as e:
                c.strip(t, R)
            assert str(e.value) == REFUSED[rel], rel
            assert c.is_stripped(t, R) is False, rel
            continue
        public, secrets = c.strip(t, R)
        assert c.join(public, secrets, R) == known_only(t), rel
        assert c.is_stripped(public, R), rel
        assert c.strip(public, R) == (public, {}), rel  # idempotent
        if known_only(t) != t:
            assert c.is_stripped(t, R) is False, rel
        if not c.is_stripped(known_only(t), R):
            unstripped.add(rel)
    assert unstripped == NOT_STRIPPED

    zero = set_line(
        read("classic/MfClassic_1K_4b.nfc"),
        "Block 7",
        "00 00 00 00 00 00 FF 07 80 69 00 00 00 00 00 00",
    )
    public, secrets = c.strip(zero, R)
    assert line(public, "Block 7") == "?? ?? ?? ?? ?? ?? FF 07 80 69 ?? ?? ?? ?? ?? ??"
    assert secrets["classic"]["7"] == "000000000000:000000000000"
    assert c.join(public, secrets, R) == known_only(zero)

    partial = read("classic/MfClassic_1K_partial.nfc")
    public, secrets = c.strip(partial, R)
    assert c.join(public, secrets, R) == known_only(partial)
    assert all("??" not in v for v in secrets["classic"].values())
    assert re.fullmatch(r"[0-9A-F]{12}:", secrets["classic"]["7"])

    # Other line endings come back normalised to LF.
    crlf = read("classic/MfClassic_Mini_4b.nfc").replace("\n", "\r\n")
    assert c.join(*c.strip(crlf, R), R) == known_only(crlf.replace("\r\n", "\n"))
    # None means the shipped rules.
    assert c.is_stripped(read("classic/MfClassic_1K_4b.nfc")) is False
    assert c.is_stripped(public) is True


def _unused_bytes(text: str, n: int) -> list[str]:
    used = {
        tok.upper()
        for k, v in parse_nfc(text)
        for tok in v.split()
        if re.fullmatch(r"[0-9A-Fa-f]{2}", tok)
    }
    free = [f"{i:02X}" for i in range(256) if f"{i:02X}" not in used]
    assert len(free) >= n
    return free[:n]


def _value_tokens(text: str) -> set[str]:
    return {
        tok
        for k, v in parse_nfc(text)
        if re.fullmatch(r"(Block|Page) \d+", k)
        for tok in v.split()
    }


def test_stripped_dump_holds_no_secret_byte():
    """Each key, password and PACK byte is a marker found nowhere else in the dump."""
    c = cards()
    # Classic: the same 12 marker bytes in every trailer's key A and key B.
    text = read("classic/MfClassic_4K_4b.nfc")
    mk = _unused_bytes(text, 12)
    for s in range(40):
        blk = f"Block {R.trailer_block(s)}"
        acc = line(text, blk).split()[6:10]
        text = set_line(text, blk, " ".join(mk[:6] + acc + mk[6:]))
    public, secrets = c.strip(text, R)
    assert not set(mk) & _value_tokens(public)
    assert len(secrets["classic"]) == 40
    assert c.join(public, secrets, R) == known_only(text)

    # NTAG: PWD page and the two PACK bytes.
    text = read("ultralight/Ntag213_locked.nfc")
    mk = _unused_bytes(text, 6)
    text = set_line(text, "Page 43", " ".join(mk[:4]))
    text = set_line(text, "Page 44", " ".join(mk[4:] + ["00", "00"]))
    public, secrets = c.strip(text, R)
    assert not set(mk) & _value_tokens(public)
    assert set(secrets) == {"ulpwd", "pack"}
    assert c.join(public, secrets, R) == known_only(text)

    # UL-C: the four key pages.
    text = read("ultralight/Ultralight_C.nfc")
    mk = _unused_bytes(text, 16)
    for i in range(4):
        text = set_line(text, f"Page {44 + i}", " ".join(mk[4 * i : 4 * i + 4]))
    public, secrets = c.strip(text, R)
    assert not set(mk) & _value_tokens(public)
    assert set(secrets) == {"ulc"}
    assert c.join(public, secrets, R) == known_only(text)


def test_sha256_of():
    c = cards()
    path = FX / "classic" / "MfClassic_1K_4b.nfc"
    assert c.sha256_of(path) == hashlib.sha256(path.read_bytes()).hexdigest()


def test_join_wrong_block_and_bad_shape():
    c = cards()
    public, _ = c.strip(read("classic/MfClassic_1K_4b.nfc"), R)
    with pytest.raises(ValueError) as e:
        c.join(public, {"classic": {"4": FF_KEYS}}, R)
    assert str(e.value) == "secret for block 4 does not fit this card"
    ulc, _ = c.strip(read("ultralight/Ultralight_C.nfc"), R)
    with pytest.raises(ValueError) as e:
        c.join(ulc, {"ulc": "xyz"}, R)
    assert str(e.value) == "bad secrets entry 'ulc'"


# (secrets, text file, exact message) for every other join error
C1K, N213, N215, ULC = (
    "classic/MfClassic_1K_4b.nfc",
    "ultralight/Ntag213_locked.nfc",
    "ultralight/Ntag215.nfc",
    "ultralight/Ultralight_C.nfc",
)
BAD_C = "bad secrets entry 'classic'"
JOIN_ERRORS = [
    ({"classic": {"3": "FFFFFFFFFFFF"}}, C1K, BAD_C),
    ({"classic": {"3": ":"}}, C1K, BAD_C),
    ({"classic": {"x": FF_KEYS}}, C1K, BAD_C),
    ({"classic": []}, C1K, BAD_C),
    ({"pack": "80"}, N213, "bad secrets entry 'pack'"),
    ({"ulpwd": 5}, N213, "bad secrets entry 'ulpwd'"),
    ({"classic": {"64": FF_KEYS}}, C1K, "secret for block 64 does not fit this card"),
    ({"ulc": "0" * 32}, C1K, "secret 'ulc' does not fit this card"),
    ({"ulpwd": "11223344"}, ULC, "secret 'ulpwd' does not fit this card"),
    ({"pack": "1122"}, N215, None),
    ({"other": "1122"}, N215, "unknown secrets entry"),
    ("1122", N215, "bad secrets"),
]


@pytest.mark.parametrize("secrets,rel,msg", JOIN_ERRORS)
def test_join_errors(secrets, rel, msg):
    c = cards()
    public, _ = c.strip(read(rel), R)
    if msg is None:
        # A PACK into a page that already holds one (an unstripped dump) does not fit.
        public = set_line(public, "Page 134", "11 22 00 00")
        msg = "secret 'pack' does not fit this card"
    with pytest.raises(ValueError) as e:
        c.join(public, secrets, R)
    assert str(e.value) == msg
    assert e.value.__cause__ is None and e.value.__context__ is None


def test_join_into_unstripped_or_missing_trailer():
    c = cards()
    text = read("classic/MfClassic_1K_4b.nfc")
    with pytest.raises(ValueError) as e:
        c.join(text, {"classic": {"3": FF_KEYS}}, R)
    assert str(e.value) == "secret for block 3 does not fit this card"
    # A missing trailer row is refused by strip and join (every row, in order).
    gone = re.sub(r"(?m)^Block 7: .*\n", "", c.strip(text, R)[0])
    with pytest.raises(ValueError) as e:
        c.join(gone, {"classic": {"7": FF_KEYS}}, R)
    assert str(e.value) == "missing line 'Block 7'"
    with pytest.raises(ValueError) as e:
        c.strip(re.sub(r"(?m)^Block 7: .*\n", "", text), R)
    assert str(e.value) == "missing line 'Block 7'"


# (edit of a dump, exact strip message)
TRAILER = "FF FF FF FF FF FF FF 07 80 69 FF FF FF FF FF FF"
STRIP_ERRORS = [
    (("Block 3", "FF FF FF ?? " + TRAILER[12:]), "block 3 is malformed"),
    (("Block 3", TRAILER[:-3]), "block 3 is malformed"),
    (("Mifare Classic type", "8K"), "unknown Mifare Classic type"),
    (("dup", f"Block 3: {TRAILER}"), "line 'Block 3' appears twice"),
]


@pytest.mark.parametrize("edit,msg", STRIP_ERRORS)
def test_strip_errors(edit, msg):
    c = cards()
    text = read("classic/MfClassic_1K_4b.nfc")
    key, value = edit
    text = text + value + "\n" if key == "dup" else set_line(text, key, value)
    with pytest.raises(ValueError) as e:
        c.strip(text, R)
    assert str(e.value) == msg
    assert e.value.__cause__ is None and e.value.__context__ is None
    # Fail closed: a dump strip cannot handle is never reported as stripped.
    assert c.is_stripped(text, R) is False


def test_strip_ul_page_malformed():
    c = cards()
    text = set_line(read("ultralight/Ntag213_locked.nfc"), "Page 43", "95 3F 52")
    with pytest.raises(ValueError) as e:
        c.strip(text, R)
    assert str(e.value) == "page 43 is malformed"
    assert e.value.__cause__ is None and e.value.__context__ is None
    assert c.is_stripped(text, R) is False


SECRET = "A1B2C3D4E5F6"


def _runs(s: str) -> list[str]:
    return [s[i : i + 2] for i in range(0, len(s), 2)]


def test_no_key_byte_in_any_message(caplog, capsys):
    c = cards()
    caplog.set_level(logging.DEBUG)
    text = read("classic/MfClassic_1K_4b.nfc")
    spaced = " ".join(_runs(SECRET))
    keyed = set_line(text, "Block 3", f"{spaced} FF 07 80 69 {spaced}")
    public, secrets = c.strip(keyed, R)
    assert c.join(public, secrets, R) == known_only(keyed)
    assert c.is_stripped(public, R) and not c.is_stripped(keyed, R)

    errors = []
    calls = [
        lambda: c.join(public, {"classic": {"4": f"{SECRET}:{SECRET}"}}, R),
        lambda: c.join(public, {"classic": {"3": SECRET}}, R),
        lambda: c.join(keyed, {"classic": {"3": f"{SECRET}:"}}, R),
        lambda: c.join(public, {"ulc": SECRET}, R),
        lambda: c.join(public, {SECRET: SECRET}, R),
        lambda: c.join(public, {"classic": {SECRET: SECRET}}, R),
        lambda: c.strip(
            set_line(keyed, "Block 3", f"A1 B2 ?? D4 E5 F6 FF 07 80 69 {spaced}"), R
        ),
    ]
    for call in calls:
        with pytest.raises(ValueError) as e:
            call()
        assert e.value.__cause__ is None and e.value.__context__ is None
        errors += [str(e.value), repr(e.value)]
    out = capsys.readouterr()
    blob = "\n".join(errors + [out.out, out.err, caplog.text])
    for run in _runs(SECRET):
        assert run not in blob.upper(), run
    assert "A1B2" not in blob.upper()


# (fixture, type line edit or None, PWD page, PACK page): every type of `[keys.ulpwd]` added by
# the 2026-11-21 change; PWD = CFG0 + 2, PACK = CFG0 + 3 (mf_ultralight.c type_info).
PWD_TYPES = [
    ("ultralight/Ultralight_11.nfc", None, 18, 19),
    ("ultralight/Ultralight_21.nfc", None, 39, 40),
    ("ultralight/Ntag213_locked.nfc", ("Device type", "NTAG213F"), 43, 44),
    ("ultralight/Ntag215.nfc", ("Device type", "NTAG215F"), 133, 134),
    ("ultralight/Ntag216.nfc", ("Device type", "NTAG216F"), 229, 230),
    ("flipper_ours/MfUltralight_NTAG_I2C_Plus_2K.nfc", None, 229, 230),
    (
        "flipper_ours/MfUltralight_NTAG_I2C_Plus_2K.nfc",
        ("NTAG/Ultralight type", "NTAG I2C Plus 1K"),
        229,
        230,
    ),
]


@pytest.mark.parametrize("rel,edit,pwd,pack", PWD_TYPES)
def test_strip_join_password_per_type(rel, edit, pwd, pack):
    c = cards()
    text = read(rel)
    if edit:
        text = set_line(text, *edit)
    if edit and edit[1] == "NTAG I2C Plus 1K":
        # a 236-page card built from the 2K fixture (Pages total must match the type, G3)
        text = set_line(text, "Pages total", "236")
        text = re.sub(
            r"(?m)^Page (23[6-9]|2[4-9][0-9]|[3-9][0-9][0-9]): .*\n", "", text
        )
    text = set_line(text, f"Page {pwd}", "11 22 33 44")
    tail = line(text, f"Page {pack}").split()[2:]
    text = set_line(text, f"Page {pack}", " ".join(["55", "66"] + tail))
    public, secrets = c.strip(text, R)
    assert secrets == {"ulpwd": "11223344", "pack": "5566"}
    assert line(public, f"Page {pwd}") == "00 00 00 00"
    assert line(public, f"Page {pack}").split() == ["00", "00"] + tail
    assert c.is_stripped(public, R) and not c.is_stripped(text, R)
    assert c.join(public, secrets, R) == known_only(text)


def _drop(text: str, key: str) -> str:
    out, n = re.subn(rf"(?m)^{re.escape(key)}: .*\n", "", text)
    assert n == 1, key
    return out


# (fixture, edit, exact refusal): a layout the rules cannot confirm is refused, never passed
REFUSE = [
    (ULC, lambda t: _drop(t, "Page 44"), "missing line 'Page 44'"),
    (ULC, lambda t: _drop(t, "Page 47"), "missing line 'Page 47'"),
    (N213, lambda t: _drop(t, "Pages total"), "missing line 'Pages total'"),
    (
        N213,
        lambda t: set_line(t, "Pages total", "many"),
        "line 'Pages total' is malformed",
    ),
    (C1K, lambda t: _drop(t, "Device type"), "missing line 'Device type'"),
    (
        ULC,
        lambda t: _drop(t, "NTAG/Ultralight type"),
        "missing line 'NTAG/Ultralight type'",
    ),
    (
        ULC,
        lambda t: set_line(t, "NTAG/Ultralight type", "NTAG299"),
        "unknown NTAG/Ultralight type",
    ),
    (
        N213,
        lambda t: set_line(t, "Device type", "NTAG299"),
        "device type not supported for stripping",
    ),
    (
        C1K,
        lambda t: t + f"Block 64: {TRAILER}\n",
        "line 'Block 64' is outside this card",
    ),
    (
        N213,
        lambda t: t + "Device type: Mifare Classic\n",
        "line 'Device type' appears twice",
    ),
    (
        C1K,
        lambda t: t + f"block 3: {TRAILER}\n",
        "line 75 is not in the dump format",
    ),
    (
        C1K,
        lambda t: t + f"Block 03: {TRAILER}\n",
        "line 75 is not in the dump format",
    ),
    (
        N213,
        lambda t: t + "page 43: A1 B2 C3 D4\n",
        # an unlisted line name in an Ultralight dump (review G2): named by line number
        "line 67 is not in the dump format",
    ),
    # Pages total must be the declared type's page count (review G3)
    (
        N213,
        lambda t: set_line(t, "Pages total", "135"),
        "line 'Pages total' does not match the card type",
    ),
    (
        N213,
        lambda t: set_line(t, "Pages total", "40"),
        "line 'Pages total' does not match the card type",
    ),
    (
        N213,
        lambda t: t + "Page 45: A1 B2 C3 D4\n",
        "line 'Page 45' is outside this card",
    ),
    (N215, lambda t: _drop(t, "Page 134"), "missing line 'Page 134'"),
    (ULC, lambda t: re.sub(r"(?m)^Page 4[4-7]: .*\n", "", t), "missing line 'Page 44'"),
]


@pytest.mark.parametrize("rel,edit,msg", REFUSE)
def test_strip_refuses_unconfirmed_layout(rel, edit, msg):
    c = cards()
    text = edit(read(rel))
    for label, want in ((None, msg), ("desk_tag", f"desk_tag: {msg}")):
        with pytest.raises(ValueError) as e:
            c.strip(text, R, label=label)
        assert str(e.value) == want
        assert e.value.__cause__ is None and e.value.__context__ is None
    with pytest.raises(ValueError) as e:
        c.join(text, {}, R)
    assert str(e.value) == msg
    assert c.is_stripped(text, R) is False


NEW_FIELDS = (
    "small_sectors",
    "blocks_per_small_sector",
    "large_first_block",
    "blocks_per_large_sector",
    "trailer_len",
    "key_a",
    "key_b",
    "pack_from_end",
    "pack_bytes",
    "pwd_bytes",
    "strip_types",
    "cfg0_page",
    "no_pwd_types",
)


def test_rules_without_layout_fields(tmp_path):
    """Only stripping needs the layout: loading and the report work without it."""
    import hw_report

    c = cards()
    text = (CFG_DIR / "rules.toml").read_text()
    for name in NEW_FIELDS:
        text, n = re.subn(rf"(?m)^{name} = .*\n", "", text)
        assert n == 1, name
    old = tmp_path / "rules.toml"
    old.write_text(text)
    r = Rules(load_toml(old))
    assert r.keys_for(parse_nfc(read("desfire/MfDesfire_2app.nfc"))) == []
    # The read cases' protection check needs none of the new fields either.
    for rel in (N213, N215, ULC):
        pairs = parse_nfc(read(rel))
        assert r.protection(pairs) == R.protection(pairs), rel
    empty = tmp_path / "empty"
    empty.mkdir()
    out = tmp_path / "r.md"
    assert hw_report.main([str(empty), "-o", str(out), "--rules", str(old)]) in (0, 1)
    assert out.read_text().startswith("# Hardware test report")

    with pytest.raises(ValueError) as e:
        r.trailer_block(0)
    assert str(e.value) == "rules.toml [keys.classic] has no 'small_sectors'"
    with pytest.raises(ValueError) as e:
        r.keys_for(parse_nfc(read(C1K)))
    assert str(e.value) == "rules.toml [keys.classic] has no 'key_a'"
    for rel, field in ((C1K, "classic"), (N213, "ulpwd"), (ULC, "ulpwd")):
        with pytest.raises(ValueError) as e:
            c.strip(read(rel), r)
        assert str(e.value).startswith(f"rules.toml [keys.{field}] has no '"), rel
        assert c.is_stripped(read(rel), r) is False


def test_read_case_keys_unchanged_for_strip_only_types():
    """The strip-only types change what strip treats as secret, not the read cases."""
    for rel in (
        "ultralight/Ultralight_11.nfc",
        "ultralight/Ultralight_21.nfc",
        "flipper_ours/Ultralight_11.nfc",
        "flipper_ours/Ultralight_21.nfc",
        "flipper_ours/MfUltralight_NTAG_I2C_Plus_2K.nfc",
    ):
        pairs = parse_nfc(read(rel))
        assert R.keys_for(pairs) == [], rel
        dev = dict(pairs).get("NTAG/Ultralight type") or dict(pairs)["Device type"]
        assert R.protection(pairs) == {
            "protected": False,
            "auth0": None,
            "device_type": dev,
        }, rel
    assert "Mifare Ultralight 11" not in R.keys_cfg["ulpwd"]["types"]


# ---- review C1..C3 (2026-11-21): every input strip cannot judge fails closed

KEYED_TRAILER = "A1 B2 C3 D4 E5 F6 FF 07 80 69 A1 B2 C3 D4 E5 F6"  # fake key


def _refused(c, text, msg):
    for label, want in ((None, msg), ("desk_tag", f"desk_tag: {msg}")):
        with pytest.raises(ValueError) as e:
            c.strip(text, R, label=label)
        assert str(e.value) == want
        assert e.value.__cause__ is None and e.value.__context__ is None
        assert "A1" not in repr(e.value) and "B2" not in repr(e.value)
    with pytest.raises(ValueError):
        c.join(text, {}, R)
    assert c.is_stripped(text, R) is False


@pytest.mark.parametrize(
    "sep", ["\x0b", "\x0c", "\x1c", "\x1d", "\x1e", "\x85", "\u2028", "\u2029"]
)
def test_c1_hidden_line_separator_refused(sep):
    c = cards()
    text = _drop(read(C1K), "Block 7")
    row6 = line(text, "Block 6")
    text = set_line(text, "Block 6", f"{row6}{sep}Block 7: {KEYED_TRAILER}")
    # The firmware-style parser would see the key; strip must not pass it.
    assert ("classic", "A1B2C3D4E5F6") in R.keys_for(parse_nfc(text))
    _refused(c, text, "character not allowed in a dump")


@pytest.mark.parametrize("edit", ["bom", "latin1", "nul"])
def test_c1_bom_and_other_characters_refused(edit):
    c = cards()
    text = set_line(read(C1K), "Block 7", KEYED_TRAILER)
    text = {
        "bom": "\ufeff" + text,
        "latin1": text.replace("# Mifare Classic", "# Mifare Classic \u00e9", 1),
        "nul": text + "\x00",
    }[edit]
    _refused(c, text, "character not allowed in a dump")


# One fixture of every allowlisted keyless type: passes unchanged with {}.
KEYLESS = [
    "aliro/Aliro_sample.nfc",
    "emv/Emv_visa.nfc",
    "felica/Felica_standard.nfc",
    "iso14443_3b/Iso14443_3b_sample.nfc",
    "isodep/Iso14443_4a_sample.nfc",
    "iso14443_4b/Iso14443_4b_sample.nfc",
    "iso15693_3/Iso15693_sample.nfc",
    "desfire/MfDesfire_2app.nfc",
    "type4/Type4_uri.nfc",
]


def _three_a() -> str:
    """An ISO14443-3A dump: the 4A sample without its ATS section."""
    text = set_line(read("isodep/Iso14443_4a_sample.nfc"), "Device type", "ISO14443-3A")
    keep = [
        ln
        for ln in text.split("\n")
        if not re.match(r"(ATS|T0|TA\(1\)|TB\(1\)|TC\(1\)|T1\.\.\.Tk):", ln)
    ]
    return "\n".join(keep)


def _slix_zero(rel: str, drop: bool) -> str:
    out = []
    for ln in read(rel).split("\n"):
        if ln.startswith("Password "):
            if drop:
                continue
            ln = ln.split(":")[0] + ": 00 00 00 00"
        out.append(ln)
    return "\n".join(out)


def _felica_ck_zero() -> str:
    text = read("felica/Felica_lite_v4.nfc")
    flags = line(text, "Block 22").split()[:2]
    return set_line(text, "Block 22", " ".join(flags + ["00"] * 16))


def test_c2_allowlisted_types_pass_unchanged():
    c = cards()
    texts = [read(rel) for rel in KEYLESS] + [
        _three_a(),
        _slix_zero("slix/Slix_protected.nfc", drop=False),
        _slix_zero("slix/Slix2_privacy.nfc", drop=True),
        _felica_ck_zero(),
    ]
    devs = set()
    for text in texts:
        assert c.strip(text, R) == (known_only(text), {})
        assert c.is_stripped(known_only(text), R) is True
        devs.add(line(text, "Device type"))
    assert devs == set(R.keys_cfg["keyless"])


def _uid_ntag() -> str:
    text = _drop(set_line(read(N213), "Device type", "UID"), "Pages total")
    text = text.replace(
        "Device type: UID\n", "Device type: UID\nNTAG/Ultralight type: NTAG213\n"
    )
    return set_line(text, "Page 43", "A1 B2 C3 D4")


REFUSE_C2 = [
    # (A) a Classic dump under another spelling, no `Mifare Classic type`
    (
        lambda: _drop(
            set_line(
                set_line(read(C1K), "Device type", "MIFARE Classic"),
                "Block 3",
                KEYED_TRAILER,
            ),
            "Mifare Classic type",
        ),
        "device type not supported for stripping",
    ),
    # (B) `Device type: UID` + an NTAG type line, no `Pages total`, a PWD page
    (_uid_ntag, "device type not supported for stripping"),
    # (C) `Device type: NTAG 213`, no `Pages total`
    (
        lambda: _drop(
            set_line(
                set_line(read(N213), "Device type", "NTAG 213"),
                "Page 43",
                "A1 B2 C3 D4",
            ),
            "Pages total",
        ),
        "device type not supported for stripping",
    ),
    (
        lambda: set_line(read("type4/Type4_uri.nfc"), "Device type", "Mifare Plus"),
        "device type not supported for stripping",
    ),
    # A keyless type carrying a line of a keyed layout
    (
        lambda: read("emv/Emv_visa.nfc") + "Pages total: 45\n",
        "line 'Pages total' is not in the dump format",
    ),
    (
        lambda: read("desfire/MfDesfire_2app.nfc") + f"Block 3: {KEYED_TRAILER}\n",
        "line 'Block 3' is not in the dump format",
    ),
    (
        lambda: read("iso15693_3/Iso15693_sample.nfc") + "Page 43: A1 B2 C3 D4\n",
        "line 'Page 43' is not in the dump format",
    ),
    (
        lambda: read("type4/Type4_uri.nfc") + "Mifare Classic type: 1K\n",
        "line 'Mifare Classic type' is not in the dump format",
    ),
    (
        lambda: read("isodep/Iso14443_4a_sample.nfc")
        + "NTAG/Ultralight type: NTAG213\n",
        "line 'NTAG/Ultralight type' is not in the dump format",
    ),
    (
        lambda: read("felica/Felica_standard.nfc") + "Page 43: A1 B2 C3 D4\n",
        "line 'Page 43' is not in the dump format",
    ),
    (
        lambda: read("aliro/Aliro_sample.nfc") + "page 43: A1 B2 C3 D4\n",
        "line 'page 43' is not in the dump format",
    ),
    # SLIX passwords and the FeliCa Lite card key are not stripped here
    (lambda: read("slix/Slix_protected.nfc"), SLIX_MSG),
    (lambda: read("slix/Slix2_privacy.nfc"), SLIX_MSG),
    (
        lambda: set_line(
            _slix_zero("slix/Slix_protected.nfc", drop=False),
            "Password Read",
            "00 00 00 01",
        ),
        SLIX_MSG,
    ),
    (lambda: read("felica/Felica_lite_v4.nfc"), CK_MSG),
    (
        lambda: _slix_zero("slix/Slix_protected.nfc", drop=False)
        + "Password Read: A1 B2 C3 D4\n",
        SLIX_MSG,
    ),
    (
        lambda: _felica_ck_zero()
        + "Block 22: 00 00 A1 B2 C3 D4 E5 F6 A1 B2 C3 D4 E5 F6 A1 B2 C3 D4\n",
        # a second card key row: refused as a doubled row name (review F1) first
        "line 'Block 22' appears twice",
    ),
    (
        lambda: set_line(
            _felica_ck_zero(),
            "Block 22",
            " ".join(line(_felica_ck_zero(), "Block 22").split()[:17] + ["01"]),
        ),
        CK_MSG,
    ),
]


@pytest.mark.parametrize("build,msg", REFUSE_C2)
def test_c2_unsupported_or_keyed_input_refused(build, msg):
    _refused(cards(), build(), msg)


REFUSE_C3 = [
    (lambda: read(C1K) + f"lock 3: {KEYED_TRAILER}\n", 75),
    (
        lambda: _drop(read("classic/MfClassic_4K_4b.nfc"), "Block 143")
        + f"Bl\tock 143: {KEYED_TRAILER}\n",
        266,
    ),
    (lambda: read(C1K) + KEYED_TRAILER + "\n", 75),
    (lambda: read(N213) + "A1 B2 C3 D4\n", 67),
]


@pytest.mark.parametrize("build,n", REFUSE_C3)
def test_c3_unknown_line_in_keyed_dump_refused(build, n):
    text = build()
    assert len(text.split("\n")) - 1 == n
    _refused(cards(), text, f"line {n} is not in the dump format")


# ---- review round 2 D1..D3 (2026-11-21)

NONZERO16 = " ".join(["A1", "B2", "C3", "D4"] * 4)  # fake card key bytes


def _append(text: str, row: str):
    """(text + row, the 1-based line number of the row)."""
    out = text + row + "\n"
    return out, len(out.split("\n")) - 1


D1 = [
    ("Block 022", f"00 00 {NONZERO16}", CK_MSG),
    ("Block 22", f"00 00 {NONZERO16}", CK_MSG),
    ("Block 022", "00 00 " + " ".join(["00"] * 16), None),
    ("Bl\tock 22", "00 00 " + " ".join(["00"] * 16), None),
    ("block 22", "00 00 " + " ".join(["00"] * 16), None),
    ("BLOCK 5", "00 00 " + " ".join(["00"] * 16), None),
    ("Block 00a1", "00 00 " + " ".join(["00"] * 16), None),
]


@pytest.mark.parametrize("name,value,msg", D1)
def test_d1_felica_block_names_by_number(name, value, msg):
    base = _felica_ck_zero()
    if name == "Block 22":
        text, n = set_line(base, "Block 22", value), None
    else:
        text, n = _append(base, f"{name}: {value}")
    _refused(cards(), text, msg or f"line {n} is not in the dump format")


def test_d1_felica_canonical_rows_pass():
    c = cards()
    for text in (_felica_ck_zero(), read("felica/Felica_standard_tree.nfc")):
        assert c.strip(text, R) == (known_only(text), {})


D2 = [
    (N213, f"Block 3: {KEYED_TRAILER}", "line 'Block 3' is not in the dump format"),
    (
        N213,
        "Mifare Classic type: 1K",
        "line 'Mifare Classic type' is not in the dump format",
    ),
    (ULC, f"Bl\tock 3: {KEYED_TRAILER}", None),
    (C1K, "Page 4: A1 B2 C3 D4", None),
    (C1K, "Pages total: 45", None),
    (C1K, "NTAG/Ultralight type: NTAG213", None),
]


@pytest.mark.parametrize("rel,row,msg", D2)
def test_d2_other_family_rows_refused(rel, row, msg):
    text, n = _append(read(rel), row)
    _refused(cards(), text, msg or f"line {n} is not in the dump format")


def _joined() -> str:
    text = _drop(read(C1K), "Block 3")
    row2 = line(text, "Block 2")
    return set_line(text, "Block 2", f"{row2},Block 3: {KEYED_TRAILER}")


D3 = [
    # A joined row is refused by the one-`:`-per-line rule (E1) before its length check.
    (_joined, "line 13 is not in the dump format"),
    (
        lambda: set_line(read(C1K), "Block 1", " ".join(["00"] * 15)),
        "block 1 is malformed",
    ),
    (
        lambda: set_line(read(C1K), "Block 1", " ".join(["00"] * 17)),
        "block 1 is malformed",
    ),
    (
        lambda: set_line(read(C1K), "Block 1", " ".join(["ZZ"] + ["00"] * 15)),
        "block 1 is malformed",
    ),
    (lambda: set_line(read(N213), "Page 5", "00 00 00"), "page 5 is malformed"),
    (lambda: set_line(read(N213), "Page 5", "00 00 00 00 A1"), "page 5 is malformed"),
    (lambda: set_line(read(N213), "Page 5", "00 ZZ 00 00"), "page 5 is malformed"),
    (lambda: set_line(read(N213), "Page 5", "00 ?? 00 00"), "page 5 is malformed"),
]


@pytest.mark.parametrize("build,msg", D3)
def test_d3_every_row_length_checked(build, msg):
    _refused(cards(), build(), msg)


# ---- review round 3 E1..E3 (2026-11-21)

E1 = [
    (C1K, "Version", lambda v: f"{v},Block 3: {KEYED_TRAILER}"),
    (C1K, "Data format version", lambda v: f"{v} Block 63: {KEYED_TRAILER}"),
    (N213, "Tearing 0", lambda v: f"{v} Page 44: A1 B2 00 00"),
    (ULC, "Counter 1", lambda v: f"{v} Page 45: A1 B2 C3 D4"),
    (
        "slix/Slix_protected.nfc",
        "Signature",
        lambda v: f"{v} Password Privacy: A1 B2 C3 D4",
    ),
]


@pytest.mark.parametrize("rel,key,edit", E1)
def test_e1_row_joined_into_a_value_refused(rel, key, edit):
    text = read(rel)
    if rel.startswith("slix/"):
        text = _slix_zero(rel, drop=False)
    text = set_line(text, key, edit(line(text, key)))
    n = text.split("\n").index(
        next(ln for ln in text.split("\n") if ln.startswith(key + ":"))
    )
    _refused(cards(), text, f"line {n + 1} is not in the dump format")


def test_e1_felica_standard_row_form_passes():
    c = cards()
    text = read("felica/Felica_standard.nfc")
    assert c.strip(text, R) == (known_only(text), {})
    bad = text.replace("| Data: ", "| Data: : ", 1)
    n = next(i for i, ln in enumerate(bad.split("\n")) if "| Data: : " in ln)
    _refused(c, bad, f"line {n + 1} is not in the dump format")


ZERO_KEY = "00 00 " + " ".join(["00"] * 16)
E2 = [
    ("Bloc 22", f"Bloc 22: 00 00 {NONZERO16}"),
    ("Blok 22", f"Blok 22: 00 00 {NONZERO16}"),
    ("Bock 22", f"Bock 22: 00 00 {NONZERO16}"),
    ("lock 22", f"\tlock 22: 00 00 {NONZERO16}"),
    ("colon lost", f"Block 222 00 00 {NONZERO16}"),
    ("remainder", f"00 00 {NONZERO16}"),
]


@pytest.mark.parametrize("name,row", E2)
def test_e2_damaged_felica_card_key_row_refused(name, row):
    base = _felica_ck_zero()
    lines = base.split("\n")
    at = next(i for i, ln in enumerate(lines) if ln.startswith("Block 22:"))
    lines[at] = row
    text = "\n".join(lines)
    if name in ("colon lost", "remainder"):
        msg = f"line {at + 1} is not in the dump format"
    else:
        msg = "missing line 'Block 22'"
    _refused(cards(), text, msg)


def test_e2_lite_card_key_row_exactly_once():
    c = cards()
    base = _felica_ck_zero()
    assert c.strip(base, R) == (known_only(base), {})
    _refused(c, base + f"Block 22: {ZERO_KEY}\n", "line 'Block 22' appears twice")


E3_PLANTED = [
    f"# Block 3: {KEYED_TRAILER}",
    f"#Block 3: {KEYED_TRAILER}",
    f"   # Block 3: {KEYED_TRAILER}",
    f"# Mifare Classic specific data {KEYED_TRAILER}",
    "# UID is common for all formats A1B2C3D4E5F6",
]


@pytest.mark.parametrize("comment", E3_PLANTED)
def test_e3_unknown_comment_dropped(comment):
    c = cards()
    text = read(C1K) + comment + "\n"
    public, secrets = c.strip(text, R)
    assert comment not in public
    assert "A1" not in public and "A1" not in str(secrets)
    assert c.is_stripped(text, R) is False
    assert c.is_stripped(public, R) is True
    assert c.strip(public, R)[0] == public


def test_e3_known_comments_survive():
    c = cards()
    kc = R.keys_cfg["comments"]
    known = ["# " + x for x in kc["exact"]] + [
        "# Device type can be " + ", ".join(kc["device_type_names"]),
        "# Device type can be ISO14443-3A, NTAG/Ultralight",
    ]
    text = read(C1K) + "\n".join(known) + "\n"
    public, _ = c.strip(text, R)
    for k in known:
        assert k in public.split("\n"), k
    assert c.is_stripped(public, R) is True
    # Exactly the comments of this fixture this stack writes are kept.
    kept = [ln for ln in c.strip(read(C1K), R)[0].split("\n") if ln.startswith("#")]
    assert kept == [
        "# Mifare Classic specific data",
        "# Mifare Classic blocks, '??' means unknown data",
    ]


# ---- review round 4 F1, F2 (2026-11-21)


def test_f1_doubled_row_name_refused():
    c = cards()
    text = re.sub(r"(?m)^Block 3: ", "Block 33: ", read(C1K), count=1)
    _refused(c, text, "line 'Block 33' appears twice")
    page4 = f"Page 4: {line(read(N213), 'Page 4')}"
    _refused(c, read(N213) + page4 + "\n", "line 'Page 4' appears twice")
    lite = _felica_ck_zero()
    _refused(
        c, lite + f"Block 5: {line(lite, 'Block 5')}\n", "line 'Block 5' appears twice"
    )


def test_f2_felica_directory_tree_dropped():
    c = cards()
    text = read("felica/Felica_standard_tree.nfc")
    public, secrets = c.strip(text, R)
    assert secrets == {} and public == known_only(text)
    assert "Directory Tree" not in public and "serv_090F" not in public
    assert c.is_stripped(text, R) is False and c.is_stripped(public, R) is True
    assert c.join(public, secrets, R) == public
    planted = text.replace(
        "Directory Tree: \n", "Directory Tree: \nA1 B2 C3 D4 E5 F6\n", 1
    )
    assert planted != text
    public, _ = c.strip(planted, R)
    assert "A1 B2 C3 D4 E5 F6" not in public and public == known_only(text)
    assert c.strip(public, R) == (public, {})


# ---- review round 5 G1..G3 (2026-11-21): the Ultralight family gets the Classic rules

G1 = [
    lambda t: t.replace("Pages total: 45", "Pages total:7 45", 1),
    lambda t: set_line(t, "Pages total", "45 7"),
    lambda t: set_line(t, "Pages total", "045"),  # a leading zero is refused too
    lambda t: set_line(t, "Pages total", "4 5"),
]


@pytest.mark.parametrize("edit", G1)
def test_g1_pages_total_canonical_decimal(edit):
    text = edit(read(N213))
    assert text != read(N213)
    _refused(cards(), text, "line 'Pages total' is malformed")
    # the read path derives no page from it either
    assert R.ul_page(as_pairs_map(text), "pwd") is None


def as_pairs_map(text: str) -> dict:
    from nfchw.diff import as_map

    return as_map(parse_nfc(text))


G2 = [
    (N213, ";Page 43: A1 B2 C3 D4"),
    (N213, ",Page 44: A1 B2 00 00"),
    (ULC, "Pag 17: A1 B2 C3 D4"),
]


@pytest.mark.parametrize("rel,row", G2)
def test_g2_unlisted_line_in_ultralight_refused(rel, row):
    text, n = _append(read(rel), row)
    _refused(cards(), text, f"line {n} is not in the dump format")


G3 = [
    (N213, ("Device type", "NTAG203")),
    (ULC, ("NTAG/Ultralight type", "Mifare Ultralight")),
    (N215, ("Device type", "NTAG216")),
]


@pytest.mark.parametrize("rel,edit", G3)
def test_g3_type_line_must_match_pages_total(rel, edit):
    _refused(
        cards(),
        set_line(read(rel), *edit),
        "line 'Pages total' does not match the card type",
    )


def test_g3_page_counts_cover_every_ultralight_type():
    kc = R.keys_cfg
    pages = kc["ultralight"]["pages"]
    listed = (
        set(kc["ulc"]["types"])
        | set(kc["ulpwd"]["types"])
        | set(kc["ulpwd"]["strip_types"])
        | set(kc["ulpwd"]["no_pwd_types"])
    )
    assert set(pages) == listed
    # firmware values (mf_ultralight.c type_info) for every fixture type
    for rel in sorted(FX.rglob("*.nfc")):
        t = rel.read_text()
        m = as_pairs_map(t)
        if "Pages total" in m:
            ul = m.get("NTAG/Ultralight type", m["Device type"])
            assert pages[ul] == int(m["Pages total"]), rel
    _refused(cards(), _drop(read(ULC), "Pages total"), "missing line 'Pages total'")


def _without(text: str, key: str) -> str:
    out, n = re.subn(rf"(?m)^{re.escape(key)}: .*\n", "", text)
    assert n == 1, key
    return out


def test_classic_dump_holds_every_block_row_in_order():
    """mf_classic_file.c writes every block of the type in ascending
    order (unread bytes as ??) and its loader requires exactly that; a dump with a row
    missing or moved is refused, so a trailer renumbered onto a missing data row can no
    longer pass as data."""
    c = cards()
    base = read("classic/MfClassic_Mini_4b.nfc")
    trailer = line(base, "Block 7")
    moved = set_line(_without(base, "Block 6"), "Block 7", trailer).replace(
        f"Block 7: {trailer}", f"Block 6: {trailer}"
    )
    _refused(c, moved, "missing line 'Block 7'")
    assert not c.is_stripped(moved, R)
    _refused(c, _without(base, "Block 5"), "missing line 'Block 5'")
    rows = base.split("\n")
    i1 = rows.index(f"Block 1: {line(base, 'Block 1')}")
    rows[i1], rows[i1 + 1] = rows[i1 + 1], rows[i1]
    _refused(c, "\n".join(rows), "block rows are not in ascending order")
    for p in sorted((FX / "classic").glob("*.nfc")) + sorted(
        (FX / "flipper_ours").glob("MfClassic_*.nfc")
    ):
        text = p.read_text()
        public, secrets = c.strip(text, R)
        assert c.join(public, secrets, R) == known_only(text), p.name


def _generic_t2(pages: int, cc=None) -> str:
    """A generic Type 2 dump ("Mifare Ultralight", no GET_VERSION) sized from its
    capability container, as the firmware writes it for an ST25TN01K (P6-T2SIZE)."""
    head = [
        "Filetype: Flipper NFC device",
        "Version: 4",
        "Device type: NTAG/Ultralight",
        "UID: 02 11 22 33 44 55 66",
        "ATQA: 00 44",
        "SAK: 00",
        "Data format version: 2",
        "NTAG/Ultralight type: Mifare Ultralight",
        "Signature: " + " ".join(["00"] * 32),
        "Mifare version: 00 00 00 00 00 00 00 00",
        "Counter 0: 0",
        "Tearing 0: 00",
        "Counter 1: 0",
        "Tearing 1: 00",
        "Counter 2: 0",
        "Tearing 2: 00",
        f"Pages total: {pages}",
        f"Pages read: {pages}",
    ]
    rows = [f"Page {n}: 00 00 00 00" for n in range(pages)]
    if cc is None and pages > 4:
        cc = f"E1 10 {(pages - 4) // 2:02X} 00"
    if cc is not None and pages > 3:
        rows[3] = f"Page 3: {cc}"
    return "\n".join(head + rows) + "\n"


@pytest.mark.parametrize("pages", [16, 64, 256])
def test_strip_generic_type2_takes_its_capability_container_size(pages):
    c = cards()
    text = _generic_t2(pages)
    public, secrets = c.strip(text, R)
    assert secrets == {} and public == text
    assert c.is_stripped(public, R)


@pytest.mark.parametrize("pages", [15, 258])
def test_strip_generic_type2_size_out_of_range_refused(pages):
    with pytest.raises(ValueError) as e:
        cards().strip(_generic_t2(pages), R)
    assert str(e.value) == "line 'Pages total' does not match the card type"


def test_strip_keyed_type_keeps_its_exact_page_count():
    text = set_line(read(N213), "Pages total", "64")
    with pytest.raises(ValueError) as e:
        cards().strip(text, R)
    assert str(e.value) == "line 'Pages total' does not match the card type"


@pytest.mark.parametrize(
    "pages,cc",
    [
        (64, "00 00 00 00"),  # no capability container
        (64, "E1 20 1E 00"),  # major version 2
        (64, "E1 10 00 00"),  # data size 0
        (60, "E1 10 1E 00"),  # fewer pages than the CC's 64
        (48, "E1 10 12 00"),  # an Ultralight C's count: a damaged type line
        (45, "E1 10 12 00"),  # NTAG213's count
        (135, "E1 10 3E 00"),  # NTAG215's count
    ],
)
def test_strip_generic_type2_size_refused(pages, cc):
    with pytest.raises(ValueError) as e:
        cards().strip(_generic_t2(pages, cc), R)
    assert str(e.value) == "line 'Pages total' does not match the card type"


def test_strip_generic_type2_reads_past_its_cc_like_an_st25tn01k():
    # the real ST25TN01K: CC data area 0x14 (44 pages), 64 pages answer
    text = _generic_t2(64, "E1 10 14 00")
    public, secrets = cards().strip(text, R)
    assert secrets == {} and public == text


@pytest.mark.parametrize("pages", [50, 58, 64, 148])
def test_ultralight_c_relabelled_generic_is_refused(pages):
    """The generic size is a range, so an Ultralight C relabelled generic with
    a bigger `Pages total` must not pass with its key page unstripped: every page row of
    the total has to be there."""
    text = set_line(read("ultralight/Ultralight_C.nfc"), "Pages total", str(pages))
    text = set_line(text, "NTAG/Ultralight type", "Mifare Ultralight")
    _refused(cards(), text, "missing line 'Page 48'")


def test_generic_ultralight_dump_holds_every_page_row_once_in_order():
    c = cards()
    base = _generic_t2(64)
    _refused(c, _without(base, "Page 30"), "missing line 'Page 30'")
    _refused(c, _without(base, "Page 63"), "missing line 'Page 63'")
    _refused(c, base + "Page 10: 00 00 00 00\n", "line 'Page 10' appears twice")
    rows = base.split("\n")
    i = rows.index("Page 20: 00 00 00 00")
    rows[i], rows[i + 1] = rows[i + 1], rows[i]
    _refused(c, "\n".join(rows), "page rows are not in ascending order")
