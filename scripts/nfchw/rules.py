# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later
"""The comparison rules, the key extraction and the TOML loader."""

import re
import sys
from datetime import date
from pathlib import Path

from nfchw.diff import as_map, base_key, Diff, norm
from nfchw.ids import _case_kind_of

try:
    import tomllib
except ImportError:  # pragma: no cover - Python < 3.11
    tomllib = None

__all__ = [
    "PASSING",
    "BAD",
    "FSX",
    "fsxi_for",
    "Rules",
    "load_toml",
]

PASSING = ("PASS", "PASS-EXPECTED")
BAD = ("FAIL", "FAIL-READ", "FAIL-WRITE", "ERROR", "FLAKY")

# ---------------------------------------------------------------- rules

FSX = [16, 24, 32, 40, 48, 64, 96, 128, 256, 512, 1024, 2048, 4096]


def fsxi_for(n: int) -> int:
    code = 0
    for i, v in enumerate(FSX):
        if v <= n:
            code = i
    return code


class Rules:
    def __init__(self, data: dict):
        self.data = data
        self.aliases = data.get("aliases", {})
        self.rules = data.get("rule", [])
        self.keys_cfg = data.get("keys", {})
        self.show = set(data.get("report", {}).get("show_values", []))

    def is_expected_skip(self, summary: str) -> bool:
        """A SKIP summary that one `[[expected_skip]]` reason matches (case-sensitive)."""
        return self.expected_skip_reason(summary) is not None

    def expected_skip_reason(self, summary: str) -> str | None:
        """The first `[[expected_skip]]` reason that matches a SKIP summary, or None."""
        return next(
            (
                b["reason"]
                for b in self.data.get("expected_skip", [])
                if re.search(b["reason"], summary)
            ),
            None,
        )

    def known_tag(self, row: dict, radios: dict) -> str | None:
        """The id of the first `[[known]]` block every bad run of the row matches, or None."""
        verdict = row.get("verdict")
        if verdict in PASSING or verdict == "SKIP" or not radios:
            return None
        kind = _case_kind_of(row)
        rep = row.get("repeats")
        bad = list(rep.get("bad") or []) if isinstance(rep, dict) else []
        if not bad and verdict in BAD:
            bad = [{"verdict": verdict, "summary": row.get("summary", "")}]
        if not bad:
            return None
        card = radios.get(row.get("card") or "", {}).get("name")
        reader = radios.get(row.get("reader") or "", {}).get("name")
        if not card or not reader:
            return None
        for block in self.data.get("known", []):
            if kind not in block.get("case_kinds", []):
                continue
            if verdict != "FLAKY" and verdict not in block.get("verdicts", []):
                continue
            if block.get("fixtures") and row.get("fixture") not in block["fixtures"]:
                continue
            if block.get("protocols") and row.get("proto") not in block["protocols"]:
                continue
            if block.get("card_names") and card not in block["card_names"]:
                continue
            if block.get("reader_names") and reader not in block["reader_names"]:
                continue
            if all(
                b.get("verdict") in block.get("verdicts", [])
                and re.search(block.get("symptom", ""), b.get("summary", ""))
                for b in bad
            ):
                return block["id"]
        return None

    def expired_known(self, today) -> list[tuple[str, str]]:
        """(id, expires) of each `[[known]]` block whose `expires` date (YYYY-MM-DD) is before
        `today`. A block without the field never expires; one whose date does not parse is
        listed too, so it is not silently kept forever."""
        out = []
        for block in self.data.get("known", []):
            text = block.get("expires")
            if text is None:
                continue
            try:
                late = date.fromisoformat(str(text)) < today
            except ValueError:
                late = True
            if late:
                out.append((block["id"], str(text)))
        return out

    def protocol(self, device_type: str, ul_type: str | None = None) -> str:
        return self.aliases.get(device_type, device_type)

    def _applies(self, r: dict, side, proto: str, ctx: dict) -> bool:
        """`side` is one side name or a tuple of them (a ping-pong chain's last copy against
        the source takes the reader rules and the pingpong rules)."""
        sides = side if isinstance(side, tuple) else (side,)
        if r.get("side", "reader") not in sides:
            return False
        if r.get("card_names") and not set(r["card_names"]) & set(
            ctx.get("card_names", ())
        ):
            return False
        if r.get("protocols") and proto not in r["protocols"]:
            return False
        for kind in r.get("when_no_keys", []):
            if kind in ctx["keys_added"]:
                return False
        for flag in r.get("when_flags", []):
            if not ctx.get(flag):
                return False
        if r.get("device_types") and ctx.get("device_type") not in r["device_types"]:
            return False
        return True

    def _key_match(self, r: dict, key: str) -> bool:
        b = base_key(key)
        return b in r.get("keys", []) or any(
            re.fullmatch(p, b) for p in r.get("key_regex", [])
        )

    def explain(
        self, diffs: list[Diff], side: str, proto: str, src: dict, dst: dict, ctx: dict
    ):
        """Mark each diff with the id of the rule that covers it (None: unexplained)."""
        for d in diffs:
            for r in self.rules:
                if (
                    self._applies(r, side, proto, ctx)
                    and self._key_match(r, d.key)
                    and self._check(r, d, src, dst, ctx)
                ):
                    d.rule = r["id"]
                    break
        return diffs

    @staticmethod
    def _num(s: str | None, base: int) -> int | None:
        try:
            return int(s.split()[0], base) if s else None
        except (ValueError, IndexError):
            return None

    def _check(self, r: dict, d: Diff, src: dict, dst: dict, ctx: dict) -> bool:
        ex = r["expect"]
        base = int(r.get("base", 10))
        if ex == "any":
            return True
        if ex == "const":
            return d.dst is not None and norm(d.dst) == norm(str(r["value"]))
        if d.src is None or d.dst is None:
            return False
        s, t = self._num(d.src, base), self._num(d.dst, base)
        if ex == "le_source":
            return s is not None and t is not None and t <= s
        if ex == "ge_source":
            return (
                s is not None
                and t is not None
                and s <= t <= s + int(r.get("max_delta", 0))
            )
        if ex == "minus":
            return s is not None and t is not None and t == s - int(r["value"])
        if ex == "mask_clear":
            return s is not None and t is not None and t == (s & ~int(r["mask"], 16))
        if ex == "zeros":
            return all(x == "00" for x in d.dst.split())
        if ex == "beyond_pages_read":
            n = int(base_key(d.key).split()[-1])
            pr = self._num(dst.get("Pages read"), 10)
            a0 = ctx.get("auth0")
            return pr is not None and n >= pr and a0 is not None and n >= a0
        if ex == "fsci_clamp":
            mf = ctx.get("card_max_frame")
            if mf is None or s is None or t is None:
                return False
            if (s & 0xF0) != (t & 0xF0):
                return False
            cap = int(r.get("block_size", 256))
            fs = min(s & 0x0F, 12)
            ok = {min(fs, fsxi_for(min(cap, mf + extra))) for extra in (0, 2)}
            masked = t & 0x0F
            return masked in ok
        if ex == "rid_random":
            # ISO/IEC 14443-3: a single-size UID with uid0 08 is a random ID, drawn again by the
            # card radio; both sides must be one (4 bytes, 08 first).
            a, b = d.src.split(), d.dst.split()
            return len(a) == 4 and len(b) == 4 and a[0] == "08" and b[0] == "08"
        if ex == "mrt_widened":
            # The FeliCa listener presents a PMm whose MRT bytes (2..7) below its floor are
            # widened to `value`; the IC code (bytes 0, 1) is kept.
            a, b = d.src.split(), d.dst.split()
            w = str(r["value"]).upper()
            return (
                len(a) == 8
                and len(b) == 8
                and a[:2] == b[:2]
                and all(y in (x, w) for x, y in zip(a[2:], b[2:]))
            )
        if ex == "key_version_unknown":
            # The reader asks for no key version: the line is the card's with FFFF in its place.
            kv = re.compile(r"Key version [0-9A-Fa-f]{4}")
            return (
                norm(kv.sub("Key version FFFF", d.src)) == norm(d.dst)
                and "Key version FFFF" in d.dst
            )
        if ex == "tb1_fwi_floor":
            # TB(1) = FWI << 4 | SFGI. The card states the stored nibbles, each capped at 8
            # (FWI_T4AT,MAX and SFGI_T4AT,MAX); the card radio raises the FWI to its floor.
            if s is None or t is None or not (0 <= s <= 0xFF):
                return False
            fwi, sfgi = min(s >> 4, 8), min(s & 0x0F, 8)
            return t == (max(fwi, int(r["fwi_floor"])) << 4) | sfgi
        if ex == "fsci_fixed":
            # The card radio presents its own FSCI whatever the stored ATS holds; Y(1) is kept.
            return (
                s is not None
                and t is not None
                and (s & 0xF0) == (t & 0xF0)
                and (t & 0x0F) == int(r["fsci"])
            )
        raise ValueError(f"rule {r['id']}: unknown expect {ex!r}")

    def protection(self, pairs: list[tuple[str, str]]) -> dict:
        """{protected, auth0, device_type} of an Ultralight-family fixture. `protected` means
        pages are readable only after a PWD_AUTH / 3DES key (AUTH0 below the card end).
        """
        m = as_map(pairs)
        dev = m.get("Device type", "")
        ul_type = m.get("NTAG/Ultralight type", dev)
        out = {"protected": False, "auth0": None, "device_type": ul_type}
        kc = self.keys_cfg
        if "ulc" in kc and ul_type in kc["ulc"]["types"]:
            a = m.get(f"Page {kc['ulc']['auth0_page']}", "").split()
            out["auth0"] = int(a[0], 16) if len(a) == 4 else None
            out["protected"] = out["auth0"] is not None and out["auth0"] < 48
        elif "ulpwd" in kc and ul_type in kc["ulpwd"]["types"]:
            u = kc["ulpwd"]
            total = self._num(m.get("Pages total"), 10)
            if total:
                cfg0 = m.get(
                    f"Page {self.ul_page(m, 'cfg0', strict=False)}", ""
                ).split()
                acc = m.get(
                    f"Page {self.ul_page(m, 'access', strict=False)}", ""
                ).split()
                if len(cfg0) == 4 and len(acc) == 4:
                    a = int(acc[0], 16)
                    out["auth0"] = int(cfg0[3], 16)
                    out["protected"] = out["auth0"] < total and (
                        bool(a & int(u["prot_bit"], 16))
                        or (
                            bool(a & int(u["cnt_en_bit"], 16))
                            and bool(a & int(u["cnt_pwd_bit"], 16))
                        )
                    )
        return out

    def layout(self, table: str, name: str):
        """A key-layout field of `rules.toml [keys.<table>]`. Loading never needs it; a caller
        that does gets an error naming the missing field."""
        t = self.keys_cfg.get(table, {})
        if name not in t:
            raise ValueError(f"rules.toml [keys.{table}] has no '{name}'")
        return t[name]

    def trailer_block(self, s: int) -> int:
        """The block number of sector `s`'s trailer (`rules.toml [keys.classic]` layout)."""
        small = int(self.layout("classic", "small_sectors"))
        if s < small:
            return int(self.layout("classic", "blocks_per_small_sector")) * (s + 1) - 1
        return (
            int(self.layout("classic", "large_first_block"))
            + int(self.layout("classic", "blocks_per_large_sector")) * (s - small + 1)
            - 1
        )

    def ul_page(self, m: dict, which: str, strict: bool = True) -> int | None:
        """The page of CFG0 / ACCESS / PWD / PACK (`which`: cfg0|access|pwd|pack) of a
        `[keys.ulpwd]` type: from its `cfg0_page` entry, else counted back from `Pages total`
        (None when that line is missing or not a number). `strict=False` (protection, which
        strips nothing) takes a missing `cfg0_page` table as empty."""
        back = int(self.layout("ulpwd", f"{which}_from_end"))
        ul_type = m.get("NTAG/Ultralight type", m.get("Device type", ""))
        fixed = (
            self.layout("ulpwd", "cfg0_page")
            if strict
            else self.keys_cfg["ulpwd"].get("cfg0_page", {})
        ).get(ul_type)
        if fixed is not None:
            return int(fixed) + int(self.layout("ulpwd", "cfg0_from_end")) - back
        # Only a canonical decimal count gives a page (`45`, not `045`, `45 7` or `7 45`).
        total = m.get("Pages total", "").strip()
        if not re.fullmatch(r"0|[1-9][0-9]*", total):
            return None
        return int(total) - back

    # -- keys, taken from the fixture file only
    def keys_for(self, pairs: list[tuple[str, str]]) -> list[tuple[str, str]]:
        """[(kind, hex)] for `nfc keys add`; kind in classic|ulc|ulpwd."""
        m = as_map(pairs)
        dev = m.get("Device type", "")
        kc = self.keys_cfg
        out: list[tuple[str, str]] = []
        if dev == "Mifare Classic" and "classic" in kc:
            c = kc["classic"]
            want = m.get("Mifare Classic type", "").strip().lower()
            sectors = next(
                (n for t, n in c["sectors"].items() if t.lower() == want), None
            )
            if sectors is None:
                return out
            seen = []
            a0, a1 = self.layout("classic", "key_a")
            b0, b1 = self.layout("classic", "key_b")
            for s in range(sectors):
                row = m.get(f"Block {self.trailer_block(s)}")
                b = row.split() if row else []
                if len(b) != int(self.layout("classic", "trailer_len")):
                    continue
                for part in (b[a0 : a1 + 1], b[b0 : b1 + 1]):
                    if all(re.fullmatch(r"[0-9A-Fa-f]{2}", x) for x in part):
                        h = "".join(part).upper()
                        if h not in seen:
                            seen.append(h)
            out += [("classic", h) for h in seen[: int(c.get("max_keys", 8))]]
        ul_type = m.get("NTAG/Ultralight type", dev)
        if "ulc" in kc and ul_type in kc["ulc"]["types"]:
            page0 = int(kc["ulc"]["key_page"])
            pg = [m.get(f"Page {page0 + i}", "").split() for i in range(4)]
            if all(len(p) == 4 for p in pg):
                out.append(("ulc", "".join("".join(p) for p in pg).upper()))
        if "ulpwd" in kc and ul_type in kc["ulpwd"]["types"]:
            page = self.ul_page(m, "pwd")
            if page:
                # Every NTAG21x whose file carries the PWD page gets it (protected or not):
                # a read then authenticates and is complete, so no truncation rule is needed.
                pwd = m.get(f"Page {page}", "").split()
                p0, p1 = self.layout("ulpwd", "pwd_bytes")
                if len(pwd) == 4:
                    out.append(("ulpwd", "".join(pwd[p0 : p1 + 1]).upper()))
        return out


def load_toml(path: Path) -> dict:
    if tomllib is None:
        sys.exit("hw_replay: Python 3.11+ is required (tomllib)")
    with open(path, "rb") as f:
        return tomllib.load(f)
