# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later
"""A fake serial `nfc` shell for scripts/tests: speaks the commands hw_replay.py uses.

Not a model of the firmware. It reproduces the text format of apps/nfc_shell (ANSI colour on
every line, trailing coloured prompt, echo, bypass-mode `nfc put`) and a few read-back
behaviours (ISO-DEP ATS rewrite, NTAG unauthenticated read) so planning, put, emulate, read,
cat and diff rules run without hardware.
"""

from __future__ import annotations

import re

G = "\x1b[1;32m"
R = "\x1b[1;31m"
Z = "\x1b[m"
STARS = "*"


class World:
    """State shared by every fake board (the radio link between them)."""

    def __init__(self):
        self.emulating = None  # (board, radio_idx, text)
        self.coupled = lambda a, b: a[0] is b[0]
        self.fail_read = False
        self.silent_read = False
        self.bump_counter = False
        self.tag = None  # text of a physical tag lying on every reader (manual card)
        self.tag_mut = {}  # (board name, radio idx) -> (key, value) that reader sees
        self.pages_override = None  # read-back always says this many pages read
        self.pages_delta = 0  # read-back says this many fewer pages read (any card)
        self.put_corrupt = None  # key whose value `nfc put` mangles (parser defect)
        self.put_version_upgrade = False  # canonical text says Version: 4
        self.put_swap_atqa_v2 = (
            False  # Version <= 2 files store ATQA LSB first; the board swaps
        )
        self.corrupt_key = (
            None  # key whose read-back value is changed (-> unexplained FAIL)
        )
        self.readback_hook = (
            None  # f(text, reader_board_name, n) -> text; n counts reads
        )
        self.reads = 0
        self.verify_force = None  # "equal" / "different": `nfc verify` answers this
        self.has_write = False  # `nfc help` lists `write`
        self.write_corrupt = None  # page number `nfc write` leaves unwritten
        self.write_extra = ()  # extra page numbers `nfc write` also overwrites
        # `nfc write` as the shell prints it (apps/nfc_shell/README.md): set write_w5
        self.write_w5 = False
        self.write_refuse = None  # a fixed "Write refused: ..." line instead of writing
        self.write_ignores_uid = (
            False  # writes onto a card of another UID too (a defect)
        )
        self.card_dirty = False  # a write changed the emulated card
        self.boards = []
        self.active = set()  # (board name, radio idx) with an emulation running
        self.others_at_read = []  # per `nfc read`: radios active besides the card and reader


class FakeBoard:
    ISODEP = ("ISO14443-4A", "Mifare DESFire", "EMV", "Aliro", "Type 4 Tag")

    def __init__(self, world: World, name: str, radios: list, max_frame: int = 255):
        """radios: [(index, name, {protocol: (read, emulate)})]."""
        self.world, self.name, self.radios, self.max_frame = (
            world,
            name,
            radios,
            max_frame,
        )
        self.files: dict[str, str] = {}
        self.write_protos: set = set()  # protocols `nfc info` shows with write:yes
        self.keys: list[str] = []
        self.out = b""
        self.not_ready = set()  # radio indexes reported not-ready
        self.uptime_ms = 60000
        self.uptime_step = 60000
        self.chunk = 0  # >0: read() returns at most this many bytes (splits escapes)
        self.inject_prompt = False  # print a prompt in the middle of `nfc cat` output
        self._in = ""
        self._paste = None
        world.boards.append(self)
        self.log: list[str] = []  # every command received (for assertions)

    # -- transport API
    def write(self, data: bytes) -> None:
        self._in += data.decode()
        while "\n" in self._in:
            line, self._in = self._in.split("\n", 1)
            self._line(line.rstrip("\r"))

    def read(self) -> bytes:
        n = self.chunk or len(self.out)
        d, self.out = self.out[:n], self.out[n:]
        return d

    def close(self) -> None:
        pass

    # -- output helpers
    def _p(self, text: str, err: bool = False) -> None:
        self.out += f"{R if err else G}{text}{Z}\r\n".encode()

    def _prompt(self) -> None:
        self.out += f"{G}uart:~$ {Z}".encode()

    def _line(self, line: str) -> None:
        if self._paste is not None:
            if line.strip() == "END":
                self._finish_paste()
            elif line.lstrip().startswith("nfc "):
                # like the real shell: another nfc command during a paste aborts the put
                name = self._paste[0]
                self._paste = None
                self._p(
                    f"Put {name} aborted: another nfc command during the paste", True
                )
                self._prompt()
            else:
                self._paste[1].append(line)
            return
        self.out += (f"{G}uart:~$ {Z}" + line + "\r\n").encode()
        self.log.append(line)
        a = line.split()
        if len(a) >= 2 and a[0] == "kernel" and a[1] == "uptime":
            self.c_kernel_uptime(a[2:])
        if len(a) >= 2 and a[0] == "nfc":
            getattr(self, "c_" + a[1].replace("-", "_"), self.c_unknown)(a[2:])
        self._prompt()

    def c_kernel_uptime(self, a):
        self._p(f"Uptime: {self.uptime_ms} ms")
        self.uptime_ms += self.uptime_step

    def c_unknown(self, a):
        self._p("unknown", True)

    # -- commands
    def c_radios(self, a):
        self._p("idx  name  ready  caps")
        for i, n, _ in self.radios:
            if i in self.not_ready:
                self._p(f"{i}  {n}  not-ready")
                continue
            self._p(f"{i}  {n}  ready  poll:A[RAW|FRAME] B[RAW]  listen:A[RAW]")

    def c_info(self, a):
        i = int(a[0])
        _, n, protos = next(r for r in self.radios if r[0] == i)
        self._p(f"Radio {i}: {n} ready")
        self._p("poll: A")
        self._p("listen: A")
        self._p("features: none")
        self._p(f"max frame: {self.max_frame}")
        for p, (rd, em) in protos.items():
            self._p(
                f"{p}  read:{'yes' if rd else 'no'}  emulate:{'yes' if em else 'no'}"
                f"  write:{'yes' if rd and p in self.write_protos else 'no'}"
            )

    def c_help(self, a):
        self._p("nfc - NFC commands")
        self._p("Subcommands:")
        for n in (
            "radios",
            "info",
            "scan",
            "read",
            "emulate",
            "stop",
            "put",
            "cat",
            "rm",
            "ls",
            "keys",
        ) + (("write",) if self.world.has_write else ()):
            self._p(f"  {n:<10}: {n} command")

    # last user page by Device type (what the real writer's range table says)
    LAST_USER = {
        "Mifare Ultralight": 15,
        "Mifare Ultralight 11": 15,
        "Mifare Ultralight 21": 35,
        "NTAG213": 39,
        "NTAG215": 129,
        "NTAG216": 225,
    }

    def _write_w5(self, a):
        name, idx = a[0], int(a[1])
        secs = a[2] if len(a) > 2 else "10"
        w = self.world
        em = w.emulating
        if name not in self.files:
            self._p("Write failed: -2 (ENOENT)", True)
            return
        if (
            not em
            or em[0] is self
            and em[1] == idx
            or not w.coupled((em[0], em[1]), (self, idx))
        ):
            self._p(f"No card found ({secs} s)", True)
            return
        if w.write_refuse:
            self._p(w.write_refuse, True)
            return
        src_t, card_t = self.files[name], em[0].files[em[2]]
        uid = lambda t: re.search(r"(?m)^UID: (.*)$", t).group(1).strip()  # noqa: E731
        dev = re.search(r"(?m)^Device type: (.*)$", src_t).group(1).strip()
        if dev == "Type 4 Tag":
            return self._write_t4(name, src_t, card_t, em, uid)
        if dev == "Mifare Classic":
            return self._write_classic(name, src_t, card_t, em, uid)
        last = self.LAST_USER[dev]
        src = dict(re.findall(r"(?m)^Page (\d+): (.*)$", src_t))
        card = dict(re.findall(r"(?m)^Page (\d+): (.*)$", card_t))
        # NW-2: another UID is written only onto a blank card: each page of the range
        # zero, page 4 the empty NDEF TLV, or already the file's page
        held = [
            n
            for n in range(4, last + 1)
            if card.get(str(n)) not in ("00 00 00 00", src.get(str(n)))
            and not (n == 4 and card.get(str(n)) == "03 00 FE 00")
        ]
        if uid(src_t) != uid(card_t) and held and not w.write_ignores_uid:
            self._p(
                f"Write refused: card UID {uid(card_t)} is not the file's UID {uid(src_t)}, "
                f"and the card is not blank (page {held[0]} holds data)",
                True,
            )
            return
        # then the card's lock bytes: static (page 2 bytes 2..3), dynamic (page last + 1)
        if card.get("2", "00 00 00 00").split()[2:4] != ["00", "00"]:
            self._p("Write refused: the card has lock bits set (page 2)", True)
            return
        dyn = card.get(str(last + 1), "00 00 00 00").split()[:2]
        if dev not in ("Mifare Ultralight", "Mifare Ultralight 11") and dyn != [
            "00",
            "00",
        ]:
            self._p(
                f"Write refused: the card has lock bits set (dynamic lock page {last + 1})",
                True,
            )
            return
        for n in list(range(4, last + 1)) + [int(x) for x in w.write_extra]:
            if w.write_corrupt is not None and n == w.write_corrupt:
                continue
            v = src[str(n)] if n <= last else "DE AD BE EF"
            card_t = re.sub(rf"(?m)^Page {n}: .*$", f"Page {n}: {v}", card_t)
        em[0].files[em[2]] = card_t
        w.card_dirty = True
        self._p(f"Wrote {name} to {dev} UID {uid(card_t)}: pages 4..{last}, verified")

    def _write_classic(self, name, src_t, card_t, em, uid):
        """The data blocks (not block 0, not a trailer) the file holds, onto the same card."""
        w = self.world
        if uid(src_t) != uid(card_t) and not w.write_ignores_uid:
            self._p(
                f"Write refused: card UID {uid(card_t)} is not the file's UID {uid(src_t)} "
                "(Classic: the same card only)",
                True,
            )
            return
        trailer = lambda n: n % 4 == 3 if n < 128 else (n - 128) % 16 == 15  # noqa: E731
        src = dict(re.findall(r"(?m)^Block (\d+): (.*)$", src_t))
        known = [
            int(n)
            for n, row in src.items()
            if int(n) != 0 and not trailer(int(n)) and "?" not in row
        ]
        done = 0
        for n in known + [int(x) for x in w.write_extra]:
            if w.write_corrupt is not None and n == w.write_corrupt:
                continue
            v = src[str(n)] if n in known else "DE AD BE EF " * 4  # an extra: a defect
            card_t = re.sub(rf"(?m)^Block {n}: .*$", f"Block {n}: {v.strip()}", card_t)
            done += n in known
        em[0].files[em[2]] = card_t
        w.card_dirty = True
        dev = f"Mifare Classic {re.search(r'(?m)^Mifare Classic type: (.*)$', src_t).group(1).strip()}"
        self._p(
            f"Wrote {name} to {dev} UID {uid(card_t)}: {done} blocks written, verified"
        )

    def _write_t4(self, name, src_t, card_t, em, uid):
        w = self.world
        size = re.search(r"(?m)^NDEF Data Size: (\d+)", card_t)
        empty = size is not None and int(size.group(1)) == 0
        # NW-2: NLEN 0, or the file's own message already there
        ndef = lambda t: (  # noqa: E731
            re.search(r"(?m)^NDEF Data Size: (\d+)", t).group(1),
            (re.search(r"(?m)^NDEF Data: (.*)$", t) or re.match("()", ""))
            .group(1)
            .strip(),
        )
        empty = empty or ndef(card_t) == ndef(src_t)
        if uid(src_t) != uid(card_t) and not empty and not w.write_ignores_uid:
            self._p(
                f"Write refused: card UID {uid(card_t)} is not the file's UID {uid(src_t)}, "
                "and the card's NDEF is not empty",
                True,
            )
            return
        n = int(re.search(r"(?m)^NDEF Data Size: (\d+)", src_t).group(1))
        data = re.search(r"(?m)^NDEF Data: (.*)$", src_t).group(1)
        card_t = re.sub(r"(?m)^NDEF Data Size: .*$", f"NDEF Data Size: {n}", card_t)
        card_t = re.sub(r"(?m)^NDEF Data: .*\n?", "", card_t)
        if w.write_corrupt is not None:  # a byte of the message not written
            data = " ".join(
                "00" if i == w.write_corrupt else b for i, b in enumerate(data.split())
            )
        card_t = card_t.rstrip("\n") + f"\nNDEF Data: {data}\n"
        em[0].files[em[2]] = card_t
        w.card_dirty = True
        self._p(f"Wrote {name} to Type 4 Tag UID {uid(card_t)}: NDEF {n} B, verified")

    def c_write(self, a):
        if self.world.write_w5:
            return self._write_w5(a)
        name, idx = a[0], int(a[1])
        w = self.world
        em = w.emulating
        if name not in self.files:
            self._p("Load failed: -2 (ENOENT)", True)
            return
        if (
            not em
            or em[0] is self
            and em[1] == idx
            or not w.coupled((em[0], em[1]), (self, idx))
        ):
            self._p("No card found (10 s)", True)
            return
        src = dict(re.findall(r"(?m)^Page (\d+): (.*)$", self.files[name]))
        total = int(re.search(r"(?m)^Pages total: (\d+)", self.files[name]).group(1))
        card = em[0].files[em[2]]
        done = []
        for k, v in src.items():
            n = int(k)
            if not (4 <= n <= total - 6 or n in w.write_extra):
                continue
            if w.write_corrupt is not None and n == w.write_corrupt:
                continue
            card = re.sub(rf"(?m)^Page {n}: .*$", f"Page {n}: {v}", card)
            done.append(n)
        em[0].files[em[2]] = card
        for n in done:
            self._p(f"Wrote page {n}")
        self._p(f"Wrote {name} to the card")

    def c_put(self, a):
        self._paste = (a[0], [])
        self._p('Paste the .nfc text, end with a line "END"')

    def _finish_paste(self):
        name, lines = self._paste
        self._paste = None
        if any("BADLINE" in ln for ln in lines):
            self._p("Bad line 3: -EBADMSG", True)
        else:
            body = [
                ln.strip()
                for ln in lines
                if ln.strip() and not ln.strip().startswith("#")
            ]
            w = self.world
            if w.put_corrupt:
                body = [
                    f"{w.put_corrupt}: 00 00 00 00"
                    if ln.startswith(w.put_corrupt + ":")
                    else ln
                    for ln in body
                ]
            if w.put_swap_atqa_v2 and any(
                ln.strip() in ("Version: 1", "Version: 2") for ln in body
            ):

                def swap(ln):
                    if not ln.startswith("ATQA:"):
                        return ln
                    b = ln.split(":", 1)[1].split()
                    return "ATQA: " + " ".join(reversed(b))

                body = [swap(ln) for ln in body]
            if w.put_version_upgrade:
                body = [
                    "Version: 4" if ln.startswith("Version:") else ln for ln in body
                ]
            self.files[name] = "\n".join(body)
            dev = next(
                (
                    ln.split(":", 1)[1].strip()
                    for ln in body
                    if ln.startswith("Device type")
                ),
                "?",
            )
            self._p(f"Saved {name} ({dev})")
        self._prompt()

    def c_cat(self, a):
        if a and a[0] == "-r":
            a = a[1:]
        if a[0] not in self.files:
            self._p("Cat failed: -2 (ENOENT)", True)
            return
        self._p("# stored by the fake")
        for i, ln in enumerate(self.files[a[0]].splitlines()):
            if self.inject_prompt and i == 2:
                self.out += f"{G}uart:~$ {Z}".encode()
            self._p(ln)

    def c_rm(self, a):
        if a[0] in self.files:
            del self.files[a[0]]
            self._p(f"Removed {a[0]}")
        else:
            self._p("Remove failed: -2 (ENOENT)", True)

    def c_ls(self, a):
        for n, t in self.files.items():
            self._p(f"{n}  {len(t)}")
        self._p(f"{len(self.files)} files")

    def c_keys(self, a):
        if a[0] == "add":
            self.keys.append(" ".join(a[1:]))
            self._p("Key added")
        elif a[0] == "ls":
            for i, k in enumerate(self.keys):
                p = k.split()
                self._p(
                    f"{i}  {p[0]} {STARS * len(p[1])} {p[2] if len(p) > 2 else ''}".rstrip()
                )
            self._p(f"{len(self.keys)} keys")
        elif a[0] == "rm":
            del self.keys[int(a[1])]
            self._p(f"Key {a[1]} removed")

    def c_emulate(self, a):
        name, idx = a[0], int(a[1])
        if name not in self.files:
            self._p("Load failed: -2 (ENOENT)", True)
            return
        self.world.emulating = (self, idx, name)
        self.world.active.add((self.name, idx))
        self._p(f"Emulating {name} (fake)")

    c_replay = c_emulate

    def c_stop(self, a):
        em = self.world.emulating
        if em and em[0] is self and self.world.bump_counter:
            t = self.files[em[2]]
            if "Counter 2:" in t:
                self.files[em[2]] = re.sub(r"Counter 2: \d+", "Counter 2: 2", t)
                self._p(f"{em[2]} updated by reader (pages or counters); saved")
        if em and em[0] is self and self.world.card_dirty:
            self.world.card_dirty = False
            self._p(f"{em[2]} updated by reader (pages or counters); saved")
        if em and em[0] is self:
            self.world.emulating = None
        # Like the firmware: `nfc stop` stops every radio of the board.
        self.world.active = {x for x in self.world.active if x[0] != self.name}
        self._p("Stopped")

    def _scan_read(self, idx, secs):
        """Read the card on radio `idx` as `nfc read` does.

        Returns (text, saved_suffix), or None when the reply is silent or an error line was
        printed.
        """
        w = self.world
        if w.silent_read:
            return None
        em = w.emulating
        pair = {(self.name, idx)} | ({(em[0].name, em[1])} if em else set())
        w.others_at_read.append(len(w.active - pair))
        if em is None and w.tag is not None:
            text = w.tag
            mut = w.tag_mut.get((self.name, idx))
            if mut:
                text = re.sub(
                    rf"(?m)^{re.escape(mut[0])}:.*$", f"{mut[0]}: {mut[1]}", text
                )
            w.reads += 1
            if w.readback_hook:
                text = w.readback_hook(text, f"{self.name}/{idx}", w.reads)
            return text, "tag"
        next(r for r in self.radios if r[0] == idx)
        if (
            not em
            or em[0] is self
            and em[1] == idx
            or not w.coupled((em[0], em[1]), (self, idx))
        ):
            self._p(f"No card found ({secs} s)", True)
            return None
        if w.fail_read:
            self._p("Read failed: -116 (ETIMEDOUT), pages 0/0", True)
            return None
        text = em[0].files[em[2]]
        w.reads += 1
        out = self._readback(text)
        if w.readback_hook:
            out = w.readback_hook(out, self.name, w.reads)
        return out, "fake UID 04 AA"

    def c_read(self, a):
        name, idx, secs = a[0], int(a[1]), a[2] if len(a) > 2 else "10"
        got = self._scan_read(idx, secs)
        if got is None:
            return
        self.files[name] = got[0]
        self._p(f"Saved {name}: {got[1]}")

    c_clone = c_read

    def c_verify(self, a):
        name, idx, secs = a[0], int(a[1]), a[2] if len(a) > 2 else "10"
        if name not in self.files:  # the file is loaded before any card branch
            self._p("Load failed: -2 (ENOENT)", True)
            return
        got = self._scan_read(idx, secs)
        if got is None:
            return
        same = self.files[name] == got[0]
        if self.world.verify_force is not None:
            same = self.world.verify_force == "equal"
        if same:
            self._p(f"Verified {name}: equal")
        else:
            self._p(f"Verified {name}: different (ISO14443-3A / fake UID 04 AA)")

    def c_version(self, a):
        self._p("mimc 0.1.0 fake")

    def _readback(self, text: str) -> str:
        m = dict(ln.split(":", 1) for ln in text.splitlines() if ":" in ln)
        dev = m.get("Device type", "").strip()
        out = []
        have_pwd = any(k.startswith("ulpwd") for k in self.keys)
        for ln in text.splitlines():
            k, _, v = ln.partition(":")
            v = v.strip()
            if k == "TA(1)":
                ln = "TA(1): 80"
            elif k == "T0" and self.max_frame < 256:
                ln = "T0: " + v[0] + str(min(int(v[1], 16), 7))
            elif k == "Pages read" and self.world.pages_override is not None:
                ln = f"Pages read: {self.world.pages_override}"
            elif k == "Pages read" and self.world.pages_delta:
                ln = f"Pages read: {int(v) - self.world.pages_delta}"
            elif k == "Pages read" and dev.startswith("NTAG") and not have_pwd:
                ln = f"Pages read: {int(v) - 2}"
            elif k == self.world.corrupt_key:
                ln = f"{k}: DE AD"
            out.append(ln)
        return "\n".join(out)
