#!/usr/bin/env python3
# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later
"""read_tag.py - drive the `nfc` shell over serial: list radios, read a tag, emulate a file.

Usage
    read_tag.py --port DEV [--radio N] [--timeout S]       read a tag, print type, UID, NDEF text
    read_tag.py --port DEV --list                          list the radios
    read_tag.py --port DEV --emulate FILE.nfc [--duration S]   load FILE, emulate it for S seconds
Exit: 0 ok, 1 no tag or a failed command, 2 usage or port error.
Needs pyserial and nothing else of this repository.
"""

import argparse
import re
import sys
import time

# The shell commands and reply patterns (apps/nfc_shell/README.md, "Shell output contract").
PROMPT = "uart:~$ "
NAME = "hostpy"  # the temporary card file on the board
CMD_VERSION = "nfc version"
CMD_RADIOS = "nfc radios"
CMD_READ = "nfc read {name} {radio} {secs}"
CMD_CAT = "nfc cat -r {name}"
CMD_RM = "nfc rm {name}"
CMD_PUT = "nfc put {name}"
CMD_EMULATE = "nfc emulate {name} {radio}"
CMD_STOP = "nfc stop"
SAVED_RE = r"^Saved {name}[: ]"
READ_FAIL_RE = (
    r"Read failed|No card found|Save failed|Keys file bad|Scan failed|Bad "
    r"|being emulated"
)
CAT_FAIL_RE = r"Cat failed"
PASTE_PROMPT_RE = r"Paste the \.nfc text"
PUT_FAIL_RE = (
    r"Bad line \d+|Put \S+ aborted|Save failed|Bad name|is being emulated"
    r"|Paste of \S+ pending"
)
EMULATING_RE = r"^Emulating {name} "
EMULATE_FAIL_RE = r"failed|Already|No radio|Bad "
BAD_NDEF = "Bad NDEF message"
ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")


class Failed(Exception):
    """A command ended with a failure line (its text)."""


class Serial:
    """The pyserial port as the shell client uses it."""

    def __init__(self, port):
        import serial  # pyserial  # pylint: disable=import-outside-toplevel

        self._s = serial.Serial(port, 115200, timeout=0.05, write_timeout=2.0)

    def write(self, data):
        """Send bytes."""
        self._s.write(data)

    def read(self):
        """Bytes that arrived (empty when none)."""
        return self._s.read(4096)

    def close(self):
        """Close the port."""
        self._s.close()


class Shell:
    """Line-oriented client over any object with write(bytes), read() and close()."""

    def __init__(self, transport):
        self.t = transport

    def send(self, line):
        """Send one command line."""
        self.t.write((line + "\r\n").encode())

    def run(self, cmd, ok=None, fail=None, timeout=5.0, **fmt):
        """Send `cmd`; return its reply lines once `ok` matches a line (or the prompt returns)."""
        self.send(cmd.format(**fmt))
        return self.wait(ok, fail, timeout, cmd)

    def wait(self, ok, fail, timeout, what):
        """Reply lines up to the `ok` line (or the prompt); raise Failed on `fail` or timeout."""
        raw, lines, end = "", [], time.monotonic() + timeout
        while time.monotonic() < end:
            raw += ANSI.sub("", self.t.read().decode("utf8", "replace"))
            lines = [
                ln.replace(PROMPT, "").strip()
                for ln in raw.replace("\r", "").split("\n")
            ]
            lines = [ln for ln in lines if ln and ln != what and not ln.endswith(what)]
            for ln in lines:
                if fail and re.search(fail, ln):
                    raise Failed(ln)
            if ok and any(re.search(ok, ln) for ln in lines):
                return lines
            if not ok and raw.endswith(PROMPT):
                return lines
            time.sleep(0.005)
        raise Failed(f"timeout: {what}")


def ndef_message(dump):
    """The NDEF message bytes of a `nfc cat` dump (Type 4 `NDEF Data`, or Type 2 pages)."""
    lines = re.findall(r"(?m)^NDEF Data: (.*)$", dump)
    if lines:  # Type 4: 16 bytes per line; the count must equal `NDEF Data Size`
        size = re.search(r"(?m)^NDEF Data Size: (\d+)$", dump)
        try:
            data = bytes.fromhex(" ".join(lines))
        except ValueError as e:
            raise Failed(BAD_NDEF) from e
        if not size or int(size.group(1)) != len(data):
            raise Failed(BAD_NDEF)
        return data
    # Type 2: page 4 on holds the TLV 03 <len> <message>
    pages = dict(re.findall(r"(?m)^Page (\d+): ((?:[0-9A-F]{2} ?){4})$", dump))
    raw = bytes.fromhex(
        "".join(pages[k] for k in sorted(pages, key=int) if int(k) >= 4)
    )
    if raw[:1] != b"\x03" or len(raw) < 2:
        return b""
    n, skip = (int.from_bytes(raw[2:4], "big"), 4) if raw[1] == 0xFF else (raw[1], 2)
    if skip + n > len(raw):
        raise Failed(BAD_NDEF)
    return raw[skip : skip + n]


def ndef_text(dump):
    """The text of each Text record of the dump's NDEF message; Failed if it is malformed."""
    data, texts, i = ndef_message(dump), [], 0
    while i < len(data):
        if i + 3 > len(data):
            raise Failed(BAD_NDEF)
        flags, tlen = data[i], data[i + 1]
        lsize = 1 if flags & 0x10 else 4  # short record: one length byte
        if i + 2 + lsize > len(data):
            raise Failed(BAD_NDEF)
        plen = int.from_bytes(data[i + 2 : i + 2 + lsize], "big")
        i += 2 + lsize
        idlen = 0
        if flags & 0x08:
            if i >= len(data):
                raise Failed(BAD_NDEF)
            idlen, i = data[i], i + 1
        end = i + tlen + idlen + plen
        if end > len(data):
            raise Failed(BAD_NDEF)
        typ, payload = data[i : i + tlen], data[i + tlen + idlen : end]
        i = end
        if flags & 0x40 and i != len(data):  # ME: the last record; nothing may follow
            raise Failed(BAD_NDEF)
        if typ == b"T" and payload:
            enc = "utf-16" if payload[0] & 0x80 else "utf-8"
            texts.append(payload[1 + (payload[0] & 0x3F) :].decode(enc, "replace"))
    return texts


def field(dump, key):
    """The value of `Key: value` in the dump, or "unknown"."""
    m = re.search(rf"(?m)^{key}: (.*)$", dump)
    return m.group(1).strip() if m else "unknown"


def read_tag(sh, radio, secs):
    """Read a tag into a temporary file, print it, remove the file."""
    try:
        sh.run(
            CMD_READ,
            SAVED_RE.format(name=NAME),
            READ_FAIL_RE,
            secs + 5.0,
            name=NAME,
            radio=radio,
            secs=int(secs),
        )
        dump = "\n".join(sh.run(CMD_CAT, None, CAT_FAIL_RE, 5.0, name=NAME))
    finally:
        sh.send(CMD_RM.format(name=NAME))
        sh.wait(None, None, 5.0, CMD_RM.format(name=NAME))
    texts = ndef_text(dump)  # before any output: a bad message prints nothing
    print(f"Type: {field(dump, 'Device type')}")
    print(f"UID: {field(dump, 'UID')}")
    for text in texts:
        print(f"NDEF text: {text}")


def emulate(sh, path, radio, duration):
    """Load a .nfc file, emulate it for `duration` seconds, clean up."""
    with open(path, encoding="utf-8") as f:
        lines = [ln.rstrip() for ln in f if ln.strip()]
    try:
        sh.run(CMD_PUT, PASTE_PROMPT_RE, PUT_FAIL_RE, 5.0, name=NAME)
        for ln in lines:
            sh.send(ln)
            time.sleep(0.02)
        sh.send("END")
        sh.wait(SAVED_RE.format(name=NAME), PUT_FAIL_RE, 10.0, "END")
        sh.run(
            CMD_EMULATE,
            EMULATING_RE.format(name=NAME),
            EMULATE_FAIL_RE,
            5.0,
            name=NAME,
            radio=radio,
        )
        print(f"Emulating {path} on radio {radio} for {duration:g} s")
        time.sleep(duration)
    finally:
        sh.send(CMD_STOP)
        sh.wait(None, None, 5.0, CMD_STOP)
        sh.send(CMD_RM.format(name=NAME))
        sh.wait(None, None, 5.0, CMD_RM.format(name=NAME))


def main(argv=None, transport=None):
    """Run the sample; `transport` replaces the serial port (tests)."""
    ap = argparse.ArgumentParser(
        allow_abbrev=False, description=__doc__.split("\n", maxsplit=1)[0]
    )
    ap.add_argument("--port", required=True)
    ap.add_argument("--radio", type=int, default=0)
    ap.add_argument("--timeout", type=float, default=10.0)
    ap.add_argument("--duration", type=float, default=30.0)
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument("--list", action="store_true")
    mode.add_argument("--emulate", metavar="FILE")
    a = ap.parse_args(argv)
    try:
        t = transport or Serial(a.port)
    except (ImportError, OSError, ValueError) as e:
        print(f"read_tag: cannot open {a.port}: {e}", file=sys.stderr)
        return 2
    sh = Shell(t)
    try:
        print(sh.run(CMD_VERSION)[-1])
        if a.list:
            print("\n".join(sh.run(CMD_RADIOS)))
        elif a.emulate:
            emulate(sh, a.emulate, a.radio, a.duration)
        else:
            read_tag(sh, a.radio, a.timeout)
    except Failed as e:
        text = str(e)
        print(
            "No tag found" if text.startswith("No card found") else text,
            file=sys.stderr,
        )
        return 1
    except OSError as e:
        print(f"read_tag: {e}", file=sys.stderr)
        return 2
    finally:
        t.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
