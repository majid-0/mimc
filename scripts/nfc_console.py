#!/usr/bin/env python3
# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later
"""nfc_console.py - send `nfc` shell commands to the DK over serial and print the replies.

For quick bench steps by hand or from a script; the full test matrix is scripts/hw_replay.py.

Usage
    scripts/nfc_console.py [--port PORT] [--wait S] [--boot S] CMD [CMD ...]
      --port  serial device of the DK's shell (default: $NFC_CONSOLE_PORT, or the first
              /dev/tty.usbmodem*3 port, which is the nRF54LM20 DK's VCOM1)
      --wait  seconds to collect output after each command (default 2; `scan`/`read` get 12)
      --boot  seconds to read before the first command, e.g. to see a boot log (default 0.5)
    Example:  scripts/nfc_console.py "nfc radios" "nfc emulate tag1 0"

Output
    ANSI colour codes are stripped. Each command is echoed as `>>> CMD`.

Notes
    - Close any other terminal on the port first: one opener at a time ("Resource busy").
    - Needs pyserial: `source scripts/ncs-env.sh` puts the NCS Python (which has it) on PATH.
    - History: replaces a scratchpad helper that macOS /tmp cleanup deleted (2026-11-17).
"""

import argparse
import glob
import os
import re
import sys
import time

import serial  # pyserial

ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
SLOW = ("nfc scan", "nfc read")


def default_port():
    env = os.environ.get("NFC_CONSOLE_PORT")
    if env:
        return env
    ports = sorted(glob.glob("/dev/tty.usbmodem*3"))
    return ports[0] if ports else None


def drain(s, seconds):
    end = time.time() + seconds
    out = b""
    while time.time() < end:
        out += s.read(4096)
    return ANSI.sub("", out.decode("utf8", "replace"))


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])  # pylint: disable=argument-parser-with-abbreviations  # abbrev kept for existing CLI users
    ap.add_argument("--port", default=default_port())
    ap.add_argument("--wait", type=float, default=2.0)
    ap.add_argument("--boot", type=float, default=0.5)
    ap.add_argument("cmds", nargs="+")
    a = ap.parse_args()
    if not a.port:
        sys.exit("nfc_console: no port; pass --port or set NFC_CONSOLE_PORT")
    with serial.Serial(a.port, 115200, timeout=0.2) as s:
        print(drain(s, a.boot), end="")
        for c in a.cmds:
            s.write((c + "\r\n").encode())
            print(f">>> {c}")
            print(drain(s, 12.0 if c.startswith(SLOW) else a.wait), end="")


if __name__ == "__main__":
    main()
