# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later
"""The serial transport and the line-oriented `nfc` shell client."""

import re
import sys
import time

from nfchw.commands import (  # noqa: F401
    SENTINEL_CMD,
    SENTINEL_RE,
    KEY_ECHO_RE,
    PASTE_PROMPT_RE,
    PUT_REFUSED_RE,
    PUT_FAIL_RE,
    put_saved_re,
    KEYS_ADD_PREFIX,
    cmd_put,
)

# The kinds `nfc keys add` takes; another fourth word of a keys add is logged as <kind>.
KEY_KINDS = ("ulpwd", "ulc", "classic", "desfire")

__all__ = [
    "ANSI_RE",
    "PROMPT_RE",
    "LOG_RE",
    "strip_ansi",
    "StepTimeout",
    "StepFailed",
    "SerialTransport",
    "Shell",
    "open_shells",
]

# Complete escapes, then an orphan CSI whose ESC was lost or split off, then a stray ESC.
ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]|\x1b[()][A-Za-z0-9]|\[[0-9;]*m|\x1b")
PROMPT_RE = re.compile(r"^[\w.\-]+:~\$ ?")
LOG_RE = re.compile(r"^\[\d+:\d+:\d+[.,]\d+(?:,\d+)?\]\s*<\w+>")


def strip_ansi(s: str) -> str:
    return ANSI_RE.sub("", s)


class StepTimeout(Exception):
    def __init__(self, what: str, lines: list[str]):
        super().__init__(what)
        self.what = what
        self.lines = lines


class StepFailed(Exception):
    def __init__(self, what: str, line: str):
        super().__init__(f"{what}: {line}")
        self.what = what
        self.line = line


def _redact_key(line: str, cmd: str) -> str:
    """Replace in line each maximal run of 4 or more characters that also occurs in the key
    (the fifth word of the keys-add cmd), case-insensitive, by <redacted>."""
    words = cmd.split()
    key = words[4].upper() if len(words) > 4 else ""
    out, i = [], 0
    while i < len(line):
        j = i
        while j < len(line) and line[i : j + 1].upper() in key:
            j += 1
        if j - i >= 4:
            out.append("<redacted>")
            i = j
        else:
            out.append(line[i])
            i += 1
    return "".join(out)


# ---------------------------------------------------------------- transport / shell


class SerialTransport:
    """pyserial wrapper. Opened lazily so --dry-run and the tests never need pyserial."""

    def __init__(self, port: str, baud: int):
        import serial  # noqa: PLC0415

        self._s = serial.Serial(port, baud, timeout=0.05, write_timeout=2.0)

    def write(self, data: bytes) -> None:
        self._s.write(data)

    def read(self) -> bytes:
        return self._s.read(4096)

    def close(self) -> None:
        self._s.close()


class Shell:
    """Line-oriented `nfc` shell client over any transport with write(bytes)/read()->bytes."""

    # The text of a keys-add command from its `send` until the `expect` after it ends, else
    # "". Meanwhile `expect` drops a received line that is a piece of this text (the shell's
    # echo can arrive split over lines) and redacts in the others every run of 4 or more
    # characters that is also in the key.
    _key_cmd = ""

    def __init__(
        self,
        transport,
        name: str = "",
        verbose: bool = False,
        poll_s: float = 0.005,
        line_delay_s: float = 0.02,
        drain_quiet_s: float = 0.1,
    ):
        self.t = transport
        self.name = name
        self.verbose = verbose
        self.poll_s = poll_s
        self.line_delay_s = line_delay_s
        self.drain_quiet_s = drain_quiet_s
        self._partial = ""

    # -- logging with key redaction
    def _log(self, cmd: str) -> None:
        if not self.verbose:
            return
        if cmd.startswith(KEYS_ADD_PREFIX):
            parts = cmd.split()
            kind = [parts[3] if len(parts) > 3 and parts[3] in KEY_KINDS else "<kind>"]
            cmd = " ".join(
                parts[:3] + kind + ["<redacted>"] + ["<uid>"] * (len(parts) > 4)
            )
        print(f"[{self.name}] > {cmd}", file=sys.stderr)

    def send(self, text: str) -> None:
        self._log(text)
        self._key_cmd = text if text.startswith(KEYS_ADD_PREFIX) else ""
        self.t.write((text + "\r\n").encode())

    def drain(self, max_s: float = 1.0) -> None:
        quiet_s = self.drain_quiet_s
        end = time.monotonic() + max_s
        last = time.monotonic()
        while time.monotonic() < end:
            if self.t.read():
                last = time.monotonic()
            elif time.monotonic() - last >= quiet_s:
                break
            else:
                time.sleep(self.poll_s)
        self._partial = ""

    def _lines(self, timeout: float):
        """Yield cleaned complete lines until the timeout (generator; raises nothing)."""
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            data = self.t.read()
            if not data:
                time.sleep(self.poll_s)
                continue
            # Keep the raw bytes and clean whole lines only: an escape can arrive split
            # across reads, and a prompt can be printed in the middle of the output.
            self._partial += data.decode("utf8", "replace")
            while "\n" in self._partial:
                line, self._partial = self._partial.split("\n", 1)
                line = strip_ansi(line).replace("\r", "").strip()
                while PROMPT_RE.match(line):
                    line = PROMPT_RE.sub("", line, count=1).strip()
                yield line

    def expect(
        self,
        ok: "str | re.Pattern[str]",
        fail: "str | re.Pattern[str] | None",
        timeout: float,
        what: str,
    ):
        """Wait for a line matching `ok` (returns (line, lines)) or `fail` (raises StepFailed)."""
        okr = re.compile(ok)
        failr = re.compile(fail) if fail else None
        seen: list[str] = []
        try:
            for line in self._lines(timeout):
                if not line or LOG_RE.match(line) or KEY_ECHO_RE.search(line):
                    continue
                shown = line
                if self._key_cmd:
                    if line in self._key_cmd:
                        continue  # a piece of a split keys-add echo
                    shown = _redact_key(line, self._key_cmd)
                # match the line as received; keep, return and raise only the redacted one
                seen.append(shown)
                if failr and failr.search(line):
                    raise StepFailed(what, shown)
                if okr.search(line):
                    return shown, seen
            raise StepTimeout(what, seen)
        finally:
            self._key_cmd = ""

    def run(
        self,
        cmd: str,
        ok: "str | re.Pattern[str]",
        fail: "str | re.Pattern[str] | None",
        timeout: float,
        what: str | None = None,
    ):
        self.drain()
        self.send(cmd)
        return self.expect(ok, fail, timeout, what or cmd.split()[1])

    def bracket(self, cmd: str, timeout: float = 5.0) -> list[str]:
        """Run a variable-length command; return its output lines (echo and logs removed)."""
        self.drain()
        self.send(cmd)
        self.send(SENTINEL_CMD)
        _, seen = self.expect(SENTINEL_RE.pattern, None, timeout, cmd)
        return [ln for ln in seen[:-1] if not ln.endswith(cmd)]

    def put(self, name: str, text: str, timeout: float) -> str:
        self.drain()
        self.send(cmd_put(name))
        self.expect(PASTE_PROMPT_RE, PUT_REFUSED_RE, 5.0, "put")
        for ln in text.splitlines():
            if ln.strip():
                self.t.write((ln.rstrip() + "\r\n").encode())
                time.sleep(self.line_delay_s)
        self.t.write(b"END\r\n")
        line, _ = self.expect(
            put_saved_re(name),
            PUT_FAIL_RE,
            timeout,
            "put",
        )
        return line


def open_shells(cfg: dict, boards: list[str], args) -> dict:
    shells = {}
    d = cfg.get("defaults", {})
    for b in cfg["board"]:
        if boards and b["id"] not in boards:
            continue
        t = SerialTransport(b["port"], int(b.get("baud", d.get("baud", 115200))))
        shells[b["id"]] = Shell(
            t,
            b["id"],
            args.verbose,
            line_delay_s=float(
                b.get("put_line_delay_s", d.get("put_line_delay_s", 0.02))
            ),
        )
    return shells
