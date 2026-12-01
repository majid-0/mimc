# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later
"""The shell commands and the reply matchers of the output contract (stdlib only)."""

import re
from typing import NamedTuple

__all__ = [
    "SCAN_CARD_RE",
    "SELECTED_RE",
    "SELECT_FAIL_RE",
    "ScanCard",
    "parse_scan",
    "cmd_scan",
    "cmd_select",
    "KEYS_ADD_PREFIX",
    "SENTINEL_CMD",
    "SENTINEL_RE",
    "SRC_NAME",
    "DST_NAME",
    "TGT_NAME",
    "REF_NAME",
    "SAVED_DST_RE",
    "WROTE_RE",
    "WRITE_REFUSED_RE",
    "WRITE_FAIL_RE",
    "WRITE_ABORT_RE",
    "WRITE_END_FAIL_RE",
    "WRITE_UID_REFUSED_RE",
    "WRITE_END_FAIL_OTHER_RE",
    "READ_FAIL_RE",
    "READ_FAIL_MANUAL_RE",
    "EMULATING_RE",
    "EMULATE_FAIL_RE",
    "STOPPED_RE",
    "REMOVED_RE",
    "REMOVE_FAIL_RE",
    "REMOVE_DONE_RE",
    "CLEANUP_DONE_RE",
    "KEY_ADDED_RE",
    "KEY_ECHO_RE",
    "KEY_FAIL_RE",
    "PASTE_PROMPT_RE",
    "PUT_REFUSED_RE",
    "PUT_FAIL_RE",
    "CAT_FAIL_RE",
    "FILETYPE_RE",
    "VERSION_RE",
    "VERIFIED_EQUAL_RE",
    "VERIFIED_DIFF_RE",
    "put_saved_re",
    "cmd_radios",
    "cmd_info",
    "cmd_cat",
    "cmd_keys_ls",
    "cmd_keys_rm",
    "cmd_keys_add",
    "cmd_emulate",
    "cmd_replay",
    "cmd_verify",
    "cmd_read",
    "cmd_clone",
    "cmd_write",
    "cmd_stop",
    "cmd_rm",
    "cmd_ls",
    "cmd_help",
    "cmd_put",
]

# `nfc keys add` carries a secret: the transport log redacts every command with this prefix.
KEYS_ADD_PREFIX = "nfc keys add"

# Sentinel: a command whose result line is fixed, sent after a variable-length command.
SENTINEL_CMD = (
    "nfc rm hwrend"  # == cmd_rm("hwrend"); built here, before cmd_rm is defined
)
SENTINEL_RE = re.compile(r"Remove failed")

# Result lines of the shell (the contract in apps/nfc_shell/README.md, "Shell output contract").
# scripts/tests/test_shell_contract.py runs these against a sample of each line.
SRC_NAME = "hwrsrc"
DST_NAME = "hwrdst"
TGT_NAME = "hwrtgt"  # write mode: the emulated copy the reader writes onto
REF_NAME = "hwref"  # card verify: the reference the reader compares the card with
SAVED_DST_RE = re.compile(rf"^Saved {DST_NAME}[: ]")  # nfc read: success
# nfc write: success, and the lines that end a write without one
WROTE_RE = re.compile(
    rf"^Wrote {SRC_NAME} to .+: (?:pages \d+\.\.\d+|NDEF \d+ B|\d+ blocks written), verified"
)
WRITE_REFUSED_RE = re.compile(
    r"^(Write refused: |Cannot write |Write not supported for )"
)
WRITE_FAIL_RE = re.compile(r"^Write failed( part way)?: ")
WRITE_ABORT_RE = re.compile(r"^Write aborted: ")
# the lines that end `nfc write` without success (write mode, ok line: WROTE_RE)
WRITE_END_FAIL_RE = re.compile(
    r"Write refused|Write failed|Write aborted|No card found|Cannot write|not supported|Bad "
)
WRITE_UID_REFUSED_RE = re.compile(r"^Write refused: card UID ")
# as above for the refusal case, where the UID refusal is the expected line
WRITE_END_FAIL_OTHER_RE = re.compile(
    r"Write refused: (?!card UID)|Write failed|Write aborted|No card found|Cannot write"
    r"|not supported|Bad "
)
READ_FAIL_RE = re.compile(
    r"Read failed|No card found|Save failed|Keys file bad|Scan failed|Bad |being emulated"
)
READ_FAIL_MANUAL_RE = re.compile(
    r"Read failed|No card found|Save failed|Keys file bad|Scan failed|Bad "
)
EMULATING_RE = re.compile(rf"^Emulating {SRC_NAME} ")  # nfc emulate: success
EMULATE_FAIL_RE = re.compile(r"failed|Already|No radio|Bad ")
STOPPED_RE = re.compile(r"Stopped")  # nfc stop
REMOVED_RE = re.compile(r"Removed")  # nfc rm
REMOVE_FAIL_RE = re.compile(r"Remove failed")
REMOVE_DONE_RE = re.compile(r"Removed|Remove failed")
CLEANUP_DONE_RE = re.compile(r"Stopped|Removed|Remove failed")
KEY_ADDED_RE = re.compile(r"Key added")  # nfc keys add
# the echo of a `nfc keys add` that carries a value (never kept); the shell's hint
# `nfc keys add ulpwd <8 hex> <uid hex>` in a refusal is a result line
KEY_ECHO_RE = re.compile(r"keys add \S+ [0-9A-Fa-f]")
KEY_FAIL_RE = re.compile(r"failed|Unknown")
PASTE_PROMPT_RE = re.compile(r"Paste the \.nfc text")  # nfc put: waiting for the paste
PUT_REFUSED_RE = re.compile(r"Bad name|being emulated|pending")
PUT_FAIL_RE = re.compile(
    r"Bad line \d+|Put \S+ aborted|Save failed|Bad name|is being emulated|Paste of \S+ pending"
)
CAT_FAIL_RE = re.compile(r"Cat failed")  # nfc cat
FILETYPE_RE = re.compile(
    r"Filetype"
)  # first line of the .nfc text, matched at the line start

# `nfc version` and `nfc verify` (not used by a case yet)
VERSION_RE = re.compile(r"^mimc (\S+) (\S+)$")  # `mimc <version> <build id>`
VERIFIED_EQUAL_RE = re.compile(r"^Verified (\S+): equal$")
VERIFIED_DIFF_RE = re.compile(
    r"^Verified (\S+): different \((.+)\)$"
)  # (card's scan line)


# `nfc scan` lists one line per card: `[<i>] <guess protocol> <UID label> <identifier>`;
# `nfc select <i>` answers `Selected [<i>] <the same line without the index>`.
_CARD_TAIL = r"(.+?) (UID|PUPI|IDm) ([0-9A-Fa-f]{2}(?: [0-9A-Fa-f]{2})*)$"
SCAN_CARD_RE = re.compile(rf"^\[(\d+)\] {_CARD_TAIL}")
SELECTED_RE = re.compile(rf"^Selected \[(\d+)\] {_CARD_TAIL}")
SELECT_FAIL_RE = re.compile(r"^(?:No card \[\d+\]: run nfc scan first|Bad index )")


class ScanCard(NamedTuple):
    """One card of a `nfc scan` list."""

    index: int
    protocol: str  # the family guess as the shell prints it
    label: str  # UID, PUPI or IDm
    uid: str  # the identifier as printed, bytes in hex separated by spaces


def parse_scan(lines: "list[str]") -> "list[ScanCard]":
    """The cards of a `nfc scan` reply, in order; other lines (No card found, Scan failed) skipped."""
    cards = []
    for line in lines:
        m = SCAN_CARD_RE.match(line.strip())
        if m:
            cards.append(ScanCard(int(m.group(1)), m.group(2), m.group(3), m.group(4)))
    return cards


def put_saved_re(name: str) -> "re.Pattern[str]":
    """nfc put: success line for card `name`."""
    return re.compile(rf"^Saved {re.escape(name)} ")


# Command builders: each returns the exact text sent to the shell (no newline).
def cmd_radios() -> str:
    return "nfc radios"


def cmd_info(idx: int) -> str:
    return f"nfc info {idx}"


def cmd_cat(name: str) -> str:
    # -r: the file as stored; the shell masks the card data of an EMV file otherwise.
    return f"nfc cat -r {name}"


def cmd_keys_ls() -> str:
    return "nfc keys ls"


def cmd_keys_rm(idx: int) -> str:
    return f"nfc keys rm {idx}"


def cmd_keys_add(kind: str, hex_: str, uid: "str | None" = None) -> str:
    return f"{KEYS_ADD_PREFIX} {kind} {hex_}" + (f" {uid}" if uid else "")


def cmd_emulate(name: str, idx: int) -> str:
    return f"nfc emulate {name} {idx}"


def cmd_replay(name: str, idx: int) -> str:
    return f"nfc replay {name} {idx}"


def cmd_verify(name: str, idx: int, secs: float) -> str:
    return f"nfc verify {name} {idx} {int(secs)}"


def cmd_scan(idx: int, secs: float) -> str:
    return f"nfc scan {idx} {int(secs)}"


def cmd_select(index: int) -> str:
    return f"nfc select {index}"


def cmd_read(name: str, idx: int, secs: float) -> str:
    return f"nfc read {name} {idx} {int(secs)}"


def cmd_clone(name: str, idx: int, secs: float) -> str:
    return f"nfc clone {name} {idx} {int(secs)}"


def cmd_write(name: str, idx: int, secs: float) -> str:
    return f"nfc write {name} {idx} {int(secs)}"


def cmd_stop() -> str:
    return "nfc stop"


def cmd_rm(name: str) -> str:
    return f"nfc rm {name}"


def cmd_ls() -> str:
    return "nfc ls"


def cmd_help() -> str:
    return "nfc help"


def cmd_put(name: str) -> str:
    return f"nfc put {name}"
