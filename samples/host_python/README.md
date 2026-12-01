# Host sample: drive the `nfc` shell from Python

`read_tag.py` is one file that talks to the firmware's `nfc` shell over a serial port. It
lists the radios, reads a tag, and loads a card file and emulates it. It needs Python 3 and
pyserial, and nothing else from this repository.

## Install

```
pip install pyserial
```

## Use

Close any other terminal on the port first: only one program can open it.

```
python3 read_tag.py --port /dev/ttyACM1 --list
python3 read_tag.py --port /dev/ttyACM1 --radio 0 --timeout 10
python3 read_tag.py --port /dev/ttyACM1 --radio 1 --emulate card.nfc --duration 30
```

Pick `--radio` from the `--list` output. Exit codes: 0 ok, 1 no tag or a failed command (one
line on stderr), 2 usage or port error.

Expected output of a read (the first line is `nfc version`):

```
mimc 0.1.0 1a2b3c4d
Type: Type 4 Tag
UID: 04 A1 B2 C3 D4 E5 F6
NDEF text: hello
```

A tag without an NDEF Text record prints the `Type` and `UID` lines only. A read saves the
card under a temporary name (`hostpy`) on the board, prints it with `nfc cat -r`, and removes it
on every path; an emulation does the same with `nfc stop` and `nfc rm`.

## What it relies on

Only what [docs/hardware/SUPPORT.md](../../docs/hardware/SUPPORT.md) marks supported. For this
sample that is reading and emulating Type 4 Tag cards. Check the table before you point it at
another card type.

Features used: `nfc-st25r:Type 4 Tag:read`, `nfc-pn7160:Type 4 Tag:read`,
`nfc-st25r:Type 4 Tag:emulate`, `nfc-pn7160:Type 4 Tag:emulate`, `nfc-ce:Type 4 Tag:emulate`
(ids of `docs/hardware/support-matrix.toml`).

A malformed NDEF message (a record that runs past the data, a non-hex data line, bytes after the
last record, or a byte count that differs from `NDEF Data Size`) prints `Bad NDEF message` on
stderr and exits 1, after the temporary file is removed.

The commands and reply lines are the shell's output contract (`apps/nfc_shell/README.md`,
"Shell output contract"); the constants at the top of `read_tag.py` copy them, and
`scripts/tests/test_sample_host.py` fails if they drift.

Test: `python3 -m pytest scripts/tests/test_sample_host.py -q` (a fake shell, no hardware).

For a full test harness see `scripts/hw_replay.py`.
