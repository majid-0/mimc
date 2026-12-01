# protocols/ntag424

## Purpose
L2. NTAG 424 DNA (child of `iso14443_4a`): the card model, the reader and the
card-emulation filter. The reader sends GET_VERSION, an optional
AuthenticateEV2First with AES key 0, GET_FILE_SETTINGS and the native NDEF
file (file 2) read; a MACed or Full file is opened with EV2 secure messaging.
SDM/SUN is returned verbatim and not decoded. The write mode puts the source
model's file 2 bytes back onto the same card with native `0x8D`, plain or EV2
MAC/Full, and verifies them with `0xAD`. The keyless NDEF path for L3 still goes
through `type4`; this module is the native file and secure-messaging slot. No
heap, no global state: contexts and the model are caller-owned.

Headers: public `<mimc/protocols/ntag424.h>`; private `ntag424_file.h`,
`ntag424_nfcs.h`, `ntag424_listener.h`.

Per-function contracts (parameters, ownership, errors, thread) are in the headers
(`<mimc/protocols/ntag424.h>` and the private `ntag424_*.h`).

## Authentication and read
`GET_VERSION` 0x60 in three frames (7, 7, 14 B) fills `version`; the UID is
`version[14..20]`. With key 0 the reader runs the EV2 `0x71`/`0xAF` handshake
(the AN12196 K1 exchange is the test vector); any refusal is a partial read
(version/UID only). `GET_FILE_SETTINGS 0xF5 02` gives the file communication
setting and size. Under a session it is MACed (CommMode.MAC, NT4H2421Gx Table 22):
`02 || MACt` out, `settings || MACt` back, the reply MAC verified at CmdCtr+1 and the
counter advanced (AN12196 Table 7 is the test vector); a MAC that does not verify is
`-EBADMSG` and ends the session. The settings are 7 bytes, and with SDM (FileOption bit 6)
the SDM options, the SDM access rights and the 3-byte offsets they enable (Table 73), at
most 34 bytes; a reply of another length than its own options give is `-EBADMSG`. SDM
is not decoded: only the communication setting and the size are kept.
`READ_DATA 0xAD 02 off(3) len(3)` returns the NDEF bytes,
plain or as EV2 MAC (`01`) / Full (`11`). A secure request is one frame:
51 B of data for MAC, 47 B for Full. A secured reply must fit `rsp_data`:
the listener returns `7E` when `data + 8` (MAC) or the padded ciphertext would
not fit, and refuses a plain reply longer than the buffer instead of
truncating. A post-auth plain read with 8 unexplained extra bytes is refused
as `-EBADMSG` and `file_size` stays 0 (no data whose MAC failed is stored as NDEF);
a 0-byte file is never read, so no reply can add bytes to it. Any secure
error leaves `file_size` 0 (no partial file).
The listener refuses a keyed read without a session `9D`, an unknown file
`F0`, and answers `GET_FILE_IDS` with `02`. Under a session it takes `GET_FILE_SETTINGS`
MACed only (`7E` for a plain one, `1E` for a MAC that does not verify) and MACs its
7-byte reply; it has no SDM settings. A reader `0x8D` writes file 2:

- **Plain** (`comm` 0): `02 off(3) len(3) data`, no session needed. A write
  outside `file_size` is `BE`; a length that does not match the command is
  `7E`.
- **MACed** (`comm` 01) and **Full** (`comm` 11): the request carries the
  8-byte command MAC (Full: over the ciphertext) after the data. A missing
  session is `9D`, a bad MAC or bad padding is `1E` and ends the session, and
  the model is never changed on either. Full data is padded, enciphered with
  the command IV and unpadded, then written. Both answer with the 8-byte
  response MAC over no data. `CmdCtr` advances after a successful write.

A write changes `card->file[off..off+len)` and sets `listener.dirty`; the file
size (the card's setting) does not change. The 424 model has no access-right
table: a plain setting is free to write, and a MACed or Full setting needs the
key-0 session. A file-2 write by a reader is the only model write.

## Write and verify
`ntag424_nfcs_write()` writes the source's `file[0..file_size)` back to
file 2 of the same card. The target settings must hold at least that many
bytes (else `EFBIG` before a write); a MACed/Full target needs a key 0 AES row
(the settings read has no session, else `NO_KEY`). Chunks are 48 B plain, 51 B
MACed and 47 B Full; Full pads and enciphers the data with the command IV, then
MACs the ciphertext. Each `0x8D` reply MAC is verified at CmdCtr+1 and the
counter advances; a transport error ends the run (never resent). The second
pass reads each chunk back with `0xAD`, verifies/decrypts it and compares; a
difference is `VERIFY`, a chained (`91 AF`) reply this build cannot open is
`UNSUPPORTED`, a bad MAC/CRC is `INTEGRITY`, and a transport error is
`CARD_LOST`. `struct ntag424_nfcs_wr` carries reason, source bytes (`total`), bytes
written and verified (`done`), the byte offset (`at`, -1 when none) and
`verified`. The native model is not a saved `.nfc` format (`ntag424_save` is
`-ENOTSUP`), so this mode is not wired to the L3 writer and
`mimc_protocol_writable(MIMC_PROTOCOL_NTAG424)` stays false; a caller with the
bytes uses it directly.

## On zephyr-nfc-stack
Private headers `ntag424_nfcs.h`, `ntag424_nfcs_listen.h`, `ntag424_nfcs_i.h`; the code reaches the
target only through `struct mimc_nfcs_io` and the stack's public headers.

- **Read** (`ntag424_nfcs_read`): as above, one call per target.
- **Write** (`ntag424_nfcs_write`): the commands and chunk sizes of "Write and verify" above, run
  straight through on one target. The UID of the source (the version's, else its 4A identity) is
  checked before any write; the target's file must hold the source; a keyed file needs a key 0
  AES row (`NO_KEY`, or `KEY_REJECTED` when the card refused the row). A transport error ends the
  call and is never resent. A target with no 424 version is `-ENODEV`
  (not an empty success); native status `1E` is `INTEGRITY` and `7E`/`BE` are `TOO_LARGE`. Called
  directly: `mimc_nfcs_write` has no row for this family (no `.nfc` format).
- **Emulation** (`ntag424_nfcs_card_apdu` as the handler of `ntag424_nfcs_profile`, an
  `NFCS_CE_APDU_A_DEFINE` card, built with `CONFIG_NFC_STACK_CE_APDU`): the stack runs RATS and
  ISO-DEP and gives each whole command; the answers, statuses and session rules are those of the
  listener above. The answer room is the stack's `rsp_cap`: a plain read that does not fit in it
  is `7E`. The card is keyless through `mimc_nfcs_listen_profile` (the model holds no key rows),
  so a keyed file is served `9D`. The session works on a copy of the model; a reader's write goes
  back to the card model (`dirty`) when the activation, the deactivation or the field ends it, or
  the session stops. The EV2 session is wiped on those events (a controller reports no field
  event). The stack builds the ATS: the model's ATS is not sent.
- Not run: a stack session on an emulated radio in listen mode (the suite drives the handler
  through a scripted exchange), key rows for the emulated card, a real card.

## `.nfc` keys
After the 3A and 4A sections: none. A file with `Device type: NTAG 424 DNA`
is refused with `-ENOTSUP`; a save returns `-ENOTSUP` before any line.
The native model is not written back: emulation has no saved `.nfc` format, but a reader's
`0x8D` does change file 2 in the model.
