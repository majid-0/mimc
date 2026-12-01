# clone_replay

Read a card, save it as a `.nfc` file, emulate it from that file, then check a
card against it. The three app services of `<mimc/mimc_svc.h>` in one page of
code (`src/sample.c`):

1. **Clone**: `mimc_svc_clone()` reads the first card on the reader radio and
   saves it as `card1`.
2. **Replay**: `mimc_svc_replay_start()` emulates `card1` on the card radio
   until the button (`sw0`) is pressed or 30 s pass; `mimc_svc_replay_stop()`
   ends it and, when a reader changed the card (a counter, a page), saves the
   change back to `card1`.
3. **Verify**: `mimc_svc_verify()` reads the card in the field and compares it
   with `card1`.

Features used: `nfc-pn7160:-:clone`

Replay on the ST25R3916B and verify on the PN7160: not yet verified on hardware
(see [docs/hardware/SUPPORT.md](../../docs/hardware/SUPPORT.md)).

Support level, per [docs/hardware/SUPPORT.md](../../docs/hardware/SUPPORT.md):
clone with the PN7160 as the reader is supported (radio to radio): one radio of
the bench emulated the card and the PN7160 read it. A real card on a real reader
is not yet in the evidence. Replay and verify run on the emulated chips (tests/)
only. The two-radio fallback below (`nfc-radio0` reading, `nfc-radio1`
emulating) is, on the DK, the ST25R3916B reading and the NFCT emulating: not
yet verified on hardware either.

## Radios

| Board | Reader (clone, verify) | Card (replay) |
|---|---|---|
| nRF54LM20 DK, three radios (`boards/three_radio_lm20.*`) | `nfc-radio2`, PN7160 | `nfc-radio0`, ST25R3916B |

With one radio the replay step is skipped (`One radio: replay skipped`).

## Keys

Keyed cards (MIFARE Classic, a locked NTAG, MIFARE DESFire) are read with the keys of
the keys file, which the services look up by the card's UID: `keys.txt` in the
card storage (`/nfc/keys.txt` on the DK's LittleFS). The sample has no key
argument and holds no key; it prints the protocols, the UID and the step that
failed, never a block, a page or a key. It cannot add keys: add them with the
shell sample (`nfc keys add ...`). Without a matching key the read is partial
and still saved.

## Build

```
west build -b nrf54lm20dk/nrf54lm20b/cpuapp samples/clone_replay --no-sysbuild -- \
  -DDTC_OVERLAY_FILE=boards/three_radio_lm20.overlay \
  "-DCONF_FILE=prj.conf;boards/three_radio_lm20.conf"
```

## Expected output

An NTAG215 without a read counter on the reader, a phone reading the replayed
card, the same NTAG215 back on the reader (verify compares counters, so a card
whose counter a reader bumped reads `Different card`):

```
Hold a card on the reader radio (30 s)
Cloned card1: ISO14443-3A / NTAG/Ultralight UID 04 51 5C FA 6F 73 81
Replaying card1
Hold a reader to the card radio; press the button to stop (30 s)
Replay stopped
Verify: hold the card on the reader radio again
Same card
```

`Changed by the reader: saved` instead of `Replay stopped` when a reader
changed the card (it is saved back to `card1`). On an error the step prints one of `No tag`,
`Scan failed: <err>`, `Keys file error: <err>`, `Read failed: <err>`,
`Save failed: <err>`, `Replay failed: <err>`, `Save back failed: <err>`,
`Load failed: <err>`; `Different card` when the verified card is not `card1`.

## Tests

`tests/` runs the steps on the stack's emulated chips (mps2/an385):
`west twister -T samples/clone_replay/tests -p mps2/an385`.
