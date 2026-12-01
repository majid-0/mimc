# protocols/slix

## Purpose
L2. NXP SLIX family (ICODE SLIX, SLIX-S, SLIX-L, SLIX2; tech V; the reader on zephyr-nfc-stack; the listener at RAW): the card model, the
`.nfc` file I/O, the reader and the card-emulation filter. Child of `iso15693_3`: it includes the
parent's headers and `util/`. Re-derived from the SL2S2002 / SL2S2602 datasheets;
Flipper `lib/nfc/protocols/slix/` (`slix.c:17-28` keys, `:173-200` optional passwords,
`:409-430` type rule, the Flipper Zero firmware's poller, `slix_listener_i.c`) is the behaviour reference
only. The reader sends the NXP commands through the parent's request builder (`iso15693_3_nfcs_request`); the type is decided by the UID and needs no air.

Headers: public `<mimc/protocols/slix.h>` (model, type rule, constants); private `slix_file.h`,
`slix_listener.h`, `slix_nfcs.h`.

**Replay only (checker R8).** The signature is stored as read and never verified (no curve
code, no crypto identifier in this directory). The reader sends no GET RANDOM NUMBER, SET
PASSWORD or ENABLE PRIVACY and has no password path, so it neither unlocks privacy mode nor
password-protected pages (the key store has no password kind). No password value reaches a
log or the shell: nothing in this directory logs, and the listener compares a received password
with a constant-time compare and clears its copy.

## Type rule
UID in model order (E0 first); `uid[1] == 04` (NXP), then `uid[2]` (IC type) and the two bits
`(uid[3] >> 3) & 3`: `01` with indicator `2` is SLIX, `01` with indicator `1` is SLIX2, `02` is
SLIX-S, `03` is SLIX-L, anything else `SLIX_TYPE_UNKNOWN`.

| Type | Passwords | Signature | Privacy | Protection pointer |
|---|---|---|---|---|
| SLIX | EAS | no | no | no |
| SLIX-S | READ, WRITE, PRIVACY, DESTROY, EAS | yes | yes | no |
| SLIX-L | PRIVACY, DESTROY, EAS | no | yes | no |
| SLIX2 | all five | yes | yes | yes |

Per-function contracts (parameters, ownership, errors, thread) are in the headers
(`<mimc/protocols/slix.h>` and the private `slix_*.h`).

## Reader flow on zephyr-nfc-stack
```
type from the UID  not a SLIX UID: -ENODEV, nothing is sent
ISO15693-3 steps   GET SYSTEM INFO, READ MULTIPLE BLOCKS, GET MULTIPLE BLOCK SECURITY STATUS (iso15693_3_nfcs_read; the stack's INVENTORY found the card)
SLIX2:             GET NXP SYSTEM INFORMATION  02 AB 04 UID  -> pointer, condition, lock bits (AFI, EAS, DSFID, PPL), feature flags
SLIX2, SLIX-S:     READ SIGNATURE              02 BD 04 UID  -> 32 bytes, stored, never verified
```
An error answer, silence or a wrong length to an NXP command leaves that part of the model empty
and does not fail the read (the commands are optional). The lock bits of AFI and DSFID come from the
NXP system information only; a SLIX other than SLIX2 keeps them false. A card in privacy mode does
not answer INVENTORY, so it is not found.

`slix_nfcs.c` runs after `iso15693_3_nfcs_read` on the same target: the type comes from the UID first (a UID that is not an NXP SLIX one is `-ENODEV` and nothing is sent), then GET NXP SYSTEM INFORMATION on a SLIX2 and READ SIGNATURE on a SLIX2 or a SLIX-S, each through `iso15693_3_nfcs_request` with the NXP manufacturer code. An error answer, silence or a wrong length leaves that part empty. Replay only as above: the signature is stored as read and no password command is built. nfc-stack's NFC-V card model of its test support reads bytes 2 to 9 of every addressed request as the UID, so it drops these custom requests (the manufacturer code sits at byte 2): the suite `mimc/tests/nfcs_nfcv` runs them on a scripted exchange.

## Listener
Built only with `CONFIG_MIMC_ISO15693_3_EMULATION`, as the 15693 listener it embeds.
The parent answers the standard commands from the model (see `iso15693_3/API.md`); this layer sets
its gates from the model at `begin` and answers the NXP custom commands the parent hands up.

| Command | Answer |
|---|---|
| `B2` GET RANDOM NUMBER | `00` + the 16-bit number, low byte first (drawn from `sys_rand32_get()`; the test hook fixes it) |
| `B3` SET PASSWORD (`id`, 4 XORed bytes) | `00` when accepted; no answer for a wrong or malformed password or when no GET RANDOM came first; error `01` for a kind the type lacks. `id` = `1 << kind` |
| `BA` ENABLE PRIVACY (4 XORed bytes) | `00` when the privacy password is accepted, then the card is in privacy mode (model `privacy` set, `dirty`); error `01` on a type without privacy |
| `AB` GET NXP SYSTEM INFORMATION | `00`, pointer, condition, lock bits, feature flags `FF 34 00 00` (SLIX2); error `01` otherwise |
| `BD` READ SIGNATURE | `00` + the 32 stored bytes (SLIX2 or SLIX-S with a signature); error `01` otherwise |
| every other custom command (`A0`..`BF`, incl. WRITE PASSWORD, PROTECT PAGE, EAS, DESTROY) | error `01` |

**Password XOR rule.** The four password bytes (file order `f0..f3`) travel as `w[j] = f[3-j] XOR r[j mod 2]`
with `r[0]` the low and `r[1]` the high byte of the random (the Flipper Zero firmware's file convention). Capabilities:
`Default` compares with the stored password (constant time); `AcceptAllPasswords` accepts any
password of a kind the type has. A random stays valid for the field, so one GET RANDOM serves
several commands (as Flipper); a field change drops it (and every unlock).

**Privacy.** With the model's `privacy` set (types with a privacy password) the parent ignores every
standard command, inventory included, and this layer answers only GET RANDOM NUMBER and SET PASSWORD
of the privacy kind. The right privacy password clears `privacy` in the model (`dirty`) and in the
gate; ENABLE PRIVACY sets it again.

**On zephyr-nfc-stack** a SLIX card saved in privacy mode (`privacy` set, on a type that has the
privacy password: `slix_nfcs_listen_refused()`) is not emulated: `mimc_nfcs_listen_profile()` answers
`-ENOTSUP` and gives no profile, and `mimc_listener_start()` passes it on. The stack's radio answers
INVENTORY itself from the profile's identity (UID and DSFID), so no INVENTORY reaches this layer: the
card would be found and then refuse every standard command, which a card in privacy mode does not do
(it answers no INVENTORY and is never found). A type without the privacy password is
emulated, the flag ignored. A card a reader puts into privacy mode during a session (ENABLE PRIVACY
with the password) is found until the session stops; the model keeps the flag, and the next start is
refused. `mimc_nfcs_listens(MIMC_PROTOCOL_SLIX)` stays true: the refusal is of a card, not of the family.

**Protection (SLIX2).** `protection_pointer` and `protection_condition` become the parent's
`protect_from` and `protect_cond` (`RL`, `WL` below the pointer, `RH`, `WH` from it); the right READ
or WRITE password sets the parent's `read_unlocked` or `write_unlocked`. A refused block gets error
`0F`. A field change relocks. The password-protected EAS/AFI commands, the counter block and the
persistent quiet state are not modelled.

## Does not do
- Verify the signature (R8), derive or guess a password, or unlock anything from the reader side.
- WRITE PASSWORD, PROTECT PAGE, LOCK PAGE PROTECTION CONDITION, EAS commands, DESTROY, 64-bit
  password protection, INVENTORY PAGE READ, STAY QUIET PERSISTENT, the SLIX2 counter.

## MISRA deviations
| Rule | Where | Why | Approved |
|---|---|---|---|
| 15.5 | `slix_listener.c` (`h_set_password`, `h_enable_privacy`, `h_system_info`) | Early return on a malformed or refused request keeps each handler flat; a refusal is silence. | pending project-level approval |
| 10.4 | `slix_listener.h` (`DIV_ROUND_UP` parity array size) | Constant-expression operand; cppcheck does not apply the constant exception (same row as the other protocol headers). | pending project-level approval |
| 8.7 / 2.5 (Advisory) | the public API functions, `SLIX_FILE_TEXT_*` | API functions called from one translation unit in a build; public constants by design. | pending project-level approval |

## Design notes

- The key store has no password kind, so the reader has no password path: it never unlocks privacy mode or password-protected pages.
- The SLIX scope: types SLIX, SLIX-S, SLIX-L and SLIX2 from the UID, GET NXP SYSTEM INFO and READ SIGNATURE in the reader, replay of the stored model in the listener.
