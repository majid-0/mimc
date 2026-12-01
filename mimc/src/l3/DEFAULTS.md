# l3 defaults

| Kconfig symbol | Default | RAM cost | Why this value |
|---|---|---|---|
| `MIMC_L3` | y (when `MIMC_ISO14443_3A`) | static session state, no heap: the poll role's `S` (`struct nfcs_session`), the credential copy `C` and the administration state `AD` in `mimc_nfcs.c`, the listen role's `LS` in `mimc_nfcs_listen.c`, and the claims (table below). Not measured on this line yet | The public session API. No sizes of its own: the credential copy follows the key limits of the protocols (`MIMC_MF_CLASSIC_KEYS_MAX`, `MIMC_MF_DESFIRE_KEYS_MAX`, `MIMC_MF_PLUS_KEYS_MAX`). |
| `MIMC_L3_WRITER` | y (when `MIMC_L3`) | none of its own: a writer session runs in the poll role's `S` and `C` (`mimc_nfcs.c`; `src` is the caller's, borrowed `const`) | Writing a saved card back is part of the session API. Off leaves out `mimc_writer.c`; `mimc_protocol_writable()` is then false. The credentials copied for a writer session are wiped before its event is delivered. |
| `MIMC_NFCS` | y (when `MIMC_L3` and `NFC_STACK`) | per nfc-stack radio: one `struct nfcs_stack`, one runner slot (thread object, flags) and `MIMC_NFCS_STACK_SIZE` of thread stack; one session state for the poll claim | The radios whose alias names an nfc-stack chip node run their scan, read, write, administration and listen sessions on the stack; with no such node it costs only its small session state. Without it every session start answers `-ENODEV` and every stop returns 0. |
| `MIMC_NFCS_STACK_SIZE` | 4096 | that many bytes per nfc-stack radio | The stack's calls (ISO-DEP and the Type 4 layer included), the family code and the session callbacks run on it; the value the nfc-stack samples give their pump thread (their prj.conf, 4 KiB). The tests `test_runner_stack_headroom_ntag216` and `test_detect_runner_stack_headroom` (`mimc/tests/nfcs_families`) check that a whole NTAG216 read and an MIFARE Ultralight scan stay under 75 % of it and print the high-water mark. |
| `MIMC_NFCS_PRIORITY` | 2 | none | Preemptible priority (`K_PRIO_PREEMPT`, range 0 to 14) of the runner threads. |
| `MIMC_NFCS_NCI_ROUND_MS` | 1500 | none (time only: a session with no card on a PN7160 ends after `max_resets` + 1 rounds of this length) | The PN7160's discovery period is 1000 ms (a constant of nfc-stack's PN7160 driver, `pn7160_priv.h`; the stack states no symbol for it, `nci_backend.h`: a card in the field is reported at least once per discovery period), plus 500 ms. A radio on the digital backend does not use it: its round is `CONFIG_NFC_STACK_DIGITAL_POLL_PERIOD_MS` plus 100 ms. |

Static objects of the claims (`mimc_l3_claim.c`):

| Object | Size | What |
|---|---|---|
| `poll_lock`, `listen_lock` | 2 × 20 B | per-role claim mutexes |
| `claim_owner`, `claim_radio` | 10 B | per-role owner and session radio |

The credential copy `struct mimc_l3_poll_creds` (`protocols/mimc_protocol_creds.h`) holds a copied password (4 B), an Ultralight C key (16 B) and an Ultralight AES key (16 B), the Classic keys (`MIMC_MF_CLASSIC_KEYS_MAX` rows of 6 B), the MIFARE DESFire rows and, when Plus is built, the Plus rows; the members of protocols that are not built are not there. The earlier measurements of the core path's contexts (the poller's, the listener's and the scanner's static objects, the worker stacks) are gone with that path; the sizes of the stack path's state are not measured per object (`docs/footprint.md` has mimc's RAM per image).

The listen session's copy of the MIFARE Plus rows of `mimc_listener_start_auth()` (`LK` in `mimc_nfcs_listen.c`, one per build, not per radio: one listen claim) exists only in a build with
`CONFIG_MIMC_MF_PLUS_EMULATION`: `MIMC_MF_PLUS_KEYS_MAX` rows of `struct mimc_mfp_key` (30 B: key 16, block 2, UID scope 10, its length 1, one pad) and a row count, so 32 × 30 B + 1 B
= 962 B at the default of 32, measured from the linker map of the scenario `mimc.nfcs_families.sessions.plus` (`.bss.LK` is 0x3c2 bytes; the same scenario without the symbol has no `LK`).
It is wiped when a start is refused, when the session ends and at the stop. The replay service holds a second set of the same rows for the length of one call
(`plus_rows` in `mimc/src/svc/mimc_svc_replay.c`, 32 × 30 B = 960 B at the default, measured in the scenario `mimc.svc.plus`; see `mimc/src/svc/API.md`).
