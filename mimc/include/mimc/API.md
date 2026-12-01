# Public API (`mimc/include/mimc/`)

The whole public surface of the `mimc` module: every function and type an app may use. An app
includes only `<mimc/...>` headers (layer rule R7); everything under `mimc/src/` is private. This
file is an index: what is public, what each header is for, and who calls each function. The
contract of each function (thread, ownership, errors, returns) is its Doxygen block in the
header; a module's `API.md` has the module view.

**Rules this file is held to** (`scripts/check_nfc_layers.py`):
- **R12**: every function and `static inline` function declared under `mimc/include/mimc/` has a row
  below, and it is called by an app (`apps/*`, outside `tests/`) or its row says `library-only`
  and names a test directory that uses it. Every row names a declared function.
- **R13**: no test seam in `mimc/include/`: no `ZTEST`, `_TEST_`, `FAKE` or `MOCK` symbol, no
  `#if` on `CONFIG_ZTEST`. Test seams live in their module (`device/mimc_device_test.h`), and
  every `MIMC_*TEST*` / `*FAKE*` Kconfig symbol depends on `ZTEST`.
- **R14**: a backticked library name with `(` in a module's `API.md` is declared in a header that
  module may include, or here.

**Columns.** *Signature*: the declaration (R12 reads its first backticked span). *Used by*: the
`nfc` shell command (`apps/nfc_shell`) that calls it, or `library-only: <test dir>`: a function
the library and its tests use that no shell command needs (protocol model helpers the device and
the sessions call, the parser's one-line form, the serializer behind `mimc_card_save`).

Everything is initialised by devicetree and `SYS_INIT`: there is no `*_init`. Session callbacks
run on the session's runner thread and return an `enum mimc_step`; a `*_stop` from the runner thread is
`-EDEADLK`, a second `*_start` while a session holds the role is `-EBUSY`.

**Radio capabilities.** `mimc_radio_caps()` and `struct mimc_radio_caps` are public for one caller,
`nfc radios` / `nfc info` (and the emulate error text). The type is mimc's own: on an nfc-stack
radio it is filled from the capability queries of `<nfc_stack/rf.h>` (tiers, features, limits), on a
controller the stack reaches through its NCI backend only (no `rf.h` handle, no capability query) from
what the backend does at the pin (poll NFC-A at frame and APDU, NFC-B at frame and APDU, NFC-F and NFC-V at frame; listen NFC-A at APDU only),
A bit the stack does not state is 0.

## Headers

| Header | Holds | Module docs |
|---|---|---|
| `<mimc/mimc_types.h>` | technologies, roles, levels, `enum mimc_step`, `struct mimc_radio_caps` | `src/l3/API.md` |
| `<mimc/mimc_radio.h>` | the board's radios, their caps | `src/l3/API.md` |
| `<mimc/mimc_protocol.h>` | `MIMC_PROTOCOL_*` ids and names | `src/protocols/API.md` |
| `<mimc/mimc_protocol_list.h>` | the list of the protocols of this build (`MIMC_PROTOCOL_MEMBERS` and the other aggregates); the union in `<mimc/mimc_device.h>` is built from it | `src/protocols/API.md` |
| `<mimc/mimc_detect.h>`, `<mimc/mimc_poller.h>`, `<mimc/mimc_listener.h>` | scan, read, emulate sessions | `src/l3/API.md` |
| `<mimc/mimc_auth.h>` | credentials for one read or write | `src/l3/API.md` |
| `<mimc/mimc_write_types.h>` | why a write failed: `enum mimc_write_reason` | `src/l3/API.md` |
| `<mimc/mimc_writer.h>` | write a saved card back: session, report, units | `src/l3/API.md` |
| `<mimc/protocols/mf_desfire_admin.h>` | the MIFARE DESFire management types: operation, reason, request, confirmation, report, event | `src/protocols/mf_desfire/API.md` |
| `<mimc/mimc_desfire_admin.h>` | destructive DESFire management: the three functions | `src/l3/API.md`, `src/protocols/mf_desfire/API.md` |
| `<mimc/mimc_device.h>`, `<mimc/mimc_file.h>` | one card in RAM, its `.nfc` text, files in storage | `src/device/API.md` |
| `<mimc/mimc_keys.h>` | the keys file | `src/keys/API.md` |
| `<mimc/mimc_svc.h>` | whole-card flows (clone, replay, verify) and what they found | `src/svc/API.md` |
| `<mimc/mimc_ndef_build.h>` | NDEF URI / Text / Wi-Fi records in a Message TLV | `src/util/API.md` |
| `<mimc/protocols/<p>.h>` | each protocol's card model, part of `union mimc_protocol_data` | `src/protocols/<p>/API.md` |

## Types

| Type | Header | What it is |
|---|---|---|
| `enum mimc_tech` | `mimc_types.h` | A, B, F, V; `MIMC_TECH_COUNT` |
| `enum mimc_role` | `mimc_types.h` | poll or listen |
| `enum mimc_step` | `mimc_types.h` | what a session callback returns: `CONTINUE`, `RESET`, `STOP`, `SLEEP` |
| `struct mimc_radio_caps` | `mimc_types.h` | per-tech poll and listen levels (`MIMC_LEVEL_*`), `MIMC_RADIO_F_*` features, `max_frame`, `listen_uid_sizes` (`MIMC_RADIO_UID_SIZE_*`) |
| `struct mimc_svc_card`, `enum mimc_svc_stage` | `mimc_svc.h` | what clone and verify found: protocols, UID, `tech`, keys tried, and the `stage` an error came from (scan, keys, read, save) |
| `struct mimc_auth` | `mimc_auth.h` | one MIFARE Ultralight password, one Ultralight C key, Classic keys and DESFire keys; borrowed, copied by `mimc_poller_start` |
| `struct mimc_desfire_key` | `mimc_auth.h` | one DESFire application key: AID, key number, type, 24-byte key room, optional UID scope |
| `struct mimc_detect_event` | `mimc_detect.h` | protocols found (most specific first), UID, tech, `sak`, `atqa[2]` (tech A), `err` of the final error event |
| `typedef enum mimc_step (*mimc_detect_cb)(const struct mimc_detect_event *ev, void *ctx)` | `mimc_detect.h` | scanner callback, runner thread |
| `struct mimc_detect_card`, `MIMC_DETECT_LIST_MAX` | `mimc_detect.h` | one card of a poll's list: UID, `tech`, `atqa[2]`, `sak`, and `protocol`, the family guess from the poll's answer only |
| `struct mimc_detect_list` | `mimc_detect.h` | the cards of one poll (`n` listed, `total` found, at most `MIMC_DETECT_LIST_MAX`), or the final error event (`n` 0, `err`) |
| `typedef enum mimc_step (*mimc_detect_list_cb)(const struct mimc_detect_list *ev, void *ctx)` | `mimc_detect.h` | list scanner callback, runner thread |
| `enum mimc_poller_event_type`, `struct mimc_poller_event` | `mimc_poller.h` | `READ_SUCCESS`, `READ_FAILED` (`err`), `ABORTED` |
| `typedef enum mimc_step (*mimc_poller_cb)(const struct mimc_poller_event *ev, void *ctx)` | `mimc_poller.h` | read session callback, runner thread, one event per session |
| `enum mimc_write_reason` | `mimc_write_types.h` | why a write was refused or failed (values fixed, append-only) |
| `enum mimc_write_unit`, `MIMC_WRITE_F_CONFIG` | `mimc_writer.h` | what a report unit is; the reserved configuration flag (refused) |
| `struct mimc_write_report` | `mimc_writer.h` | the one report of a writer session: range, units ACKed, unit stopped at, verified, header cleared, reason and detail, UID, and whether a DESFire cleanup was incomplete; no secret |
| `enum mimc_writer_event_type`, `struct mimc_writer_event` | `mimc_writer.h` | `WRITE_SUCCESS`, `WRITE_FAILED` (`err`), `ABORTED`, each with the report |
| `typedef enum mimc_step (*mimc_writer_cb)(const struct mimc_writer_event *ev, void *ctx)` | `mimc_writer.h` | writer callback, runner thread, one event per session |
| `enum mimc_desfire_admin_op`, `enum mimc_desfire_admin_reason` | `protocols/mf_desfire_admin.h` | the destructive operation (`CHANGE_KEY`, `DELETE_FILE`, `DELETE_APP`, `FORMAT`) and why it was refused or failed (append-only) |
| `struct mimc_desfire_admin_request` | `protocols/mf_desfire_admin.h` | one operation: target AID, file, key number, new key type/version/bytes; no old key (it comes from the saved keys) |
| `struct mimc_desfire_admin_confirm` | `protocols/mf_desfire_admin.h` | the typed `yes <UID> <operation>` token; `accepted` is false unless the user typed it |
| `struct mimc_desfire_admin_report` | `protocols/mf_desfire_admin.h` | what the card acknowledged: operation, target, UID, reason, `sent`/`done`; no key |
| `enum mimc_desfire_admin_event_type`, `struct mimc_desfire_admin_event` | `protocols/mf_desfire_admin.h` | `SUCCESS`, `FAILED`, `ABORTED`, each with the report |
| `typedef enum mimc_step (*mimc_desfire_admin_cb)(const struct mimc_desfire_admin_event *ev, void *ctx)` | `protocols/mf_desfire_admin.h` | management callback, runner thread, one event per session |
| `enum mimc_listener_event_type`, `struct mimc_listener_event` | `mimc_listener.h` | `ACTIVATED`, `FIELD_OFF`, `ABORTED` |
| `typedef enum mimc_step (*mimc_listener_cb)(const struct mimc_listener_event *ev, void *ctx)` | `mimc_listener.h` | listener callback, runner thread; must not touch the device |
| `struct mimc_card`, `union mimc_protocol_data` | `mimc_device.h` | one card: `protocol`, `dirty`, the protocol's model; app-owned, usually `static` |
| `struct mimc_card_parser` | `mimc_device.h` | `.nfc` push-parser state; caller-owned, fields internal |
| `typedef int (*mimc_card_list_cb)(const char *name, size_t size, void *ctx)` | `mimc_device.h` | `mimc_card_list` callback, runs with the storage lock held |
| `typedef int (*mimc_line_sink)(void *ctx, const char *part, size_t len, bool eol)` | `mimc_file.h` | receives `.nfc` lines in parts of at most `MIMC_DEVICE_LINE_MAX` bytes |
| `struct mimc_file_req` | `mimc_file.h` | required-key progress of a strict load; internal |
| `struct iso14443_3a_data` | `protocols/iso14443_3a.h` | UID, ATQA, SAK |
| `struct iso14443_3b_data` | `protocols/iso14443_3b.h` | PUPI, application data, protocol info |
| `struct iso14443_4a_data` | `protocols/iso14443_4a.h` | 3A data and the ATS |
| `struct iso14443_4b_data` | `protocols/iso14443_4b.h` | 3B data |
| `enum mf_ultralight_type`, `struct mf_ultralight_data` | `protocols/mf_ultralight.h` | Ultralight / NTAG21x model |
| `enum mf_classic_type`, `enum mf_classic_op`, `struct mf_classic_data` | `protocols/mf_classic.h` | Classic Mini / 1K / 4K model and access-table operations |
| `struct mf_desfire_data`, `struct mf_desfire_app`, `struct mf_desfire_file`, `struct mf_desfire_key_settings` | `protocols/mf_desfire.h` | DESFire model as a keyless reader sees it |
| `struct type4_data` | `protocols/type4.h` | Type 4 Tag: 4A data, CC values, NDEF message |
| `struct mf_plus_data` | `protocols/mf_plus.h` | MIFARE Plus: 4A identity, GET_VERSION, type/size/SL, a block read bitmap and, with `CONFIG_MIMC_MF_PLUS_EMULATION`, the 4096 B block store |
| `struct ntag424_data` | `protocols/ntag424.h` | NTAG 424 DNA slot: the 4A identity (no 424 data yet) |
| `struct emv_data`, `struct emv_record` | `protocols/emv.h` | EMV read model and display view |
| `struct aliro_data` | `protocols/aliro.h` | Aliro SELECT and AUTH0 transcript; also the constants `aliro_expedited_aid`, `aliro_stepup_aid`, `aliro_reader_ephemeral_pub` |
| `struct felica_data`, `struct felica_system`, `struct felica_area`, `struct felica_service`, `struct felica_block`, `struct felica_public_block` | `protocols/felica.h` | FeliCa Lite dump or Standard systems, areas, services, public blocks |
| `struct iso15693_3_data` | `protocols/iso15693_3.h` | 15693 UID, system info, blocks |
| `enum slix_type`, `enum slix_password`, `struct slix_data` | `protocols/slix.h` | SLIX family additions over the 15693 model |

## Functions

### `<mimc/mimc_radio.h>`

The board's radios, their capabilities and protocol support.

| Signature | Used by |
|---|---|
| `const struct device *mimc_radio_get(int index)` | `nfc radios`, `nfc info`, `nfc scan`, `nfc read`, `nfc emulate`, `nfc stop` |
| `int mimc_radio_caps(const struct device *radio, struct mimc_radio_caps *out)` | `nfc radios`, `nfc info`, `nfc emulate` |
| `bool mimc_protocol_supported(const struct device *radio, uint8_t protocol, enum mimc_role role)` | `nfc info`, `nfc emulate` |
| `bool mimc_protocol_writable(uint8_t protocol)` | `nfc info`, `nfc write` |

### `<mimc/mimc_types.h>`

Shared types; the UID-size check on a radio's listen capabilities.

| Signature | Used by |
|---|---|
| `bool mimc_radio_listen_uid_refused(const struct mimc_radio_caps *caps, uint8_t uid_len)` | `nfc emulate` (error text) |

### `<mimc/mimc_protocol.h>`

Protocol ids and their names.

| Signature | Used by |
|---|---|
| `const char *mimc_protocol_name(uint8_t p)` | `nfc scan`, `nfc read`, `nfc info`, `nfc emulate`, `nfc put` |

### `<mimc/mimc_detect.h>`

The scanner session: which protocols a card in the field speaks.

| Signature | Used by |
|---|---|
| `int mimc_detect_start(const struct device *radio, mimc_detect_cb cb, void *ctx)` | `nfc write`, `nfc admin`, `mimc_svc_clone` |
| `int mimc_detect_list_start(const struct device *radio, mimc_detect_list_cb cb, void *ctx)` | `mimc_svc_list` |
| `int mimc_detect_start_uid(const struct device *radio, const uint8_t *uid, uint8_t uid_len, mimc_detect_cb cb, void *ctx)` | `mimc_svc_clone_card` |
| `int mimc_detect_stop(const struct device *radio)` | `nfc write`, `nfc admin`, `nfc stop`, `mimc_svc_clone`, `mimc_svc_list` |

### `<mimc/mimc_poller.h>`

The read session: one protocol, one card, one result event.

| Signature | Used by |
|---|---|
| `int mimc_poller_start(const struct device *radio, uint8_t protocol, struct mimc_card *dev, const struct mimc_auth *auth, uint32_t max_resets, mimc_poller_cb cb, void *ctx)` | `nfc read` |
| `int mimc_poller_start_uid(const struct device *radio, uint8_t protocol, struct mimc_card *dev, const struct mimc_auth *auth, uint32_t max_resets, const uint8_t *uid, uint8_t uid_len, mimc_poller_cb cb, void *ctx)` | `mimc_svc_clone_card` |
| `int mimc_poller_stop(const struct device *radio)` | `nfc read`, `nfc stop` |

### `<mimc/mimc_writer.h>`

The write-back session for a saved card, with a dry check.

| Signature | Used by |
|---|---|
| `int mimc_writer_check(const struct mimc_card *src)` | `nfc write` |
| `int mimc_writer_start(const struct device *radio, const struct mimc_card *src, const struct mimc_auth *auth, uint32_t flags, uint32_t max_resets, mimc_writer_cb cb, void *ctx)` | `nfc write` |
| `int mimc_writer_stop(const struct device *radio)` | `nfc write`, `nfc stop` |

### `<mimc/mimc_desfire_admin.h>`

Destructive DESFire management: change key, delete file or application, format.

| Signature | Used by |
|---|---|
| `int mimc_desfire_admin_check(const struct mf_desfire_data *src, const struct mimc_auth *auth, const struct mimc_desfire_admin_request *req, const struct mimc_desfire_admin_confirm *confirm)` | `nfc admin` |
| `int mimc_desfire_admin_start(const struct device *radio, const struct mf_desfire_data *src, const struct mimc_auth *auth, const struct mimc_desfire_admin_request *req, const struct mimc_desfire_admin_confirm *confirm, uint32_t max_resets, mimc_desfire_admin_cb cb, void *ctx)` | `nfc admin` |
| `int mimc_desfire_admin_stop(const struct device *radio)` | `nfc admin`, `nfc stop` |

### `<mimc/mimc_listener.h>`

The emulate session: act as a card for a reader. On zephyr-nfc-stack a SLIX card saved in privacy
mode is not emulated (`-ENOTSUP`): the radio answers INVENTORY from the profile's identity, so the
card would be found and then refuse every standard command. A card a reader puts into privacy mode
during a session is found until the session stops. A MIFARE Plus SL3 card (a build with
`CONFIG_MIMC_MF_PLUS_EMULATION`) answers a reader only with the user's AES sector keys:
`mimc_listener_start_auth()` takes them in a `struct mimc_auth` (its `mfp_keys`, looked up with
`mimc_keys_lookup_mfp()`; the session copies them, so the caller's buffer need not outlive the call,
and wipes the copy when it ends or the start is refused), while `mimc_listener_start()` is the call
with no keys and is `-ENOTSUP` for a Plus card. The shell does not build MIFARE Plus and has no
`mfp` key command, so `nfc emulate` of a Plus card is not a path of the shell today; the replay
service (`mimc_svc_replay_start()`) looks the saved keys up and is the caller.

| Signature | Used by |
|---|---|
| `int mimc_listener_start(const struct device *radio, struct mimc_card *dev, mimc_listener_cb cb, void *ctx)` | `mimc_svc_replay_start` (every card but a MIFARE Plus card) |
| `int mimc_listener_start_auth(const struct device *radio, struct mimc_card *dev, const struct mimc_auth *auth, mimc_listener_cb cb, void *ctx)` | `mimc_svc_replay_start` (a MIFARE Plus card, with its saved keys) |
| `int mimc_listener_stop(const struct device *radio)` | `nfc stop` |
| `int mimc_listener_check(void)` | `mimc_svc_replay_start` (before the load: a listen role held elsewhere leaves `dev` untouched) |

### `<mimc/mimc_device.h>`

One card in RAM, its `.nfc` text form and files in storage.

| Signature | Used by |
|---|---|
| `void mimc_card_reset(struct mimc_card *dev)` | `nfc read`, `nfc ndef` |
| `uint8_t mimc_card_protocol(const struct mimc_card *dev)` | `nfc read`, `nfc emulate`, `nfc put` |
| `const union mimc_protocol_data *mimc_card_data(const struct mimc_card *dev)` | `nfc read`, `nfc emulate`, `nfc put` |
| `const uint8_t *mimc_card_uid(const struct mimc_card *dev, size_t *len)` | `nfc read`, `nfc emulate` |
| `bool mimc_card_is_equal(const struct mimc_card *a, const struct mimc_card *b)` | `mimc_svc_verify` |
| `void mimc_card_parse_begin(struct mimc_card_parser *p, struct mimc_card *dev)` | `nfc put` |
| `int mimc_card_parse_line(struct mimc_card_parser *p, const char *line, size_t len)` | library-only: `mimc/tests/device_file` |
| `int mimc_card_parse_part(struct mimc_card_parser *p, const char *part, size_t len, bool eol)` | `nfc put` |
| `int mimc_card_parse_end(struct mimc_card_parser *p)` | `nfc put` |
| `uint32_t mimc_card_parse_error_line(const struct mimc_card_parser *p)` | `nfc put` |
| `int mimc_card_serialize(const struct mimc_card *dev, mimc_line_sink sink, void *ctx)` | library-only: `mimc/tests/device_file` |
| `bool mimc_card_name_valid(const char *name)` | `nfc read`, `nfc put` |
| `int mimc_card_save(const struct mimc_card *dev, const char *name)` | `nfc read`, `nfc put`, `nfc ndef`, `nfc stop` |
| `int mimc_card_load(struct mimc_card *dev, const char *name)` | `nfc write`, `nfc admin`, `nfc verify`, `mimc_svc_replay_start` |
| `int mimc_card_remove(const char *name)` | `nfc rm` |
| `int mimc_card_list(mimc_card_list_cb cb, void *ctx)` | `nfc ls` |
| `int mimc_card_cat(const char *name, mimc_line_sink sink, void *ctx)` | `nfc cat` |

### `<mimc/mimc_keys.h>`

The keys file: add, remove, list and look up keys by UID.

| Signature | Used by |
|---|---|
| `int mimc_keys_lookup(const uint8_t *uid, size_t uid_len, struct mimc_auth *out, uint8_t pwd_buf[4], uint8_t key_buf[16])` | library-only: `mimc/tests/keys` (the shell uses `mimc_keys_auth_for`) |
| `int mimc_keys_lookup_classic(const uint8_t *uid, size_t uid_len, uint8_t keys[][MIMC_KEYS_CLASSIC_LEN], size_t limit, size_t *n)` | library-only: `mimc/tests/keys` (the shell uses `mimc_keys_auth_for`) |
| `int mimc_keys_lookup_desfire(const uint8_t *uid, size_t uid_len, struct mimc_desfire_key *keys, size_t limit, size_t *n)` | library-only: `mimc/tests/keys` (the shell uses `mimc_keys_auth_for`) |
| `int mimc_keys_add(uint8_t kind, const char *hex, const char *uid_hex)` | `nfc keys add` |
| `int mimc_keys_add_desfire(const char *hex, const char *attrs)` | `nfc keys add desfire` |
| `int mimc_keys_lookup_mfp(const uint8_t *uid, size_t uid_len, struct mimc_mfp_key *keys, size_t limit, size_t *n)` | `mimc_svc_replay_start` (a MIFARE Plus card, in a build with `CONFIG_MIMC_MF_PLUS_EMULATION`); `mimc/tests/keys` |
| `int mimc_keys_lookup_ul_aes(const uint8_t *uid, size_t uid_len, uint8_t key[16])` | library-only: `mimc/tests/keys` (the app caller lands with UL AES read) |
| `int mimc_keys_add_mfp(const char *hex, const char *attrs)` | `nfc keys add mfp` |
| `int mimc_keys_remove(uint32_t index)` | `nfc keys rm` |
| `int mimc_keys_clear(void)` | `nfc keys clear` |
| `int mimc_keys_list(int (*cb)(uint32_t index, uint8_t kind, const char *line, void *ctx), void *ctx)` | `nfc keys ls` |
| `uint32_t mimc_keys_error_line(void)` | `nfc keys ls`, `nfc read` |
| `int mimc_keys_auth_for(const uint8_t *uid, size_t uid_len, uint8_t protocol, struct mimc_keys_auth_buf *buf, struct mimc_auth *out)` | `nfc read`, `nfc admin`; a Classic card also gets the factory keys after its saved ones (`MIMC_KEYS_CLASSIC_FACTORY`, `buf->classic_saved` counts the saved) |
| `int mimc_keys_auth_for_write(const uint8_t *uid, size_t uid_len, uint8_t protocol, bool ul_aes, struct mimc_keys_auth_buf *buf, struct mimc_auth *out)` | `nfc write` |
| `void mimc_keys_auth_wipe(struct mimc_keys_auth_buf *buf)` | `nfc read`, `nfc write`, `nfc admin` |

### `<mimc/mimc_svc.h>`

Whole-card flows: clone, replay and verify.

| Signature | Used by |
|---|---|
| `int mimc_svc_clone(const struct device *radio, struct mimc_card *dev, const char *name, k_timeout_t timeout, struct mimc_svc_card *card)` | `nfc read`, `nfc clone` |
| `int mimc_svc_list(const struct device *radio, k_timeout_t timeout, struct mimc_detect_card *out, size_t cap, size_t *count)` | `nfc scan` |
| `int mimc_svc_clone_card(const struct device *radio, const struct mimc_detect_card *chosen, struct mimc_card *dev, const char *name, k_timeout_t timeout, struct mimc_svc_card *card)` | `nfc read` |
| `int mimc_svc_verify(const struct device *radio, const struct mimc_card *ref, struct mimc_card *scratch, k_timeout_t timeout, struct mimc_svc_card *card, bool *equal)` | `nfc verify` |
| `int mimc_svc_replay_start(const struct device *radio, struct mimc_card *dev, const char *name)` | `nfc emulate`, `nfc replay` |
| `int mimc_svc_replay_stop(const struct device *radio, bool *changed)` | `nfc stop` |

### `<mimc/mimc_ndef_build.h>`

NDEF URI, Text and Wi-Fi records inside a Message TLV.

| Signature | Used by |
|---|---|
| `int mimc_ndef_build_uri(const char *uri, uint8_t *out, size_t cap, size_t *n)` | `nfc ndef` |
| `int mimc_ndef_build_text(const char *text, const char *lang, uint8_t *out, size_t cap, size_t *n)` | `nfc ndef` |
| `int mimc_ndef_tlv_message(const uint8_t *tlv, size_t n, const uint8_t **msg, size_t *len)` | `nfc ndef` |

### `<mimc/protocols/aliro.h>`

The aliro card model: its data helpers.

| Signature | Used by |
|---|---|
| `void aliro_reset(struct aliro_data *d)` | library-only: `mimc/tests/nfcs_apps` |
| `bool aliro_is_equal(const struct aliro_data *a, const struct aliro_data *b)` | library-only: `mimc/tests/nfcs_apps` |

### `<mimc/protocols/emv.h>`

The emv card model: its data helpers.

| Signature | Used by |
|---|---|
| `void emv_reset(struct emv_data *d)` | library-only: `mimc/tests/nfcs_apps` |
| `bool emv_is_equal(const struct emv_data *a, const struct emv_data *b)` | library-only: `mimc/tests/nfcs_apps` |
| `int emv_tlv_find(const uint8_t *buf, size_t n, uint16_t tag, const uint8_t **val, size_t *len)` | library-only: `mimc/tests/nfcs_apps` |
| `void emv_view_update(struct emv_data *d, const uint8_t *buf, size_t n)` | library-only: `mimc/tests/nfcs_apps` |

### `<mimc/protocols/felica.h>`

The felica card model: its data helpers.

| Signature | Used by |
|---|---|
| `void felica_reset(struct felica_data *d)` | library-only: `mimc/tests/nfcs_nfcbf` |
| `bool felica_is_equal(const struct felica_data *a, const struct felica_data *b)` | library-only: `mimc/tests/nfcs_nfcbf` |
| `uint8_t felica_workflow_by_pmm(const uint8_t pmm[FELICA_PMM_LEN])` | library-only: `mimc/tests/nfcs_nfcbf` |
| `const char *felica_ic_name(const struct felica_data *d)` | `nfc read`, `nfc emulate`, `nfc put` |
| `uint32_t felica_mrt_us(uint8_t mrt_byte, uint8_t n)` | library-only: `mimc/tests/nfcs_nfcbf` |
| `int felica_lite_index(uint8_t num)` | library-only: `mimc/tests/nfcs_nfcbf` |
| `uint8_t felica_lite_number(uint8_t idx)` | library-only: `mimc/tests/nfcs_nfcbf` |

### `<mimc/protocols/iso14443_3a.h>`

The iso14443_3a card model: its data helpers.

| Signature | Used by |
|---|---|
| `void iso14443_3a_reset(struct iso14443_3a_data *d)` | library-only: `mimc/tests/nfcs_families` |
| `void iso14443_3a_copy(struct iso14443_3a_data *dst, const struct iso14443_3a_data *src)` | library-only: `mimc/tests/nfcs_families` |
| `bool iso14443_3a_is_equal(const struct iso14443_3a_data *a, const struct iso14443_3a_data *b)` | library-only: `mimc/tests/nfcs_families` |

### `<mimc/protocols/iso14443_3b.h>`

The iso14443_3b card model: its data helpers.

| Signature | Used by |
|---|---|
| `void iso14443_3b_reset(struct iso14443_3b_data *d)` | library-only: `mimc/tests/nfcs_nfcbf` |
| `bool iso14443_3b_is_equal(const struct iso14443_3b_data *a, const struct iso14443_3b_data *b)` | library-only: `mimc/tests/nfcs_nfcbf` |
| `bool iso14443_3b_supports_iso_dep(const struct iso14443_3b_data *d)` | library-only: `mimc/tests/nfcs_nfcbf` |
| `uint8_t iso14443_3b_fsci(const struct iso14443_3b_data *d)` | library-only: `mimc/tests/nfcs_nfcbf` |
| `uint8_t iso14443_3b_fwi(const struct iso14443_3b_data *d)` | library-only: `mimc/tests/nfcs_nfcbf` |

### `<mimc/protocols/iso14443_4a.h>`

The iso14443_4a card model: its data helpers.

| Signature | Used by |
|---|---|
| `void iso14443_4a_reset(struct iso14443_4a_data *d)` | library-only: `mimc/tests/nfcs_families` |
| `void iso14443_4a_copy(struct iso14443_4a_data *dst, const struct iso14443_4a_data *src)` | library-only: `mimc/tests/nfcs_families` |
| `bool iso14443_4a_is_equal(const struct iso14443_4a_data *a, const struct iso14443_4a_data *b)` | library-only: `mimc/tests/nfcs_families` |
| `uint16_t iso14443_4a_fsc(const struct iso14443_4a_data *d)` | library-only: `mimc/tests/nfcs_families` |
| `uint32_t iso14443_4a_fwt_us(const struct iso14443_4a_data *d)` | library-only: `mimc/tests/nfcs_families` |
| `bool iso14443_4a_supports_iso_dep(const struct iso14443_3a_data *a)` | library-only: `mimc/tests/nfcs_families` |

### `<mimc/protocols/iso14443_4b.h>`

The iso14443_4b card model: its data helpers.

| Signature | Used by |
|---|---|
| `void iso14443_4b_reset(struct iso14443_4b_data *d)` | library-only: `mimc/tests/nfcs_nfcbf` |
| `bool iso14443_4b_is_equal(const struct iso14443_4b_data *a, const struct iso14443_4b_data *b)` | library-only: `mimc/tests/nfcs_nfcbf` |
| `uint16_t iso14443_4b_fsc(const struct iso14443_4b_data *d)` | library-only: `mimc/tests/nfcs_nfcbf` |
| `uint32_t iso14443_4b_fwt_us(const struct iso14443_4b_data *d)` | library-only: `mimc/tests/nfcs_nfcbf` |

### `<mimc/protocols/iso15693_3.h>`

The iso15693_3 card model: its data helpers.

| Signature | Used by |
|---|---|
| `void iso15693_3_reset(struct iso15693_3_data *d)` | library-only: `mimc/tests/nfcs_nfcv` |
| `bool iso15693_3_is_equal(const struct iso15693_3_data *a, const struct iso15693_3_data *b)` | library-only: `mimc/tests/nfcs_nfcv` |
| `int iso15693_3_req_build(struct mimc_buf *tx, uint8_t flags, uint8_t cmd, const uint8_t *uid, const uint8_t *params, size_t n)` | library-only: `mimc/tests/nfcs_nfcv` |
| `int iso15693_3_rsp_parse(const struct mimc_buf *rx, uint8_t *err, const uint8_t **payload, size_t *n)` | library-only: `mimc/tests/nfcs_nfcv` |

### `<mimc/protocols/mf_classic.h>`

The mf_classic card model: its data helpers.

| Signature | Used by |
|---|---|
| `void mf_classic_reset(struct mf_classic_data *d)` | library-only: `mimc/tests/nfcs_classic` |
| `bool mf_classic_is_equal(const struct mf_classic_data *a, const struct mf_classic_data *b)` | library-only: `mimc/tests/nfcs_classic` |
| `const char *mf_classic_type_name(uint8_t type)` | `nfc read`, `nfc emulate`, `nfc put` |
| `uint16_t mf_classic_blocks(uint8_t type)` | library-only: `mimc/tests/nfcs_classic` |
| `uint8_t mf_classic_sectors(uint8_t type)` | library-only: `mimc/tests/nfcs_classic` |
| `uint8_t mf_classic_sector_of(uint16_t block)` | library-only: `mimc/tests/nfcs_classic` |
| `uint16_t mf_classic_first_block(uint8_t sector)` | library-only: `mimc/tests/nfcs_classic` |
| `uint8_t mf_classic_blocks_in(uint8_t sector)` | library-only: `mimc/tests/nfcs_classic` |
| `bool mf_classic_is_trailer(uint16_t block)` | library-only: `mimc/tests/nfcs_classic` |
| `uint8_t mf_classic_access_group(uint16_t block)` | library-only: `mimc/tests/nfcs_classic` |
| `bool mf_classic_block_is_read(const struct mf_classic_data *d, uint16_t block)` | `nfc read`, `nfc put` |
| `void mf_classic_block_set(struct mf_classic_data *d, uint16_t block, const uint8_t data[16])` | library-only: `mimc/tests/nfcs_classic` |
| `bool mf_classic_access_allows(const uint8_t trailer[16], uint8_t group, uint8_t key_type, enum mf_classic_op op)` | library-only: `mimc/tests/nfcs_classic` |
| `bool mf_classic_access_bits_valid(const uint8_t trailer[16])` | library-only: `mimc/tests/nfcs_classic` |

### `<mimc/protocols/mf_desfire.h>`

The mf_desfire card model: its data helpers.

| Signature | Used by |
|---|---|
| `void mf_desfire_reset(struct mf_desfire_data *d)` | library-only: `mimc/tests/nfcs_desfire` |
| `bool mf_desfire_is_equal(const struct mf_desfire_data *a, const struct mf_desfire_data *b)` | library-only: `mimc/tests/nfcs_desfire` |
| `bool mf_desfire_file_free_read(uint16_t access_rights)` | library-only: `mimc/tests/nfcs_desfire` |
| `const char *mf_desfire_type_name(const struct mf_desfire_data *d)` | `nfc emulate` |

### `<mimc/protocols/mf_plus.h>`

The mf_plus card model: its data helpers.

| Signature | Used by |
|---|---|
| `void mf_plus_reset(struct mf_plus_data *d)` | library-only: `mimc/tests/device_model` |
| `bool mf_plus_is_equal(const struct mf_plus_data *a, const struct mf_plus_data *b)` | library-only: `mimc/tests/device_model`, `mimc/tests/nfcs_mf_plus` |
| `uint16_t mf_plus_blocks_total(uint8_t size)` | library-only: `mimc/tests/nfcs_mf_plus` |
| `bool mf_plus_version_is_plus(const uint8_t version[MF_PLUS_VERSION_SIZE])` | library-only: `mimc/tests/nfcs_mf_plus` |

### `<mimc/protocols/mf_ultralight.h>`

The mf_ultralight card model: its data helpers.

| Signature | Used by |
|---|---|
| `void mf_ultralight_reset(struct mf_ultralight_data *d)` | library-only: `mimc/tests/nfcs_ultralight` |
| `bool mf_ultralight_is_equal(const struct mf_ultralight_data *a, const struct mf_ultralight_data *b)` | library-only: `mimc/tests/nfcs_ultralight` |
| `uint8_t mf_ultralight_type_by_version(const uint8_t version[MF_UL_VERSION_SIZE])` | library-only: `mimc/tests/nfcs_ultralight` |
| `const char *mf_ultralight_type_name(uint8_t type)` | `nfc read`, `nfc emulate`, `nfc put` |
| `uint16_t mf_ultralight_pages_total(uint8_t type)` | `nfc ndef` |
| `uint32_t mf_ultralight_features(uint8_t type)` | library-only: `mimc/tests/nfcs_ultralight` |
| `int mf_ultralight_config_page(uint8_t type)` | `nfc ndef` |
| `uint8_t mf_ultralight_auth0(const struct mf_ultralight_data *d)` | library-only: `mimc/tests/nfcs_ultralight` |
| `uint8_t mf_ultralight_authlim(const struct mf_ultralight_data *d)` | library-only: `mimc/tests/nfcs_ultralight` |

### `<mimc/protocols/ntag424.h>`

The ntag424 card model: its data helpers.

| Signature | Used by |
|---|---|
| `void ntag424_reset(struct ntag424_data *d)` | library-only: `mimc/tests/device_model` |
| `bool ntag424_is_equal(const struct ntag424_data *a, const struct ntag424_data *b)` | library-only: `mimc/tests/device_model` |

### `<mimc/protocols/slix.h>`

The slix card model: its data helpers.

| Signature | Used by |
|---|---|
| `enum slix_type slix_type_of(const uint8_t uid[ISO15693_3_UID_LEN])` | library-only: `mimc/tests/nfcs_nfcv` |
| `const char *slix_type_name(enum slix_type t)` | `nfc read`, `nfc emulate`, `nfc put` |
| `enum slix_type slix_data_type(const struct slix_data *d)` | `nfc read`, `nfc emulate`, `nfc put` |
| `bool slix_type_has_password(enum slix_type t, enum slix_password k)` | library-only: `mimc/tests/nfcs_nfcv` |
| `bool slix_type_has_signature(enum slix_type t)` | library-only: `mimc/tests/nfcs_nfcv` |
| `void slix_reset(struct slix_data *d)` | library-only: `mimc/tests/nfcs_nfcv` |
| `bool slix_is_equal(const struct slix_data *a, const struct slix_data *b)` | library-only: `mimc/tests/nfcs_nfcv` |

### `<mimc/protocols/type4.h>`

The type4 card model: its data helpers.

| Signature | Used by |
|---|---|
| `void type4_reset(struct type4_data *d)` | library-only: `mimc/tests/nfcs_families` |
| `bool type4_is_equal(const struct type4_data *a, const struct type4_data *b)` | library-only: `mimc/tests/nfcs_families` |
| `int type4_cc_build(const struct type4_data *d, uint8_t cc[TYPE4_CC_SIZE])` | library-only: `mimc/tests/nfcs_families` |
| `int type4_cc_parse(struct type4_data *d, const uint8_t *cc, size_t n)` | library-only: `mimc/tests/nfcs_families` |

## Not public

- `"device/mimc_device_test.h"`: the `.nfc` long-line test seam (`CONFIG_MIMC_DEVICE_TEST_STREAM`,
  depends on `ZTEST`). Private to the device module; the tests of `device_file`, `storage_ram`,
  `storage_fs` and `apps/nfc_shell/tests` include it.
- `type4_cc_check()` (`src/protocols/type4/type4_priv.h`) and `mf_classic_type_key()`
  (`src/protocols/mf_classic/mf_classic_file.h`): used only inside their protocol.

## Design notes

- The app owns the device and the credentials; the L3 sessions do no file I/O.
