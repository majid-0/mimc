/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/** @file mimc_listener.h
 *  Emulate the card held in a struct mimc_card (L3, application API).
 *
 *  One listen-role session at a time. A reader's writes change the device in place;
 *  mimc_listener_stop() reports them in dev->dirty.
 *
 *  Every session needs exactly one mimc_listener_stop(), also after it ended
 *  on its own (callback STOP, ABORTED): until then the listen role stays
 *  claimed and mimc_listener_start() returns -EBUSY.
 *  See mimc/src/l3/API.md.
 *
 *  @ingroup nfc_api_session
 */

#ifndef MIMC_NFC_LISTENER_H_
#define MIMC_NFC_LISTENER_H_

#include <zephyr/device.h>

#include <mimc/mimc_auth.h>
#include <mimc/mimc_device.h>
#include <mimc/mimc_types.h>

#ifdef __cplusplus
extern "C" {
#endif

/** What a listener callback is told.
 *  @ingroup nfc_api_session
 */
enum mimc_listener_event_type {
	/** A reader selected the card. */
	MIMC_LISTENER_EV_ACTIVATED,
	/** The reader's field went away. */
	MIMC_LISTENER_EV_FIELD_OFF,
	/** The session ended: mimc_listener_stop() or a radio error (no cause).
	 *  The last event; its return value is ignored. */
	MIMC_LISTENER_EV_ABORTED
};

/** One event of a listener session, passed to mimc_listener_cb.
 *  @ingroup nfc_api_session
 */
struct mimc_listener_event {
	enum mimc_listener_event_type type; /**< which event this is */
};

/** Session callback of a listener.
 *
 *  Return MIMC_STEP_STOP to end the session (the card goes silent), any other value to
 *  keep emulating. Must not call mimc_listener_stop() (-EDEADLK) and must not touch the
 *  device.
 *
 *  @param ev   borrowed, valid during the call
 *  @param ctx  the ctx given to mimc_listener_start()
 *  @return MIMC_STEP_STOP to end the session, any other step to keep emulating; the
 *          return value of MIMC_LISTENER_EV_ABORTED is ignored
 *  @note Thread: worker only.
 *  @ingroup nfc_api_session
 */
typedef enum mimc_step (*mimc_listener_cb)(const struct mimc_listener_event *ev, void *ctx);

/** Start emulating @p dev on @p radio.
 *
 *  The listen level is the lowest level that both the radio (caps.listen)
 *  and the protocol's listener support. The radio needs
 *  MIMC_RADIO_F_LISTEN_HW_ANTICOLL and MIMC_RADIO_F_LISTEN_SET_UID
 *  (mimc_protocol_supported(LISTEN)). dev->dirty is not cleared here.
 *
 *  On a zephyr-nfc-stack radio the card is a card emulation profile of the stack, chosen by the
 *  card's protocol: the ISO-DEP type A cards (4A, DESFire, EMV, Aliro) as its APDU card, and
 *  ISO 14443-3B, ISO 14443-4B, FeliCa, ISO 15693-3 and SLIX as its frame kind of their technology
 *  (NFC-B, NFC-F, NFC-V), but for a 4B card on a radio that serves the stack's ISO-DEP card on NFC-B,
 *  an NCI controller (the PN7160; mimc_radio_caps() states listen on NFC-B at APDU): there it is
 *  that card, its listener at the APDU level, the controller answering ALLB_REQ, SENSB_REQ and
 *  ATTRIB and running ISO-DEP. On every other radio a 4B card runs its own blocks on the frame kind
 *  (chaining, R(ACK), S(DESELECT)), and a 3B card is the frame kind on every radio, so no radio of
 *  the board emulates a 3B card. Of the ATS an ISO-DEP type A card presents, the stack is given the TA(1)
 *  and the historical bytes of the card's ATS (TA(1) 80h, the stored historical bytes, at most
 *  15; more are the stack's -EINVAL); T0 with its FSCI, TB(1)
 *  and TC(1) are the stack's, on an NCI controller the controller's (mimc_radio_caps() states the
 *  frame the stack's card receives as max_frame). The protocol info
 *  of the SENSB_RES of a 3B or 4B card is the model's, stated to the stack with the PUPI and the
 *  application data, but for what the stack's card cannot keep: only 106 kbit/s (bit rate byte b8
 *  alone), an FSCI at most the frame the stack's frame kind takes (the 4B card's ISO-DEP flag is
 *  stated, a 3B card's as its model says), and the NAD and CID bits of FO clear; FWI and ADC are
 *  as stored. On a controller the reader sees the model's PUPI (the NFCID0) and application data,
 *  the bit rate byte, ISO-DEP, FWI, b3 of ADC and the DID bit of FO as stated, and the
 *  controller's own FSCI, minimum TR2B, NAD bit and b4 of ADC. Whether a radio serves a profile is the
 *  stack's, and mimc_radio_caps() and mimc_protocol_supported() state what it serves: the NFCT
 *  listens on NFC-A, so a 3B, 4B, FeliCa, ISO 15693-3 or SLIX card on it returns the stack's
 *  -ENOTSUP. The ST25R3916B, a radio of a stack that polls, emulates on its radio (stack ccecfb33):
 *  an ISO-DEP card and a frame card of type A start there (a Classic card does not: no caller
 *  parity in listen; a UID of 10 bytes does not either, the chip presents 7), and a FeliCa card
 *  only in a build with CONFIG_NFC_STACK_ST25R3916_LISTEN_F, which states listen on NFC-F for it
 *  (the stack's option is off by default: the chip's NFC-F listen has run on the emulated chip
 *  only); a 3B, 4B, ISO 15693-3 or SLIX card is -ENOTSUP there. The PN7160 serves the ISO-DEP type
 *  A cards and the 4B card.
 *
 *  The UID-size bits of the ATQA a reader sees of a type A card follow the length of its UID
 *  (4, 7 or 10 bytes), whatever the stored ATQA says; every other bit is the stored one, and the
 *  stored ATQA is not changed. On an NCI controller (the PN7160) this holds for what mimc gives
 *  the stack only: the controller takes just some bits of it, and the size bits on air are its
 *  own.
 *
 *  A SLIX card saved in privacy mode (its model's @c privacy set, on a type that has the privacy
 *  password) is not emulated on the stack (-ENOTSUP): the stack's radio answers INVENTORY itself
 *  from the identity of the profile, so such a card would be found and then refuse every
 *  standard command. A card a reader puts into privacy mode during a session (ENABLE PRIVACY with
 *  the password) is found until the session stops; the model keeps the flag, and the next start
 *  is refused. A model of a type without the privacy password is emulated, the flag ignored.
 *
 *  A MIFARE Plus card at SL3 (a build with CONFIG_MIMC_MF_PLUS_EMULATION) is the stack's APDU
 *  card too, but it answers a reader only with the AES sector keys of the user, and this call
 *  has none: it returns -ENOTSUP for a Plus card, as for SL1 and SL2 (not emulated) and in a
 *  build without the symbol. mimc_listener_start_auth() takes the keys.
 *
 *  A DESFire or NTAG 424 card is emulated keyless by this call and by
 *  mimc_listener_start_auth(): its listener holds no key, so it refuses every authentication
 *  and serves only what a reader may read without one (free-read files; a keyed file is
 *  refused).
 *
 *  This is mimc_listener_start_auth() with no credentials.
 *
 *  @param radio  borrowed; must outlive the session
 *  @param dev    caller-owned; must outlive the session. The reader's writes
 *                change it while the session runs: read it only after
 *                mimc_listener_stop()
 *  @param cb     may be NULL (no events); called on the worker
 *  @param ctx    passed to @p cb; must outlive the session
 *  @return 0; -EINVAL @p radio or @p dev is NULL, the device's protocol is not in this
 *          build, or a model the protocol's listener refuses as corrupt (EMV, Aliro: fail
 *          closed; no session, the claim stays free); -EBUSY the listen role is claimed
 *          (also by a session that ended but was not stopped), or called from a worker;
 *          -ENODEV the radio is not ready; -ENOTSUP no common listen level, a missing
 *          feature, the protocol refuses this card (Ultralight: its access pages lie
 *          outside the model, fail closed; SLIX: a card saved in privacy mode, on the
 *          stack; MIFARE Plus: no key it can use, which this call never has), or the
 *          radio cannot emulate the card's UID
 *          size (caps.listen_uid_sizes, e.g. a 10-byte UID on the ST25R); no session starts,
 *          so no event is reported; else the error of the stack's start (nfcs_start():
 *          -EIO the chip did not behave, -EALREADY, -ECANCELED)
 *  @note Thread: not worker.
 *  @ingroup nfc_api_session
 */
int mimc_listener_start(const struct device *radio, struct mimc_card *dev, mimc_listener_cb cb,
		       void *ctx);

/** Start emulating @p dev on @p radio with the credentials of the user.
 *
 *  Everything of mimc_listener_start() holds. What @p auth adds is the MIFARE Plus SL3 sector
 *  keys a Plus card needs to answer a reader (a build with CONFIG_MIMC_MF_PLUS_EMULATION): an
 *  application looks them up as for a read (mimc_keys_lookup_mfp(), saved with "mfp <32 hex>
 *  block=<4 hex> [uid=<hex>]" lines) and hands the rows over in @c mfp_keys and @c mfp_key_count.
 *
 *  @p auth may be NULL (then this is mimc_listener_start()). Of it a listener uses the Plus rows
 *  only, and only for a Plus card: they are copied into the listen session's own storage (at
 *  most CONFIG_MIMC_MF_PLUS_KEYS_MAX rows), so the caller's buffer need not outlive the call; the
 *  other fields are not copied, and a card of another family copies nothing. The copy is wiped when
 *  mimc_listener_stop() has joined the session, when the session ended by itself (the
 *  callback's MIMC_STEP_STOP, an MIMC_LISTENER_EV_ABORTED), and at once when the start is refused
 *  for any reason. A key byte is never logged and never written to a card file. A card uses a row
 *  when its key block is in 4000h..404Fh and its UID scope is empty or the card's own; of two
 *  usable rows for one key block the first is used (mimc_keys_lookup_mfp() puts the card's own
 *  rows first); any other row is not used.
 *
 *  @p auth is checked before anything starts, as mimc_poller_start() checks it, and for every
 *  kind of key it carries.
 *
 *  @param radio  as mimc_listener_start()
 *  @param dev    as mimc_listener_start()
 *  @param auth   borrowed for the call; may be NULL
 *  @param cb     as mimc_listener_start()
 *  @param ctx    as mimc_listener_start()
 *  @return 0, also for a Plus card with usable rows; -EINVAL as mimc_listener_start(), or a key
 *          count above 0 with a NULL array in @p auth; -E2BIG more Plus rows than
 *          CONFIG_MIMC_MF_PLUS_KEYS_MAX (likewise for the other kinds of key, as a read); in
 *          both the claim stays free and @p dev is untouched; -ENOTSUP as mimc_listener_start()
 *          and, for a MIFARE Plus card, no row it can use (none given, or only rows of another
 *          UID or outside the key blocks); the other errors of mimc_listener_start()
 *  @note Thread: not worker.
 *  @ingroup nfc_api_session
 */
int mimc_listener_start_auth(const struct device *radio, struct mimc_card *dev,
			     const struct mimc_auth *auth, mimc_listener_cb cb, void *ctx);

/** End the listener session on @p radio and join its worker, then
 *  dev->dirty |= "the reader changed the card".
 *
 *  After it returns no callback runs and the device is the caller's again.
 *
 *  @param radio  borrowed
 *  @return 0, also when no listener session runs on @p radio (NULL, another radio, or
 *          the listen role is not held by a listener); -EDEADLK called from a worker; -EIO
 *          (nfc-stack radio) the stack's nfcs_stop() failed a clean-up step: the session
 *          is stopped and joined, dev->dirty is set as above and the claim is released
 *          all the same, so nothing is left to retry, but the chip may not be idle (its
 *          field may still be on)
 *  @note Thread: not worker.
 *  @ingroup nfc_api_session
 */
int mimc_listener_stop(const struct device *radio);

/** Whether a listener could take the listen role now (it is claimed once, across all radios).
 *
 *  A check before work that a start would undo: the role can be taken between this call and a
 *  start, which then refuses with -EBUSY as before.
 *
 *  @return 0 the role is free; -EBUSY a listener holds it; -EDEADLK called from a worker. A
 *          build without CONFIG_MIMC_NFCS has no listener: 0.
 *  @note Thread: not worker.
 *  @ingroup nfc_api_session
 */
int mimc_listener_check(void);

#ifdef __cplusplus
}
#endif

#endif /* MIMC_NFC_LISTENER_H_ */
