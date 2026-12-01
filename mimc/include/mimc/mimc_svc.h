/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/** @file mimc_svc.h
 *  The app services (L4): whole-card flows built on the public headers.
 *
 *  The result type the flows share (struct mimc_svc_card) and the flows: clone,
 *  verify and replay. See mimc/src/svc/API.md.
 *
 *  @ingroup nfc_api_session
 */

#ifndef MIMC_NFC_SVC_H_
#define MIMC_NFC_SVC_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <zephyr/device.h>
#include <zephyr/kernel.h>

#include <mimc/mimc_detect.h>
#include <mimc/mimc_device.h>
#include <mimc/mimc_protocol.h>
#include <mimc/mimc_types.h>

#ifdef __cplusplus
extern "C" {
#endif

/** The step of a whole-card flow that an error came from: the errnos of the
 *  steps overlap, so the step says which one failed.
 *  @ingroup nfc_api_session
 */
enum mimc_svc_stage {
	MIMC_SVC_STAGE_SCAN,  /**< waiting for a card */
	MIMC_SVC_STAGE_KEYS,  /**< looking up the saved keys */
	MIMC_SVC_STAGE_READ,  /**< reading the card */
	MIMC_SVC_STAGE_SAVE   /**< saving the card to storage */
};

/** What clone and verify found. Valid whenever @c n is above 0, also when a
 *  later step failed, so the app can still print the scan line.
 *  @ingroup nfc_api_session
 */
struct mimc_svc_card {
	/** Protocols found, as in the scanner event. 0: no card was found. */
	uint8_t n;
	/** The protocols found, most specific first; [0] is the one read. */
	uint8_t protocols[MIMC_PROTOCOL_COUNT];
	/** The card's UID. */
	uint8_t uid[10];
	/** Bytes of @c uid. */
	uint8_t uid_len;
	/** Saved Classic plus DESFire keys-file entries handed to the read; 0 when none
	 *  matched (other key kinds and the factory Classic keys are not counted).
	 */
	uint8_t keys_tried;
	/** Technology of the round that found the card (the UID label depends on it). */
	enum mimc_tech tech;
	/** Where an error came from: an enum mimc_svc_stage value. */
	uint8_t stage;
};

/** Find the first card on @p radio, read it into @p dev, save it as @p name if
 *  not NULL.
 *
 *  Blocks until the read ends or @p timeout (one deadline for scan and read;
 *  K_FOREVER: until the read ends). The deadline covers the waits for the scan and the
 *  read; the stop after each wait (which joins the session's thread) is not counted in it.
 *  A stop that fails a clean-up step (-EIO: the chip may not be idle) after a scan or a read
 *  that succeeded makes the call -EIO: after the scan's stop with no read (stage SCAN, @p dev
 *  reset), after the read's stop with @p dev holding the card read (stage READ) and nothing
 *  saved. One clone or verify at a time. A partial read
 *  (keys missing) is a success with a partial model, and is saved. Nothing is saved
 *  on an error.
 *
 *  @param radio    borrowed
 *  @param dev      caller-owned, filled; not one a listener is emulating
 *  @param name     borrowed for the call; NULL: no save
 *  @param timeout  for scan and read together
 *  @param card     caller-owned, filled; valid when @c card->n is above 0
 *  @return 0; -EINVAL NULL @p radio, @p dev or @p card (nothing touched), or a
 *          bad @p name (mimc_card_name_valid), checked before any radio work
 *          with @c card->n 0 and @p dev untouched; -EBUSY another clone or
 *          verify runs (@p dev untouched), the poll role is taken, or called
 *          from a worker; -ETIMEDOUT no card within @p timeout, or the card
 *          left mid-read; -EIO the deadline passed mid-read, or a radio error;
 *          -ENOTSUP the radio cannot read this protocol; a keys-file error
 *          (stage KEYS); a save error of mimc_card_save (-ENOSPC, -EFBIG,
 *          -EMSGSIZE, -EIO; stage SAVE, @p dev kept: the complete
 *          card, to save under another name); else the L3 call's.
 *          @c card->stage names the step that failed. @p dev after an error:
 *          reset when the scan or the key lookup failed, as the poller left it
 *          when the read failed.
 *  @note Thread: not worker.
 *  @ingroup nfc_api_session
 */
int mimc_svc_clone(const struct device *radio, struct mimc_card *dev, const char *name,
		  k_timeout_t timeout, struct mimc_svc_card *card);

/** List the cards in the field of @p radio: their identifier and family guess.
 *
 *  Blocks until a poll finds cards or @p timeout (K_FOREVER: until it does); the stop after the
 *  wait is not counted in @p timeout. A stop that fails a clean-up step after a poll that found
 *  cards makes the call -EIO (@p out filled all the same). Nothing is read
 *  from a card: the guess comes from the poll's answer only (mimc_detect_card.protocol). Fills
 *  @p out with the first min(@p cap, n) cards, n the cards the poll listed (at most
 *  MIMC_DETECT_LIST_MAX), and sets @c *count to how many cards the poll found: above n when it
 *  found more than it lists. Shares the one-at-a-time lock of mimc_svc_clone().
 *
 *  @param radio    borrowed
 *  @param timeout  for the poll
 *  @param out      caller-owned, @p cap entries, filled on 0 only
 *  @param cap      entries at @p out, at least 1
 *  @param count    caller-owned, filled on 0 only
 *  @return 0; -EINVAL NULL @p radio, @p out or @p count, or @p cap 0 (nothing touched); -EBUSY
 *          another clone, verify or list runs, the poll role is taken, or called from a worker;
 *          -ETIMEDOUT no card within @p timeout; else the final error event's err, or the L3
 *          start's (-ENODEV the radio is not ready, -ENOTSUP the radio can poll no tech of a
 *          built protocol)
 *  @note Thread: not worker.
 *  @ingroup nfc_api_session
 */
int mimc_svc_list(const struct device *radio, k_timeout_t timeout, struct mimc_detect_card *out,
		  size_t cap, size_t *count);

/** Read the card @p chosen of a list into @p dev, save it as @p name if not NULL.
 *
 *  As mimc_svc_clone() (scan, keys, read, save; the same lock, deadline, stages and card
 *  fill), but the scan reports only the card with the identifier of @p chosen and the read
 *  is of that card: another card in the field is not read. A card that is not in the field, or
 *  that shows a new identifier on each activation (a random UID), is never found: -ETIMEDOUT
 *  at the scan stage. When the read itself gets another card (a family that reads as one radio
 *  job, such as MIFARE Classic on a radio with its RF link, compares the identifier after the
 *  read): -ENODEV at the read stage, @p dev as the poller left it.
 *
 *  @param radio    borrowed
 *  @param chosen   borrowed for the call; an entry of mimc_svc_list(), only its uid is used
 *  @param dev      caller-owned, filled; not one a listener is emulating
 *  @param name     borrowed for the call; NULL: no save
 *  @param timeout  for scan and read together
 *  @param card     caller-owned, filled; valid when @c card->n is above 0
 *  @return 0; -EINVAL NULL @p radio, @p chosen, @p dev or @p card, an identifier length of
 *          @p chosen outside 1..10, or a bad @p name (nothing touched); -ENODEV (stage READ)
 *          the card read is not @p chosen; else the errors of mimc_svc_clone(), with
 *          @c card->stage and @p dev as there
 *  @note Thread: not worker.
 *  @ingroup nfc_api_session
 */
int mimc_svc_clone_card(const struct device *radio, const struct mimc_detect_card *chosen,
			struct mimc_card *dev, const char *name, k_timeout_t timeout,
			struct mimc_svc_card *card);

/** Find the first card on @p radio, read it into @p scratch (no save) and compare it with
 *  @p ref.
 *
 *  Sets @c *equal = mimc_card_is_equal(@p ref, @p scratch), strict (same protocol and that
 *  protocol's is_equal; counters compared and @c dirty ignored as that function defines; a
 *  reader's field cycle can change a counter). The read is mimc_svc_clone's: one clone or
 *  verify at a time, one deadline for scan and read. A partial read (keys missing) is a success
 *  and is normally different from a full reference.
 *
 *  @param radio    borrowed
 *  @param ref      borrowed, read only; may be empty (INVALID: never equal to a card read)
 *  @param scratch  caller-owned, filled; must not be @p ref, nor one a listener is emulating
 *  @param timeout  for scan and read together
 *  @param card     caller-owned, filled; valid when @c card->n is above 0
 *  @param equal    caller-owned, filled on 0 only
 *  @return 0 for both outcomes, @c *equal set; -EINVAL NULL @p radio, @p ref, @p scratch,
 *          @p card or @p equal, or @p ref == @p scratch, before any radio work (@c card->n 0
 *          when @p card is not NULL); else the errors of mimc_svc_clone's read (-EBUSY,
 *          -ETIMEDOUT, -EIO, -ENOTSUP, keys-file errors, the L3 call's), with @c card->stage
 *          and @c *card as the read left them. @c *equal is not written on an error.
 *          @p scratch after an error: reset when the scan or the key lookup failed, as the
 *          poller left it when the read failed.
 *  @note Thread: not worker.
 *  @ingroup nfc_api_session
 */
int mimc_svc_verify(const struct device *radio, const struct mimc_card *ref,
		   struct mimc_card *scratch, k_timeout_t timeout, struct mimc_svc_card *card,
		   bool *equal);

/** Load the stored card @p name into @p dev and emulate it on @p radio.
 *
 *  One replay at a time, across all radios (the L3 listen role is claimed once). The card
 *  is the device's stored copy; the committed cards/ file is never touched.
 *
 *  A MIFARE Plus card (a build with CONFIG_MIMC_MF_PLUS_EMULATION) needs the sector keys of the user
 *  to answer a reader: the service looks the saved "mfp" lines of the card up (mimc_keys_lookup_mfp(),
 *  the card's UID, the card's own rows first), starts the listener with them
 *  (mimc_listener_start_auth()) and wipes its own copy of the rows as soon as that call has
 *  returned, whatever it returned; no key byte is written to the card's file or logged. With no saved row for the card
 *  the start is -ENOTSUP. Every other card is started as before, with no lookup and no access to the
 *  keys file.
 *
 *  @param radio  borrowed; must outlive the replay
 *  @param dev    caller-owned, filled; must outlive the replay (until mimc_svc_replay_stop()); read
 *                it only after stop
 *  @param name   borrowed for the call; copied into the module's one static slot
 *  @return 0; -EINVAL NULL @p radio or @p dev, or a bad or NULL @p name
 *          (mimc_card_name_valid; nothing touched); -EBUSY a replay is already running on any
 *          radio (@p dev untouched: the live card may be served from it), or the listen role is
 *          taken elsewhere (mimc_listener_check() before the load: @p dev untouched; a role
 *          taken between that check and the start is found after the load, @p dev then holds
 *          the file); -ENOENT no such file;
 *          -EDEADLK called from a worker (the load,
 *          which runs first, is refused by the storage lock); -ENOTSUP the radio cannot emulate
 *          this card (a 10-byte UID on the ST25R, no common listen level); a load error of
 *          mimc_card_load (-EBADMSG, -EMSGSIZE, -EIO); for a MIFARE Plus card also -ENOTSUP when
 *          no saved key is usable (none, or only rows of another UID or outside 4000h..404Fh),
 *          and the key lookup's own errors (-ENOTUNIQ two rows of equal scope for one key
 *          block, -E2BIG more rows than CONFIG_MIMC_MF_PLUS_KEYS_MAX, -EBADMSG a malformed
 *          keys file, a storage error), with no session started; else the L3 call's. @p dev after
 *          an error: INVALID when the load failed; left loaded when the lookup or the listener
 *          refused (the app reads it to say why).
 *  @note Thread: not worker.
 *  @ingroup nfc_api_session
 */
int mimc_svc_replay_start(const struct device *radio, struct mimc_card *dev, const char *name);

/** Stop emulating on @p radio; if a reader changed the card, save it back to the stored name it
 *  was loaded from.
 *
 *  Nothing replaying on @p radio (none, or the replay is on another radio): 0 with @p changed
 *  false, and no listener is stopped (one on this radio may be someone else's).
 *
 *  @param radio    borrowed
 *  @param changed  may be NULL; filled: the card was changed by a reader (the dirty state),
 *                  whether or not the save then succeeded
 *  @return 0 (also on a worker when no replay is active on @p radio); -EINVAL NULL @p radio;
 *          -EDEADLK called from a worker while a replay is active on @p radio (it stays active,
 *          nothing is saved); a save error of mimc_card_save (-ENOSPC, -EFBIG, -EMSGSIZE,
 *          -EIO) returned AFTER the listener is stopped, with the device still dirty
 *  @note Thread: not worker (a worker gets -EDEADLK while a replay is active on @p radio).
 *  @ingroup nfc_api_session
 */
int mimc_svc_replay_stop(const struct device *radio, bool *changed);

#ifdef __cplusplus
}
#endif

#endif /* MIMC_NFC_SVC_H_ */
