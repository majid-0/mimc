/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/** @file mimc_protocol_nfcs.h
 *  The card families on a zephyr-nfc-stack target: which protocols a found target
 *  speaks, a read into the card model, a card write. Called by the session runner's jobs
 *  (l3/mimc_nfcs.c) on the runner thread, with the target active.
 *
 *  Private to `mimc/src`; not part of the application API.
 */

#ifndef MIMC_PROTOCOLS_MIMC_PROTOCOL_NFCS_H_
#define MIMC_PROTOCOLS_MIMC_PROTOCOL_NFCS_H_

#include <stddef.h>
#include <stdint.h>

#include <nfc_stack/stack.h>

#include <mimc/mimc_device.h>
#include <mimc/protocols/iso14443_3a.h>

#include "protocols/mimc_nfcs_io.h"
#include "protocols/mimc_protocol_creds.h"
#include "protocols/mimc_protocol_write.h"

#ifdef __cplusplus
extern "C" {
#endif

/** The protocols @p target speaks, most specific first, as the detect event lists them. An
 *  ISO-DEP type A target: DESFire, MIFARE Plus (when DESFire did not answer), Type 4, EMV and
 *  Aliro (the last two unless a DESFire or Plus version already answered), probed and listed in
 *  that order, the old scanner's; a probe that leaves the target out of step is followed by
 *  struct mimc_nfcs_io::recover. An NFC-V target: SLIX for an NXP SLIX UID, else ISO 15693-3
 *  (nothing is sent).
 *  @param protocols  caller-owned, @p cap entries
 *  @return the number written (at least 1: ISO14443-3A), or a negative errno of the stack
 *          that ends the session (-ECANCELED, -EIO, -EBUSY: mimc_nfcs_ends()), or -ENOTCONN
 *          (the target did not come back after a probe: no event)
 */
int mimc_nfcs_scan(const struct mimc_nfcs_io *io, const struct nfcs_target *target,
		   uint8_t *protocols, size_t cap);

/** As mimc_nfcs_scan(), for a radio that reads Classic with the RF link (@p classic: the session's
 *  mimc_nfcs_run_on_rf() for Classic). A type A target whose SEL_RES has bit 08 is then listed
 *  Classic from the SAK alone, nothing sent (the stack gives an activated target no exchange with
 *  the caller's parity): without ISO-DEP it is {Classic} and no Plus or
 *  Ultralight probe is sent, with ISO-DEP (SAK 28) Classic follows the ISO-DEP matches. The rows
 *  where this differs from the old scanner: a SAK 08 card silent to the old probe is {Classic}
 *  (it was {3A}), and a MIFARE Plus at SL1 is {Classic} (the Plus label came from a probe the old
 *  scanner never sent). A target the chip reports on its Classic interface is Classic with either
 *  call.
 */
int mimc_nfcs_scan_classic(const struct mimc_nfcs_io *io, const struct nfcs_target *target,
			   bool classic, uint8_t *protocols, size_t cap);

/** The technologies a poll for the cards this build reads asks for: a mask of NFCS_TECH_BIT()
 *  values. NFC-A always; NFC-B when ISO 14443-3B is built and the stack's digital backend polls
 *  it (CONFIG_NFC_STACK_POLL_B, default n there); NFC-F likewise for FeliCa
 *  (CONFIG_NFC_STACK_POLL_F) and NFC-V for ISO 15693-3 (CONFIG_NFC_STACK_POLL_V). A backend that
 *  cannot poll a technology refuses the start with -ENOTSUP (stack.h) and the session polls
 *  NFC-A alone. Thread: any.
 */
uint32_t mimc_nfcs_poll_techs(void);

/** The same for a radio the stack reaches through its NCI backend only: the NCI backend has no
 *  such symbols and polls all four technologies, so it is the technologies of the built families.
 *  Thread: any.
 */
uint32_t mimc_nfcs_poll_techs_nci(void);

/** True when @p protocol has a read on nfc-stack in this build. */
bool mimc_nfcs_reads(uint8_t protocol);

/** True when @p protocol can be read from @p target on nfc-stack (its kind matches). */
bool mimc_nfcs_readable(uint8_t protocol, const struct nfcs_target *target);

/** True when @p protocol has a card emulation profile in this build, as
 *  mimc_nfcs_listen_profile() gives it a row; answers without building a profile (they share
 *  buffers with a running listener). It says "a row exists", as for a SLIX card that one saved
 *  state refuses: MIFARE Plus is true in a build with CONFIG_MIMC_MF_PLUS_EMULATION and the
 *  stack's APDU card, and a card still needs key rows (mimc_nfcs_listen_profile_opts()), which only
 *  mimc_listener_start_auth() lends: mimc_protocol_supported() so answers true for MIFARE Plus in
 *  the listen role on such a build while mimc_listener_start(), with no keys, answers -ENOTSUP for
 *  a Plus card. A 3B, ISO 15693 or SLIX card has a row only with its emulation option
 *  (CONFIG_MIMC_ISO14443_3B_EMULATION, CONFIG_MIMC_ISO15693_3_EMULATION). Thread: any. */
bool mimc_nfcs_listens(uint8_t protocol);

/** Read @p target as @p protocol into @p dev (reset first) with the session's copy of the
 *  credentials @p c (may be NULL). A credential the card refused is dropped from @p c (a
 *  password, a DESFire row), so a session sends it to one target at most.
 *  @return 0 (also a partial model); -ENOTSUP the protocol is not read on nfc-stack;
 *          a transient error of the stack (-ETIMEDOUT, -EBADMSG, -EPROTO, -ENOTCONN) to retry
 *          on the next target; -ECANCELED, -EIO, -EBUSY the session ends (mimc_nfcs_ends());
 *          another negative errno that ends the read
 */
int mimc_nfcs_read(const struct mimc_nfcs_io *io, const struct nfcs_target *target,
		   uint8_t protocol, struct mimc_card *dev, struct mimc_l3_poll_creds *c);

/** Write @p src to @p target. @p rep is filled as far as the write got.
 *  @return 0 written and verified; as mimc_nfcs_read() for transient errors; else the
 *          error of @p rep->reason (mimc_write_types.h)
 */
int mimc_nfcs_write(const struct mimc_nfcs_io *io, const struct nfcs_target *target,
		    const struct mimc_card *src, struct mimc_protocol_write_view *rep,
		    const struct mimc_l3_poll_creds *c);

/** A poll session starts: what the families keep between activations of one session is
 *  forgotten (the Ultralight read's silent page). Not from a runner thread. */
void mimc_nfcs_session_begin(void);

/** True when @p src can be written on nfc-stack (protocol and type). */
bool mimc_nfcs_writable(const struct mimc_card *src);

/** What the report of a write to @p src says when no card was ever seen: the unit and the range
 *  of the source's files, for the families that report one (DESFire); else nothing is set. */
void mimc_nfcs_write_range(const struct mimc_card *src, struct mimc_protocol_write_view *rep);

struct mimc_auth;

/** The refusals of a write of @p src that need no card and no radio: the families' own checks,
 *  which their write at the first card calls as well. @p auth (may be NULL) supplies the saved
 *  keys, used only when @p keys is true (a caller with no credentials asks without them).
 *  Thread: any.
 *  @return 0 (a Classic file too: a block it lacks is skipped, never refused); -EINVAL @p src is
 *          NULL; -ENOTSUP a protocol or an Ultralight type this build does not write, or a DESFire
 *          source with nothing to write; -ENODATA the file was not read whole; -EFBIG a DESFire
 *          backup file over one frame; -EACCES (@p keys) a DESFire file no saved key can write
 */
int mimc_nfcs_write_check(const struct mimc_card *src, const struct mimc_auth *auth, bool keys);

struct mimc_desfire_admin_request;
struct mf_desfire_data;

/** The checks of a destructive DESFire request that need no card (the same rules as
 *  mf_desfire_nfcs_admin_check()): @p auth (may be NULL) supplies the saved keys.
 *  @return 0 or the error of mf_desfire_nfcs_admin_check(); -ENOTSUP without DESFire */
int mimc_nfcs_desfire_admin_check(const struct mf_desfire_data *src,
				  const struct mimc_desfire_admin_request *req, const uint8_t *uid,
				  uint8_t uid_len, const struct mimc_auth *auth);

struct mimc_desfire_admin_report;

/** One destructive DESFire request on @p target (an ISO-DEP target), with the session's key
 *  rows @p c: mf_desfire_nfcs_admin() with the target's 3A identity. @p rep is filled as far as
 *  it got; the command is sent at most once.
 *  @return as mf_desfire_nfcs_admin(); -ENOTSUP without DESFire */
int mimc_nfcs_desfire_admin(const struct mimc_nfcs_io *io, const struct nfcs_target *target,
			    const struct mf_desfire_data *src,
			    const struct mimc_desfire_admin_request *req, const uint8_t *uid,
			    uint8_t uid_len, const struct mimc_l3_poll_creds *c,
			    struct mimc_desfire_admin_report *rep);

#if defined(CONFIG_ZTEST)
/** Test hook: the administration draws RndA from @p fill (16 bytes) instead of the random
 *  source; NULL draws again. Thread: test thread, with no administration running. */
void mimc_nfcs_desfire_admin_test_rnd_a(void (*fill)(uint8_t *out));
#endif

/** Fill @p d from the target's identity: the UID, and ATQA and SAK from the stack's NFC-A
 *  activation data (nfcs_target_nfca()). @p target must be the event's own pointer.
 */
void mimc_nfcs_identity(const struct nfcs_target *target, struct iso14443_3a_data *d);

/** The identifier of a target or candidate of technology @p tech as the detect event and the
 *  card models carry it, into @p out (at most @p cap bytes): as the stack has it, except NFC-V,
 *  whose identifier the stack keeps LSB first and which is E0 first here.
 *  @return the bytes written
 */
size_t mimc_nfcs_uid(enum nfcs_tech tech, const uint8_t *id, uint8_t id_len, uint8_t *out,
		     size_t cap);

/** True when the error of an nfcs_rw_* call is transient: the card moved or the frame was
 *  damaged; the next target found may succeed. These are the codes errors.h answers with
 *  "retry", "release the target" or "wait for the next event": -ETIMEDOUT, -EBADMSG,
 *  -EPROTO, -ENOTCONN.
 */
bool mimc_nfcs_transient(int err);

struct nfcs_ce_profile;
struct mimc_mfp_key;

/** What a listen session knows and the card model does not. Its members are lent: the profile
 *  borrows them until mimc_nfcs_listen_stopped(), the protocol layer keeps no copy of a key byte
 *  outside the listener's context, and that context is zero after the stop and after a refused
 *  begin. A member a card does not need is ignored.
 */
struct mimc_nfcs_listen_opts {
	/** MIFARE Plus SL3 sector keys, @c mfp_key_count rows (NULL with 0: none). A card uses a row
	 *  when its key block is in 4000h..404Fh and its UID scope is empty or the model's own; of two
	 *  usable rows for one key block the first is used (the order mimc_keys_lookup_mfp() gives:
	 *  the card's own rows first). A row outside these rules is not used. */
	const struct mimc_mfp_key *mfp_keys;
	uint8_t mfp_key_count;
	/** The radio serves the stack's ISO-DEP card on NFC-B (NFCS_CE_APDU_B_DEFINE, ce.h): an NCI
	 *  controller whose caps state a listen on NFC-B at APDU (mimc_run_caps()). A 4B card is then
	 *  the profile of that kind, its listener begun at the APDU level: the controller answers
	 *  ALLB_REQ, SENSB_REQ and ATTRIB and runs the blocks, and each whole C-APDU reaches the
	 *  listener. Without it a 4B card is the frame kind of NFC-B, its listener at RAW. A 3B card
	 *  is the frame kind with or without it (a 3B card has no profile a controller serves). */
	bool iso_dep_b;
	/** The radio sends no 4-bit frame as a card (none of the pinned stack: the ST25R3916
	 *  family sends them since stack 4cd7e91), so a reader of this card gets no ACK. An
	 *  Ultralight / NTAG listener then refuses every command whose answer is an ACK (WRITE,
	 *  COMPATIBILITY_WRITE, INCR_CNT, SECTOR_SELECT) before it changes anything. */
	bool no_ack;
};

/** The card emulation profile that presents @p dev, filled from it and from @p opts (NULL: no
 *  options); borrowed by the stack until the session stops. A MIFARE Plus card at SL3 (a build
 *  with CONFIG_MIMC_MF_PLUS_EMULATION and CONFIG_NFC_STACK_CE_APDU) is the stack's APDU card
 *  whose listener is begun with the rows of @p opts.
 *  @return 0; -ENOTSUP the protocol (or this model of it) is not emulated on nfc-stack: for
 *          MIFARE Plus no usable row, SL1 or SL2, or a build without the symbol; -EINVAL the
 *          model is malformed (a Plus card with 0 or more than 256 blocks, an identity the APDU
 *          card cannot present) or @p opts has rows and no array
 */
int mimc_nfcs_listen_profile_opts(const struct mimc_card *dev,
				  const struct mimc_nfcs_listen_opts *opts,
				  const struct nfcs_ce_profile **out);

/** mimc_nfcs_listen_profile_opts() with no options: the answer for every card as it was before
 *  the options (a MIFARE Plus card has no rows here: -ENOTSUP).
 */
int mimc_nfcs_listen_profile(const struct mimc_card *dev, const struct nfcs_ce_profile **out);

struct mimc_auth;
struct nfcs_rf;

/* Runs: a family whose read or write goes on across activations, with links of its own
 * (MIFARE Classic). One run at a time; the session layer calls these on the runner thread
 * (begin and end also from the caller). */

/** True when @p protocol is read and written as a run. */
bool mimc_nfcs_runs(uint8_t protocol);

/** Begin a run: a read into @p dev (@p src NULL) or a write of @p src; @p auth borrowed
 *  for the call (keys are copied). @return 0 or -ENOTSUP */
int mimc_nfcs_run_begin(uint8_t protocol, struct mimc_card *dev, const struct mimc_card *src,
			const struct mimc_auth *auth);

/** True when the run is carried on @p rf claimed whole (rf.h capabilities); NULL is false. */
bool mimc_nfcs_run_on_rf(uint8_t protocol, const struct nfcs_rf *rf);

/** The whole run on the claimed radio. @p lost is called when the card stayed away; true
 *  ends the run (-ETIMEDOUT). @p found is called each time the card is activated again, so
 *  the caller counts the absences in a row. @return 0; -ECANCELED; another error that ends it */
int mimc_nfcs_run_rf(uint8_t protocol, const struct nfcs_rf *rf,
		     struct mimc_protocol_write_view *rep, bool (*lost)(void), void (*found)(void));

/** One activation of the run on a target the stack found.
 *  @return 0 done; -EAGAIN go on with the next target; another error that ends it */
int mimc_nfcs_run_target(uint8_t protocol, struct nfcs_stack *stack,
			 const struct nfcs_target *target, struct mimc_protocol_write_view *rep);

/** End the run and wipe what it held (keys). */
void mimc_nfcs_run_end(uint8_t protocol);

/** A card emulation event of a listen session on @p dev's profile (runner thread). */
void mimc_nfcs_listen_event(struct mimc_card *dev, const struct nfcs_event *ev);

/** The listen session on @p dev's profile has stopped (its runner joined): what a reader
 *  wrote is in @p dev, dirty set. */
void mimc_nfcs_listen_stopped(struct mimc_card *dev);

/* Families (each in its own directory). */
int type4_nfcs_detect(const struct mimc_nfcs_io *io);
int type4_nfcs_read(const struct mimc_nfcs_io *io, struct mimc_card *dev);
int type4_nfcs_write(const struct mimc_nfcs_io *io, const struct nfcs_target *target,
		     const struct mimc_card *src, struct mimc_protocol_write_view *rep);
bool type4_nfcs_writable(const struct mimc_card *src);
/** The Type 4 refusals that need no card: the message read whole (-ENODATA, reason and detail),
 *  the model a Type 4 one (-ENOTSUP). type4_nfcs_write() calls it first. @return 0 or the errno */
int type4_nfcs_write_check(const struct mimc_card *src, uint8_t *reason, uint16_t *detail);
int mf_ultralight_nfcs_read(const struct mimc_nfcs_io *io, struct mimc_card *dev,
			    struct mimc_l3_poll_creds *c);
/** The pages @p first to @p last (inclusive) of the card; the model
 *  holds them at their own index, the pages below @p first stay zero and `pages_read` is the page
 *  after the last one read. A range read tries no default password and keeps no model convention.
 *  No public function or session has a range: mf_ultralight_nfcs_read() is the whole card.
 *  @return -EINVAL @p first is past the last page the type has (and the model holds), else as
 *          mf_ultralight_nfcs_read()
 */
int mf_ultralight_nfcs_read_range(const struct mimc_nfcs_io *io, struct mimc_card *dev,
				  struct mimc_l3_poll_creds *c, uint16_t first, uint16_t last);
int mf_ultralight_nfcs_write(const struct mimc_nfcs_io *io, const struct nfcs_target *target,
			     const struct mimc_card *src, struct mimc_protocol_write_view *rep,
			     const struct mimc_l3_poll_creds *c);
/** The pages @p first to @p last (inclusive) of @p src;
 *  the rules of mf_ultralight_nfcs_write() hold over the range. No public function or session has
 *  a range: mf_ultralight_nfcs_write() is the whole file.
 *  @return -EINVAL, with no frame sent: @p first below 4, after @p last or past the last user
 *          page of the type, the type not writable, @p last past the model; else as
 *          mf_ultralight_nfcs_write()
 */
int mf_ultralight_nfcs_write_range(const struct mimc_nfcs_io *io, const struct nfcs_target *target,
				   const struct mimc_card *src, struct mimc_protocol_write_view *rep,
				   const struct mimc_l3_poll_creds *c, uint16_t first, uint16_t last);
bool mf_ultralight_nfcs_writable(const struct mimc_card *src);
/** The Ultralight refusals that need no card: a type with no write range (-ENOTSUP), a file read
 *  only in part (-ENODATA, @p detail the pages read). mf_ultralight_nfcs_write() calls it first.
 *  @return 0 or the errno, @p reason an enum mimc_write_reason */
int mf_ultralight_nfcs_write_check(const struct mimc_card *src, uint8_t *reason, uint16_t *detail);
int mf_classic_nfcs_run_begin(struct mimc_card *dev, const struct mimc_card *src,
			      const struct mimc_auth *auth);
bool mf_classic_nfcs_run_on_rf(const struct nfcs_rf *rf);
int mf_classic_nfcs_run_rf(const struct nfcs_rf *rf, struct mimc_protocol_write_view *rep,
			   bool (*lost)(void), void (*found)(void));
int mf_classic_nfcs_run_target(struct nfcs_stack *stack, const struct nfcs_target *target,
			       struct mimc_protocol_write_view *rep);
void mf_classic_nfcs_run_end(void);
/** Whether the scan lists @p target as a Classic card without sending anything: the chip itself
 *  reported it on its chip-run Classic interface and its SEL_RES has bit 08, as the old scanner's
 *  chip-command level asked (mimc_detect.c, scanner_report()). */
bool mf_classic_nfcs_scan_vendor(const struct nfcs_target *target);
int mf_classic_nfcs_listen_profile(const struct mimc_card *dev, const struct nfcs_ce_profile **out);
void mf_classic_nfcs_listen_event(struct mimc_card *dev, const struct nfcs_event *ev);
void mf_classic_nfcs_listen_flush(struct mimc_card *dev);
/** Forget the page of an Ultralight read that stayed silent: called when a session starts, so
 *  that the retry on the card's next activation is the session's own. */
void mf_ultralight_nfcs_forget_silent(void);
/** READ page 0 answered with 16 bytes: an Ultralight family card. @return 1, 0, or a
 *  negative errno that ends the session (-ECANCELED, -EIO, -EBUSY). */
int mf_ultralight_nfcs_detect(const struct mimc_nfcs_io *io);
int ntag424_nfcs_read_card(const struct mimc_nfcs_io *io, struct mimc_card *dev,
			   const struct mimc_l3_poll_creds *c);
/** NTAG 424 emulation (an APDU-kind profile; keyless: the model's key rows are not saved).
 *  @return 0; -EINVAL the model's identity is malformed for the stack */
int ntag424_nfcs_listen_profile(const struct mimc_card *dev, const struct nfcs_ce_profile **out);
/** A card emulation event of the NTAG 424 profile: a session that is over is wiped and the
 *  file a reader wrote goes back to @p dev. */
void ntag424_nfcs_listen_event(struct mimc_card *dev, const struct nfcs_event *ev);
/** The file a reader wrote goes back to @p dev, dirty set. */
void ntag424_nfcs_listen_flush(struct mimc_card *dev);
int mf_desfire_nfcs_read_card(const struct mimc_nfcs_io *io, struct mimc_card *dev,
			      struct mimc_l3_poll_creds *c);
/** GET_VERSION answered as a DESFire. @return 1, 0, or a negative errno that ends the
 *  session (-ECANCELED, -EIO, -EBUSY). */
int mf_desfire_nfcs_detect(const struct mimc_nfcs_io *io);
/** A saved DESFire model with an application. */
bool mf_desfire_nfcs_writable(const struct mimc_card *src);
/** What a DESFire write's report says before any card was seen: the file unit and the range of
 *  the files @p src holds to write (first 0, last the count less one). */
void mf_desfire_nfcs_write_range(const struct mimc_card *src, struct mimc_protocol_write_view *rep);
/** Write the saved DESFire card @p src to the ISO-DEP target whose 3A identity is @p card,
 *  with the session's DESFire key rows (@p c may be NULL): the files of every application,
 *  each read back. */
int mf_desfire_nfcs_write_card(const struct mimc_nfcs_io *io, const struct iso14443_3a_data *card,
			       const struct mimc_card *src, struct mimc_protocol_write_view *rep,
			       const struct mimc_l3_poll_creds *c);
/** GET_VERSION answered as a MIFARE Plus (its AF chain closed). @return 1, 0, or a negative
 *  errno that ends the session (-ECANCELED, -EIO, -EBUSY). */
int mf_plus_nfcs_detect(const struct mimc_nfcs_io *io);
/** The Plus read of an ISO-DEP target with the session's Plus key rows; a row the card
 *  refused is dropped from @p c. */
int mf_plus_nfcs_read_card(const struct mimc_nfcs_io *io, struct mimc_card *dev,
			   struct mimc_l3_poll_creds *c);
struct mf_plus_data;
/** The SL1 label of the active Type 2 target (SAK 08h or 18h): one GET_VERSION frame.
 *  @p d is reset and holds the target's 3A identity.
 *  @return 0 a Plus at SL1 (version, type, size, sl and blocks_total set; the data is the
 *          Classic family's); -ENODEV no Plus version; -ECANCELED, -EIO, -EBUSY the session
 *          ends
 */
int mf_plus_nfcs_read_sl1(const struct mimc_nfcs_io *io, struct mf_plus_data *d);

#ifdef __cplusplus
}
#endif

#endif /* MIMC_PROTOCOLS_MIMC_PROTOCOL_NFCS_H_ */
