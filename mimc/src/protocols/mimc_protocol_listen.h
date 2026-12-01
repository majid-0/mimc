/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/** @file mimc_protocol_listen.h
 *  What the listen role needs from one protocol: begin (the model and the listen
 *  parameters), one step, whether a reader changed the model and the session material to
 *  wipe. Each protocol defines its ops in its listener source (the symbol declared below);
 *  mimc_protocol_listen_ops_of() is the table. A file of its own (mimc_protocol_listen.c), so
 *  the listener code of every protocol is linked only into an image that emulates. Private
 *  to the protocol layer and L3. See API.md.
 */

#ifndef PROTOCOLS_NFC_PROTOCOL_LISTEN_H_
#define PROTOCOLS_NFC_PROTOCOL_LISTEN_H_

#include <stdbool.h>
#include <stdint.h>

#include <mimc/mimc_device.h>
#include <mimc/mimc_types.h>

#include "protocols/mimc_emul.h"

#ifdef __cplusplus
extern "C" {
#endif

/** The listen hooks of one protocol; @p ctx is its member of union mimc_l3_listen_ctx
 *  (zeroed by L3 before begin). Const data.
 */
struct mimc_protocol_listen_ops {
	/** Prepare @p ctx and @p params for the card @p dev at @p level (the model is borrowed
	 *  for the session).
	 *  @return 0, or why the card cannot be emulated (-EINVAL a model the listener refuses,
	 *          -ENOTSUP a level)
	 */
	int (*begin)(void *ctx, struct mimc_card *dev, uint8_t level,
		     struct mimc_emul_params *params);
	/** The protocol's answer to one event. */
	enum mimc_step (*step)(void *ctx, const struct mimc_emul_event *ev);
	/** After the join: did a reader change the model (NULL: it cannot)? */
	bool (*dirty)(const void *ctx);
	/** Wipe the session material after the join (NULL: none). */
	void (*wipe)(void *ctx);
};

/* The listen ops of every protocol, each defined by its protocol when it is built. */
extern const struct mimc_protocol_listen_ops iso14443_3a_listen_ops;
extern const struct mimc_protocol_listen_ops mf_ultralight_listen_ops;
extern const struct mimc_protocol_listen_ops iso14443_4a_listen_ops;
extern const struct mimc_protocol_listen_ops type4_listen_ops;
extern const struct mimc_protocol_listen_ops mf_desfire_listen_ops;
extern const struct mimc_protocol_listen_ops emv_listen_ops;
extern const struct mimc_protocol_listen_ops aliro_listen_ops;
extern const struct mimc_protocol_listen_ops mf_classic_listen_ops;
extern const struct mimc_protocol_listen_ops iso14443_3b_listen_ops;
extern const struct mimc_protocol_listen_ops iso14443_4b_listen_ops;
extern const struct mimc_protocol_listen_ops felica_listen_ops;
extern const struct mimc_protocol_listen_ops iso15693_3_listen_ops;
extern const struct mimc_protocol_listen_ops slix_listen_ops;
extern const struct mimc_protocol_listen_ops mf_plus_listen_ops;
extern const struct mimc_protocol_listen_ops ntag424_listen_ops;

/** @param p  a MIMC_PROTOCOL_* id
 *  @return the listen ops of @p p (static, never freed); NULL if @p p is not a protocol of
 *  this build
 */
const struct mimc_protocol_listen_ops *mimc_protocol_listen_ops_of(uint8_t p);

#ifdef __cplusplus
}
#endif

#endif /* PROTOCOLS_NFC_PROTOCOL_LISTEN_H_ */
