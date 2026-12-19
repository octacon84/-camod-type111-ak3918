/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef HOOK111_H
#define HOOK111_H

#include "relay111.h"

/* Experimental SETUP/TEARDOWN hook policy for the AK3918 OTA build
 * 072a49a35ef94668f379f65b9fd39a7c. It is inert unless armed is nonzero.
 *
 * Verified against that binary:
 *   0x6d5f8  ldr r3,[fp] / cmp r3,#0x32   unsupported-type branch (111 lands here)
 *   0x6d604  continuation after those two instructions
 *   0x60a20  session teardown (called from 0x67664 and 0x67738)
 *
 * Consuming 111 here never enters the 110 handler and never changes the 110
 * response. Returning HOOK111_CONTINUE leaves the original path untouched.
 *
 * NOT verified and therefore delegated to the caller:
 *   - the listener, peer/session validation and descriptor read loop;
 *   - building the CF response descriptor and appending it to "streams";
 *   - whether the phone accepts this descriptor or the derived key as valid.
 * publish must add exactly one {type,dataPort} entry atomically, or fail
 * without modifying the response. No callback may reenter this module. */

enum hook111_decision { HOOK111_CONTINUE = 0, HOOK111_CONSUMED = 1 };

struct hook111_platform {
    relay111_derive_fn derive;      /* firmware 0xbb70c wrapper contract */
    /* Returns the live pairing object for this SETUP, or NULL if the session
     * has none yet. The stock entry path uses [session+0x3ec] (0x5e964 ->
     * 0x672f0); that offset is NOT verified as stable for the 111 path. */
    void *(*pair_for_session)(void *session);
    relay111_listen_fn listen;
    relay111_close_fn close;
    void *io_ctx;
    /* Reads the 64-bit streamConnectionID from the stream dictionary. */
    int (*get_stream_id)(void *dict, const void *key, uint64_t *id);
    void *id_key;                   /* CF key object for streamConnectionID */
    relay111_publish_fn publish;
    void *response_ctx;
    /* Receives authenticated 111 frames for the car side; the encryption and
     * HU transport behind it are not part of this module. */
    relay111_emit_fn emit;
    void *emit_ctx;
};

struct hook111 {
    struct relay111_phone phone;
    void *session;
    int armed;
    int active;
};

/* A hook111 instance is single-use per phone session. */
int hook111_setup(struct hook111 *hook, int armed, unsigned type, void *session,
    void *dict, void *pair, const struct hook111_platform *platform,
    uint8_t *body, uint8_t *plain, size_t capacity);
/* Closes the 111 receiver if it belongs to session. Safe to call repeatedly
 * and for unrelated sessions; never touches 110 state. */
void hook111_session_closed(struct hook111 *hook, void *session);

#endif
