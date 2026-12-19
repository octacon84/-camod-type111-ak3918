/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "hook111.h"

int hook111_setup(struct hook111 *hook, int armed, unsigned type, void *session,
    void *dict, void *pair, const struct hook111_platform *platform,
    uint8_t *body, uint8_t *plain, size_t capacity)
{
    uint64_t id = 0;
    int rc;
    if (!hook || !platform || hook->active || hook->armed)
        return HOOK111_CONTINUE;
    /* Only an explicitly armed, non-110 SETUP may be consumed. */
    if (!armed || type != 111 || !session || !dict)
        return HOOK111_CONTINUE;
    if (!platform->derive || !platform->listen || !platform->close ||
        !platform->get_stream_id || !platform->id_key || !platform->publish ||
        !platform->emit || !platform->pair_for_session)
        return HOOK111_CONTINUE;
    pair = platform->pair_for_session(session);
    if (!pair) return HOOK111_CONTINUE;
    if (platform->get_stream_id(dict, platform->id_key, &id) != 0 || !id)
        return HOOK111_CONTINUE;
    hook->session = session;
    hook->armed = 1;
    hook->active = 1;
    rc = relay111_phone_setup_response(&hook->phone, type, pair, id,
        platform->derive, body, plain, capacity, platform->emit, platform->emit_ctx,
        platform->listen, platform->close, platform->io_ctx,
        platform->publish, platform->response_ctx);
    if (rc) {
        /* Never fall through to the original unknown-type path with a live
         * receiver; record the failure and report the SETUP as unhandled. */
        hook->active = 0;
        return HOOK111_CONTINUE;
    }
    return HOOK111_CONSUMED;
}

void hook111_session_closed(struct hook111 *hook, void *session)
{
    if (!hook || !hook->active || hook->session != session) return;
    relay111_phone_close(&hook->phone);
    hook->active = 0;
}
