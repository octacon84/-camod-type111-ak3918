/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "service111.h"

static unsigned svc_now(struct service111 *svc)
{
    return svc->ops.now_ms(svc->ops.io_ctx);
}

static int io_listen(void *ctx, uint16_t *port)
{
    struct service111 *svc = ctx;
    return svc->ops.listen(svc->ops.io_ctx, port);
}

static void io_close(void *ctx, int fd)
{
    struct service111 *svc = ctx;
    svc->ops.close(svc->ops.io_ctx, fd);
}

static int hu_encrypt(void *ctx, const uint8_t *in, uint8_t *out, size_t length)
{
    struct service111 *svc = ctx;
    return aes128ctr_crypt(&svc->hu, in, out, length);
}

static long car_write(void *ctx, const uint8_t *data, size_t length)
{
    struct service111 *svc = ctx;
    return svc->ops.write(svc->ops.io_ctx, svc->car_fd, data, length);
}

/* Only authenticated video actually sent to the HU establishes media start.
 * A static map may then pause video without ending the live phone session.
 * Encryption/write/auth errors remain terminal; CTR must never be restarted. */
static int car_emit(void *ctx, const uint8_t header[RELAY111_HEADER_SIZE],
    const uint8_t *body, size_t length)
{
    struct service111 *svc = ctx;
    if (relay111_car_emit(&svc->car, header, body, length) != 0) {
        svc->failed = 1;
        return -1;
    }
    if (header[4] == 0 && svc->car.last_forwarded) {
        svc->last_frame_ms = svc_now(svc);
        ++svc->frames;
    }
    return 0;
}

/* relay111_phone_setup_response publica el puerto por callback; se guarda aqui
 * para poder devolverlo sin tocar la API ya probada de relay111. */
static int publish_capture(void *ctx, unsigned type, uint16_t port)
{
    struct service111 *svc = ctx;
    int rc = svc->publish(svc->publish_ctx, type, port);
    if (rc == 0) svc->published_port = port;
    return rc;
}

uint64_t service111_next_cid(uint64_t previous)
{
    /* 0 esta reservado por el protocolo: es el unico valor que no se usa. */
    if (previous == UINT64_MAX) return 0;
    return previous + 1;
}

int service111_watchdog_expired(const struct service111 *svc)
{
    unsigned now;
    if (!svc || svc->state != SERVICE111_ACTIVE || !svc->ops.now_ms) return 0;
    /* A valid static image is not a dead session. The observed3c bridge
     * closed at45.986s after922forwarded frames while the owner lived until
     *132.225s. After media start, EOF/errors or owner teardown close it.
     * Nonvideo reports never establish media start or renew this deadline. */
    if (svc->frames) return 0;
    now = svc->ops.now_ms(svc->ops.io_ctx);
    return (unsigned)(now - svc->last_frame_ms) >= SERVICE111_STARTUP_WATCHDOG_MS;
}

static int all_ops(const struct service111_ops *ops)
{
    return ops && ops->listen && ops->accept && ops->read && ops->write &&
           ops->close && ops->now_ms;
}

int service111_start(struct service111 *svc, unsigned type,
    void *kdf_ctx, uint64_t stream_id, relay111_derive_fn kdf,
    const uint8_t hu_key[SERVICE111_HU_KEY_SIZE], const uint8_t hu_iv[AES128CTR_BLOCK],
    int car_fd,
    uint8_t *body, uint8_t *plain, uint8_t *scratch, size_t capacity,
    uint8_t *rx, size_t rx_capacity,
    const struct service111_ops *ops,
    relay111_publish_fn publish, void *publish_ctx,
    uint16_t *port)
{
    unsigned i;
    int rc;

    if (!svc || !port) return RELAY111_BAD_FRAME;
    *port = 0;
    if (svc->state != SERVICE111_IDLE || svc->started) return RELAY111_BAD_FRAME;
    if (!all_ops(ops) || !publish) return RELAY111_BAD_FRAME;
    if (!hu_key || !hu_iv || car_fd < 0) return RELAY111_BAD_FRAME;
    if (!body || !plain || !scratch || !rx || !capacity ||
        !rx_capacity || rx_capacity > SERVICE111_MAX_RX) return RELAY111_BAD_FRAME;

    svc->ops = *ops;
    svc->publish = publish;
    svc->publish_ctx = publish_ctx;
    svc->stream_id = stream_id;
    svc->body = body;
    svc->plain = plain;
    svc->scratch = scratch;
    svc->rx = rx;
    svc->capacity = capacity;
    svc->rx_capacity = rx_capacity;
    svc->car_fd = car_fd;
    svc->listener = svc->phone_fd = -1;
    svc->state = SERVICE111_LISTENING;
    svc->started = 1;

    for (i = 0; i < sizeof(svc->hu_key); ++i) svc->hu_key[i] = hu_key[i];
    for (i = 0; i < sizeof(svc->hu_iv); ++i) svc->hu_iv[i] = hu_iv[i];
    if (aes128ctr_init(&svc->hu, svc->hu_key, svc->hu_iv) != 0) goto fail;

    if (relay111_car_init(&svc->car, scratch, capacity, hu_encrypt, svc,
                          car_write, svc) != RELAY111_OK)
        goto fail;

    rc = relay111_phone_setup_response(&svc->phone, type, kdf_ctx, stream_id, kdf,
        body, plain, capacity, car_emit, svc, io_listen, io_close, svc,
        publish_capture, svc);
    if (rc != RELAY111_OK) goto fail;

    svc->listener = svc->phone.listener;
    svc->phone.relay.forward_stats=1;
    svc->last_frame_ms = svc_now(svc);
    *port = svc->published_port;
    return RELAY111_OK;

fail:
    service111_close(svc);
    return RELAY111_OUTPUT_FAILED;
}

static enum service111_step fail_close(struct service111 *svc)
{
    svc->failed = 1;
    service111_close(svc);
    return SERVICE111_STEP_ERROR;
}

/* The existing setup owns all close/zeroization paths. Supply only a local,
 * synchronous key-copy callback; never call the OTA KDF from a fork child. */
static int copy_phone_key(void *ctx, const void *salt, size_t salt_len,
    const void *info, size_t info_len, size_t key_len, uint8_t *key)
{
    unsigned i;
    (void)salt; (void)salt_len; (void)info; (void)info_len;
    if (!ctx || !key || key_len != 32) return -1;
    for (i = 0; i < 32; ++i) key[i] = ((const uint8_t *)ctx)[i];
    return 0;
}

int service111_start_key(struct service111 *svc, unsigned type,
    uint64_t stream_id, const uint8_t phone_key[32],
    const uint8_t hu_key[SERVICE111_HU_KEY_SIZE], const uint8_t hu_iv[AES128CTR_BLOCK],
    int car_fd, uint8_t *body, uint8_t *plain, uint8_t *scratch, size_t capacity,
    uint8_t *rx, size_t rx_capacity, const struct service111_ops *ops,
    relay111_publish_fn publish, void *publish_ctx, uint16_t *port)
{
    if (!phone_key) { if (port) *port = 0; return RELAY111_BAD_FRAME; }
    return service111_start(svc, type, (void *)phone_key, stream_id, copy_phone_key,
        hu_key, hu_iv, car_fd, body, plain, scratch, capacity, rx, rx_capacity,
        ops, publish, publish_ctx, port);
}

enum service111_step service111_step(struct service111 *svc, long timeout_ms)
{
    if (!svc || svc->state == SERVICE111_IDLE || svc->state == SERVICE111_CLOSED)
        return SERVICE111_STEP_IDLE;

    if (svc->state == SERVICE111_LISTENING) {
        int fd = svc->ops.accept(svc->ops.io_ctx, svc->listener, timeout_ms);
        if (fd == -2) return SERVICE111_STEP_TIMEOUT;
        if (fd < 0) return fail_close(svc);
        if (relay111_phone_connected(&svc->phone, fd) != RELAY111_OK) {
            svc->ops.close(svc->ops.io_ctx, fd);
            return fail_close(svc);
        }
        svc->phone_fd = fd;
        svc->listener = -1;
        svc->state = SERVICE111_ACTIVE;
        svc->last_frame_ms = svc_now(svc);
        return SERVICE111_STEP_CONNECTED;
    }

    {
        long n = svc->ops.read(svc->ops.io_ctx, svc->phone_fd, svc->rx,
                               svc->rx_capacity, timeout_ms);
        int before = svc->frames;

        if (n == -2) {
            if (service111_watchdog_expired(svc)) {
                service111_close(svc);
                return SERVICE111_STEP_CLOSED;
            }
            return SERVICE111_STEP_TIMEOUT;
        }
        if (n <= 0) return fail_close(svc);
        if (relay111_phone_feed(&svc->phone, svc->rx, (size_t)n) != RELAY111_OK)
            return fail_close(svc);

        if (svc->frames != before) {
            /* Puede haber mas de una trama en el mismo read. */
            return SERVICE111_STEP_FRAME;
        }
        if (service111_watchdog_expired(svc)) {
            service111_close(svc);
            return SERVICE111_STEP_CLOSED;
        }
        return SERVICE111_STEP_IDLE;
    }
}

void service111_close(struct service111 *svc)
{
    unsigned i;
    volatile uint8_t *p;

    if (!svc) return;
    if (svc->state == SERVICE111_CLOSED) {
        svc->car_fd = -1;
        return;
    }

    /* relay111_phone_close cierra listener y conexion por io_close y borra la
     * clave ChaCha del telefono. */
    if (svc->phone.state != RELAY111_PHONE_NEW &&
        svc->phone.state != RELAY111_PHONE_CLOSED)
        relay111_phone_close(&svc->phone);
    if (svc->car_fd >= 0 && svc->ops.close)
        svc->ops.close(svc->ops.io_ctx, svc->car_fd);
    svc->car_fd = -1;
    svc->listener = svc->phone_fd = -1;

    aes128ctr_wipe(&svc->hu);
    p = svc->hu_key;
    for (i = 0; i < sizeof(svc->hu_key); ++i) p[i] = 0;
    p = svc->hu_iv;
    for (i = 0; i < sizeof(svc->hu_iv); ++i) p[i] = 0;
    svc->state = SERVICE111_CLOSED;
}
