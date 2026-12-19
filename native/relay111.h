/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef RELAY111_H
#define RELAY111_H

#include <stddef.h>
#include <stdint.h>

#define RELAY111_HEADER_SIZE 128u
#define RELAY111_TAG_SIZE 16u
#define RELAY111_MAX_BODY (4u * 1024u * 1024u)
#define RELAY111_CONFIG_CACHE_MAX 4096u

enum relay111_result {
    RELAY111_OK = 0,
    RELAY111_BAD_FRAME = -1,
    RELAY111_AUTH_FAILED = -2,
    RELAY111_OUTPUT_FAILED = -3,
    RELAY111_NONCE_EXHAUSTED = -4
};

/* open authenticates header as AAD and decrypts ciphertext to plaintext.
 * It must return zero only after verifying the complete 16-byte tag.
 * emit receives the original header (with VIDEO size adjusted to plaintext),
 * and either authenticated video or the unchanged codec configuration body.
 * The header and body are valid only during the callback. The caller must
 * encrypt VIDEO with the HU session key and handle the HU transport.
 * The callbacks and buffers must remain alive until the stream is destroyed. */
typedef int (*relay111_open_fn)(void *ctx, const uint8_t nonce[8],
    const uint8_t header[RELAY111_HEADER_SIZE], const uint8_t *ciphertext,
    size_t length, const uint8_t tag[RELAY111_TAG_SIZE], uint8_t *plaintext);
typedef int (*relay111_emit_fn)(void *ctx,
    const uint8_t header[RELAY111_HEADER_SIZE], const uint8_t *plaintext,
    size_t length);

struct relay111 {
    uint8_t header[RELAY111_HEADER_SIZE];
    uint8_t nonce[8];
    uint8_t *body;
    uint8_t *plain;
    size_t capacity;
    size_t header_used;
    size_t body_used;
    size_t body_size;
    int failed;
    relay111_open_fn open;
    relay111_emit_fn emit;
    void *open_ctx;
    void *emit_ctx;
    unsigned discarded_controls, last_control_word;
    unsigned empty_configs;
    unsigned forward_stats;
};

/* A fresh instance and fresh keys are required for each phone connection. */
int relay111_init(struct relay111 *r, uint8_t *body, uint8_t *plain,
    size_t capacity, relay111_open_fn open, void *open_ctx,
    relay111_emit_fn emit, void *emit_ctx);
/* Consumes any number of complete or fragmented frames. On error this instance
 * is terminal: close the stream and renegotiate, never reuse its nonce. */
int relay111_feed(struct relay111 *r, const uint8_t *data, size_t length);

/* Pairing key derivation contract seen in OTA 072a49a3, 0x65528..0x65578.
 * pair must be the live pairing object of the current phone session. derive
 * uses the firmware's seven-argument pairing derivation ABI. Caller retains
 * pair for the duration of the call and must not log or reuse the output key.
 * Rejects zero stream IDs, matching the stock screen setup path. This helper
 * does not bind the OTA function or prove that a 111 stream was negotiated. */
typedef int (*relay111_derive_fn)(void *pair, const void *salt, size_t salt_len,
    const void *info, size_t info_len, size_t key_len, uint8_t *key);
int relay111_derive_phone_key(void *pair, uint64_t stream_id,
    relay111_derive_fn derive, uint8_t key[32]);

/* Production adapter for the original 64x64 ChaCha20-Poly1305 stream format.
 * ctx points to the 32-byte per-connection phone key. */
int relay111_chacha64_open(void *ctx, const uint8_t nonce[8],
    const uint8_t header[RELAY111_HEADER_SIZE], const uint8_t *ciphertext,
    size_t length, const uint8_t tag[RELAY111_TAG_SIZE], uint8_t *plaintext);

/* Independent iPhone-side receiver lifecycle, not an OTA SETUP hook. The owner
 * supplies the live session pairing object and platform listener callbacks.
 * start returns a bound/listening descriptor and the port to advertise; on
 * failure it must leave no descriptor open. close is called exactly once for
 * every descriptor successfully returned or transferred to this receiver.
 * No callback may reenter the receiver; the owner serializes all operations.
 * A zero-initialized receiver is single-use, even after close or failure. A
 * fresh authenticated pairing generation and stream ID must be used to retry.
 * This implements only the ChaCha framing hypothesis checked against OTA 110;
 * it does not negotiate RTSP or establish actual type 111 compatibility. */
typedef int (*relay111_listen_fn)(void *ctx, uint16_t *port);
typedef void (*relay111_close_fn)(void *ctx, int fd);
enum relay111_phone_state {
    RELAY111_PHONE_NEW = 0, RELAY111_PHONE_LISTENING,
    RELAY111_PHONE_CONNECTED, RELAY111_PHONE_CLOSED
};
struct relay111_phone {
    struct relay111 relay;
    uint8_t key[32];
    int listener, connection;
    enum relay111_phone_state state;
    relay111_close_fn close;
    void *io_ctx;
};
/* Accepts only 111; returns the actual listening port in *port on success.
 * Buffers, callback contexts and this struct must outlive the receiver. */
int relay111_phone_setup(struct relay111_phone *phone, unsigned type,
    void *pair, uint64_t stream_id, relay111_derive_fn derive,
    uint8_t *body, uint8_t *plain, size_t capacity,
    relay111_emit_fn emit, void *emit_ctx,
    relay111_listen_fn listen, relay111_close_fn close, void *io_ctx,
    uint16_t *port);
/* SETUP response bridge: publish must append exactly one {type, dataPort}
 * descriptor atomically on success, and leave the response unchanged on error.
 * On publication failure the listener and key are destroyed. This API does
 * not install an OTA hook: response/session ownership and teardown integration
 * must be supplied and verified by the caller. */
typedef int (*relay111_publish_fn)(void *ctx, unsigned type, uint16_t port);
int relay111_phone_setup_response(struct relay111_phone *phone, unsigned type,
    void *pair, uint64_t stream_id, relay111_derive_fn derive,
    uint8_t *body, uint8_t *plain, size_t capacity,
    relay111_emit_fn emit, void *emit_ctx,
    relay111_listen_fn listen, relay111_close_fn close, void *io_ctx,
    relay111_publish_fn publish, void *response_ctx);

/* Transfer an accepted, authenticated-peer descriptor exactly once. The caller
 * validates its peer and must close it itself if this function rejects it. */
int relay111_phone_connected(struct relay111_phone *phone, int fd);
int relay111_phone_feed(struct relay111_phone *phone, const uint8_t *data, size_t length);
/* Called after EOF, error, or teardown; erases the key and closes owned fds. */
void relay111_phone_close(struct relay111_phone *phone);

/* Adapter for a single HU connection. The owner supplies a freshly initialized
 * continuous AES-CTR context and a writer for that connection. encrypt must
 * advance the context only for the video bytes supplied; config is plaintext.
 * write returns bytes written, or <= 0 on error. It must not report more than
 * requested. The scratch buffer must hold the largest plaintext video frame. */
typedef int (*relay111_encrypt_fn)(void *ctx, const uint8_t *in,
    uint8_t *out, size_t length);
typedef long (*relay111_write_fn)(void *ctx, const uint8_t *data, size_t length);
struct relay111_car {
    uint8_t *scratch;
    size_t capacity;
    relay111_encrypt_fn encrypt;
    void *encrypt_ctx;
    relay111_write_fn write;
    void *write_ctx;
    int failed;
    unsigned require_idr,have_config,have_idr,dropped,authenticated,last_forwarded;
    unsigned config_size,config_word;
    uint32_t config_geometry[6];
    uint8_t config_prefix[64];
    unsigned nal_length_bytes; /* avcC lengthSizeMinusOne: 1, 2 or 4 */
    /* Exact already-transmitted HU codec record, not encrypted video.
     * Oversized valid records still forward but disable recovery caching. */
    unsigned cached_config_size,config_replays;
    uint8_t cached_config_header[RELAY111_HEADER_SIZE];
    uint8_t cached_config_body[RELAY111_CONFIG_CACHE_MAX];
    unsigned config_records,idr_frames,forwarded_stats;
};
int relay111_car_init(struct relay111_car *car, uint8_t *scratch, size_t capacity,
    relay111_encrypt_fn encrypt, void *encrypt_ctx,
    relay111_write_fn write, void *write_ctx);
/* Pass as relay111_init's emit callback. Any encryption or write failure is
 * terminal: close this socket; do not resume or reuse its CTR context. */
/* Fresh HU header; preserves only validated dynamic geometry. No phone
 * timestamps, flags or reserved fields cross the protocol boundary. */
int relay111_car_header(uint8_t out[RELAY111_HEADER_SIZE],
    const uint8_t phone[RELAY111_HEADER_SIZE],size_t length);
int relay111_car_emit(void *ctx, const uint8_t header[RELAY111_HEADER_SIZE],
    const uint8_t *body, size_t length);

#endif
