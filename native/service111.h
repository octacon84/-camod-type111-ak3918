/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Servicio de transporte type 111 del AK3918, en una sola pieza testeable.
 *
 * Une lo que ya estaba probado por separado:
 *   - relay111: framing de 128 B, ChaCha20-Poly1305 del telefono y adaptador
 *     AES-CTR del coche;
 *   - relay111_phone: SETUP del telefono, clave por sesion y listener propio;
 *   - aes128ctr: cifrado del tramo dongle -> coche.
 *
 * Y anade lo que faltaba:
 *   - claves del coche por sesion (key/IV de 16 B que el integrador toma de la
 *     sesion viva del propio OTA, nunca del V851);
 *   - plazo de arranque sin video; cierre por EOF/error o fin de sesion;
 *   - bucle de eventos con tiempo inyectado, sin hilos: se prueba entero en el
 *     PC y se ejecuta igual en el ARM con sockets reales.
 *
 * El 110 no aparece por ninguna parte: este modulo no comparte sockets, claves
 * ni estado con el, y cerrar el 111 no toca nada fuera de `struct service111`.
 */
#ifndef SERVICE111_H
#define SERVICE111_H

#include "aes128ctr.h"
#include "relay111.h"

/* Bounded wait for the first authenticated/forwarded video frame. Codec and
 * nonvideo reports cannot renew it. After media starts a static image may
 * pause video; the owner session, EOF and errors determine channel lifetime. */
#define SERVICE111_STARTUP_WATCHDOG_MS 8000u
#define SERVICE111_HU_KEY_SIZE 16u
#define SERVICE111_MAX_RX 4096u

/* Transporte inyectado.  Todo descriptor que devuelve listen/accept es
 * propiedad del servicio y se cierra con close exactamente una vez. */
struct service111_ops {
    /* Devuelve el descriptor en escucha y el puerto real en *port. */
    int (*listen)(void *ctx, uint16_t *port);
    /* -2 = sin conexion en el plazo; -1 = error; >=0 = descriptor aceptado. */
    int (*accept)(void *ctx, int listener, long timeout_ms);
    /* >0 bytes, 0 = EOF, -1 = error, -2 = plazo agotado. */
    long (*read)(void *ctx, int fd, void *buf, size_t len, long timeout_ms);
    /* Devuelve bytes escritos (>0) o <= 0 en error.  No puede pasar de len. */
    long (*write)(void *ctx, int fd, const void *buf, size_t len);
    void (*close)(void *ctx, int fd);
    unsigned (*now_ms)(void *ctx);
    void *io_ctx;
};

enum service111_state {
    SERVICE111_IDLE = 0, SERVICE111_LISTENING, SERVICE111_ACTIVE, SERVICE111_CLOSED
};

enum service111_step {
    SERVICE111_STEP_IDLE = 0,     /* nada en este plazo                     */
    SERVICE111_STEP_CONNECTED,    /* el telefono acaba de conectar          */
    SERVICE111_STEP_FRAME,        /* trama autenticada reenviada al coche   */
    SERVICE111_STEP_TIMEOUT,      /* plazo agotado sin datos                */
    SERVICE111_STEP_CLOSED,       /* vencio el plazo de arranque            */
    SERVICE111_STEP_ERROR         /* EOF, error de E/S o trama no valida    */
};

struct service111 {
    struct relay111_phone phone;
    struct relay111_car car;
    struct aes128ctr hu;
    struct service111_ops ops;
    relay111_publish_fn publish;
    void *publish_ctx;
    uint8_t hu_key[SERVICE111_HU_KEY_SIZE];
    uint8_t hu_iv[AES128CTR_BLOCK];
    uint8_t *body, *plain, *scratch, *rx;
    size_t capacity, rx_capacity;
    uint64_t stream_id;
    unsigned last_frame_ms;
    uint16_t published_port;
    int listener, phone_fd, car_fd;
    int frames, failed, started;
    enum service111_state state;
};

/* CID propio del 111: nunca 0 y nunca el de la sesion anterior.  Sustituye al
 * CID fijo del SETUP experimental.  Devuelve 0 si no queda espacio. */
uint64_t service111_next_cid(uint64_t previous);

/* Arranca el canal: deriva la clave del telefono con el KDF del OTA, monta el
 * relay, abre el listener y publica {111, dataPort} en la respuesta.
 *
 *   kdf / kdf_ctx : derivacion del firmware y pairing de la sesion telefonica
 *                   actual (relay111_derive_fn).
 *   hu_key/hu_iv : clave e IV AES-128 del tramo al coche, de ESTA sesion.
 *   car_fd       : conexion ya abierta al dataPort 111 concedido por el coche.
 *
 * `svc` debe estar a cero (uso unico).  Devuelve 0 y deja el puerto en *port. */
int service111_start(struct service111 *svc, unsigned type,
    void *kdf_ctx, uint64_t stream_id, relay111_derive_fn kdf,
    const uint8_t hu_key[SERVICE111_HU_KEY_SIZE], const uint8_t hu_iv[AES128CTR_BLOCK],
    int car_fd,
    uint8_t *body, uint8_t *plain, uint8_t *scratch, size_t capacity,
    uint8_t *rx, size_t rx_capacity,
    const struct service111_ops *ops,
    relay111_publish_fn publish, void *publish_ctx,
    uint16_t *port);

/* Same single-use receiver, using a key already derived by the session owner.
 * No pairing/firmware callback runs here. This is the entry for a fork child:
 * the parent must derive from its live retained session before fork, pass only
 * these key bytes, and wipe its temporary copy. The key is copied synchronously;
 * this function does not retain phone_key. It does not authenticate a session. */
int service111_start_key(struct service111 *svc, unsigned type,
    uint64_t stream_id, const uint8_t phone_key[32],
    const uint8_t hu_key[SERVICE111_HU_KEY_SIZE], const uint8_t hu_iv[AES128CTR_BLOCK],
    int car_fd, uint8_t *body, uint8_t *plain, uint8_t *scratch, size_t capacity,
    uint8_t *rx, size_t rx_capacity, const struct service111_ops *ops,
    relay111_publish_fn publish, void *publish_ctx, uint16_t *port);

/* Un paso del bucle: acepta, lee lo que haya, alimenta el relay y aplica el
 * freno.  Devuelve que ha pasado. */
enum service111_step service111_step(struct service111 *svc, long timeout_ms);

/* Cierra el 111 (telefono, listener y socket del coche), borra claves y marca
 * el servicio como CLOSED.  Idempotente.  No toca el 110. */
void service111_close(struct service111 *svc);

/* 1 si vence el arranque sin ningun video autenticado/reenviado. */
int service111_watchdog_expired(const struct service111 *svc);

#endif
