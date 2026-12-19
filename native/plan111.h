/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Logica pura del canal 111: etiquetas del KDF y direccion del peer.
 *
 * Sin libc y sin syscalls: se compila igual para el PC y para el ARM926, y por
 * eso se puede probar entera en el host (native/test_plan111.c).
 *
 * Las etiquetas estan verificadas contra el OTA
 * 072a49a35ef94668f379f65b9fd39a7c; la decodificacion del sockaddr se
 * comprueba por separado con datos sinteticos:
 *
 *  - etiquetas: 0x73e84 las construye con asprintf("%s%llu") a partir de los
 *    literales de 0xe68a8/0xe68b9, y 0x73d9c/0x2b884 hashean
 *    SHA512(etiqueta || base) y copian 16 B.  El CID es el del SETUP de ese
 *    flujo, en decimal, sin recortar (ver native/f1_kdf.py).
 *
 *  - peer: decodifica un sockaddr suministrado por el llamante. El OTA usa
 *    getpeername mediante 0xa65ac; no se ha demostrado que 0x13bca0 sea un
 *    peer ni la propiedad de la conexion durante la sesion del relay.
 */
#ifndef PLAN111_H
#define PLAN111_H

#include <stddef.h>
#include <stdint.h>

#define PLAN111_KEY_PREFIX "AirPlayStreamKey"
#define PLAN111_IV_PREFIX  "AirPlayStreamIV"
#define PLAN111_SA_SIZE 28u

/* Direccion del peer ya decodificada. */
struct plan111_ep {
    uint8_t family;        /* 2 = IPv4, 10 = IPv6 */
    uint8_t addr[16];      /* 4 B usados en IPv4; 16 en IPv6 */
    uint32_t scope;        /* solo IPv6 (id de interfaz) */
    uint16_t port;         /* en orden de host */
};

/* Escribe "AirPlayStreamKey<cid>" en key y "AirPlayStreamIV<cid>" en iv.
 * Devuelve 0, o -1 si el CID es 0 (el OTA rechaza el flujo 0) o no cabe. */
int plan111_labels(uint64_t cid, char *key, size_t key_cap,
    char *iv, size_t iv_cap);

/* Decodifica un sockaddr de al menos 16 B en IPv4 o 28 B en IPv6. Devuelve 0
 * si la familia es IPv4 o IPv6, la direccion no es nula y el puerto no es 0;
 * -1 en cualquier otro caso (familia 0, AF_UNIX, direccion 0.0.0.0, etc.).
 * La procedencia debe validarla el llamante. */
int plan111_peer(const void *sa, size_t size, struct plan111_ep *out);

/* Publicacion del flujo 111 en la respuesta del SETUP.
 *
 * Es la secuencia del stock para el 110 (0x6d1f8..0x6d4e0): crear una entrada
 * vacia, poner type y dataPort, anadirla al array `streams` de la RESPUESTA y
 * soltar la referencia local.  Las operaciones se inyectan para poder probar el
 * orden y los fallos en el PC y enchufar en el aparato las direcciones reales:
 *
 *   0x83568  (0, capacidad, keycb, valcb)        -> dict tipo 5
 *   0x9470c  (lo, hi)                             -> CFNumber +1
 *   0x836dc  (dict, clave, valor)                 -> 0 ok / negativo
 *   0x652d4  (respuesta, entrada)                 -> 0 ok
 *   0x82c78  CFRelease
 *
 * NO se usa 0x96b00: crea el numero, llama a 0x836dc y devuelve 0 aunque el set
 * falle (0x96b78 `mov r0,#0`), asi que no permite saber si type/dataPort
 * quedaron escritos.  Aqui se compone la misma secuencia y se propaga el
 * estado real de 0x836dc antes de publicar nada.
 *
 * key_cb/value_cb son los bloques de callbacks del dict de salida
 * (0x1341d4 / 0x1341e8 en el OTA); con ellos el dict retiene clave y valor.
 */
struct plan111_fw {
    void *(*new_dict)(void *alloc, int capacity, const void *key_cb,
        const void *value_cb);
    void *(*number)(unsigned lo, unsigned hi);
    int (*set)(void *dict, const void *key, void *value);
    int (*append)(void *response, void *entry);
    void (*release)(void *obj);
    const void *key_cb;
    const void *value_cb;
};

/* Devuelve 0 si la entrada quedo publicada, -1 si no se pudo (y en ese caso la
 * respuesta no se toca).  La entrada clonada se libera siempre, una vez. */
int plan111_publish(const struct plan111_fw *fw, void *response,
    void *stream_dict, unsigned type, unsigned port,
    const void *type_key, const void *port_key);

/* Validador aislado de la respuesta del SETUP 111. No envia ninguna peticion.
 * Los callbacks son funciones CFL del OTA; parse devuelve un objeto retenido.
 * Solo publica el puerto tras validar todo el plist y encontrar un unico 111. */
struct plan111_response_fw {
    void *(*parse)(const void *data, unsigned len, int *status);
    unsigned (*array_type)(void);
    unsigned (*dict_type)(void);
    void *(*get_typed)(void *dict, const void *key, unsigned type, int *status);
    unsigned (*array_count)(void *array);
    void *(*array_at)(void *array, unsigned index, unsigned type, int *status);
    uint64_t (*get_int)(void *dict, const void *key, int *status);
    void (*release)(void *obj);
};

int plan111_response_port(const struct plan111_response_fw *fw,
    const void *data, unsigned len, const void *streams_key,
    const void *type_key, const void *port_key, unsigned *port);

/* DESCARTADO: el despacho inline NO es seguro frente a la recepcion.
 *
 * Auditoria de concurrencia sobre el OTA 072a49a35ef94668f379f65b9fd39a7c
 * (docs/FASE2_SETUP_111.md, "Auditoria de concurrencia del despacho inline"):
 * 0xa6040 escribe conn+0x49c/+0x4a0 y entra en 0xa53fc sin cerrojo, y el
 * bombeo 0xa616c hace lo mismo desde un worker del pool (cadena 0xa1900 ->
 * 0x9fec8 -> 0x9fb54 -> 0xa058c -> 0x9fe8c -> 0xa616c -> 0xa53fc). Los dos
 * mutex de DispatchLite se sueltan antes del callback (0x9fc90 y 0xa0638) y
 * 0xa4c18 no es atomico: hay push perdido, doble entrega y doble liberacion.
 * Esta primitiva NO debe conectarse al build del dongle; se conserva solo
 * como pieza experimental para el harness de emulacion.
 *
 * Contrato original, superado por la auditoria: el llamante prepara y posee el
 * mensaje/RTSP. start, el completion interno, expire y reset debian ejecutarse
 * bajo el MISMO cerrojo externo, con ctx, fw y mensaje conservados hasta que
 * llegue el completion; nunca se libera ni se reutiliza un contexto pendiente
 * o caducado. Solo existia la via de despacho en el hilo llamante: la cola de
 * despacho del OTA (0xa1900/0x9fec8) no se usa. El contrato era ademas
 * contradictorio: el completion de otro hilo toma ese cerrojo mientras start lo
 * suelta para despachar, y la lectura de state tras dispatch queda fuera del
 * cerrojo. */
struct plan111_queue_fw {
    const struct plan111_response_fw *response;
    const void *streams_key, *type_key, *port_key;
    /* Despacho en el hilo llamante: debe ser el job stock 0xa6040 (recibe el
     * mensaje, lo enlaza en la cola de su conexion y arranca el transporte). */
    void (*dispatch)(void *message);
    void (*retain)(void *object);
    void (*release)(void *object);
    int (*connection_state)(const void *connection);
};
struct plan111_queue {
    const struct plan111_queue_fw *fw;
    void *message;
    unsigned state; /* 0 libre, 1 pendiente, 2 exito, 3 fallo, 4 caducado pendiente, 5 caducado drenado */
    unsigned port;
    int error;
};
/* DESCARTADO (ver el comentario de la primitiva arriba): no conectar al
 * dongle. Se mantiene para el harness, que lo ejecuta en ARM aislado.
 *
 * Ejecuta `dispatch` (0xa6040) en el hilo llamante y NO usa la cola de
 * despacho ni crea hilos. Devuelve
 * 0 = mensaje enlazado en la cola de la conexion y completion posible;
 * 1 = el completion ya se ejecuto dentro del despacho (ver state/error);
 * -1 = nada se transfirio, no hay callback y no se retuvo nada.
 * Al retornar 0 no existe fase incierta: la entrega la realizo esta llamada.
 * El cerrojo externo solo cubre start (validacion), el completion, expire y reset;
 * `dispatch` no debe llamarse con el cerrojo tomado porque puede ejecutar el
 * completion en linea. La cancelacion de un mensaje ya despachado exige
 * abortar la conexion propia, que es terminal para todas sus peticiones. */
int plan111_queue_start_inline(struct plan111_queue *ctx,
    const struct plan111_queue_fw *fw, void *connection, void *message);
int plan111_queue_expire(struct plan111_queue *ctx);
int plan111_queue_reset(struct plan111_queue *ctx);

/* Strict native response framing; output is unchanged on failure. */
int plan111_reply_headers(const char *header,unsigned length,unsigned expected_cseq,
    unsigned body_length,unsigned *header_length);

#endif
