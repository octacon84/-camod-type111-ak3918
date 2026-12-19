/* SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Canal 111 en el sdDongle del AK3918 (OTA 072a49a35ef94668f379f65b9fd39a7c).
 *
 * Perfil nativo experimental actual: hu_native111.h negocia el HU111 y
 * bridge_native111.h vincula una unica concesion viva al SETUP del telefono.
 * bridge111.native.on es independiente y esta apagado por defecto; exige
 * hu111.native.on y la captura. Sin concesion no conserva el segundo display.
 * El CID del telefono deriva ChaCha; el CID propio del HU deriva AES. No se
 * leen car111.port/cid en este perfil. La derivacion se hace ANTES de fork y
 * el hijo solo usa syscalls y C puro. Las pruebas locales no demuestran que
 * iOS solicite111 ni que haya imagen real en el cuadro.
 *
 * El camino legacy inferior queda solo para el banco TYPE111_BENCH_PEER.
 * Sus comentarios describen ese borde historico, no el perfil nativo actual.
 * El relay (framing, ChaCha del
 * telefono, AES del coche, freno de 2 s) ya esta probado en el PC en
 * service111/relay111/chacha64/aes128ctr; aqui se enchufa a las funciones
 * reales del OTA, todas verificadas por desensamblado:
 *
 *   1. SETUP del telefono.  Se engancha 0x6d5f8, la rama de tipos no
 *      soportados de _ScreenSetup (0x6a610), donde r0=tipo, r4=sesion y
 *      r6=diccionario del flujo.  La respuesta vive en [sp+0x20] del marco de
 *      _ScreenSetup y se entrega al llamante en 0x6d770.
 *
 *   2. CID del telefono.  Se lee del propio diccionario del flujo con
 *      0x943cc(dict, CFSTR(streamConnectionID), NULL), la misma funcion que usa el
 *      camino del 110 en 0x6d2a4.  Es la sal del KDF del telefono y la
 *      etiqueta del AES del coche; NO se inventa un CID: reutilizarlo o
 *      generarlo rompe el descifrado y reutiliza keystream.
 *
 *   3. Clave/IV del coche.  0x2b884(base, 16, etiquetaClave, n, etiquetaIV, n,
 *      &clave, &iv) = SHA512(etiqueta||base)[:16] para clave e IV, con base =
 *      sessionAesKey (0x13a800).  La formula esta verificada ejecutando esa
 *      misma rutina en Unicorn (native/f1_kdf.py, 40 casos).  sessionAesIV no
 *      se usa para nada.
 *
 *   4. Peer del coche. No se ha identificado una fuente segura con ciclo de
 *      vida de sesion demostrado; 0x13bca0 no esta respaldado por el OTA.
 *      Mientras no exista, el relay falla cerrado y no publica un puerto.
 *      Solo el build de banco (-DTYPE111_BENCH_PEER) sustituye esta puerta
 *      por un doble que devuelve 0; ese define no se compila en el .so del
 *      dongle y el candidato real sigue devolviendo -1.
 *
 *   5. Publicacion del puerto.  No se escribe a mano en el diccionario de la
 *      peticion: se crea una entrada vacia con 0x83568(0, 0, keycb, valcb) y
 *      los bloques de callbacks del OTA, se le ponen type y dataPort con
 *      0x9470c + 0x836dc (comprobando el estado del set, que 0x96b00 descarta)
 *      y se anade al array `streams` de la RESPUESTA con
 *      0x652d4(respuesta, entrada), igual que el stock en 0x6d4e0 para el 110.
 *      0x82e10 no sirve aqui: crea un array (tipo 1), no una copia del dict.
 *
 *   6. Cierre.  Se mantiene el enganche en 0x60a20 (cierre del screen 110):
 *      solo suelta el cerrojo y recoge hijos.  No convierte un teardown del 111
 *      en uno total ni toca el 110.
 *
 * Lo que ESTE fichero todavia no hace, y por que:
 *   - pedir un 111 al coche.  El SETUP que la app manda al HU se construye en
 *     0x2f9f8 como un unico flujo 110 y el manejador de la respuesta
 *     (0x2ec7c/0x2edcc) descarta todo lo que no sea 110.  Anadir el 111 al
 *     coche exige cambiar la forma del mensaje y saber si el HU acepta un
 *     segundo flujo; no se adivina.  Mientras tanto, el relay solo se monta si
 *     existen /usr/data/diag/car111.port y /usr/data/diag/car111.cid, que es
 *     el contrato con esa fase.
 *
 * Se arma con /usr/data/diag/type111.on; /usr/data/diag/type111.off siempre
 * gana.  Antes de parchear se comprueban todas las anclas; si una no coincide
 * no se escribe ni un byte.
 */
#include "service111.h"
#include "io111.h"
#include "plan111.h"

#ifndef BUILD_TAG
#define BUILD_TAG "dev"
#endif

typedef unsigned int u32;
typedef unsigned int usize;

#define SYS_write      4
#define SYS_open       5
#define SYS_close      6
#define SYS_read       3
#define SYS_pipe      42
#define SYS_fork       2
#define SYS_kill      37
#define SYS_waitpid  114
#define SYS_exit       1
#define SYS_getpid    20
#define SYS_getppid   64
#define SYS_readlink  85
#define SYS_mprotect 125
#define SYS_poll     168
#define SYS_prctl    172
#define SYS_mmap2    192
#define SYS_mincore  219

/* Pagina de stubs fija: el .so carga en 0xb6f..., a 3 GB del .text de la app,
 * asi que un `b` no llega.  Se reserva una pagina RWX a 7,9 MB del objetivo
 * (dentro de +-32 MB) con dos saltos absolutos.  La sonda f1 usaba la misma
 * direccion; cuando f1 esta armado no se puede usar y el 111 se retira. */
#define STUB_VA      0x00800000u
#define STUB_SETUP   0x00800000u
#define STUB_TEARDN  0x00800010u
#define STUB_FLOW    0x00800020u
#define STUB_APPEND  0x00800030u

#define SIGTERM 15
#define SIGKILL  9

#define PR_SET_PDEATHSIG 1

#define LOGPATH    "/usr/data/diag/type111.log"
#define ARMEDPATH  "/usr/data/diag/type111.on"
#define OFFPATH    "/usr/data/diag/type111.off"
#define PORTPATH   "/usr/data/diag/car111.port"
#define CIDPATH    "/usr/data/diag/car111.cid"

/* --- anclas del OTA 072a49a35ef94668f379f65b9fd39a7c --------------------- */
#define SETUP_VA        0x0006d5f8u
#define SETUP_W0        0xe59b3000u   /* ldr r3, [fp]        */
#define SETUP_W1        0xe3530032u   /* cmp r3, #0x32       */
#define SETUP_W2        0xcafff5c2u   /* bgt 0x6ad10         */
#define SETUP_FAIL      0x0006ad10u
#define SETUP_CONT      0x0006d604u
#define TEARDOWN_VA     0x00060a20u
#define TEARDOWN_W0     0xe92d4030u   /* push {r4,r5,lr}     */
#define TEARDOWN_CONT   0x00060a24u

/* Despacho de _ScreenSetup: una vez por CADA flujo del SETUP del telefono.
 * r0 = tipo del flujo, r4 = sesion, r6 = diccionario del flujo.  Aqui se anota
 * el tipo y el streamConnectionID que trae; luego el stock salta al manejador
 * del tipo (110 -> 0x6d1a4, resto -> 0x6d5f8). */
#define FLOW_VA         0x0006ad9cu
#define FLOW_W0         0xe2403064u   /* sub r3, r0, #0x64   */
#define FLOW_CONT       0x0006ada0u   /* str r0, [sp,#0x34]  */

/* Publicacion: cada entrada que se anade al array `streams` de la respuesta
 * pasa por aqui (r0 = respuesta, r1 = entrada con type/dataPort).  Es el punto
 * donde el 110 del stock y el 111 propio quedan vistos por igual. */
#define APPEND_VA       0x000652d4u
#define APPEND_W0       0xe92d43f0u   /* push {r4-r9, lr}    */
#define APPEND_W1       0xe59f50d0u   /* ldr r5, [pc,#0xd0]  */
#define APPEND_CONT     0x000652d8u   /* NO 0x652dc: el ldr es pc-relativo */

/* Respuesta de _ScreenSetup dentro de su marco (sp apunta al marco). */
#define SCREEN_RESPONSE_OFF 0x20u

/* --- funciones del firmware (ET_EXEC, direcciones fijas) ----------------- */
#define FW_GET_U64       0x000943ccu  /* (dict, "clave", int*) -> u64 r0:r1  */
#define FW_NEW_DICT      0x00083568u  /* (0, 0, keycb, valcb) -> dict tipo 5 */
#define FW_NEW_NUMBER    0x0009470cu  /* (lo, hi) -> CFNumber +1             */
#define FW_SET_VALUE     0x000836dcu  /* (dict, clave, valor) -> 0 ok        */
#define FW_APPEND_STREAM 0x000652d4u  /* (respuesta, entrada) -> 0           */
#define FW_RELEASE       0x00082c78u
#define FW_DERIVE        0x0002b884u  /* SHA512(etiqueta||base)[:16] x2      */
#define KDF_VA           0x000bb70cu  /* KDF del pairing del telefono        */

#define CF_KEY_CID       0x000f6475u  /* objeto CFL "streamConnectionID"     */
#define CF_KEY_TYPE      0x000f32c3u  /* objeto CFL "type"                   */
#define CF_KEY_DATAPORT  0x000f6416u  /* objeto CFL "dataPort"               */
#define DICT_KEY_CB      0x001341d4u  /* kCFTypeDictionaryKeyCallBacks       */
#define DICT_VAL_CB      0x001341e8u  /* kCFTypeDictionaryValueCallBacks     */
#define SESSION_AES_KEY  0x0013a800u
#define SESSION_PAIR_OFF 0x3ecu

/* 3 bounded 256-KiB buffers, below the observed 27-MiB free RAM. A larger
 * declared frame is rejected; this is not evidence of the real 111 sizes. */
#define IO_CAPACITY 0x40000u
#define PUBLISH_WAIT_MS 300

typedef unsigned long long (*get_u64_fn)(void *dict, const char *key, int *err);
/* key is an OTA CFL object, NOT a normal C string. CF_KEY_* include the
 * eight-byte tagged object header. Tested with the actual native dictionary. */
typedef void *(*new_dict_fn)(void *alloc, int capacity, const void *key_cb,
    const void *value_cb);
typedef void *(*number_fn)(unsigned lo, unsigned hi);
typedef int (*set_value_fn)(void *dict, const void *key, void *value);
typedef int (*append_stream_fn)(void *response, void *entry);
typedef void (*release_fn)(void *obj);
typedef void (*derive_fn)(const void *base, unsigned base_len,
    const char *klabel, unsigned klen, const char *ivlabel, unsigned ivlen,
    void *out_key, void *out_iv);

static uint8_t g_body[IO_CAPACITY], g_plain[IO_CAPACITY];
static uint8_t g_scratch[IO_CAPACITY], g_rx[SERVICE111_MAX_RX];
/* Clave/IV del coche de ESTA sesion; el hijo las hereda con el fork. */
static uint8_t g_car_key[16], g_car_iv[16];
static int g_armed, g_busy, g_child;
/* Sesion duena del relay y aviso de teardown.  El cierre del screen y el
 * SETUP pueden venir de hilos distintos: el cerrojo es un `swp` de ARMv5 y
 * NUNCA se espera por el (si esta tomado, se falla cerrado). */
static void *g_session;
static volatile int g_teardown;
static volatile int g_state_lock;

/* Ultimo CID visto por tipo en el SETUP del telefono.  La entrada publicada
 * solo lleva type/dataPort, asi que el CID se empareja por tipo al publicar. */
#define MAX_FLOWS 8
static struct { unsigned type; unsigned long long cid; } g_flows[MAX_FLOWS];

static int sys5(int n, int a, int b, int c, int d, int e)
{
    register int r0 __asm__("r0") = a;
    register int r1 __asm__("r1") = b;
    register int r2 __asm__("r2") = c;
    register int r3 __asm__("r3") = d;
    register int r4 __asm__("r4") = e;
    register int r7 __asm__("r7") = n;
    __asm__ volatile("svc 0" : "+r"(r0)
                     : "r"(r1), "r"(r2), "r"(r3), "r"(r4), "r"(r7) : "memory");
    return r0;
}
static int sys1(int n, int a) { return sys5(n, a, 0, 0, 0, 0); }
static int sys3(int n, int a, int b, int c) { return sys5(n, a, b, c, 0, 0); }

/* mmap2 necesita seis argumentos. */
static int sys6(int n, int a, int b, int c, int d, int e, int f)
{
    register int r0 __asm__("r0") = a;
    register int r1 __asm__("r1") = b;
    register int r2 __asm__("r2") = c;
    register int r3 __asm__("r3") = d;
    register int r4 __asm__("r4") = e;
    register int r5 __asm__("r5") = f;
    register int r7 __asm__("r7") = n;
    __asm__ volatile("svc 0" : "+r"(r0)
                     : "r"(r1), "r"(r2), "r"(r3), "r"(r4), "r"(r5), "r"(r7)
                     : "memory");
    return r0;
}

/* Cerrojo de estado: `swp` existe en ARMv5 y no necesita libc.  Es un
 * try-lock: esperar aqui pararia el hilo de la app (SCHED_FIFO) y podria
 * bloquear al que lo tiene.  Si esta tomado, la operacion se descarta. */
static int state_trylock(void)
{
    int old, one = 1;
    __asm__ volatile("swp %0, %1, [%2]"
                     : "=&r"(old) : "r"(one), "r"(&g_state_lock) : "memory");
    return old == 0;
}

static void state_unlock(void)
{
    int old, zero = 0;
    __asm__ volatile("swp %0, %1, [%2]"
                     : "=&r"(old) : "r"(zero), "r"(&g_state_lock) : "memory");
    (void)old;
}

/* Recoge el hijo si ya termino.  Con wait_ms > 0 sondea sin bloquear; nunca
 * espera indefinidamente a un hijo que no muere. */
static int reap_pid(int pid, int wait_ms)
{
    int waited = 0, r;
    if (pid <= 0) return 1;
    for (;;) {
        r = sys3(SYS_waitpid, pid, 0, 1 /*WNOHANG*/);
        if (r == pid || r < 0) return 1;
        if (waited >= wait_ms) return 0;
        sys3(SYS_poll, 0, 0, 10);       /* dormir 10 ms sin fds */
        waited += 10;
    }
}

/* Termina y recoge un relay.  SIGTERM primero; si heredo una mascara que lo
 * bloquea, SIGKILL garantiza que no quede un proceso con el socket del coche
 * ni con el listener del 111. */
static void stop_pid(int pid)
{
    if (pid <= 0) return;
    if (!reap_pid(pid, 0)) {
        sys3(SYS_kill, pid, SIGTERM, 0);
        if (!reap_pid(pid, 50)) {
            sys3(SYS_kill, pid, SIGKILL, 0);
            if (!reap_pid(pid, 0))
                sys3(SYS_waitpid, pid, 0, 0);   /* SIGKILL no se bloquea */
        }
    }
}

static void stop_child_locked(void)
{
    stop_pid(g_child);
    g_child = 0;
    g_busy = 0;
    g_session = 0;
}

/* El hijo NO puede conservar los descriptores de la app: un duplicado del
 * socket 110 o del listener RTSP mantendria viva la sesion aunque la app
 * cierre su copia, y cambiaria el ciclo de vida de CarPlay.  Solo se queda el
 * extremo de la tuberia por el que publica su puerto; 0-2 siguen para el log. */
__attribute__((noinline, used)) static void child_sanitize(int keep)
{
    int fd;
    for (fd = 3; fd < 256; ++fd)
        if (fd != keep) sys1(SYS_close, fd);
    sys6(SYS_prctl, PR_SET_PDEATHSIG, SIGKILL, 0, 0, 0, 0);
    if (sys1(SYS_getppid, 0) == 1) sys1(SYS_exit, 1);
}

static char *put(char *p, const char *s) { while (*s) *p++ = *s++; return p; }
static char *puthex(char *p, unsigned v)
{
    static const char hx[] = "0123456789abcdef";
    int i;
    *p++ = '0'; *p++ = 'x';
    for (i = 28; i >= 0; i -= 4) *p++ = hx[(v >> i) & 15];
    return p;
}
/* CID completo (64 bits).  Se parte en dos mitades de 32 para no meter
 * desplazamientos variables de 64 bits, que serian una libcall. */
static char *puthex64(char *p, unsigned long long v)
{
    static const char hx[] = "0123456789abcdef";
    unsigned hi = (unsigned)(v >> 32);
    unsigned lo = (unsigned)v;
    int i;
    *p++ = '0'; *p++ = 'x';
    if (hi) for (i = 28; i >= 0; i -= 4) *p++ = hx[(hi >> i) & 15];
    for (i = 28; i >= 0; i -= 4) *p++ = hx[(lo >> i) & 15];
    return p;
}
static unsigned slen(const char *s) { unsigned n = 0; while (s[n]) ++n; return n; }

static void write_log(const char *buf, int len)
{
#ifdef TYPE111_QUIET
    return;
#endif
    int fd = sys3(SYS_open, (int)LOGPATH, 0x441, 0644);
    if (fd < 0) return;
    sys3(SYS_write, fd, (int)buf, len);
    sys1(SYS_close, fd);
}

static void log2(const char *a, unsigned v, const char *b, unsigned w)
{
#ifdef TYPE111_QUIET
    return;
#endif
    char buf[192];
    char *p = put(buf, "TYPE111 ");
    p = put(p, a);
    if (v != 0xffffffffu) p = puthex(p, v);
    if (b) { p = put(p, b); if (w != 0xffffffffu) p = puthex(p, w); }
    *p++ = '\n';
    write_log(buf, (int)(p - buf));
}
static void log1(const char *a)
{
#ifdef TYPE111_QUIET
    return;
#endif
    char buf[160];
    char *p = put(buf, "TYPE111 ");
    p = put(p, a);
    *p++ = '\n';
    write_log(buf, (int)(p - buf));
}

/* --- traza del SETUP: un renglon por flujo y otro por flujo publicado ------ */

static void flows_clear(void)
{
    int i;
    for (i = 0; i < MAX_FLOWS; ++i) { g_flows[i].type = 0; g_flows[i].cid = 0; }
}

static void flow_remember(unsigned type, unsigned long long cid)
{
    int i, empty = -1;
    for (i = 0; i < MAX_FLOWS; ++i) {
        if (g_flows[i].type == type) { g_flows[i].cid = cid; return; }
        if (g_flows[i].type == 0 && empty < 0) empty = i;
    }
    if (empty >= 0) {
        g_flows[empty].type = type;
        g_flows[empty].cid = cid;
    }
}

static unsigned long long flow_cid(unsigned type)
{
    int i;
    for (i = 0; i < MAX_FLOWS; ++i)
        if (g_flows[i].type == type) return g_flows[i].cid;
    return 0;
}

/* Hook del despacho de _ScreenSetup (0x6ad9c).  Se llama una vez por flujo,
 * ANTES de que el stock decida si lo soporta.  No altera nada: el trampolin
 * rehace `sub r3,r0,#0x64` y sigue en 0x6ada0. */
__attribute__((used)) static void type111_flow(unsigned type, void *session, void *dict)
{
    unsigned long long cid = 0;
    char buf[160];
    char *p;

    (void)session;
    if (!g_armed) return;
    if (dict && type >= 100 && type <= 0x7f)
        cid = ((get_u64_fn)FW_GET_U64)(dict, (const char *)CF_KEY_CID, 0);
    flow_remember(type, cid);

    p = put(buf, "TYPE111 SETUP flujo type=");
    p = puthex(p, type);
    p = put(p, " cid=");
    p = puthex64(p, cid);
    *p++ = '\n';
    write_log(buf, (int)(p - buf));
}

/* Hook de 0x652d4: la entrada ya tiene type y dataPort.  Aqui se ve el puerto
 * que se publica de verdad, tanto en el 110 del stock como en el 111 propio. */
__attribute__((used)) static void type111_published(void *entry)
{
    unsigned type, port;
    unsigned long long cid;
    char buf[160];
    char *p;

    if (!g_armed || !entry) return;
    type = (unsigned)((get_u64_fn)FW_GET_U64)(entry, (const char *)CF_KEY_TYPE, 0);
    port = (unsigned)((get_u64_fn)FW_GET_U64)(entry, (const char *)CF_KEY_DATAPORT, 0);
    cid = flow_cid(type);

    p = put(buf, "TYPE111 PUBLICADO type=");
    p = puthex(p, type);
    p = put(p, " cid=");
    p = puthex64(p, cid);
    p = put(p, " port=");
    p = puthex(p, port);
    *p++ = '\n';
    write_log(buf, (int)(p - buf));
}

static int exists(const char *path)
{
    int fd = sys3(SYS_open, (int)path, 0, 0);
    if (fd < 0) return 0;
    sys1(SYS_close, fd);
    return 1;
}

/* Numero de un fichero de una linea: decimal o 0x...  Devuelve 0 si falta. */
static unsigned long long read_num_file(const char *path)
{
    char b[32];
    int fd, n, i = 0, hex = 0;
    unsigned long long v = 0;

    fd = sys3(SYS_open, (int)path, 0, 0);
    if (fd < 0) return 0;
    n = sys3(SYS_read, fd, (int)b, (int)sizeof(b) - 1);
    sys1(SYS_close, fd);
    if (n <= 0) return 0;
    if (n > 2 && b[0] == '0' && (b[1] == 'x' || b[1] == 'X')) { hex = 1; i = 2; }
    for (; i < n; ++i) {
        unsigned d;
        if (!hex && b[i] >= '0' && b[i] <= '9') d = (unsigned)(b[i] - '0');
        else if (hex && b[i] >= '0' && b[i] <= '9') d = (unsigned)(b[i] - '0');
        else if (hex && b[i] >= 'a' && b[i] <= 'f') d = (unsigned)(b[i] - 'a' + 10);
        else if (hex && b[i] >= 'A' && b[i] <= 'F') d = (unsigned)(b[i] - 'A' + 10);
        else break;
        v = v * (hex ? 16u : 10u) + d;
    }
    return v;
}

struct pollfd_ {
    int fd;
    short events;
    short revents;
};
#define POLLIN 0x001

/* --- transporte del servicio sobre io111 --------------------------------- */

static int op_listen(void *ctx, uint16_t *port)
{
    (void)ctx;
    return io111_listen(port);
}
static int op_accept(void *ctx, int listener, long timeout)
{
    (void)ctx;
    return io111_accept(listener, timeout);
}
static long op_read(void *ctx, int fd, void *buf, size_t len, long timeout)
{
    (void)ctx;
    return io111_read(fd, buf, len, timeout);
}
static long op_write(void *ctx, int fd, const void *buf, size_t len)
{
    (void)ctx;
    return io111_write(fd, buf, len);
}
static void op_close(void *ctx, int fd)
{
    (void)ctx;
    io111_close(fd);
}
static unsigned op_now(void *ctx)
{
    (void)ctx;
    return io111_now_ms();
}

static void *pair_from_session(void *session)
{
    if (!session) return 0;
    return *(void **)((char *)session + SESSION_PAIR_OFF);
}

static int g_pipe_out = -1;

static int child_publish(void *ctx, unsigned type, uint16_t port)
{
    uint8_t b[2];
    (void)ctx;
    if (type != 111) return -1;
    b[0] = (uint8_t)port;
    b[1] = (uint8_t)(port >> 8);
    if (g_pipe_out < 0) return -1;
    if (sys3(SYS_write, g_pipe_out, (int)b, 2) != 2) return -1;
    sys1(SYS_close, g_pipe_out);
    g_pipe_out = -1;
    return 0;
}

/* --- hijo: relay completo ------------------------------------------------- */

static void relay_child(int pipe_out, int car_fd, void *pair, uint64_t cid)
{
    struct service111 svc;
    static const struct service111_ops ops = {
        op_listen, op_accept, op_read, op_write, op_close, op_now, 0
    };
    unsigned i;

    g_pipe_out = pipe_out;
    /* Este proceso no debe heredar chrt -f 50. */
    io111_drop_realtime();

    for (i = 0; i < sizeof svc; ++i) ((uint8_t *)&svc)[i] = 0;
    if (service111_start(&svc, 111, pair, cid, (relay111_derive_fn)KDF_VA,
            g_car_key, g_car_iv, car_fd, g_body, g_plain, g_scratch, IO_CAPACITY,
            g_rx, sizeof g_rx, &ops, child_publish, 0, &(uint16_t){0}) != 0) {
        log1("child start failed");
        sys1(SYS_exit, 1);
    }
    log2("child relay up cid=", (unsigned)cid, 0, 0xffffffffu);
    for (;;) {
        enum service111_step s = service111_step(&svc, 500);
        if (s == SERVICE111_STEP_CLOSED || s == SERVICE111_STEP_ERROR) break;
    }
    service111_close(&svc);
    log2("child relay down frames=", (unsigned)svc.frames, 0, 0xffffffffu);
    sys1(SYS_exit, 0);
}

/* --- padre: SETUP del telefono ------------------------------------------- */

/* Las operaciones reales del OTA que usa la publicacion. */
static void *fw_new_dict(void *alloc, int capacity, const void *key_cb,
    const void *value_cb)
{
    return ((new_dict_fn)FW_NEW_DICT)(alloc, capacity, key_cb, value_cb);
}
static void *fw_number(unsigned lo, unsigned hi)
{
    return ((number_fn)FW_NEW_NUMBER)(lo, hi);
}
static int fw_set_value(void *dict, const void *key, void *value)
{
    return ((set_value_fn)FW_SET_VALUE)(dict, key, value);
}
static int fw_append_stream(void *response, void *entry)
{
    return ((append_stream_fn)FW_APPEND_STREAM)(response, entry);
}
static void fw_release(void *obj)
{
    ((release_fn)FW_RELEASE)(obj);
}
static const struct plan111_fw g_publish_fw = {
    fw_new_dict, fw_number, fw_set_value, fw_append_stream, fw_release,
    (const void *)DICT_KEY_CB, (const void *)DICT_VAL_CB
};

/* No verified source ties a peer to the current authenticated car session.
 * Keep the relay disabled until ownership and session lifetime are proven.
 *
 * TYPE111_BENCH_PEER solo existe en el build de banco: permite ejecutar en
 * Unicorn el camino posterior a la puerta (fork, publicacion y cierre) sin
 * cambiar el binario candidato, donde esta funcion devuelve -1 y el compilador
 * elimina ese camino.  Nunca se define en el .so que va al dongle. */
#ifdef TYPE111_BENCH_PEER
__attribute__((noinline, optnone)) static int session_car_peer(void *session,
    struct plan111_ep *ep)
{
    (void)session;
    (void)ep;
    return 0;
}
#else
__attribute__((noinline, optnone)) static int session_car_peer(void *session,
    struct plan111_ep *ep)
{
    (void)session;
    (void)ep;
    return -1;
}
#endif

/* Referenciada solo desde el asm del trampolin: hay que forzar su emision. */
__attribute__((used)) static int type111_setup(unsigned type, void *session,
    void *stream_dict, void *response)
{
    int fds[2], rc, port = 0;
    uint8_t pb[2];
    long waited;
    void *pair;
    unsigned long long cid, car_cid, car_port;
    struct plan111_ep ep;
    char klabel[48], ivlabel[48];

    if (!g_armed) return 0;
    if (type != 111) return 0;
    if (!session || !stream_dict || !response) { log1("SETUP sin marcos"); return 0; }

    pair = pair_from_session(session);
    if (!pair) { log1("sin pairing en la sesion"); return 0; }

    /* El CID ES el del SETUP del telefono (0x6d2a4 hace lo mismo para 110). */
    cid = ((get_u64_fn)FW_GET_U64)(stream_dict, (const char *)CF_KEY_CID, 0);
    if (!cid) { log1("111 sin streamConnectionID"); return 0; }

    car_port = read_num_file(PORTPATH);
    car_cid = read_num_file(CIDPATH);

    /* Sin dataPort del coche se arma el modo de prueba: se publica un puerto
     * propio para el telefono y se anota lo que mande.  El 110 no interviene. */
    /* Sin dataPort/cid del coche no hay rele que ofrecer: al telefono no se le
     * publica nada.  Ese camino ya no sirve (iOS no pide nunca el 111) y ademas
     * obligaba a tener un listener abierto desde el arranque. */
    if (!car_port || car_port > 65535 || !car_cid) {
        log1("sin car111.port/car111.cid: sin 111");
        return 0;
    }
    if (plan111_labels(car_cid, klabel, sizeof klabel, ivlabel, sizeof ivlabel) != 0) {
        log1("etiquetas del KDF no caben");
        return 0;
    }
    /* Never use the previously assumed global at 0x13bca0. */
    if (session_car_peer(session, &ep) != 0) {
        log1("peer de sesion no verificado: sin 111");
        return 0;
    }

    /* A partir de aqui se reserva el unico relay.  El SETUP y el cierre del
     * screen pueden venir de hilos distintos: se toma el cerrojo sin esperar
     * y, si no esta libre, este 111 se descarta. */
    if (!state_trylock()) { log1("estado ocupado, se ignora"); return 0; }
    if (g_teardown) {
        stop_child_locked();
        g_teardown = 0;
    }
    if (g_child > 0 && reap_pid(g_child, 0)) g_child = 0;
    if (g_busy) { state_unlock(); log1("111 ocupado, se ignora"); return 0; }
    g_busy = 1;
    g_session = session;
    state_unlock();

    /* Clave e IV del coche por SHA512(etiqueta||sessionAesKey)[:16]. */
    ((derive_fn)FW_DERIVE)((const void *)SESSION_AES_KEY, 16,
        klabel, slen(klabel), ivlabel, slen(ivlabel), g_car_key, g_car_iv);

    if (sys3(SYS_pipe, (int)fds, 0, 0) != 0) {
        log1("pipe failed");
        if (state_trylock()) { g_busy = 0; g_session = 0; state_unlock(); }
        return 0;
    }
    rc = sys1(SYS_fork, 0);
    if (rc == 0) {
        int car_fd;
        sys1(SYS_close, fds[0]);
        child_sanitize(fds[1]);
        car_fd = io111_connect_ep(&ep, (uint16_t)car_port);
        if (car_fd < 0) {
            log2("car connect failed port=", (unsigned)car_port, " af=", ep.family);
            sys1(SYS_exit, 1);
        }
        relay_child(fds[1], car_fd, pair, (uint64_t)cid);
        sys1(SYS_exit, 1);   /* no vuelve */
    }
    if (rc < 0) {
        log1("fork failed");
        sys1(SYS_close, fds[0]); sys1(SYS_close, fds[1]);
        if (state_trylock()) { g_busy = 0; g_session = 0; state_unlock(); }
        return 0;
    }

    /* El hijo ya existe: si el cierre gano el cerrojo, se retira ahora mismo
     * en vez de dejar un relay huerfano con el socket del coche. */
    if (!state_trylock()) {
        stop_pid(rc);
        return 0;
    }
    g_child = rc;
    state_unlock();

    sys1(SYS_close, fds[1]);
    /* El hijo publica el puerto real de su listener por la tuberia. */
    {
        struct pollfd_ pf;
        pf.fd = fds[0];
        pf.events = POLLIN;
        pf.revents = 0;
        waited = sys3(SYS_poll, (int)&pf, 1, PUBLISH_WAIT_MS);
    }
    if (waited > 0 && sys3(SYS_read, fds[0], (int)pb, 2) == 2)
        port = pb[0] | (pb[1] << 8);
    sys1(SYS_close, fds[0]);

    if (!state_trylock()) {
        stop_pid(rc);
        return 0;
    }
    if (g_teardown) {
        log1("sesion cerrada durante el SETUP; no se publica");
        stop_child_locked();
        g_teardown = 0;
        state_unlock();
        return 0;
    }
    rc = port > 0 && plan111_publish(&g_publish_fw, response, stream_dict, 111,
            (unsigned)port, (const void *)CF_KEY_TYPE,
            (const void *)CF_KEY_DATAPORT) == 0;
    if (rc) {
        state_unlock();
        log2("SETUP 111 publicado port=", (unsigned)port, " cid=", (unsigned)cid);
        log2("coche cid=", (unsigned)car_cid, " af=", ep.family);
        return 1;
    }

    /* Sin publicacion no hay nada que escuchar: el hijo se retira. */
    stop_child_locked();
    state_unlock();
    log1("111 no publicado, se retira el hijo");
    return 0;
}

/* --- trampolines ---------------------------------------------------------- */

__attribute__((naked)) static void setup_trampoline(void)
{
    __asm__ volatile(
        "push {r0-r3, r12, lr}\n"
        "mov  r1, r4\n"          /* sesion                                   */
        "mov  r2, r6\n"          /* diccionario del flujo                    */
        "ldr  r3, [sp, #0x38]\n" /* [marco + 0x20] = respuesta de _ScreenSetup */
        "bl   type111_setup\n"
        "pop  {r0-r3, r12, lr}\n"
        "ldr  r3, [fp]\n"
        "cmp  r3, #0x32\n"
        "ble  1f\n"
        "ldr  r12, 3f\n"         /* bx: el salto original es un bgt, no toca lr */
        "bx   r12\n"
        "1:\n"
        "ldr  r12, 4f\n"
        "bx   r12\n"
        "3: .word 0x0006ad10\n"
        "4: .word 0x0006d604\n");
}

__attribute__((naked)) static void flow_trampoline(void)
{
    __asm__ volatile(
        "push {r0-r3, r12, lr}\n"
        "mov  r1, r4\n"          /* sesion                                   */
        "mov  r2, r6\n"          /* diccionario del flujo                    */
        "bl   type111_flow\n"
        "pop  {r0-r3, r12, lr}\n"
        "sub  r3, r0, #0x64\n"   /* instruccion original                    */
        "ldr  r12, 1f\n"
        "bx   r12\n"
        "1: .word 0x0006ada0\n");
}

__attribute__((naked)) static void append_trampoline(void)
{
    __asm__ volatile(
        "push {r0-r3, r12, lr}\n"
        "mov  r0, r1\n"          /* entrada publicada                        */
        "bl   type111_published\n"
        "pop  {r0-r3, r12, lr}\n"
        "push {r4-r9, lr}\n"     /* prologo original                        */
        "ldr  r12, 1f\n"
        "bx   r12\n"
        /* 0x652d8, no 0x652dc: el ldr r5 del stock es pc-relativo y tiene
         * que ejecutarse en su direccion. */
        "1: .word 0x000652d8\n");
}

__attribute__((naked)) static void teardown_trampoline(void)
{
    __asm__ volatile(
        "push {r0-r3, r4, r5, r12, lr}\n"
        "bl   type111_teardown\n"
        "pop  {r0-r3, r4, r5, r12, lr}\n"
        "push {r4, r5, lr}\n"
        "ldr  r12, 1f\n"
        "bx   r12\n"
        "1: .word 0x00060a24\n");
}

/* El cierre del screen termina el relay de ESA sesion: el 111 se negocio
 * dentro de ella y su clave/puerto pertenecen a la misma sesion.  Dejar el
 * hijo vivo permitia un segundo relay y conservaba el socket del coche; por
 * eso se para y se recoge, y nunca se suelta el cerrojo con el hijo aun vivo.
 * Otro puntero de sesion no toca este relay. */
__attribute__((used)) void type111_teardown(void *session)
{
    int i;
    if (!g_armed) return;
    /* Otro screen/sesion no es dueno de este relay.  Si el puntero no es el
     * de la sesion que lo monto, no se toca nada. */
    if (!session || !g_session || session != g_session) return;
    g_teardown = 1;
    for (i = 0; i < 5 && !state_trylock(); ++i)
        sys3(SYS_poll, 0, 0, 1);
    if (i < 5) {
        stop_child_locked();
        g_teardown = 0;
        state_unlock();
    }
    /* Si no se pudo tomar el cerrojo, el SETUP en curso vera g_teardown y
     * retirara el hijo antes de publicar. */
    flows_clear();
}

static int running_sdDongle(void)
{
    static const char tail[] = "sdDongle";
    char buf[128];
    int n, i;
    n = sys3(SYS_readlink, (int)"/proc/self/exe", (int)buf, (int)sizeof(buf) - 1);
    if (n < 8) return 0;
    for (i = 0; i < 8; ++i)
        if (buf[n - 8 + i] != tail[i]) return 0;
    return 1;
}

/* El salto ARM solo alcanza +-32 MB, y el .so esta a 3 GB: hay que pasar por
 * una pagina de saltos absolutos cerca del objetivo. */
/* mincore solo devuelve -ENOMEM cuando la pagina no esta mapeada.  Antes de
 * MAP_FIXED hay que comprobarlo: si la app ya tiene algo en 0x800000,
 * MAP_FIXED lo reemplaza sin avisar y tumbaria el proceso (y con el, CarPlay). */
static int page_is_free(unsigned addr)
{
    unsigned char vec[8];
    int i;
    for (i = 0; i < (int)sizeof vec; ++i) vec[i] = 0;
    return sys3(SYS_mincore, (int)addr, 0x1000, (long)vec) == -12;
}

static int stub_page(void)
{
    volatile u32 *p = (volatile u32 *)STUB_VA;
    int rc;

    if (!page_is_free(STUB_VA)) {
        log2("pagina de stubs ocupada en 0x", STUB_VA, 0, 0xffffffffu);
        return 0;
    }
    rc = sys6(SYS_mmap2, (int)STUB_VA, 0x1000, 7 /*RWX*/,
              0x32 /*PRIVATE|FIXED|ANON*/, -1, 0);

    if (rc != (int)STUB_VA) return 0;
    p[0] = 0xe51ff004u;                 /* ldr pc,[pc,#-4] */
    p[1] = (u32)(usize)setup_trampoline;
    p[4] = 0xe51ff004u;
    p[5] = (u32)(usize)teardown_trampoline;
    p[8] = 0xe51ff004u;
    p[9] = (u32)(usize)flow_trampoline;
    p[12] = 0xe51ff004u;
    p[13] = (u32)(usize)append_trampoline;
    return 1;
}

/* Deja RWX las paginas que se van a parchear.  Si una falla, restaura las ya
 * cambiadas: nunca se parchea a medias. */
static int pages_rwx(unsigned *vas, int n)
{
    int i;
    for (i = 0; i < n; ++i) {
        if (sys3(SYS_mprotect, (int)(vas[i] & ~0xfffu), 0x1000, 7) != 0) {
            while (--i >= 0)
                sys3(SYS_mprotect, (int)(vas[i] & ~0xfffu), 0x1000, 5);
            return 0;
        }
    }
    return 1;
}

static void pages_restore(unsigned *vas, int n)
{
    int i;
    for (i = 0; i < n; ++i)
        sys3(SYS_mprotect, (int)(vas[i] & ~0xfffu), 0x1000, 5);
}

/* Calcula el `b` sin escribirlo: los cuatro se validan antes de tocar codigo,
 * asi no queda un enganche a medias si uno estuviera fuera de alcance. */
static int branch_word(unsigned va, unsigned stub, u32 *out)
{
    long long d = (long long)stub - (long long)(va + 8u);
    if (d < -0x02000000LL || d > 0x01fffffcLL) return 0;
    *out = 0xea000000u | ((((unsigned long long)d) >> 2) & 0x00ffffffu);
    return 1;
}

#define NATIVE111_BRIDGE 1
static int br111_opted(void);
static int br111_granted(void);
#include "hu_native111.h"
#include "bridge_native111.h"
#include "control_native111.h"

__attribute__((constructor)) static void type111_init(void)
{
    volatile u32 *setup, *teardown, *flow, *append;
    unsigned pages[4];
    u32 words[4];
    int rc;

    if (!running_sdDongle()) return;
    hn_init(); /* Independent default-OFF, grant-only native probe. */
    br111_init(); /* Independent live-grant bridge; never enabled by the probe. */
    ctl111_init();
#ifndef TYPE111_BENCH_PEER
    /* Retire the old file-based/fixed-address activation path in production.
     * Only the separate native bridge above can be enabled on the device. */
    return;
#endif
    if (exists(OFFPATH)) { log1("off by brake file"); return; }
    if (!exists(ARMEDPATH)) return;

    log1("ver=" BUILD_TAG);

    setup = (volatile u32 *)SETUP_VA;
    teardown = (volatile u32 *)TEARDOWN_VA;
    flow = (volatile u32 *)FLOW_VA;
    append = (volatile u32 *)APPEND_VA;
    if (setup[0] != SETUP_W0 || setup[1] != SETUP_W1 || setup[2] != SETUP_W2 ||
        teardown[0] != TEARDOWN_W0 || flow[0] != FLOW_W0 ||
        append[0] != APPEND_W0 || append[1] != APPEND_W1) {
        log2("ANCHOR MISMATCH at=", SETUP_VA, " w0=", setup[0]);
        log2("ANCHOR MISMATCH flow w0=", flow[0], " append w0=", append[0]);
        log1("no hook installed");
        return;
    }
    if (!stub_page()) {
        log2("sin pagina de stubs en 0x", STUB_VA, 0, 0xffffffffu);
        return;
    }
    if (!branch_word(SETUP_VA, STUB_SETUP, &words[0]) ||
        !branch_word(TEARDOWN_VA, STUB_TEARDN, &words[1]) ||
        !branch_word(FLOW_VA, STUB_FLOW, &words[2]) ||
        !branch_word(APPEND_VA, STUB_APPEND, &words[3])) {
        log1("stub fuera de alcance");
        return;
    }
    /* Las cuatro paginas primero: si una falla no se parchea ninguna. */
    pages[0] = SETUP_VA; pages[1] = TEARDOWN_VA;
    pages[2] = FLOW_VA;  pages[3] = APPEND_VA;
    rc = pages_rwx(pages, 4);
    if (!rc) { log1("mprotect failed"); return; }
    setup[0] = words[0];
    teardown[0] = words[1];
    flow[0] = words[2];
    append[0] = words[3];
    pages_restore(pages, 4);

    g_armed = 1;
    log2("armed setup=", SETUP_VA, " derive=", FW_DERIVE);
    log2("traza setup flujo=", FLOW_VA, " publica=", APPEND_VA);
    log2("car port file=", (unsigned)exists(PORTPATH), " cid file=",
         (unsigned)exists(CIDPATH));
}
