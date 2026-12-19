/* SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Fase 1: sondas PASIVAS sobre el sdDongle del AK3918 (OTA
 * 072a49a35ef94668f379f65b9fd39a7c).
 *
 * No abre sockets, no deriva claves, no publica descriptores y no altera
 * ningun flujo: cada trampolin salva los registros, escribe una linea en el
 * log, los restaura y reejecuta la instruccion que sustituyo.  El 110 queda
 * exactamente igual porque ninguna sonda toca el estado de la sesion.
 *
 * Que se mide, y para que:
 *
 *   1. 0x6d5f8  despacho de tipos del SETUP del telefono.  Confirma que el
 *      111 llega al firmware y con que sesion/diccionario/pairing.  Ademas
 *      vuelca gPeerAddr/gSelfAddr (28 B cada uno, rellenados por
 *      HTTPClientGetPeerAddress/GetSelfAddress) para saber a que direccion y
 *      familia hay que conectar el relay: IPv4 o IPv6, nunca 127.0.0.1.
 *
 *   2. 0x73e84  derivacion AES del 110 sin pairing.  Registra la clave base,
 *      su longitud y el CID de 64 bits; de ahi sale el texto exacto de las
 *      etiquetas AirPlayStreamKey<cid>/AirPlayStreamIV<cid>.
 *
 *   3. 0x2b884  derivacion AES del tramo al coche.  Registra base, etiquetas
 *      y punteros de salida.  La formula ya esta verificada offline contra
 *      este mismo codigo ARM con native/f1_kdf.py.
 *
 *   4. 0x7ca74  instalacion de clave/IV (la usan los dos caminos).  Deja una
 *      huella de 4+4 bytes de la clave y el IV derivados; es lo unico que se
 *      escribe de material criptografico y basta para contrastar variantes
 *      (2^-32 de falso positivo) sin volcar la clave a la flash.
 *
 *   5. 0x5c2ec  handler de /info al telefono.  Distingue "la peticion no
 *      llega" de "llega pero el cuerpo no se manda": registra el objeto de
 *      peticion, la sesion, el flag post-SETUP [sesion+0x4a0] y el servidor
 *      [peticion+8].  El cuerpo, si se envia, lo vuelca native/observe.c.
 *
 *   6. 0x5d26c  entrada RTSP del servidor del telefono: una llamada por
 *      peticion recibida, y ahi esta la ruta ya parseada en [sesion+0x450].
 *      Es un contador con la ruta, asi que separa "el iPhone no manda nada"
 *      de "manda cosas que no son /info"; la cadena de despacho compara esa
 *      ruta con "/info" y, si coincide, llama al handler 0x5c2ec (sonda 5).
 *
 * Se arma con /usr/data/diag/f1.on; /usr/data/diag/f1.off siempre gana.  Sin
 * el fichero no se parchea ni un byte.  Antes de tocar nada se comprueban
 * TODAS las anclas; si una sola no coincide, no se instala ninguna sonda y se
 * deja el motivo en el log.
 *
 * Log: /usr/data/diag/f1.log (tope de lineas para no cargar la flash de un
 * SoC de un nucleo; la app corre con chrt -f 50).
 *
 * Sin libc: uClibc-ng, enlazado con -nostdlib y solo syscalls.
 */
typedef unsigned int u32;
typedef unsigned int usize;

#include "logcap.h"

#define SYS_read      3
#define SYS_write     4
#define SYS_open      5
#define SYS_close     6
#define SYS_getpid   20
#define SYS_readlink 85
#define SYS_mprotect 125
#define SYS_clock_gettime 263

#define LOGPATH   "/usr/data/diag/f1.log"
#define ARMEDPATH "/usr/data/diag/f1.on"
#define OFFPATH   "/usr/data/diag/f1.off"

#define CLOCK_MONOTONIC 1

/* --- anclas del OTA 072a49a35ef94668f379f65b9fd39a7c --------------------- */
#define SETUP_VA      0x0006d5f8u   /* despacho de tipos no soportados      */
#define SETUP_W0      0xe59b3000u   /* ldr r3, [fp]                         */
#define SETUP_W1      0xe3530032u   /* cmp r3, #0x32                        */
#define SETUP_W2      0xcafff5c2u   /* bgt 0x6ad10                          */
#define SETUP_CONT    0x0006d604u
#define SETUP_FAIL    0x0006ad10u

#define P110_VA       0x00073e84u   /* derive AES del 110 sin pairing       */
#define P110_W0       0xe92d47f0u   /* push {r4-r8,sb,sl,lr}                */
#define P110_CONT     0x00073e88u

#define CAR_VA        0x0002b884u   /* derive AES del tramo al coche        */
#define CAR_W0        0xe92d4ff0u   /* push {r4-r11,lr}                     */
#define CAR_CONT      0x0002b888u

#define INSTALL_VA    0x0007ca74u   /* instala clave/IV (ctx,key,iv)        */
#define INSTALL_W0    0xe92d4070u   /* push {r4,r5,r6,lr}                   */
#define INSTALL_CONT  0x0007ca78u

#define INFO_VA       0x0005c2ecu   /* handler /info del telefono           */
#define INFO_W0       0xe5902008u   /* ldr r2, [r0, #8]                     */
#define INFO_CONT     0x0005c2f0u

#define RTSP_VA       0x0005d26cu   /* entrada RTSP (una por peticion)      */
#define RTSP_W0       0xe92d4ff0u   /* push {r4-r8,sb,sl,fp,lr}             */
#define RTSP_CONT     0x0005d270u

/* --- lado coche -----------------------------------------------------------
 * La app tambien es cliente AirPlay del HU: le pide /info (que declara DOS
 * pantallas: 800x480 principal y 1010x376 del cuadro) y le manda el setup de
 * pantalla.  Estas dos sondas van ahi, no al telefono.
 *
 * 0x27100  parsea ese /info.  Cuando la pantalla entra como alternativa
 *          loguea "add AltScreen" por la rama de 0x275dc; se engancha en
 *          0x275ec, ya con r2 = dict de pantalla (mov r2, sl en 0x275e4).
 *          Si esta sonda no escribe, el alt screen se descarta antes.
 * 0x2f6b8  manda el setup de pantalla al HU (r0 = objeto de pantalla).
 *          Se cuentan las llamadas: 1 = solo la principal, 2 = tambien la
 *          alternativa.  El envio real esta en 0x2fc50.
 */
#define ALTADD_VA     0x000275ecu
#define ALTADD_W0     0xe5950000u   /* ldr r0, [r5]                         */
#define ALTADD_CONT   0x000275f0u
#define HUSETUP_VA    0x0002f6b8u
#define HUSETUP_W0    0xe92d4ff0u   /* push {r4-r8,sb,sl,fp,lr}             */
#define HUSETUP_CONT  0x0002f6bcu

/* 0x2edc4  bl 0x943cc           ; dict["type"] de cada entrada de "streams"
 * 0x2edcc  cmp r0, #0x6e        ; el filtro: solo el 110 sigue adelante
 * 0x2edd4  bne 0x2ed90          ; cualquier otro tipo -> siguiente entrada
 *
 * Se engancha JUSTO en el cmp, con r0 = tipo y r3 = la entrada: asi se ve lo
 * que el HU devuelve ANTES de que el filtro descarte lo que no es 110 (por
 * ejemplo un 111 del cuadro, que hoy se cae por la rama sin log).  Es lectura
 * pura: se reejecuta el cmp para dejar los flags como estaban y el bne sigue
 * decidiendo igual. */
#define HURESP_VA     0x0002edccu
#define HURESP_W0     0xe350006eu   /* cmp r0, #0x6e                        */
#define HURESP_CONT   0x0002edd0u

/* Clave CFL "dataPort" (prefijo 56070100ffffff7f + texto, comprobada por
 * verify_anchors.py).  El stock la usa para leer el puerto de la entrada 110
 * justo despues del filtro; con la sonda se lee tambien la de las demas. */
#define DATAPORT_KEY  0x000f6416u

/* El experimento del 111 vive ahora en observe.c: reescribe el cuerpo del
 * primer SETUP con DOS entradas (110 intacta + 111 con el uuid del cuadro).
 * Ver native/setup111.c y docs/FASE1_CAPTURA.md. */

/* Globales del OTA. */
#define GPAIR_OFF     0x3ecu        /* [sesion+0x3ec] = pairing             */
#define GPOST_OFF     0x4a0u        /* [sesion+0x4a0] = flag post-SETUP     */
#define GPATH_OFF     0x450u        /* [sesion+0x450] = ruta de la peticion */
#define SESSION_AES_KEY 0x0013a800u
#define SESSION_AES_IV  0x0013a7f0u
#define GPEER_ADDR    0x0013bca0u   /* sockaddr_storage 28 B                */
#define GSELF_ADDR    0x0013bcbcu

#define LOG_BUDGET    900
#define MAX_TYPE      16

static int g_armed;
static int g_budget = LOG_BUDGET;
static int g_info_budget = 24;
/* Sonda RTSP agrupada por ruta.  En una sesion real entran ~5 peticiones/s y
 * casi todas repiten ruta: una linea por peticion agota el presupuesto en
 * segundos (paso en la captura del coche) y esconde lo que importa, que rutas
 * hay y cuantas veces.  Se guarda una COPIA del texto de cada ruta distinta
 * (el buffer de la peticion se reutiliza, el puntero no sirve) y solo se
 * escribe al aparecer una ruta nueva y cada 32 repeticiones de la misma. */
#define PATH_SLOTS  12
#define PATH_MAX    40          /* ruta sola                          */
#define KEY_MAX     (PATH_MAX + 8)  /* "SETUP " + ruta                 */
#define RTSP_BUDGET 400

static int g_alt_budget = 32;      /* rama "add AltScreen" del /info HU  */
static int g_husetup_n;            /* llamadas al setup de pantalla       */
static int g_husetup_budget = 32;
static int g_huresp_budget = 64;   /* entradas de "streams" del HU        */
static int g_huresp_idx;           /* indice dentro de la respuesta       */
static unsigned g_huresp_t;        /* para reiniciar el indice            */

static int exists(const char *path);

static char     g_path[PATH_SLOTS][KEY_MAX + 1];
static unsigned g_hits[PATH_SLOTS];
static int      g_paths;          /* rutas distintas guardadas            */
static unsigned g_rtsp_n;         /* peticiones vistas, se logueen o no   */
static unsigned g_rtsp_otros;     /* rutas que ya no caben en la tabla    */
static int g_rtsp_budget = RTSP_BUDGET;
static unsigned g_seen_type[MAX_TYPE];
static int g_seen_n;
static unsigned g_last_peer[28];
static int g_peer_logged;

/* --- syscalls (ARM EABI v5) --------------------------------------------- */

static int sys6(int n, int a, int b, int c, int d, int e)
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
static int sys1(int n, int a) { return sys6(n, a, 0, 0, 0, 0); }
static int sys3(int n, int a, int b, int c) { return sys6(n, a, b, c, 0, 0); }

/* --- escritura del log --------------------------------------------------- */

static char *put(char *p, const char *s) { while (*s) *p++ = *s++; return p; }
static char *putu(char *p, unsigned v)
{
    char t[12];
    int k = 0;
    if (!v) { *p++ = '0'; return p; }
    while (v) { t[k++] = (char)('0' + (v % 10)); v /= 10; }
    while (k) *p++ = t[--k];
    return p;
}
static char *puthex(char *p, unsigned v)
{
    static const char hx[] = "0123456789abcdef";
    int i;
    *p++ = '0'; *p++ = 'x';
    for (i = 28; i >= 0; i -= 4) *p++ = hx[(v >> i) & 15];
    return p;
}
static char *puthex2(char *p, unsigned v)
{
    static const char hx[] = "0123456789abcdef";
    *p++ = hx[(v >> 4) & 15];
    *p++ = hx[v & 15];
    return p;
}
/* Etiqueta de texto arbitraria: solo ASCII imprimible, con tope. */
static char *putstr_n(char *p, const char *s, int max)
{
    int i;
    *p++ = '"';
    for (i = 0; i < max; ++i) {
        unsigned char c = (unsigned char)s[i];
        if (!c) break;
        *p++ = (c >= 0x20 && c < 0x7f) ? (char)c : '.';
    }
    *p++ = '"';
    return p;
}

/* --- cadenas opcionales que no pueden tumbar la app ----------------------
 *
 * Los punteros de etiqueta y de ruta vienen de estructuras de la app y no
 * siempre son cadenas.  Antes de leerlos se valida el rango copiandolo con la
 * syscall write() a /dev/null: el kernel hace copy_from_user, que ante una
 * pagina sin mapear devuelve -EFAULT en vez de mandar SIGSEGV al proceso.
 * Es la unica comprobacion que no depende de suponer donde esta mapeado algo.
 *
 * Si el rango no se puede leer, se escribe "?" y se sigue: la captura no se
 * pierde por un campo raro.
 */
static int g_nullfd = -1;

static int readable(const char *s, int n)
{
    if (g_nullfd < 0) {
        g_nullfd = sys3(SYS_open, (int)"/dev/null", 2 /* O_RDWR */, 0);
        if (g_nullfd < 0) return 0;
    }
    return sys3(SYS_write, g_nullfd, (int)s, n) == n;
}

static int same_str(const char *a, const char *b)
{
    while (*a && *a == *b) { ++a; ++b; }
    return *a == *b;
}

/* Ruta del buffer de la peticion: valida el rango con el kernel y corta en el
 * primer espacio o caracter no imprimible, para quedarse con "/info" y no con
 * la linea entera.  Devuelve la longitud; 0 si no se puede leer. */
static int sniff_path(unsigned ptr, char *out)
{
    int n, i;

    if (ptr <= 0x1000u) return 0;
    for (n = PATH_MAX; n >= 1; n >>= 1)
        if (readable((const char *)ptr, n)) break;
    if (n < 1) return 0;
    for (i = 0; i < n; ++i) {
        unsigned char c = (unsigned char)((const char *)ptr)[i];
        if (c <= 0x20 || c >= 0x7f) break;
        out[i] = (char)c;
    }
    out[i] = 0;
    return i;
}

static int copy_str(char *dst, const char *src, int max)
{
    int i;
    for (i = 0; i < max && src[i]; ++i) dst[i] = src[i];
    dst[i] = 0;
    return i;
}

/* Metodo de la peticion: son los bytes ANTERIORES al puntero de ruta
 * ("GET /info": el puntero apunta a la barra).  Se valida la ventana con el
 * kernel igual que la ruta; si el byte de delante no es un espacio, no se
 * inventa nada y se devuelve 0. */
static int sniff_method(unsigned ptr, char *out, int max)
{
    const char *s = (const char *)ptr;
    int n, i, k;

    if (ptr <= 0x1000u) return 0;
    for (n = 16; n >= 1; n >>= 1)
        if (readable(s - n, n)) break;
    if (n < 2) return 0;
    if (s[-1] != ' ') return 0;
    if (max > n - 1) max = n - 1;
    for (k = 0; k < max; ++k) {
        unsigned char c = (unsigned char)s[-2 - k];
        if (c <= 0x20 || c >= 0x7f) break;
        out[k] = (char)c;
    }
    for (i = 0; i < k / 2; ++i) {           /* se ha leido al reves */
        char t = out[i]; out[i] = out[k - 1 - i]; out[k - 1 - i] = t;
    }
    out[k] = 0;
    return k;
}

static char *putstr_safe(char *p, unsigned ptr, int max)
{
    const char *s = (const char *)ptr;
    int n;

    if (ptr > 0x1000u) {
        for (n = max; n >= 1; n >>= 1)
            if (readable(s, n)) return putstr_n(p, s, n);
    }
    *p++ = '"';
    *p++ = '?';
    *p++ = '"';
    return p;
}
static unsigned now_ms(void)
{
    struct { int sec; long nsec; } ts;
    if (sys3(SYS_clock_gettime, CLOCK_MONOTONIC, (int)&ts, 0) != 0) return 0;
    return (unsigned)ts.sec * 1000u + (unsigned)(ts.nsec / 1000000L);
}
static void emit(char *b, char *p)
{
    int fd;
    *p++ = '\n';
    fd = sys3(SYS_open, (int)LOGPATH, 0x441 /*WRONLY|CREAT|APPEND*/, 0644);
    if (fd < 0) return;
    if (logcap(fd)) logcap_mark(fd);
    sys3(SYS_write, fd, (int)b, (int)(p - b));
    sys1(SYS_close, fd);
}
static char *begin(char *b)
{
    char *p = b;
    p = put(p, "F1 t=");
    return putu(p, now_ms());
}
static void log2(const char *a, unsigned v, const char *c, unsigned w)
{
#ifdef TYPE111_QUIET
    return;
#endif
    char b[192];
    char *p = begin(b);
    if (g_budget-- <= 0) return;
    p = put(p, " ");
    p = put(p, a);
    if (v != 0xffffffffu) p = puthex(p, v);
    if (c) { p = put(p, c); if (w != 0xffffffffu) p = puthex(p, w); }
    emit(b, p);
}

/* sockaddr_storage de 28 B: familia, puerto y direccion. */
static char *put_sa(char *p, const unsigned char *sa)
{
    unsigned fam = (unsigned)sa[0] | ((unsigned)sa[1] << 8);
    unsigned port = ((unsigned)sa[2] << 8) | sa[3];
    int i;
    p = put(p, " af=");
    p = putu(p, fam);
    p = put(p, " port=");
    p = putu(p, port);
    p = put(p, " addr=");
    if (fam == 2) {                       /* AF_INET */
        for (i = 4; i < 8; ++i) {
            if (i > 4) *p++ = '.';
            p = putu(p, sa[i]);
        }
    } else if (fam == 10) {               /* AF_INET6 */
        for (i = 8; i < 24; i += 2) {
            if (i > 8) *p++ = ':';
            p = puthex2(p, sa[i]);
            p = puthex2(p, sa[i + 1]);
        }
        p = put(p, " scope=");
        p = putu(p, (unsigned)sa[24] | ((unsigned)sa[25] << 8) |
                    ((unsigned)sa[26] << 16) | ((unsigned)sa[27] << 24));
    } else {
        for (i = 0; i < 28; ++i) p = puthex2(p, sa[i]);
    }
    return p;
}

static void log_peer(const char *tag)
{
#ifdef TYPE111_QUIET
    return;
#endif
    const unsigned char *peer = (const unsigned char *)GPEER_ADDR;
    const unsigned char *self = (const unsigned char *)GSELF_ADDR;
    char b[192];
    char *p;
    int i, same = 1;

    if (g_peer_logged) {
        for (i = 0; i < 28; ++i) if (peer[i] != (unsigned char)g_last_peer[i]) same = 0;
        if (same) return;             /* solo cuando cambia */
    }
    g_peer_logged = 1;
    for (i = 0; i < 28; ++i) g_last_peer[i] = peer[i];
    if (g_budget-- <= 0) return;

    p = begin(b);
    p = put(p, " ");
    p = put(p, tag);
    p = put(p, " peer");
    p = put_sa(p, peer);
    p = put(p, " self");
    p = put_sa(p, self);
    emit(b, p);
}

/* --- sondas (se llaman desde los trampolines) ---------------------------- */

/* g[0..5] = r0,r1,r2,r3,r12,lr; los argumentos 5+ estan en g+6. */
static int type_first(unsigned type)
{
    int i;
    for (i = 0; i < g_seen_n; ++i) if (g_seen_type[i] == type) return 0;
    if (g_seen_n < MAX_TYPE) g_seen_type[g_seen_n++] = type;
    return 1;
}

__attribute__((used, noinline)) static void f1_setup(const unsigned *g)
{
    unsigned type = g[0], session = g[1], dict = g[2], pair = 0;
    char b[192];
    char *p;

    if (!g_armed) return;
    if (session > 0x1000u && !(session & 3u))
        pair = *(volatile unsigned *)(session + GPAIR_OFF);
    /* Un 111 siempre interesa; del resto, una linea por tipo distinto. */
    if (type != 111 && !type_first(type)) { log_peer("setup"); return; }
    if (g_budget-- <= 0) return;

    p = begin(b);
    p = put(p, " SETUP type=");
    p = putu(p, type);
    p = put(p, " s=");  p = puthex(p, session);
    p = put(p, " d=");  p = puthex(p, dict);
    p = put(p, " pair="); p = puthex(p, pair);
    emit(b, p);
    log_peer("setup");
}

__attribute__((used, noinline)) static void f1_p110(const unsigned *g)
{
    const unsigned *stk = g + 6;          /* argumentos 5 y 6 */
    unsigned base = g[0], len = g[1];
    unsigned lo = g[2], hi = g[3];
    char b[192];
    char *p;

    if (!g_armed || g_budget-- <= 0) return;
    p = begin(b);
    p = put(p, " derive110 base="); p = puthex(p, base);
    p = put(p, " len="); p = putu(p, len);
    p = put(p, " cid="); p = puthex(p, hi); p = put(p, ":"); p = puthex(p, lo);
    p = put(p, " key="); p = puthex(p, stk[0]);
    p = put(p, " iv=");  p = puthex(p, stk[1]);
    emit(b, p);
}

__attribute__((used, noinline)) static void f1_car(const unsigned *g)
{
    const unsigned *stk = g + 6;
    char b[224];
    char *p;

    if (!g_armed || g_budget-- <= 0) return;
    p = begin(b);
    p = put(p, " derive_car base="); p = puthex(p, g[0]);
    p = put(p, " len="); p = putu(p, g[1]);
    p = put(p, " klabel="); p = putstr_safe(p, g[2], 40);
    p = put(p, " klen="); p = putu(p, g[3]);
    p = put(p, " ivlabel="); p = putstr_safe(p, stk[0], 40);
    p = put(p, " ivlen="); p = putu(p, stk[1]);
    p = put(p, " ko="); p = puthex(p, stk[2]);
    p = put(p, " io="); p = puthex(p, stk[3]);
    emit(b, p);
}

__attribute__((used, noinline)) static void f1_install(const unsigned *g)
{
    const unsigned char *key = (const unsigned char *)g[1];
    const unsigned char *iv = (const unsigned char *)g[2];
    char b[160];
    char *p;
    int i;

    if (!g_armed || g_budget-- <= 0) return;
    if (!key || !iv) return;
    p = begin(b);
    p = put(p, " aes ctx="); p = puthex(p, g[0]);
    p = put(p, " key=");
    for (i = 0; i < 4; ++i) p = puthex2(p, key[i]);
    p = put(p, " iv=");
    for (i = 0; i < 4; ++i) p = puthex2(p, iv[i]);
    p = put(p, " (huella 4B)");
    emit(b, p);
}

__attribute__((used, noinline)) static void f1_info(const unsigned *g)
{
    unsigned req = g[0], session = g[1], srv = 0, post = 0;
    char b[160];
    char *p;

    if (!g_armed || g_info_budget-- <= 0) return;
    /* El stock lee [r0+8] antes que nada: r0 es valido.  r1 solo se usa si
     * ese campo no es nulo, asi que la sesion se lee en ese orden. */
    if (req > 0x1000u && !(req & 3u)) srv = *(volatile unsigned *)(req + 8);
    if (srv && session > 0x1000u && !(session & 3u))
        post = *(volatile unsigned *)(session + GPOST_OFF);

    p = begin(b);
    p = put(p, " info req="); p = puthex(p, req);
    p = put(p, " s="); p = puthex(p, session);
    p = put(p, " srv="); p = puthex(p, srv);
    p = put(p, " post="); p = putu(p, post);
    emit(b, p);
}

/* 0x5d26c: (r0=?, r1=sesion, r2=handler, r3=?).  El stock lee [r1+0x41c]
 * nada mas entrar, asi que r1 es una sesion valida.  La ruta va en
 * [sesion+0x450]: es la cadena que la cadena de despacho compara con "/info"
 * (por sufijo, para tolerar la query).  Solo se imprime como texto si el
 * puntero parece uno; el valor en hex va siempre. */
__attribute__((used, noinline)) static void f1_rtsp(const unsigned *g)
{
    unsigned session = g[1], path = 0;
    char ruta[PATH_MAX + 1], alt[16], key[KEY_MAX + 1];
    char b[192];
    char *p, *q;
    int i, len, mlen;

    if (!g_armed) return;
    ++g_rtsp_n;
    /* La sesion la usa el stock nada mas entrar, pero el campo se valida
     * igual: asi esta sonda no depende de que r1 sea lo que esperamos. */
    if (session > 0x1000u && !(session & 3u) &&
        readable((const char *)(session + GPATH_OFF), 4))
        path = *(volatile unsigned *)(session + GPATH_OFF);

    len = sniff_path(path, ruta);
    if (!len) {
        /* sin texto legible: la clave es el puntero, y se agrupa igual */
        q = puthex(alt, path); *q = 0;
        len = copy_str(ruta, alt, PATH_MAX);
    }
    /* clave = "<METODO> <ruta>", para no confundir SETUP /<id> con POST /<id> */
    mlen = sniff_method(path, key, KEY_MAX - len - 2);
    if (mlen > 0) key[mlen++] = ' ';
    copy_str(key + mlen, ruta, KEY_MAX - mlen);

    for (i = 0; i < g_paths; ++i) if (same_str(key, g_path[i])) break;
    if (i < g_paths) {                       /* ruta ya vista: contarla  */
        ++g_hits[i];
        if (g_hits[i] & 31u) return;          /* solo cada 32            */
        if (g_rtsp_budget-- <= 0) return;
        p = begin(b);
        p = put(p, " RTSP rep p=\""); p = put(p, key); p = put(p, "\" c=");
        p = putu(p, g_hits[i]);
        p = put(p, " n="); p = putu(p, g_rtsp_n);
        emit(b, p);
        return;
    }
    if (g_paths >= PATH_SLOTS) {              /* tabla llena             */
        if ((++g_rtsp_otros & 63u) != 1u) return;
        if (g_rtsp_budget-- <= 0) return;
        p = begin(b);
        p = put(p, " RTSP otros p=\""); p = put(p, key); p = put(p, "\" c=");
        p = putu(p, g_rtsp_otros);
        p = put(p, " n="); p = putu(p, g_rtsp_n);
        emit(b, p);
        return;
    }
    for (len = 0; key[len]; ++len) g_path[g_paths][len] = key[len];
    g_path[g_paths][len] = 0;
    g_hits[g_paths] = 1;
    ++g_paths;
    if (g_rtsp_budget-- <= 0) return;
    p = begin(b);
    p = put(p, " RTSP n="); p = putu(p, g_rtsp_n);
    p = put(p, " p=\""); p = put(p, key); p = put(p, "\"");
    p = put(p, " s=");   p = puthex(p, session);
    p = put(p, " req="); p = puthex(p, g[2]);
    emit(b, p);
}

/* 0x275ec: rama que registra la pantalla alternativa del HU.  Se llama una
 * vez por pantalla que entra por esa rama; r2 trae el dict ya movido desde sl
 * y r0/r3 el resto del estado.  Sin salida = descartada antes de aqui. */
__attribute__((used, noinline)) static void f1_altadd(const unsigned *g)
{
    char b[160];
    char *p;

    if (!g_armed || g_alt_budget-- <= 0) return;
    p = begin(b);
    p = put(p, " HU alt dict="); p = puthex(p, g[2]);
    p = put(p, " r0="); p = puthex(p, g[0]);
    p = put(p, " r3="); p = puthex(p, g[3]);
    emit(b, p);
}

/* 0x2f6b8: setup de pantalla hacia el HU.  r0 es el objeto de pantalla; el
 * contador n dice cuantas pantallas se configuran por sesion y s= permite ver
 * si son objetos distintos (principal + cuadro) o el mismo dos veces. */
__attribute__((used, noinline)) static void f1_husetup(const unsigned *g)
{
    int n = ++g_husetup_n;
    char b[176];
    char *p;

    if (!g_armed || g_husetup_budget-- <= 0) return;
    p = begin(b);
    p = put(p, " HU setup n="); p = putu(p, (unsigned)n);
    p = put(p, " s=");  p = puthex(p, g[0]);
    p = put(p, " a1="); p = puthex(p, g[1]);
    p = put(p, " a2="); p = puthex(p, g[2]);
    p = put(p, " a3="); p = puthex(p, g[3]);
    emit(b, p);
}

/* Tipo de cada entrada de "streams" en la respuesta del HU al SETUP de
 * pantalla.  Si aqui aparece un 111 y el filtro lo tira, el cuadro ya esta
 * pedido por el coche y solo falta aceptarlo; si solo salen 110, hay que
 * pedir el 111 explicitamente (`hu111`). */
/* dict_get del stock: 0x943cc(dict, clave CFL, &err|NULL).  Para los numeros
 * devuelve el entero tal cual (el stock compara el resultado con 0x6e), asi
 * que sirve para leer el dataPort de una entrada que no sea 110.  Con r2=0 el
 * camino de error no escribe en ningun sitio. */
static unsigned cfl_get(unsigned dict, unsigned key)
{
    int (*get)(unsigned, unsigned, unsigned) =
        (int (*)(unsigned, unsigned, unsigned))0x000943ccu;
    if (dict < 0x1000u || (dict & 3u)) return 0xffffffffu;
    return (unsigned)get(dict, key, 0);
}

__attribute__((used, noinline)) static void f1_huresp(const unsigned *g)
{
    unsigned t = now_ms(), port;
    char b[176];
    char *p;

    if (!g_armed || g_huresp_budget-- <= 0) return;
    if (!g_huresp_t || t - g_huresp_t > 2000u) g_huresp_idx = 0;  /* respuesta nueva */
    g_huresp_t = t;
    port = cfl_get(g[3], DATAPORT_KEY);
    p = begin(b);
    p = put(p, " HU resp i="); p = putu(p, (unsigned)g_huresp_idx++);
    p = put(p, " type="); p = putu(p, g[0]);
    p = put(p, " port=");
    if (port == 0xffffffffu) p = put(p, "?"); else p = putu(p, port);
    p = put(p, " d="); p = puthex(p, g[3]);
    emit(b, p);
}

/* --- trampolines ---------------------------------------------------------
 * push de 6 registros = 24 B: mantiene la pila alineada a 8 (AAPCS).  El
 * llamante pasa sp como primer argumento de la sonda; el original empieza en
 * g+6.  Tras restaurar, se reejecuta la instruccion sustituida.
 */

__attribute__((naked, used)) static void tramp_setup(void)
{
    __asm__ volatile(
        "push {r0-r3, r12, lr}\n"
        "mov  r0, sp\n"
        "bl   f1_setup\n"
        "pop  {r0-r3, r12, lr}\n"
        "ldr  r3, [fp]\n"
        "cmp  r3, #0x32\n"
        "ble  1f\n"
        /* bx, no blx: el salto original es un bgt y no debe tocar lr. */
        "ldr  r12, 3f\n"
        "bx   r12\n"
        "1:\n"
        "ldr  r12, 4f\n"
        "bx   r12\n"
        "3: .word 0x0006ad10\n"
        "4: .word 0x0006d604\n");
}

__attribute__((naked, used)) static void tramp_p110(void)
{
    __asm__ volatile(
        "push {r0-r3, r12, lr}\n"
        "mov  r0, sp\n"
        "bl   f1_p110\n"
        "pop  {r0-r3, r12, lr}\n"
        "push {r4-r8, sb, sl, lr}\n"
        "ldr  r12, 1f\n"
        "bx   r12\n"
        "1: .word 0x00073e88\n");
}

__attribute__((naked, used)) static void tramp_car(void)
{
    __asm__ volatile(
        "push {r0-r3, r12, lr}\n"
        "mov  r0, sp\n"
        "bl   f1_car\n"
        "pop  {r0-r3, r12, lr}\n"
        "push {r4-r11, lr}\n"
        "ldr  r12, 1f\n"
        "bx   r12\n"
        "1: .word 0x0002b888\n");
}

__attribute__((naked, used)) static void tramp_install(void)
{
    __asm__ volatile(
        "push {r0-r3, r12, lr}\n"
        "mov  r0, sp\n"
        "bl   f1_install\n"
        "pop  {r0-r3, r12, lr}\n"
        "push {r4, r5, r6, lr}\n"
        "ldr  r12, 1f\n"
        "bx   r12\n"
        "1: .word 0x0007ca78\n");
}

__attribute__((naked, used)) static void tramp_info(void)
{
    __asm__ volatile(
        "push {r0-r3, r12, lr}\n"
        "mov  r0, sp\n"
        "bl   f1_info\n"
        "pop  {r0-r3, r12, lr}\n"
        "ldr  r2, [r0, #8]\n"
        "ldr  r12, 1f\n"
        "bx   r12\n"
        "1: .word 0x0005c2f0\n");
}

__attribute__((naked, used)) static void tramp_rtsp(void)
{
    __asm__ volatile(
        "push {r0-r3, r12, lr}\n"
        "mov  r0, sp\n"
        "bl   f1_rtsp\n"
        "pop  {r0-r3, r12, lr}\n"
        "push {r4-r8, sb, sl, fp, lr}\n"
        "ldr  r12, 1f\n"
        "bx   r12\n"
        "1: .word 0x0005d270\n");
}

/* La instruccion sustituida (ldr r0, [r5]) se reejecuta tal cual: no es
 * pc-relativa y r5 lo deja intacto la sonda. */
__attribute__((naked, used)) static void tramp_altadd(void)
{
    __asm__ volatile(
        "push {r0-r3, r12, lr}\n"
        "mov  r0, sp\n"
        "bl   f1_altadd\n"
        "pop  {r0-r3, r12, lr}\n"
        "ldr  r0, [r5]\n"
        "ldr  r12, 1f\n"
        "bx   r12\n"
        "1: .word 0x000275f0\n");
}

__attribute__((naked, used)) static void tramp_husetup(void)
{
    __asm__ volatile(
        "push {r0-r3, r12, lr}\n"
        "mov  r0, sp\n"
        "bl   f1_husetup\n"
        "pop  {r0-r3, r12, lr}\n"
        "push {r4-r8, sb, sl, fp, lr}\n"
        "ldr  r12, 1f\n"
        "bx   r12\n"
        "1: .word 0x0002f6bc\n");
}

/* Se reejecuta el cmp sustituido: los flags tienen que ser los del stock para
 * que el bne de 0x2edd4 siga eligiendo la misma rama. */
__attribute__((naked, used)) static void tramp_huresp(void)
{
    __asm__ volatile(
        "push {r0-r3, r12, lr}\n"
        "mov  r0, sp\n"
        "bl   f1_huresp\n"
        "pop  {r0-r3, r12, lr}\n"
        "cmp  r0, #0x6e\n"
        "ldr  r12, 1f\n"
        "bx   r12\n"
        "1: .word 0x0002edd0\n");
}

/* --- instalacion ---------------------------------------------------------- */

static int exists(const char *path)
{
    int fd = sys3(SYS_open, (int)path, 0, 0);
    if (fd < 0) return 0;
    sys1(SYS_close, fd);
    return 1;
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

struct probe {
    unsigned va;
    unsigned w0, w1, w2;        /* w1/w2 = 0 si la ancla es de una palabra */
    void (*tramp)(void);
};

static const struct probe g_probes[] = {
    { SETUP_VA,   SETUP_W0,   SETUP_W1, SETUP_W2,   tramp_setup   },
    { P110_VA,    P110_W0,    0,        0,          tramp_p110    },
    { CAR_VA,     CAR_W0,     0,        0,          tramp_car     },
    { INSTALL_VA, INSTALL_W0, 0,        0,          tramp_install },
    { INFO_VA,    INFO_W0,    0,        0,          tramp_info    },
    { RTSP_VA,    RTSP_W0,    0,        0,          tramp_rtsp    },
    { ALTADD_VA,  ALTADD_W0,  0,        0,          tramp_altadd  },
    { HUSETUP_VA, HUSETUP_W0, 0,        0,          tramp_husetup },
    { HURESP_VA,  HURESP_W0,  0,        0,          tramp_huresp  },
};
#define NPROBES ((int)(sizeof g_probes / sizeof g_probes[0]))

/* --- puente de saltos ----------------------------------------------------
 *
 * El `b` de ARM solo alcanza +-32 MB y el loader deja este .so en 0xb6f0....,
 * o sea 3 GB por encima del texto de la app: un `b` directo al trampolin
 * saltaria a cualquier sitio (en el aparato salio "TRAMPOLINE OUT OF RANGE").
 *
 * Solucion: una pagina ejecutable cerca de la app con un stub por sonda,
 *     ldr pc, [pc, #-4]      ; 0xe51ff004  (salta al literal siguiente)
 *     .word <trampolin>      ; 32 bits: sin limite de alcance
 * y en el sitio parcheado un `b` al stub (corto y siempre en rango).  Es el
 * mismo truco que ya usa alt111_v2.c en este aparato.
 *
 * Si no se consigue una pagina que alcance a TODAS las sondas, no se parchea
 * nada: se prefiere no medir a dejar el 110 con un salto mal puesto.
 */
#define SYS_munmap 91
#define SYS_mmap2 192
#define STUB_WORDS 2

static unsigned g_stub;

/* mmap2(addr, len, prot, flags, fd, off): PROT_RWX, MAP_PRIVATE|MAP_ANON. */
static void *mmap_rwx(unsigned addr)
{
    register int r0 __asm__("r0") = (int)addr;
    register int r1 __asm__("r1") = 0x1000;
    register int r2 __asm__("r2") = 7;
    register int r3 __asm__("r3") = 0x22;
    register int r4 __asm__("r4") = -1;
    register int r5 __asm__("r5") = 0;
    register int r7 __asm__("r7") = SYS_mmap2;
    __asm__ volatile("svc 0" : "+r"(r0)
                     : "r"(r1), "r"(r2), "r"(r3), "r"(r4), "r"(r5), "r"(r7)
                     : "memory");
    if ((unsigned)r0 > 0xfffff000u) return 0;      /* -errno */
    return (void *)r0;
}

/* Un `b` desde cada sitio alcanza `to`? */
static int reaches_all(unsigned to)
{
    int i;
    for (i = 0; i < NPROBES; ++i) {
        long long d = (long long)(unsigned)to -
                      (long long)(g_probes[i].va + 8u);
        if (d < -0x02000000LL || d > 0x01fffffcLL) return 0;
    }
    return 1;
}

/* Primera pagina libre que alcance a todas las sondas.  El kernel no respeta
 * la pista al pie de la letra (busca hacia abajo), asi que se acepta cualquier
 * direccion devuelta que siga alcanzando a todas. */
static unsigned stub_page(void)
{
    static const unsigned cand[] = {
        0x00800000u, 0x00a00000u, 0x00c00000u, 0x01000000u,
        0x02000000u, 0x04000000u
    };
    int i;
    for (i = 0; i < (int)(sizeof cand / sizeof cand[0]); ++i) {
        void *p;
        if (!reaches_all(cand[i])) continue;
        p = mmap_rwx(cand[i]);
        if (!p) continue;
        if (reaches_all((unsigned)p)) return (unsigned)p;
        sys3(SYS_munmap, (int)p, 0x1000, 0);
    }
    return 0;
}

/* Una sola pagina: el sitio esta alineado a 4, asi que la escritura de una
 * palabra nunca cruza.  Importante: con 0x2000 el cierre de una sonda tocaba
 * tambien la pagina siguiente y dejaba sin escritura el sitio de otra sonda
 * contigua (0x5c2ec y 0x5d26c comparten 0x5d000), y el parche siguiente moria
 * en el acto con SIGSEGV. */
static int writable(const struct probe *pr)
{
    return sys3(SYS_mprotect, (int)(pr->va & ~0xfffu), 0x1000, 7) == 0;
}

/* Se abre todo, se escribe todo y solo despues se vuelve a cerrar: asi el
 * orden de las sondas no importa y dos sondas en la misma pagina tampoco. */
static void patch_write(int i)
{
    const struct probe *pr = &g_probes[i];
    volatile u32 *p = (volatile u32 *)pr->va;
    volatile u32 *s = (volatile u32 *)(g_stub + STUB_WORDS * 4u * (unsigned)i);
    s[0] = 0xe51ff004u;                  /* ldr pc, [pc, #-4]   */
    s[1] = (u32)pr->tramp;               /* destino, 32 bits    */
    p[0] = 0xea000000u |
        ((((usize)s - (pr->va + 8u)) >> 2) & 0x00ffffffu);
}

static void patch_seal(int i)
{
    sys3(SYS_mprotect, (int)(g_probes[i].va & ~0xfffu), 0x1000, 5);
}

__attribute__((constructor)) static void f1_init(void)
{
    int i, bad = 0;

    if (!running_sdDongle()) return;
    if (exists(OFFPATH)) { log2("off by brake file", 0xffffffffu, 0, 0xffffffffu); return; }
    if (!exists(ARMEDPATH)) return;

    for (i = 0; i < NPROBES; ++i) {
        const volatile u32 *p = (const volatile u32 *)g_probes[i].va;
        if (p[0] != g_probes[i].w0 ||
            (g_probes[i].w1 && p[1] != g_probes[i].w1) ||
            (g_probes[i].w2 && p[2] != g_probes[i].w2)) {
            log2("ANCHOR MISMATCH at=", g_probes[i].va, " w0=", p[0]);
            bad = 1;
        }
    }
    if (bad) {
        log2("no probe installed", 0xffffffffu, 0, 0xffffffffu);
        return;
    }

    g_stub = stub_page();
    if (!g_stub) {
        log2("NO STUB PAGE (b no alcanza) tramp=", (usize)tramp_setup,
             " n=", (unsigned)NPROBES);
        log2("no probe installed", 0xffffffffu, 0, 0xffffffffu);
        return;
    }

    for (i = 0; i < NPROBES; ++i) {
        if (!writable(&g_probes[i])) {
            log2("mprotect failed at=", g_probes[i].va, 0, 0xffffffffu);
            log2("no probe installed", 0xffffffffu, 0, 0xffffffffu);
            return;
        }
    }

    /* Sin esto g_armed nunca deja de valer 0 y el compilador, que lo ve
     * constante, borra el cuerpo de todas las sondas: se parchea y no se
     * escribe ni una linea.  Se arma justo cuando todo lo anterior ha ido
     * bien, que es cuando de verdad se parchea. */
    g_armed = 1;
    log2("armed pid=", (unsigned)sys1(SYS_getpid, 0), " base=", SESSION_AES_KEY);
    for (i = 0; i < NPROBES; ++i) patch_write(i);
    for (i = 0; i < NPROBES; ++i) patch_seal(i);
    log2("probes ok n=", (unsigned)NPROBES, " stub=", g_stub);
    log2("tramp=", (usize)tramp_setup, " setup=", SETUP_VA);
    log2("pasivo: sin sockets ni claves derivadas", 0xffffffffu, 0, 0xffffffffu);
}
