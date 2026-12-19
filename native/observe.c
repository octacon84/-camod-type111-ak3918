/* native111.so - observador pasivo del cierre de la sesion CarPlay.
 *
 * Interpone accept/recv/recvfrom/read/send/sendto/write/writev/sendmsg/
 * shutdown/close y REENVIA cada llamada a la libc real del proceso
 * (dlsym(RTLD_NEXT, ...)).  Lo unico que anade es una linea en
 * /usr/data/diag/observe.log.
 *
 * Reglas que se cumplen para no alterar la semantica (esto es lo que se
 * corrigio respecto de la primera version):
 *
 *   1. errno del llamante se SALVA al entrar y se RESTAURA antes de invocar a
 *      la libc.  Asi los sondeos (getsockname/getpeername) y el propio log no
 *      dejan un errno falso cuando la operacion va a tener exito.
 *   2. Si la libc falla, se guarda su errno, se escribe el log y se vuelve a
 *      dejar EXACTAMENTE ese errno al llamante.
 *   3. Los punteros reales se resuelven UNA vez en el constructor, antes de
 *      que la app llame a nada: no hay dlsym dentro de la ruta de la llamada
 *      (evita recursion y efectos laterales en el primer uso).
 *   4. Si la resolucion fallare, se degrada a la syscall cruda y, si tampoco
 *      hubiera __errno_location, se reenvia sin tocar errno.  Nunca se
 *      devuelve -1 inventado: si no se puede atender, no se interpone nada.
 *   5. El log usa syscalls directas (open/write/close), que no tocan errno.
 *   6. writev/sendmsg solo se LEEN, y solo los bytes que la libc dijo haber
 *      escrito: una escritura parcial se registra tal cual quedo.
 *   7. No hay doble registro: en uClibc-ng send()/recv() llegan a
 *      sendto()/recvfrom() por alias internos (hidden), no por el PLT, asi
 *      que el gancho no se reentra; las capturas del aparato muestran una
 *      sola linea P OUT por respuesta.
 *
 * Autoprueba: con /usr/data/diag/observe.selftest hace un ciclo real de
 * socketpair + TCP (accept/recv/EOF/close) con errno centinela y deja el
 * resultado en el log.  Sin ese testigo no se ejecuta.
 *
 * Se arma con /usr/data/diag/observe.on; el lanzador precarga el .so solo si
 * existe /usr/data/diag/shim.one, que consume una vez.
 *
 * Prueba de host de la grabadora: native/test_observe.c (no toca el aparato).
 */
typedef unsigned int u32;

/* Production builds must not rewrite the application's SETUP socket. The
 * experimental rewriter remains available only to the host test harness,
 * salvo que el build lo pida a proposito con -DALLOW_S111_REWRITE (paquete de
 * banco).  Y AUN ASI, en el aparato la reescritura del /info al telefono
 * exige la marca /usr/data/diag/car111.bench: sin ella no se manda ni un byte
 * distinto al iPhone, aunque el .so lleve el codigo. */
#if !defined(OBSERVE_HOST) && !defined(NO_S111_REWRITE) && \
    !defined(ALLOW_S111_REWRITE)
#define NO_S111_REWRITE 1
#endif

#include "logcap.h"
#include "io111.h"
#include "plan111.h"

/* Marca de build.  build.sh la define con el hash de las fuentes (o con
 * BUILD_TAG=... si se fuerza).  Sale como primera linea del log para que un
 * solo viaje diga QUE .so esta corriendo, sin adivinar por el md5 del PC. */
#ifndef BUILD_TAG
#define BUILD_TAG "dev"
#endif

#define SYS_read           3
#define SYS_write          4
#define SYS_open           5
#define SYS_close          6
#define SYS_getpid        20
#define SYS_readlink      85
#define SYS_writev       146
#define SYS_clock_gettime 263
#define SYS_socketpair   199
#define SYS_socket       281
#define SYS_bind         282
#define SYS_connect      283
#define SYS_listen       284
#define SYS_accept       285
#define SYS_getsockname  286
#define SYS_getpeername  287
#define SYS_poll          168
#define SYS_fork           2
#define SYS_exit           1
#define SYS_unlink        10
#define SYS_send         289
#define SYS_sendto       290
#define SYS_recv         291
#define SYS_recvfrom     292
#define SYS_shutdown     293
#define SYS_setsockopt   294
#define SYS_sendmsg      296

#ifdef OBSERVE_HOST
/* Variante para probar la logica en el PC: ver native/test_observe.c. */
#define LOGPATH   ".tmp/observe_test/observe.log"
#define FLAGPATH  ".tmp/observe_test/observe.on"
#define VERBPATH  ".tmp/observe_test/observe.verbose"
#define TESTPATH  ".tmp/observe_test/observe.selftest"
#define PROTOPATH ".tmp/observe_test/observe.proto"
#else
#define LOGPATH  "/usr/data/diag/observe.log"
#define FLAGPATH "/usr/data/diag/observe.on"
#define VERBPATH "/usr/data/diag/observe.verbose"
#define TESTPATH "/usr/data/diag/observe.selftest"
#define PROTOPATH "/usr/data/diag/observe.proto"
#endif

/* El CID del cuadro se genera para cada SETUP; nunca reutilizar el mismo
 * identificador con la clave AES de una sesion. */
#define VC111_PROBE_CID 0xe5f7a68d7b0f4305ULL

#define CLOCK_MONOTONIC 1
#define AF_UNIX 1
#define AF_INET 2
#define SOCK_STREAM 1
#define SOL_SOCKET 1
#define SO_REUSEADDR 2

extern void *dlsym(void *handle, const char *name);
extern int *__errno_location(void);
#define RTLD_NEXT ((void *)-1L)

typedef int (*accept_fn)(int, void *, void *);
typedef int (*recv_fn)(int, void *, unsigned, int);
typedef int (*recvfrom_fn)(int, void *, unsigned, int, void *, void *);
typedef int (*send_fn)(int, const void *, unsigned, int);
typedef int (*sendto_fn)(int, const void *, unsigned, int, const void *, unsigned);
typedef int (*shutdown_fn)(int, int);
typedef int (*close_fn)(int);

/* Cabeceras de iovec/msghdr tal como las ve el proceso (uClibc-ng, ARM). */
struct iovec_ {
    void *base;
    unsigned len;
};
struct msghdr_ {
    void *name;
    unsigned namelen;
    struct iovec_ *iov;
    unsigned iovlen;
    void *ctl;
    unsigned controllen;
    int flags;
};
typedef int (*writev_fn)(int, const struct iovec_ *, int);
typedef int (*sendmsg_fn)(int, const struct msghdr_ *, int);

static accept_fn   real_accept;
static recv_fn     real_recv;
static recvfrom_fn real_recvfrom;
static send_fn     real_send;
static sendto_fn   real_sendto;
static shutdown_fn real_shutdown;
static close_fn    real_close;
/* write() es la otra via por la que el receptor puede contestar: si la usa en
 * vez de send(), sin este enganche el volcado del /info saldria vacio. */
typedef int (*write_fn)(int, const void *, unsigned);
static write_fn    real_write;
/* idem para la entrada: el servidor puede leer con read() en vez de recv(). */
typedef int (*read_fn)(int, void *, unsigned);
static read_fn     real_read;
/* La respuesta tambien puede salir en varios iovecs o dentro de un msghdr. */
static writev_fn   real_writev;
static sendmsg_fn  real_sendmsg;
static int        *errno_p;

static int armed;
static int verbose;
static int proto;
static int proto_capture;
static int budget = 600;
static int verbose_budget = 40;

/* --- syscalls (ARM EABI v5) --------------------------------------------- */

#ifndef OBSERVE_HOST
static long sys_raw6(long n, long a, long b, long c, long d, long e, long f)
{
    register long r0 __asm__("r0") = a;
    register long r1 __asm__("r1") = b;
    register long r2 __asm__("r2") = c;
    register long r3 __asm__("r3") = d;
    register long r4 __asm__("r4") = e;
    register long r5 __asm__("r5") = f;
    register long r7 __asm__("r7") = n;
    __asm__ volatile("svc 0" : "+r"(r0)
                     : "r"(r1), "r"(r2), "r"(r3), "r"(r4), "r"(r5), "r"(r7) : "memory");
    return r0;
}
static long sys6(long n, long a, long b, long c, long d, long e)
{
    return sys_raw6(n, a, b, c, d, e, 0);
}

/* Raw Linux syscalls return -errno, unlike the libc API being interposed. */
static int fallback_result(long r)
{
    if ((unsigned long)r >= (unsigned long)-4095) {
        int *p = __errno_location();
        if (p) *p = (int)-r;
        return -1;
    }
    return (int)r;
}
static long sys1(long n, long a) { return sys6(n, a, 0, 0, 0, 0); }
static long sys2(long n, long a, long b) { return sys6(n, a, b, 0, 0, 0); }
static long sys3(long n, long a, long b, long c) { return sys6(n, a, b, c, 0, 0); }
static long sys4(long n, long a, long b, long c, long d) { return sys6(n, a, b, c, d, 0); }

/* errno is thread-local: never reuse the constructor thread's pointer. */
static int en(void) { int *p = __errno_location(); return p ? *p : 0; }
static void set_en(int v) { int *p = __errno_location(); if (p) *p = v; }
#endif

/* --- registro ------------------------------------------------------------ */

static char *put(char *p, const char *s) { while (*s) *p++ = *s++; return p; }
static char *putu(char *p, unsigned v)
{
    char t[12]; int k = 0;
    if (!v) { *p++ = '0'; return p; }
    while (v) { t[k++] = (char)('0' + (v % 10)); v /= 10; }
    while (k) *p++ = t[--k];
    return p;
}
static char *puti(char *p, int v)
{
    if (v < 0) { *p++ = '-'; return putu(p, (unsigned)(-v)); }
    return putu(p, (unsigned)v);
}
static char lower(char c) { return (c >= 'A' && c <= 'Z') ? (char)(c + 32) : c; }

#ifdef OBSERVE_HOST
#include <fcntl.h>
#include <io.h>
#include <time.h>

static int errno_h;
int *__errno_location(void) { return &errno_h; }
void *dlsym(void *handle, const char *name) { (void)handle; (void)name; return 0; }

static unsigned now_ms(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return (unsigned)ts.tv_sec * 1000u + (unsigned)(ts.tv_nsec / 1000000L);
}
static void logln(char *buf, int n)
{
#ifdef TYPE111_QUIET
    return;
#endif
    int fd = _open(LOGPATH, _O_WRONLY | _O_CREAT | _O_APPEND | _O_BINARY, 0644);
    if (fd < 0 || n <= 0) return;
    _write(fd, buf, n);
    _close(fd);
}
#else
static unsigned now_ms(void)
{
    struct { int sec; long nsec; } ts;
    if (sys2(SYS_clock_gettime, CLOCK_MONOTONIC, (long)&ts) != 0) return 0;
    return (unsigned)ts.sec * 1000u + (unsigned)(ts.nsec / 1000000L);
}

static void logln(char *buf, int n)
{
#ifdef TYPE111_QUIET
    return;
#endif
    int fd = (int)sys3(SYS_open, (long)LOGPATH, 0x441 /*WRONLY|CREAT|APPEND*/, 0644);
    if (fd < 0) return;
    if (logcap(fd)) logcap_mark(fd);
    sys3(SYS_write, fd, (long)buf, n);
    sys1(SYS_close, fd);
}
#endif

static void ev_lr(const char *what, int fd, int a, int b, int ret, int err, void *ra)
{
    char buf[128];
    char *p = buf;
    unsigned addr = (unsigned)(unsigned long long)ra;
    int i;
    if (!armed || budget-- <= 0) return;
    p = put(p, "t=");      p = putu(p, now_ms());
    p = put(p, " ev=");    p = put(p, what);
    p = put(p, " fd=");    p = puti(p, fd);
    p = put(p, " p1=");    p = puti(p, a);
    p = put(p, " p2=");    p = puti(p, b);
        p = put(p, " ret=");  p = puti(p, ret);
    p = put(p, " errno="); p = puti(p, err);
    /* direccion del codigo de la app que hizo la llamada: permite saber QUE
     * funcion cierra la sesion sin adivinar. */
    p = put(p, " lr=0x");
    for (i = 7; i >= 0; i--) *p++ = "0123456789abcdef"[(addr >> (i * 4)) & 15];
    *p++ = '\n';
    logln(buf, (int)(p - buf));
}

static void ev(const char *what, int fd, int a, int b, int ret, int err)
{
    ev_lr(what, fd, a, b, ret, err, 0);
}

static void mark2(const char *a, int v)
{
    char buf[128];
    char *p = put(buf, a);
    p = puti(p, v);
    *p++ = '\n';
    logln(buf, (int)(p - buf));
}

static void mark4(const char *a, int v, const char *b, int v2)
{
    char buf[128];
    char *p = put(buf, a);
    p = puti(p, v);
    p = put(p, b);
    p = puti(p, v2);
    *p++ = '\n';
    logln(buf, (int)(p - buf));
}

static void mark0(const char *a)
{
    char buf[128];
    char *p = put(buf, a);
    *p++ = '\n';
    logln(buf, (int)(p - buf));
}

#ifndef OBSERVE_HOST
/* Puertos de un socket.  Modifican errno: SIEMPRE se usan con en()/set_en()
 * alrededor, nunca en el camino de exito sin restaurar. */
static int probe_port(int fd, int peer)
{
    char sa[32]; int len = 32; int i;
    for (i = 0; i < 32; i++) sa[i] = 0;
    /* el kernel recibe la longitud POR PUNTERO; pasarla por valor daba EFAULT
     * y todos los puertos salian -1 (defecto de la primera version). */
    if (sys3(peer ? SYS_getpeername : SYS_getsockname, fd, (long)sa, (long)&len) != 0)
        return -1;
    /* AF_INET (2) y AF_INET6 (10): en ambos el puerto va en los bytes 2-3.
     * El receptor del dongle escucha en IPv6, por eso antes los ACCEPT daban
     * -1 y no se podian atribuir. */
    if (!((sa[0] == AF_INET && sa[1] == 0) || sa[0] == 10)) return -1;
    return ((unsigned char)sa[2] << 8) | (unsigned char)sa[3];
}

/* Sondea puertos sin dejar rastro en errno. */
static void probe(int fd, int *lp, int *pp)
{
    int saved = en();
    *lp = probe_port(fd, 0);
    *pp = probe_port(fd, 1);
    set_en(saved);
}
#endif

/* --- grabadora de protocolo (solo con observe.proto) --------------------
 *
 * ATRIBUCION PETICION -> RESPUESTA.  Cada descriptor lleva DOS maquinas de
 * estados, una por sentido (pin/pout), y cada mensaje se consume completo
 * antes de mirar el siguiente:
 *
 *   - la cabecera se acumula hasta \r\n\r\n (o 320 B) y deja una linea
 *     P IN/P OUT con su primera linea;
 *   - Content-Length dice cuantos bytes de cuerpo hay que saltar, de modo que
 *     una conexion con varias peticiones seguidas no se desalinea (antes solo
 *     se reconocia el PRIMER mensaje de cada descriptor y el resto se perdia);
 *   - al entrar un GET/POST /info se guarda su CSeq y un reqseq propio;
 *   - la primera respuesta de estado (RTSP/1.x o HTTP/1.x) que sale por ESE
 *     mismo descriptor se empareja con ese reqseq: se emite INFO answer con
 *     el codigo, el CSeq y el Content-Length, y se vuelca cabecera + cuerpo
 *     (cabecera mas hasta 8192 B de cuerpo). Al llegar al Content-Length se emite INFO fin con los
 *     bytes realmente vistos.
 *   - si pasan 8 s sin respuesta, la siguiente actividad de ese descriptor
 *     deja INFO sinrespuesta: la peticion llego, pero no salio respuesta por
 *     ninguna de las vias enganchadas.
 *
 * writev/sendmsg se reconstruyen iovec a iovec pero SOLO con los r bytes que
 * devolvio la libc: en una escritura parcial se registra exactamente lo que
 * acepto el kernel, ni un byte de mas.  Solo se lee el buffer: no se modifica
 * el contenido ni el tamano de la transferencia.
 */

#define ASM_FDS   64
#define HEAD_MAX 320
#define BODY_PHONE 8192        /* /info saliente y SETUP entrante del telefono */
#define BODY_HU  8192          /* cuerpo del trafico con el coche: el /info
                                * del HU son 6551 B y hay que verlo entero */
#define HOLD_MS  8000

struct pstream {
    char head[HEAD_MAX];
    unsigned n;            /* bytes acumulados de la cabecera actual        */
    unsigned char hdr;     /* 1 = cabecera emitida, toca reiniciar          */
    unsigned char dumping; /* 1 = el cuerpo de este mensaje se vuelca       */
    unsigned char ans;     /* 1 = ESTE mensaje es la respuesta al /info     */
    int left;              /* bytes de cuerpo que faltan por consumir       */
    int dump_left;         /* bytes de cuerpo que aun se pueden volcar      */
    int clen;              /* Content-Length declarado (-1 si no venia)     */
    unsigned dump_id;      /* identificador por descriptor y sentido        */
    unsigned dump_off;     /* desplazamiento dentro del volcado actual      */
};

/* Peticion /info pendiente de respuesta en un descriptor. */
struct preq {
    unsigned char active;
    unsigned char answered;
    unsigned seq;
    unsigned cseq;
    unsigned has_cseq;
    unsigned t;
    int body;              /* bytes de cuerpo vistos en SU respuesta        */
};

static struct pstream pin[ASM_FDS], pout[ASM_FDS];
static struct preq    preg[ASM_FDS];
/* Presupuesto del proximo cuerpo a volcar en cada sentido, por descriptor: lo
 * deja una peticion SETUP o /info y lo consume la respuesta.  0 = nada. */
static int want_in[ASM_FDS];
static int want_out[ASM_FDS];
static unsigned g_seq;
static int proto_budget = 300;
static int info_budget = 60;

/* --- estado del espejo 110 -> 111 ----------------------------------------
 *
 * El cuerpo de la respuesta del HMI NO llega alineado con el recv: la
 * cabecera RTSP y el bplist pueden venir en llamadas distintas, y el bplist no
 * empieza en el byte 0 del buffer.  `s111_ports` exige un bplist entero desde
 * el principio, asi que se acumula el cuerpo aqui, en el unico sitio que
 * conoce sus limites exactos: el ensamblador de protocolo. */
#define MIR_RX_MAX 2048
#define MIR_FDS 64

static int mir_own_enabled;        /* sonda antigua: decidido al arrancar */
static int mir_fd = -1;             /* socket al dataPort 111 del coche     */
static int mir_p110;                /* dataPort del 110 en esta sesion     */
static unsigned mir_port;           /* dataPort 111 vigente                */
static signed char mir_cache[64];   /* -1 = sin mirar, 0/1 = veredicto     */
static unsigned mir_bytes, mir_copies;
static char mir_rx[MIR_RX_MAX];     /* cuerpo de la respuesta en curso     */
static int mir_rx_fd = -1, mir_rx_len, mir_rx_need;

static void mir_scan(int fd, const char *buf, int n);
static void mir_feed(int fd, const void *buf, int n);
static void mir_start(int fd, unsigned port, unsigned p110);

/* SETUP propio del cuadro (metodo V851, conexion propia): se guarda el cuerpo
 * del SETUP del 110 y su peer, y un hijo pide el 111 en SU socket.  El socket
 * de la app no se lee ni se escribe nunca. */
#define VC_BODY_MAX 640
static char vc_body[VC_BODY_MAX];
static int  vc_len, vc_tried;
static int  s111_cur_fd = -1;      /* fd de la via que llama al gancho */
static struct plan111_ep vc_ep;    /* peer del HMI (solo lectura del sockaddr) */
static unsigned short vc_rtsp_port;
static unsigned mir_polls;
static int  s111_record(int fd, const char *body, int clen);
#ifndef NO_S111_REWRITE
static void mir_poll_port(int fd);   /* recoge el dataPort que deje el hijo */
#else
static void mir_poll_port(int fd) { (void)fd; }
#endif

static int starts_with(const char *b, const char *p)
{
    while (*p) { if (*b != *p) return 0; b++; p++; }
    return 1;
}

static int is_proto(const char *b, int n)
{
    static const char *tok[] = {
        "GET ", "POST ", "PUT ", "SETUP ", "RECORD ", "TEARDOWN ",
        "OPTIONS ", "FLUSH ", "ANNOUNCE ", "SET_PARAMETER ",
        "RTSP/1.", "HTTP/1."
    };
    int i, k;
    if (n < 4) return 0;
    for (i = 0; i < (int)(sizeof(tok) / sizeof(tok[0])); i++) {
        k = 0;
        while (tok[i][k]) k++;
        if (n >= k && starts_with(b, tok[i])) return 1;
        /* la trama puede llegar partida: "GET /in" de "GET /info ..." */
        if (n < k && starts_with(tok[i], b)) return 1;
    }
    return 0;
}

/* Fin de cabecera: \r\n\r\n en los ultimos 4 bytes acumulados. */
static int hdr_end(const char *b, unsigned n)
{
    return n >= 4 && b[n - 4] == '\r' && b[n - 3] == '\n' &&
           b[n - 2] == '\r' && b[n - 1] == '\n';
}

/* Valor entero de una cabecera (case-insensitive); -1 si no esta. */
static int hdr_int(const char *b, unsigned n, const char *name, int nl)
{
    unsigned i = 0, s, e, v;
    int k, r;
    while (i < n && b[i] != '\n') i++;            /* saltar la primera linea */
    while (i < n) {
        i++;                                      /* tras el \n */
        s = i;
        while (i < n && b[i] != '\n') i++;
        e = i;
        if (e > s && b[e - 1] == '\r') e--;
        if (e == s) continue;                     /* linea en blanco */
        for (k = 0; k < nl; k++) {
            if (s + (unsigned)k >= e || lower(b[s + k]) != name[k]) break;
        }
        if (k != nl || s + nl >= e || b[s + nl] != ':') continue;
        v = s + nl + 1;
        while (v < e && (b[v] == ' ' || b[v] == '\t')) v++;
        r = 0;
        while (v < e && b[v] >= '0' && b[v] <= '9') { r = r * 10 + (b[v] - '0'); v++; }
        return r;
    }
    return -1;
}

/* La primera linea es "METODO /info ..."?  (el /info del telefono) */
static int req_is_info(const char *b, unsigned n)
{
    unsigned i = 0, s;
    while (i < n && b[i] != ' ' && b[i] != '\r' && b[i] != '\n') i++;   /* metodo */
    if (i == 0 || i >= n || b[i] != ' ') return 0;
    s = i + 1;
    while (s < n && b[s] == ' ') s++;
    if (s + 5 > n || b[s] != '/') return 0;
    if (!(b[s + 1] == 'i' && b[s + 2] == 'n' && b[s + 3] == 'f' && b[s + 4] == 'o')) return 0;
    if (s + 5 == n) return 1;
    return b[s + 5] == ' ' || b[s + 5] == '?' || b[s + 5] == '/';
}

static void proto_line(int dir, int fd, const char *b, int n)
{
    char buf[160];
    char *p = buf;
    int i, lim;
    if (!proto_capture || proto_budget-- <= 0) return;
    p = put(p, "t=");   p = putu(p, now_ms());
    p = put(p, " P ");  p = put(p, dir ? "OUT" : "IN");
    p = put(p, " fd="); p = puti(p, fd);
    p = put(p, " \"");
    lim = n < 76 ? n : 76;
    for (i = 0; i < lim; i++) {
        unsigned char c = (unsigned char)b[i];
        if (c == '\r' || c == '\n') break;
        *p++ = (c >= 0x20 && c < 0x7f) ? (char)c : '.';
    }
    *p++ = '"'; *p++ = '\n';
    logln(buf, (int)(p - buf));
}

/* La respuesta al /info es un plist binario: solo un hexdump permite leerla
 * despues en el PC y ver QUE le anuncia el dongle al iPhone (features,
 * pantalla, modo).  El presupuesto es POR MENSAJE: no se puede reiniciar y
 * volver a volcar sin fin. */
static void hexdump(int dir, int fd, struct pstream *s, const char *b, int n)
{
    char line[128];
    char *p;
    int i, k, lim;
    if (!proto_capture || fd < 0 || fd >= ASM_FDS || n <= 0 || s->dump_left <= 0) return;
    lim = n < s->dump_left ? n : s->dump_left;
    for (i = 0; i < lim; i += 32) {
        p = line;
        p = put(p, "H fd="); p = puti(p, fd);
        p = put(p, dir ? " dir=OUT msg=" : " dir=IN msg=");
        p = putu(p, s->dump_id); p = put(p, " off="); p = putu(p, s->dump_off + (unsigned)i);
        p = put(p, " hex=");
        for (k = i; k < i + 32 && k < lim; k++) {
            unsigned char c = (unsigned char)b[k];
            *p++ = "0123456789abcdef"[c >> 4];
            *p++ = "0123456789abcdef"[c & 15];
        }
        *p++ = '\n';
        logln(line, (int)(p - line));
    }
    s->dump_off += (unsigned)lim;
    s->dump_left -= lim;
    if (s->dump_left <= 0) mark2("H fin volcado fd=", fd);
}

/* --- lineas INFO: la atribucion peticion/respuesta ----------------------- */

static char *pinfo(char *p, const char *tag, int fd, unsigned seq)
{
    p = put(p, "INFO ");         p = put(p, tag);
    p = put(p, " fd=");          p = puti(p, fd);
    p = put(p, " reqseq=");      p = putu(p, seq);
    return p;
}

static void info_req(int fd, unsigned seq, int cseq, int has_cseq)
{
    char b[160];
    char *p;
    if (info_budget-- <= 0) return;
    p = pinfo(b, "req", fd, seq);
    if (has_cseq) { p = put(p, " cseq="); p = puti(p, cseq); }
    *p++ = '\n';
    logln(b, (int)(p - b));
}

static void info_answer(int fd, unsigned seq, int cseq, int has_cseq,
                        const char *head, int clen)
{
    char b[240];
    char *p;
    int i;
    if (info_budget-- <= 0) return;
    p = pinfo(b, "answer", fd, seq);
    if (has_cseq) { p = put(p, " cseq="); p = puti(p, cseq); }
    p = put(p, " status=\"");
    for (i = 0; i < 64 && head[i] && head[i] != '\r' && head[i] != '\n'; i++)
        *p++ = (head[i] >= 0x20 && head[i] < 0x7f) ? head[i] : '.';
    *p++ = '"';
    p = put(p, " clen="); p = puti(p, clen);
    *p++ = '\n';
    logln(b, (int)(p - b));
}

static void info_fin(int fd, unsigned seq, int body, int clen)
{
    char b[160];
    char *p;
    if (info_budget-- <= 0) return;
    p = pinfo(b, "fin", fd, seq);
    p = put(p, " body="); p = puti(p, body);
    p = put(p, " clen="); p = puti(p, clen);
    *p++ = '\n';
    logln(b, (int)(p - b));
}

static void info_none(int fd, unsigned seq, unsigned ms)
{
    char b[160];
    char *p;
    if (info_budget-- <= 0) return;
    p = pinfo(b, "sinrespuesta", fd, seq);
    p = put(p, " ms="); p = putu(p, ms);
    *p++ = '\n';
    logln(b, (int)(p - b));
}

/* --- consumo del flujo -------------------------------------------------- */

static void body_done(int dir, int fd);

/* Captura de lo que el HMI manda a la app (respuestas IN): el /info del coche
 * con el descriptor del cuadro y su SETUP con `enabledFeatures`.  Va aqui
 * arriba porque head_done() y body_bytes() la usan. */
#define CAR_BODY 12288            /* el /info del coche son 6551 B */
static char car_body[CAR_BODY];   /* SCRATCH: cuerpo en curso (se pisa)   */
static char car_info[CAR_BODY];   /* COPIA del /info del coche, estable   */
static int  car_blen;             /* 0 = aun no capturado */
static int  car_tokens;           /* capabilities concedidas por el coche */
static int  car_rx_fd = -1, car_rx_len, car_rx_need;

static int s111_has(const char *b, int n, const char *pat, int pl)
{
    int i, k;
    for (i = 0; i + pl <= n; ++i) {
        for (k = 0; k < pl && b[i + k] == pat[k]; ++k) {}
        if (k == pl) return 1;
    }
    return 0;
}
extern int  p111_car_tokens(const unsigned char *car, int cn);
extern int  p111_parse_tokens(const char *s, int n);
extern void sf_set_car_tokens(int bits);
extern int  s111_ports(const unsigned char *in, int n, unsigned *p110, unsigned *p111);
extern int  s111_add_vc_cid(const unsigned char *in, int n, unsigned char *out, int cap,
                            const char *uuid, uint64_t cid111);

/* El relay del lado telefono (native/type111_arm.c) no pide el 111 al coche:
 * lo recibe ya negociado aqui, en /usr/data/diag/car111.port y car111.cid.
 * Sin esos dos ficheros, su gancho del SETUP 111 no engancha nada y el iPhone
 * se queda sin cuadro (`video type:0 err:-6727`).  Se escriben en cuanto el
 * coche concede el puerto, ANTES de que el telefono vuelva a negociar. */
static void car111_save(unsigned port, unsigned long long cid);
static unsigned long long car_pending_cid;
static int car_pending_fd = -1, car_pending_cseq = -1;
static int car_response_matches;

#ifdef OBSERVE_HOST
static unsigned test_car111_port;
static unsigned long long test_car111_cid;
static void car111_save(unsigned port, unsigned long long cid)
{
    if (port && port <= 65535 && cid) {
        test_car111_port = port;
        test_car111_cid = cid;
    }
}
static void car111_clear(void) { test_car111_port = 0; test_car111_cid = 0; }
static unsigned long long car111_random_cid(void)
{
    static unsigned long long next = 0x1234567800000000ULL;
    return ++next;
}
/* En el PC no se vuelcan cuerpos: solo interesa el camino del aparato. */
static void save_blob(const char *path, const void *buf, int n)
{
    (void)path; (void)buf; (void)n;
}
#else
/* Cuerpo crudo de un mensaje, para poder decodificarlo con plistlib en el PC.
 * Se reescribe en cada SETUP: lo que interesa es el ultimo intento. */
static void save_blob(const char *path, const void *buf, int n)
{
    int f;
    if (n <= 0) return;
    f = (int)sys3(SYS_open, (long)path, 0x241, 0644);
    if (f < 0) return;
    sys3(SYS_write, f, (long)buf, n);
    sys1(SYS_close, f);
}
static void car111_clear(void)
{
    /* El puerto se elimina primero: el lector no debe ver un CID viejo como
     * una concesion nueva. */
    sys1(SYS_unlink, (long)"/usr/data/diag/car111.port");
    sys1(SYS_unlink, (long)"/usr/data/diag/car111.cid");
}
static unsigned long long car111_random_cid(void)
{
    unsigned char b[8];
    unsigned long long v = 0;
    int fd, n, i;
    fd = (int)sys3(SYS_open, (long)"/dev/urandom", 0, 0);
    if (fd < 0) return 0;
    n = (int)sys3(SYS_read, fd, (long)b, sizeof b);
    sys1(SYS_close, fd);
    if (n != (int)sizeof b) return 0;
    for (i = 0; i < 8; ++i) v = (v << 8) | b[i];
    return v;
}
static int put_num_file(const char *path, unsigned long long v)
{
    char b[24];
    int k = 0, q, f;
    char t[24];

    if (!v) { b[k++] = '0'; }
    else { q = 0; while (v) { t[q++] = (char)('0' + (int)(v % 10)); v /= 10; }
           while (q) b[k++] = t[--q]; }
    b[k++] = 0x0a;
    f = (int)sys3(SYS_open, (long)path, 0x241, 0644);
    if (f < 0) return 0;
    q = (int)sys3(SYS_write, f, (long)b, k);
    sys1(SYS_close, f);
    return q == k;
}
static void car111_save(unsigned port, unsigned long long cid)
{
    if (!port || port > 65535 || !cid) return;
    car111_clear();
    if (!put_num_file("/usr/data/diag/car111.cid", cid) ||
        !put_num_file("/usr/data/diag/car111.port", port)) {
        car111_clear();
        mark2("CAR 111 no se pudo guardar puerto=", (int)port);
        return;
    }
    mark4("CAR 111 listo puerto=", (int)port, " cid_lo=", (int)(cid & 0xffffffffu));
}

/* --- banco: descriptor y capabilities sin coche --------------------------
 *
 * Con el iPhone en casa no hay HMI que declare el cuadro ni que conceda
 * capabilities, y `info_rewrite` no toca nada sin descriptor (`car_blen`).
 * Para comprobar si iOS pide el 111 cuando el /info y la respuesta del SETUP
 * lo declaran, basta con dejar dos ficheros en el aparato:
 *
 *   /usr/data/diag/car111.info    cuerpo bplist del /info del coche, tal cual
 *                                 se capturo (logs/carinfo_viaje.bin)
 *   /usr/data/diag/car111.tokens  texto: `altScreen viewAreas`, o 1, 2, 3
 *
 * Nada de esto se aplica sin la marca /usr/data/diag/car111.bench: un
 * car111.info olvidado de una prueba anterior no puede cambiar la sesion del
 * coche.  Solo banco; se leen al arrancar y tras cada reset de sesion. */
static void car_bench_load(void)
{
#ifndef NO_CAR111_BENCH
    char t[64];
    int f, n, bits;

    f = (int)sys3(SYS_open, (long)"/usr/data/diag/car111.bench", 0, 0);
    if (f < 0) return;                  /* sin marca, como si no existiera */
    sys1(SYS_close, f);
    mark0("CAR banco activo (car111.bench)");

    if (!car_blen) {
        f = (int)sys3(SYS_open, (long)"/usr/data/diag/car111.info", 0, 0);
        if (f >= 0) {
            n = (int)sys3(SYS_read, f, (long)car_info, CAR_BODY);
            sys1(SYS_close, f);
            if (n > 8 && car_info[0] == 'b' && car_info[1] == 'p' &&
                car_info[2] == 'l' && car_info[3] == 'i' &&
                car_info[4] == 's' && car_info[5] == 't') {
                car_blen = n;
                mark2("CAR banco descriptor=", n);
            }
        }
    }
    f = (int)sys3(SYS_open, (long)"/usr/data/diag/car111.tokens", 0, 0);
    if (f >= 0) {
        n = (int)sys3(SYS_read, f, (long)t, (int)sizeof t);
        sys1(SYS_close, f);
        if (n > 0) {
            bits = p111_parse_tokens(t, n);
            if (bits) {
                car_tokens = bits;
                sf_set_car_tokens(bits);
                mark4("CAR banco tokens alt=", bits & 1, " viewAreas=", (bits >> 1) & 1);
            }
        }
    }
#endif
}
#endif

static void car_body_chunk(int dir, int fd, const char *b, int n)
{
    int i;
    if (dir || fd != car_rx_fd || n <= 0) return;
    if (car_rx_len + n > CAR_BODY) { car_rx_fd = -1; car_rx_len = 0; return; }
    for (i = 0; i < n; ++i) car_body[car_rx_len + i] = b[i];
    car_rx_len += n;
}

/* Descriptor y capabilities tienen fronteras distintas: el coche contesta
 * al SETUP con enabledFeatures ANTES de que la app le pida el /info.  Ese GET
 * invalida solo el descriptor viejo; no borra tokens recien concedidos. */
static void car_descriptor_reset(void)
{
    car_blen = 0;
}

/* auth-setup inicia una sesion nueva.  TEARDOWN / termina la sesion RTSP
 * principal.  TEARDOWN /NoUse pertenece al intento aislado del type 111 y no
 * debe vaciar la negociacion CarPlay vigente. */
static void car_session_reset(void)
{
    car_blen = 0;
    car_pending_cid = 0;
    car_pending_fd = -1;
    car_pending_cseq = -1;
    car_response_matches = 0;
    car111_clear();
    car_rx_fd = -1;
    car_rx_len = 0;
    car_rx_need = 0;
    car_tokens = 0;
    sf_set_car_tokens(0);
#ifndef OBSERVE_HOST
    car_bench_load();               /* banco: descriptor y tokens sin coche */
#endif
}

/* Cuerpo completo de una respuesta del HMI: se clasifica aqui, ya entero.
 *   - lleva `displays`  -> es el /info del coche: se guarda como fuente del
 *     descriptor del cuadro (lo traslada p111_info, sin inventar valores);
 *   - lleva `enabledFeatures` -> es su SETUP: de ahi salen las capabilities
 *     que el coche concede, que son las unicas que el dongle puede declarar.
 * Solo se copia: el mensaje sigue su camino sin cambios. */
static void car_body_done(int dir, int fd)
{
    int n = car_rx_len, bits;

    if (dir || fd != car_rx_fd) return;
    car_rx_fd = -1;
    car_rx_len = 0;
    if (n < 64 || car_rx_need <= 0 || n < car_rx_need) return;
    if (!(car_body[0] == 'b' && car_body[1] == 'p' && car_body[2] == 'l' &&
          car_body[3] == 'i' && car_body[4] == 's' && car_body[5] == 't')) return;

    if (s111_has(car_body, n, "displays", 8)) {
        /* Copia estable: car_body es el scratch y lo pisa el siguiente cuerpo
         * (cualquier respuesta del HMI), asi que sin esto el traslado leeria
         * bytes de otro mensaje. */
        int i;
        for (i = 0; i < n; ++i) car_info[i] = car_body[i];
        car_blen = n;
        mark4("CAR info del coche guardado=", n, " views=",
              s111_has(car_info, n, "viewAreas", 9));
        return;
    }
    if (s111_has(car_body, n, "dataPort", 8)) {
        /* Respuesta del SETUP de pantalla del HMI: aqui se ve, sin decodificar
         * a mano, si concedio puerto para el 111 o solo para el 110. */
        unsigned p110 = 0, p111 = 0;
        if (car_response_matches) {
            save_blob("/usr/data/diag/carsetup.bin", car_body, n);
            mark2("CAR setup resp len=", n);
        }
        if (s111_ports((const unsigned char *)car_body, n, &p110, &p111)) {
            mark4("CAR streams puerto110=", (int)p110, " puerto111=", (int)p111);
            if (p111 && car_response_matches && fd == car_pending_fd && car_pending_cid)
                car111_save(p111, car_pending_cid);
        }
        if (car_response_matches) {
            car_pending_cid = 0;
            car_pending_fd = -1;
            car_pending_cseq = -1;
            car_response_matches = 0;
        }
        return;
    }
    if (s111_has(car_body, n, "enabledFeatures", 15)) {
        bits = p111_car_tokens((const unsigned char *)car_body, n);
        /* Reemplazar, no acumular: cada SETUP del coche informa exactamente
         * las capabilities concedidas en esta respuesta. */
        car_tokens = bits;
        sf_set_car_tokens(bits);
        if (!bits) mark2("CAR SETUP sin altScreen/viewAreas=", n);
        else mark4("CAR capabilities alt=", bits & 1, " viewAreas=", (bits >> 1) & 1);
        return;
    }
}

/* Cuerpo de la respuesta emparejada: se vuelca lo que de verdad salio. */
static void body_bytes(int dir, int fd, const char *b, int n)
{
    struct pstream *s = dir ? &pout[fd] : &pin[fd];
    struct preq *r = &preg[fd];
    int i;
    if (s->dumping) hexdump(dir, fd, s, b, n);
    car_body_chunk(dir, fd, b, n);
    if (dir && r->active && r->answered) r->body += n;
    /* Respuesta del HMI: se guarda para poder decodificarla entera. */
    if (!dir && mir_fd < 0 && fd == mir_rx_fd && n > 0 &&
        mir_rx_len + n <= MIR_RX_MAX) {
        for (i = 0; i < n; ++i) mir_rx[mir_rx_len + i] = b[i];
        mir_rx_len += n;
    }
}

/* Cabecera completa: emitir su primera linea y decidir que hacer con el cuerpo. */
static void head_done(int dir, int fd, unsigned n)
{
    struct pstream *s = dir ? &pout[fd] : &pin[fd];
    struct preq *r = &preg[fd];
    int clen;

    if (!is_proto(s->head, (int)n)) {       /* ruido (logs, binario): se tira */
        s->n = 0; s->hdr = 0; s->left = 0;
        s->dumping = 0; s->dump_left = 0;
        return;
    }

    clen = hdr_int(s->head, n, "content-length", 14);
    proto_line(dir, fd, s->head, (int)n);

    /* Fronteras de sesion para la captura del coche: al terminar (TEARDOWN en
     * cualquier sentido) y cuando la app vuelve a pedirle el /info al HMI (va a
     * llegar el descriptor vigente).  Lo que sigue a continuacion pertenece a
     * la sesion nueva. */
    if (dir && starts_with(s->head, "POST /auth-setup")) {
        if (car_blen || car_tokens) mark2("CAR estado borrado por auth-setup fd=", fd);
        car_session_reset();
    } else if (dir && starts_with(s->head, "TEARDOWN /")) {
        /* El request propio del type 111 usa /NoUse: no es el fin de la
         * sesion RTSP principal y no invalida lo que el coche acaba de dar. */
        if (starts_with(s->head, "TEARDOWN /NoUse")) {
            mark2("CAR estado preservado por TEARDOWN /NoUse fd=", fd);
        } else {
            if (car_blen || car_tokens) mark2("CAR estado borrado por TEARDOWN fd=", fd);
            car_session_reset();
        }
    } else if (dir && req_is_info(s->head, n)) {
        if (car_blen) mark2("CAR descriptor borrado por /info nuevo fd=", fd);
        car_descriptor_reset();
    }

    s->dumping = 0;
    s->dump_left = 0;
    s->ans = 0;
    s->n = 0;
    s->hdr = 1;

    /* Cuerpos con el coche.  La app es cliente del HU: sus SETUP y su GET
     * /info salen (OUT) y las respuestas entran (IN).  Antes solo se volcaba
     * el SETUP entrante del telefono y la respuesta a SU /info, asi que el
     * trafico con el HU no dejaba ni una linea H (0 en todo observe.log).
     * Ahora se vuelca el cuerpo de toda peticion SETUP en los dos sentidos y
     * el de su respuesta, mas el de la respuesta al /info que sale: eso es lo
     * que dice que type/dataPort concede el coche a cada stream. */
    /* dir=1 es OUT (lo que sale), dir=0 es IN: la respuesta de una peticion
     * llega por el sentido contrario al de la peticion. */
    if ((s->head[0] == 'R' || s->head[0] == 'H') &&
        (dir ? want_out[fd] : want_in[fd])) {
        s->dumping = 1;
        s->dump_left = dir ? want_out[fd] : want_in[fd];
        if (dir) want_out[fd] = 0; else want_in[fd] = 0;
    }
    if (starts_with(s->head, "SETUP ")) {
        s->dumping = 1;                      /* el cuerpo de la peticion */
        s->dump_left = dir ? BODY_HU : BODY_PHONE;
        if (dir) want_in[fd] = BODY_HU;      /* y el de la respuesta     */
        else     want_out[fd] = BODY_PHONE;
    } else if (dir && req_is_info(s->head, n)) {
        s->dumping = 1;                      /* el plist del HU         */
        s->dump_left = BODY_HU;
        want_in[fd] = BODY_HU;
    }

    if (!dir) {
        if (req_is_info(s->head, n)) {
            /* El telefono pide /info: se abre la espera de SU respuesta. */
            r->seq = ++g_seq;
            r->cseq = (unsigned)hdr_int(s->head, n, "cseq", 4);
            r->has_cseq = r->cseq != 0xffffffffu;
            r->active = 1;
            r->answered = 0;
            r->body = 0;
            r->t = now_ms();
            info_req(fd, r->seq, (int)r->cseq, (int)r->has_cseq);
        }
    } else if (s->head[0] == 'R' || s->head[0] == 'H') {
        /* Solo una linea de estado empareja: lo que sale tambien puede ser
         * una PETICION (el GET /info que la app manda al HMI). */
        int reply_cseq = hdr_int(s->head, n, "cseq", 4);
        if (r->active && !r->answered &&
            (!r->has_cseq || reply_cseq < 0 || (unsigned)reply_cseq == r->cseq)) {
            r->answered = 1;
            r->body = 0;
            s->ans = 1;
            info_answer(fd, r->seq, (int)r->cseq, (int)r->has_cseq, s->head, clen);
            s->dumping = 1;
            s->dump_left = BODY_PHONE + (int)n;
            s->dump_id++;
            s->dump_off = 0;
            hexdump(dir, fd, s, s->head, (int)n);   /* cabecera aparte del presupuesto del cuerpo */
        }
    }

    if (s->dumping && !s->ans) { s->dump_id++; s->dump_off = 0; }
    /* Respuesta (IN) a la que hay que mirarle el plist: el cuerpo cabe entero
     * en el acumulador.  Solo mientras el espejo no tenga puerto: despues de
     * encontrarlo no hace falta seguir copiando cuerpos. */
    if (!dir && mir_fd < 0 && (s->head[0] == 'R' || s->head[0] == 'H') &&
        clen > 0 && clen <= MIR_RX_MAX) {
        mir_rx_fd = fd;
        mir_rx_len = 0;
        mir_rx_need = clen;
    } else if (!dir && fd == mir_rx_fd) {
        mir_rx_fd = -1;                 /* otro mensaje: el anterior se tira */
        mir_rx_len = 0;
    }
    /* Respuesta del HMI: si cabe entera se guarda para clasificarla (el /info
     * del coche o su SETUP con enabledFeatures).  Solo se copia; el mensaje
     * sigue su camino sin cambios. */
    if (!dir && (s->head[0] == 'R' || s->head[0] == 'H') &&
        clen > 0 && clen <= CAR_BODY) {
        int reply_cseq = hdr_int(s->head, n, "cseq", 4);
        car_response_matches = fd == car_pending_fd && car_pending_cid &&
            reply_cseq >= 0 && reply_cseq == car_pending_cseq &&
            starts_with(s->head, "RTSP/1.0 200 ");
        car_rx_fd = fd;
        car_rx_len = 0;
        car_rx_need = clen;
    } else if (!dir && fd == car_rx_fd) {
        car_rx_fd = -1;
        car_rx_len = 0;
        car_rx_need = 0;
    }
    s->clen = clen;
    s->left = clen > 0 ? clen : 0;
    if (s->left == 0) body_done(dir, fd);
}

static void body_done(int dir, int fd)
{
    struct pstream *s = dir ? &pout[fd] : &pin[fd];
    struct preq *r = &preg[fd];

    s->dumping = 0;
    s->dump_left = 0;
    /* Cuerpo completo de la respuesta: ahora si hay bplist entero desde el
     * byte 0, que es lo que el decoder necesita. */
    if (!dir && fd == mir_rx_fd && mir_fd < 0) {
        if (mir_rx_len >= mir_rx_need) mir_scan(fd, mir_rx, mir_rx_len);
        mir_rx_fd = -1;
        mir_rx_len = 0;
    }
    car_body_done(dir, fd);

    /* Solo cierra la peticion ESTE mensaje, no una que llegue despues. */
    if (dir && s->ans && r->active) {
        info_fin(fd, r->seq, r->body, s->clen);
        r->active = 0;
        r->answered = 0;
    }
    s->ans = 0;
}

/* Una peticion /info sin respuesta no se queda colgada para siempre. */
static void expire(int fd)
{
    struct preq *r = &preg[fd];
    unsigned t, d;
    if (!r->active) return;
    /* Una respuesta en curso no es una peticion sin respuesta. */
    if (r->answered && pout[fd].ans && pout[fd].left > 0) return;
    t = now_ms();
    d = t - r->t;
    if ((int)d < HOLD_MS) return;
    if (r->answered) info_fin(fd, r->seq, r->body, -1);
    else            info_none(fd, r->seq, d);
    r->active = 0;
    r->answered = 0;
    r->body = 0;
    pout[fd].dumping = 0;
    pout[fd].dump_left = 0;
    pout[fd].ans = 0;
}

static void assemble(int dir, int fd, const char *src, int n)
{
    struct pstream *s;
    int i;

    if (!proto || fd < 0 || fd >= ASM_FDS || n <= 0) return;
    expire(fd);
    s = dir ? &pout[fd] : &pin[fd];

    for (i = 0; i < n; ) {
        if (s->left > 0) {                       /* cuerpo en curso */
            int k = n - i;
            if (k > s->left) k = s->left;
            body_bytes(dir, fd, src + i, k);
            s->left -= k;
            i += k;
            if (s->left == 0) body_done(dir, fd);
            continue;
        }
        if (s->hdr) { s->hdr = 0; s->n = 0; }
        s->head[s->n++] = src[i++];
        if (hdr_end(s->head, s->n) || s->n >= HEAD_MAX)
            head_done(dir, fd, s->n);
    }
}

/* writev/sendmsg: se recorren los iovecs EN ORDEN y se corta en los r bytes
 * que acepto la libc.  Eso es lo que salio; el resto no se inventa. */
static void note_iov(int fd, const struct iovec_ *iov, int cnt, int wrote)
{
    int k, left = wrote;
    if (fd < 0 || fd >= ASM_FDS || wrote <= 0 || !iov) return;
    for (k = 0; k < cnt && left > 0; k++) {
        int len = (int)iov[k].len;
        if (len <= 0 || !iov[k].base) continue;
        if (len > left) len = left;
        if (proto) assemble(1, fd, (const char *)iov[k].base, len);
        mir_feed(fd, iov[k].base, len);   /* el video tambien puede ir por aqui */
        left -= len;
    }
}

static void assemble_reset(int fd)
{
    struct pstream *s;
    if (fd < 0 || fd >= ASM_FDS) return;
    s = &pin[fd];
    s->n = 0; s->hdr = 0; s->left = 0; s->dumping = 0; s->dump_left = 0;
    s->clen = -1; s->ans = 0;
    s = &pout[fd];
    s->n = 0; s->hdr = 0; s->left = 0; s->dumping = 0; s->dump_left = 0;
    s->clen = -1; s->ans = 0;
    want_in[fd] = 0;
    want_out[fd] = 0;
    preg[fd].active = 0;
    preg[fd].answered = 0;
    preg[fd].body = 0;
}

#ifndef OBSERVE_HOST
/* Direccion del peer de un socket aceptado: la unica forma de saber si el
 * iPhone (o el coche) llega por IPv4 o por IPv6 link-local, que es lo que
 * decide si el listener del 111 tiene que ser dual-stack.  Se lee el tamano
 * real que dejo accept() para no pasarse del sockaddr del llamante. */
static void dump_sa(int fd, const void *addr, const int *lenp)
{
    char line[160];
    char *p;
    const unsigned char *sa = (const unsigned char *)addr;
    int i, len = 28;
    if (!addr) return;
    if (lenp && *lenp > 0 && *lenp < len) len = *lenp;
    p = put(line, "S fd="); p = puti(p, fd); p = put(p, " sa=");
    for (i = 0; i < len; i++) {
        *p++ = "0123456789abcdef"[sa[i] >> 4];
        *p++ = "0123456789abcdef"[sa[i] & 15];
    }
    *p++ = '\n';
    logln(line, (int)(p - line));
}

/* --- muestreo de modos (modesdbg.c) -------------------------------------- */
extern void modesdbg_sample(void);

/* --- interposicion ------------------------------------------------------- */

int accept(int fd, void *addr, void *len)
{
    int r, e, lp, pp;
    if (!real_accept) return fallback_result(sys3(SYS_accept, fd, (long)addr, (long)len));
    r = real_accept(fd, addr, len);
    e = en();
    if (armed) {
        /* el socket util es el ACEPTADO, no el de escucha */
        probe(r >= 0 ? r : fd, &lp, &pp);
        ev("ACCEPT", r >= 0 ? r : fd, lp, pp, r, r < 0 ? e : 0);
        if (r >= 0 && proto_capture) dump_sa(r, addr, (const int *)len);
    }
    set_en(e);
    return r;
}

static void mir_scan(int fd, const char *buf, int n);
static void mir_feed(int fd, const void *buf, int n);
#ifndef NO_S111_REWRITE
static int s111_rewrite(const char *b, int len, char **out, int *outn);
static int proto_rewrite(const char *b, int len, char **out, int *outn);
/* Escribe todo el buffer nuevo con send().  Devolver un parcial al llamante
 * haria que la app reintentase el resto de SU buffer y el flujo se rompe. */
static int send_all(int fd, const char *p, int n, int flags)
{
    int done = 0, r;
    while (done < n) {
        r = real_send(fd, p + done, (unsigned)(n - done), flags);
        if (r <= 0) return done > 0 ? done : r;
        done += r;
    }
    return done;
}
#endif

int recv(int fd, void *buf, unsigned len, int flags)
{
    int r, e, lp, pp;
    if (!real_recv) return fallback_result(sys4(SYS_recv, fd, (long)buf, len, flags));
    r = real_recv(fd, buf, len, flags);
    /* errno ANTES de cualquier otra cosa: assemble() y modesdbg_sample() abren
     * ficheros y pueden dejarlo pisado (en el aparato RECV_ERR salia ENOENT,
     * que no es un error posible de recv). */
    e = en();
    if (r > 0) {
        assemble(0, fd, (const char *)buf, r);
        mir_scan(fd, (const char *)buf, r);
    }
    if (r <= 0 && armed) {
        probe(fd, &lp, &pp);
        ev_lr(r == 0 ? "RECV_EOF" : "RECV_ERR", fd, lp, pp, r, r < 0 ? e : 0, __builtin_return_address(0));
    }
    set_en(e);
    return r;
}

int recvfrom(int fd, void *buf, unsigned len, int flags, void *from, void *flen)
{
    int r, e, lp, pp;
    if (!real_recvfrom) return fallback_result(sys_raw6(SYS_recvfrom, fd, (long)buf, len, flags,
                                                        (long)from, (long)flen));
    r = real_recvfrom(fd, buf, len, flags, from, flen);
    e = en();
    if (r > 0) assemble(0, fd, (const char *)buf, r);
    if (r <= 0 && armed) {
        probe(fd, &lp, &pp);
        ev(r == 0 ? "RECVFROM_EOF" : "RECVFROM_ERR", fd, lp, pp, r, r < 0 ? e : 0);
    }
    set_en(e);
    return r;
}

int send(int fd, const void *buf, unsigned len, int flags)
{
    int r, e, lp, pp;
    if (!real_send) return fallback_result(sys4(SYS_send, fd, (long)buf, len, flags));
#ifndef NO_S111_REWRITE
    {
        char *nb = 0;
        int nl = 0;
        s111_cur_fd = fd;
        if (proto_rewrite((const char *)buf, (int)len, &nb, &nl)) {
            r = send_all(fd, nb, nl, flags);
            e = en();
            if (r == nl) r = (int)len;
            assemble(1, fd, (const char *)buf, (int)len);   /* se registra lo previsto */
            set_en(e);
            return r;
        }
    }
#endif
    r = real_send(fd, buf, len, flags);
    e = en();
    if (r > 0) { assemble(1, fd, (const char *)buf, r); mir_feed(fd, buf, r); }
    modesdbg_sample();
    if (r < 0 && armed) {
        probe(fd, &lp, &pp);
        ev("SEND_ERR", fd, lp, pp, r, e);
    }
    set_en(e);
    return r;
}

int read(int fd, void *buf, unsigned len)
{
    int r, e;
    if (!real_read) return fallback_result(sys3(SYS_read, fd, (long)buf, len));
    r = real_read(fd, buf, len);
    e = en();
    if (r > 0) { assemble(0, fd, (const char *)buf, r); mir_scan(fd, (const char *)buf, r); }
    set_en(e);
    return r;
}

/* --- espejo del 110 al 111 ------------------------------------------------
 *
 * El HU declara el cuadro (`displays[1]`, type 111) y la app ya negocia
 * altScreen con el, pero solo pide un stream: el 110.  Con la segunda entrada
 * en `streams` (setup111.c) el HU concede un dataPort para el 111; aqui se
 * abre ese socket y se le copian LOS MISMOS bytes que la app manda al 110.
 *
 * El tramo dongle->coche va con AES-128-CTR y la clave/IV de la sesion, que no
 * son por stream: una copia identica desde el PRIMER byte descifra lo mismo en
 * el otro socket sin tocar criptografia.  Por eso el espejo empieza a copiar
 * en cuanto se conoce el puerto, y nunca se salta bytes: un hueco dejaria el
 * contador del otro extremo desalineado para siempre.
 */
extern int s111_ports(const unsigned char *in, int n, unsigned *p110, unsigned *p111);
extern int p111_info(const unsigned char *phone, int pn,
                     const unsigned char *car, int cn, int tokens,
                     unsigned char *out, int cap);
extern int p111_car_tokens(const unsigned char *car, int cn);
extern void sf_set_car_tokens(int bits);
extern int s111_build_vc(const unsigned char *in, int n, unsigned char *out, int cap,
                         const char *uuid, uint64_t cid);

/* Marca larga: el compilador la deja como literal en .rodata.  Las cadenas
 * cortas las mete como inmediatos, asi que el test del .so busca esta. */
static const char mir_tag[] = "MIRROR-111 espejo al cuadro";
/* volatile: impide que el compilador despliegue la cadena en immediatos y
 * garantiza que el literal quede en .rodata (es lo que comprueba el test). */
static const char *volatile mir_tag_p = mir_tag;

static int mir_open(int from, unsigned port)
{
    struct plan111_ep ep;
    unsigned char sa[128];
    int len = (int)sizeof sa, fd;

    if (sys3(SYS_getpeername, from, (long)sa, (long)&len) != 0) return -1;
    if (plan111_peer(sa, (size_t)len, &ep) != 0) return -1;
    fd = io111_connect_ep(&ep, (uint16_t)port);
    if (fd < 0) return -1;
    /* Tope de envio: la copia se hace DENTRO del write() del 110, asi que un
     * socket del cuadro que no drene no puede dejar colgada la pantalla
     * principal.  Si vence, io111_write falla, se cierra el espejo y CarPlay
     * sigue (el 111 se queda sin tramas, y solo el). */
    {
        struct { long sec, usec; } tv;
        tv.sec = 0;
        tv.usec = 200000;                      /* 200 ms */
        sys6(SYS_setsockopt, fd, SOL_SOCKET, 21 /*SO_SNDTIMEO*/,
             (long)&tv, (long)sizeof tv);
    }
    return fd;
}

/* Una sola vez por descriptor: Ã‚Â¿es el socket de datos del 110?  Se pregunta por
 * el puerto del peer, que es lo unico estable (el numero de fd no lo es). */
static int mir_is110(int fd)
{
    int lp = 0, pp = 0;

    if (fd < 0 || fd >= MIR_FDS || !mir_p110) return 0;
    if (mir_cache[fd] < 0) {
        probe(fd, &lp, &pp);
        mir_cache[fd] = (pp == mir_p110) ? 1 : 0;
    }
    return mir_cache[fd];
}

/* Copia al 111 lo que acaba de salir hacia el 110.  Se llama DESPUES del
 * write/send real y ANTES de restaurar errno. */
/* Cabecera de las primeras tramas espejadas, en hex.  Si el VC no pinta nada,
 * esto dice si el protocolo dongle->coche lleva el tipo dentro de la cabecera
 * (y entonces habria que reescribirla) o si es carga opaca y el espejo basta. */
static void mir_hex(const void *buf, int n)
{
    char line[176];
    char *p = line;
    const unsigned char *b = (const unsigned char *)buf;
    const char *hx = "0123456789abcdef";
    int i, lim = n < 64 ? n : 64;

    p = put(p, "MIRROR T len=");
    p = puti(p, n);
    p = put(p, " ");
    for (i = 0; i < lim; ++i) {
        *p++ = hx[b[i] >> 4];
        *p++ = hx[b[i] & 15];
    }
    *p++ = 0x0a;
    logln(line, (int)(p - line));
}

static int s111_path_ok(const char *path)
{
    int fd = (int)sys3(SYS_open, (long)path, 0, 0);
    if (fd < 0) return 0;
    sys1(SYS_close, fd);
    return 1;
}

static void mir_feed(int fd, const void *buf, int n)
{
    char line[128];
    char *p;
    long k;

    if (!mir_own_enabled || n <= 0 || !buf || !mir_is110(fd)) return;
    if (mir_fd < 0) {
        /* El hijo del SETUP 111 deja el dataPort en car111.port.  Aqui hay
         * tramas del 110, asi que este es el momento de arrancar el espejo. */
        if ((++mir_polls % 200u) == 1u) mir_poll_port(fd);
        if (mir_fd < 0) return;
    }
    k = io111_write(mir_fd, buf, (size_t)n);
    if (k != n) {
        p = put(line, "MIRROR corta a los "); p = putu(p, mir_bytes);
        p = put(p, " B (k="); p = puti(p, (int)k); p = put(p, ")\n");
        logln(line, (int)(p - line));
        io111_close(mir_fd);
        mir_fd = -1;
        return;
    }
    mir_bytes += (unsigned)n;
    if (mir_copies < 3) mir_hex(buf, n);
    if (++mir_copies <= 4 || (mir_copies % 300u) == 0) {
        p = put(line, "MIRROR copia="); p = putu(p, mir_copies);
        p = put(p, " bytes="); p = putu(p, mir_bytes); p = put(p, "\n");
        logln(line, (int)(p - line));
    }
}

/* La respuesta del HU trae los dataPort de cada entrada de `streams`.  En
 * cuanto aparece el del 111 se abre el socket del cuadro.  p110 se guarda del
 * mismo mensaje: es el que identifica el socket de datos que hay que copiar. */
static void mir_scan(int fd, const char *buf, int n)
{
    unsigned p110 = 0, p111 = 0;
    int k;

    /* El espejo antiguo no debe competir con el relay cifrado del 111. */
    if (!mir_own_enabled || n <= 0 || !buf) return;
    /* Caso normal: el acumulador entrega el cuerpo solo.  Si aun asi llega
     * pegado a la cabecera RTSP (una sola lectura), se busca el bplist dentro
     * del buffer en vez de tirar el mensaje. */
    if (!s111_ports((const unsigned char *)buf, n, &p110, &p111)) {
        int off = -1;
        for (k = 0; k + 8 <= n; ++k)
            if (buf[k] == 'b' && buf[k+1] == 'p' && buf[k+2] == 'l' &&
                buf[k+3] == 'i' && buf[k+4] == 's' && buf[k+5] == 't' &&
                buf[k+6] == '0' && buf[k+7] == '0') { off = k; break; }
        if (off <= 0) return;
        if (!s111_ports((const unsigned char *)buf + off, n - off, &p110, &p111)) return;
    }
    if (p110) mir_p110 = (int)p110;
    if (!p111 || (mir_fd >= 0 && p111 == mir_port)) return;
    mir_start(fd, p111, p110);
}

/* Abre el socket del cuadro y deja el espejo listo.  Lo usan el camino de la
 * respuesta del HMI y el del SETUP propio. */
static void mir_start(int fd, unsigned port, unsigned p110)
{
    char line[128];
    char *p;
    int k = mir_open(fd, port);

    p = put(line, mir_tag_p); p = put(p, " port="); p = putu(p, port);
    p = put(p, " desde fd="); p = puti(p, fd); p = put(p, " -> fd="); p = puti(p, k);
    p = put(p, " (110="); p = putu(p, p110); p = put(p, ")");
    *p++ = 0x0a;
    logln(line, (int)(p - line));
    if (k < 0) return;
    if (mir_fd >= 0) io111_close(mir_fd);   /* puerto viejo: se abandona */
    mir_fd = k;
    mir_port = port;
    mir_bytes = 0;
    mir_copies = 0;
    for (k = 0; k < MIR_FDS; ++k) mir_cache[k] = -1;
}

/* Los ayudantes del 111 se compilan TAMBIEN en la prueba de host: el gancho
 * (write/writev) no, porque ahi no hay sockets.
 */
#endif /* !OBSERVE_HOST */

/* --- experimento del cuadro: segunda entrada en `streams` ----------------
 *
 * OJO: CON ESE MARCADOR ESTE FICHERO DEJA DE SER PASIVO.  Sin
 * /usr/data/diag/hu111.on todo lo de arriba solo lee y registra; con el
 * marcador presente, el primer SETUP de pantalla que sale del proceso se
 * reescribe en el cable (cuerpo nuevo, Content-Length nuevo) y se escribe en
 * lugar del original.  Es el unico camino de todo observe.c que cambia el
 * trafico; para volver al comportamiento pasivo basta borrar el fichero
 * (`bash tools/fase1.sh stop` tambien lo quita).
 *
 * Ver native/setup111.c (el transformador, probado en el PC por
 * native/test_setup111.c) y docs/VERDICTO_VC.md.  Solo se aplica al PRIMER
 * SETUP **de pantalla** (el cuerpo lleva la clave `streams`): ese es el de la
 * pantalla propia del dongle y va antes de que exista el telefono, asi que el
 * SETUP que monta CarPlay no se reescribe nunca.  El SETUP de sesion (432 B,
 * sin `streams`) no cuenta ni consume el intento.  El mensaje tiene que llegar
 * entero en una sola escritura; si viene partido no se toca y se anota.
 *
 * Se engancha solo `write()`: la captura demuestra que el SETUP sale por ahi
 * (es `assemble()` quien ve el mensaje entero, cabecera y cuerpo juntos).  El
 * camino de `writev()` solo registraba iovecs y no se toca.
 */
#ifndef S111_PATH            /* la prueba de host lo redefine a un .tmp */
#define S111_PATH "/usr/data/diag/hu111.on"
#endif
#ifndef S111_OWN_PATH
#define S111_OWN_PATH "/usr/data/diag/hu111.own"
#endif
#define S111PATH S111_PATH

/* Con -DNO_S111_REWRITE no existe nada de lo de abajo: ni el transformador, ni
 * los marcadores, ni el gancho en write().  Es el build que va al coche; sin la
 * marca, el comportamiento es el de siempre. */
#ifndef NO_S111_REWRITE

/* Con hu111.on el SETUP de pantalla que la app manda al coche sale con DOS
 * entradas: el 110 intacto y el 111 del cuadro.  Es la unica via que llega al
 * HMI ya autenticada (auth-setup + SETUP / de esa misma conexion) y por tanto
 * la unica a la que el coche puede concederle un dataPort: la captura del
 * 17-11 demuestra que el coche responde `streams:[{dataPort:6030,type:110}]`
 * cuando se le pide un solo flujo, y la app ya sabe arrancar dos
 * (`video stream count:2`).  La conexion propia queda detras de hu111.own. */
#define S111_MAX 4096

int s111_add_vc(const unsigned char *in, int n, unsigned char *out, int cap,
                const char *uuid);
int s111_add_vc_cid(const unsigned char *in, int n, unsigned char *out, int cap,
                    const char *uuid, uint64_t cid111);

static int s111_left = 8; /* SETUPs de pantalla que quedan por reescribir */
static int s111_notes = 8; /* presupuesto de lineas de diagnostico      */

/* observe.c no usa la libc: copia y comparacion locales. */
static void s111_copy(char *d, const char *s, int n)
{
    int i;
    for (i = 0; i < n; ++i) d[i] = s[i];
}
static int s111_same(const char *a, const char *b, int n)
{
    int i;
    for (i = 0; i < n; ++i) if (a[i] != b[i]) return 0;
    return 1;
}

static int s111_armed = -1;   /* -1 = preguntar al fichero; la prueba de host
                                 * lo fija a 0/1 y asi no toca /usr/data      */
static int s111_own_armed = -1; /* -1 = preguntar al fichero; sonda antigua   */

#ifdef OBSERVE_HOST
static int s111_path_ok(const char *path)
{
    (void)path;
    return 0;              /* en el PC no existe /usr/data: pasivo */
}
#endif

static int s111_file_exists(void)
{
    if (s111_armed >= 0) return s111_armed;
    return s111_path_ok(S111PATH) && !s111_path_ok("/usr/data/diag/hu111.off");
}

/* Camino normal: el 111 se pide como SEGUNDA ENTRADA del SETUP de pantalla
 * que la app manda al coche.  Va por la conexion ya autenticada, asi que el
 * HMI lo puede conceder; una conexion nueva no pasa su auth-setup.
 *
 * `hu111.own` arma la sonda antigua (conexion propia); se conserva solo para
 * medir, no es el camino que se usa en el coche. */
static int s111_own_probe(void)
{
    if (s111_own_armed >= 0) return s111_own_armed;
    return s111_path_ok(S111_OWN_PATH);
}

static void s111_note(const char *tag, int v)
{
    if (s111_notes-- <= 0) return;
    mark2(tag, v);
}

/* Volcado en hex de la cabecera REAL del SETUP de pantalla: es lo que permite
 * que la prueba de host use la cabecera del aparato y no una inventada.  Va con
 * etiqueta propia (`S111HDR`) para no mezclarse con el volcado `H fd=` de los
 * cuerpos ni con su contabilidad. */
static void s111_hdr_dump(const char *b, int h)
{
    char line[128];
    char *p;
    int i, k, lim = h < 160 ? h : 160;

    for (i = 0; i < lim; i += 32) {
        p = line;
        p = put(p, "S111HDR ");
        for (k = i; k < i + 32 && k < lim; k++) {
            unsigned char c = (unsigned char)b[k];
            *p++ = "0123456789abcdef"[c >> 4];
            *p++ = "0123456789abcdef"[c & 15];
        }
        *p++ = '\n';
        logln(line, (int)(p - line));
    }
}

/* Lo mismo que hdr_int (misma forma de recorrer la cabecera, linea a linea:
 * nombre + ':' + digitos), pero devolviendo el OFFSET de los digitos para
 * poder reescribirlos en el sitio.  Buscar el numero suelto se descarto: la
 * cabecera real tiene valores que se repiten en otros campos. */
static int hdr_digits(const char *b, int h, const char *name, int nl)
{
    int i = 0, s, e, k, v;
    while (i < h && b[i] != '\n') i++;              /* saltar la primera linea */
    while (i < h) {
        i++;                                        /* tras el \n */
        s = i;
        while (i < h && b[i] != '\n') i++;
        e = i;
        if (e > s && b[e - 1] == '\r') e--;
        if (e == s) continue;                       /* linea en blanco */
        for (k = 0; k < nl; k++)
            if (s + k >= e || lower(b[s + k]) != name[k]) break;
        if (k != nl || s + nl >= e || b[s + nl] != ':') continue;
        v = s + nl + 1;
        while (v < e && (b[v] == ' ' || b[v] == '\t')) v++;
        return v;
    }
    return -1;
}

/* El SETUP de pantalla viaja en writev/sendmsg con la cabecera y el cuerpo en
 * iovecs distintos, asi que la reescritura necesita verlos juntos.  Se copian
 * a un buffer propio; si no caben no se toca nada (mejor no adivinar). */
#define S111_FLAT 16384          /* el /info al telefono son 6.6 KB */
static char s111_flat[S111_FLAT];

static int s111_flatten(const struct iovec_ *iov, int cnt, int *total)
{
    int k, n = 0, len, i;
    const char *s;

    if (!iov || cnt <= 0) return 0;
    for (k = 0; k < cnt; ++k) {
        len = (int)iov[k].len;
        if (len <= 0 || !iov[k].base) continue;
        if (n + len > S111_FLAT) return 0;
        s = (const char *)iov[k].base;
        for (i = 0; i < len; ++i) s111_flat[n + i] = s[i];
        n += len;
    }
    *total = n;
    return n > 0;
}

/* 1 = hay que escribir out/outn en lugar del mensaje original. */
static int s111_rewrite(const char *b, int len, char **out, int *outn)
{
    static char msg[S111_MAX];
    const char *uuid = "b7e6c5a0-2222-4000-8000-000000000002";
    int h = -1, i, k, clen, m, dnew = 0, dold = 0, p, v, cseq;
    unsigned long long cid;

    /* La app repite el SETUP de pantalla al HU en cada reconexion (se han
     * visto tres por sesion).  Se reescribe con presupuesto, no solo el
     * primero: cada respuesta trae un dataPort nuevo y el espejo tiene que
     * seguir al vigente.  Solo se reescribe lo que SALE hacia el coche; el
     * SETUP del telefono llega por recv y no pasa por aqui. */
    if (s111_left <= 0 || len < 24 || !s111_same(b, "SETUP ", 6)) return 0;
    for (i = 0; i + 3 < len; ++i)
        if (b[i] == '\r' && b[i + 1] == '\n' && b[i + 2] == '\r' && b[i + 3] == '\n') {
            h = i + 4;
            break;
        }
    if (h < 0 || h >= S111_MAX) return 0;
    clen = hdr_int(b, (unsigned)h, "content-length", 14);
    if (clen <= 0 || h + clen != len) {          /* partido, o sin cuerpo */
        s111_note("S111 no entero len=", len);
        return 0;                                /* no consume el intento  */
    }
    if (!s111_has(b + h, clen, "streams", 7)) return 0;   /* SETUP de sesion */
    cseq = hdr_int(b, (unsigned)h, "cseq", 4);
    if (cseq < 0) { s111_note("S111 sin CSeq=", 0); return 0; }
    /* Diagnostico: a partir de aqui el mensaje ES el SETUP de pantalla.  Si
     * el log no lo muestra, el problema esta en la via de salida, no en el
     * transformador. */
    s111_note("S111 pantalla len=", len);
    if (!s111_file_exists()) return 0;
    if (s111_own_probe()) {
        /* Sonda antigua, solo con hu111.own: el SETUP del 110 sale BYTE A BYTE
         * como el stock y aqui solo se guarda su cuerpo y el peer del HMI para
         * que un proceso aparte pida el 111 en su propio socket.  Esa conexion
         * no pasa el auth-setup del HMI, asi que en el coche no concede nada
         * (viaje 17-11: `S111 vc info=0`); por eso no es el camino normal. */
        s111_record(s111_cur_fd, b + h, clen);
        return 0;
    }
    s111_left--;                                 /* es EL de pantalla       */
    s111_hdr_dump(b, h);                         /* la cabecera real, al log */
    cid = car111_random_cid();
    if (!cid) { s111_note("S111 sin CID aleatorio=", 0); return 0; }
    m = s111_add_vc_cid((const unsigned char *)b + h, clen, (unsigned char *)msg + h,
                        S111_MAX - h, uuid, cid);
    if (m <= 0) { s111_note("S111 no aplicable clen=", clen); return 0; }
    s111_copy(msg, b, h);                        /* cabecera, luego el CL nuevo */
    for (v = m; v > 0; v /= 10) dnew++;
    for (v = clen; v > 0; v /= 10) dold++;
    if (dnew != dold) { s111_note("S111 CL no cabe new=", m); return 0; }
    /* Sin Content-Length parcheado el HU leeria 167 B de un cuerpo de 228 y se
     * desincronizaria: si no se localiza el campo, no se inyecta.  Se localiza
     * igual que hdr_int (linea a linea, por el nombre del campo), que es lo que
     * ya funciona con la cabecera real del aparato. */
    p = hdr_digits(b, h, "content-length", 14);
    if (p < 0) { mark4("S111 CL no esta h=", h, " len=", len); return 0; }
    {
        int q = p, vv = 0;
        while (q < h && b[q] >= '0' && b[q] <= '9') { vv = vv * 10 + (b[q] - '0'); q++; }
        if (q - p != dold || vv != clen) {
            mark4("S111 CL raro p=", p, " v=", vv);
            return 0;
        }
    }
    v = m;
    for (k = p + dnew - 1; k >= p; --k) { msg[k] = (char)('0' + v % 10); v /= 10; }
    /* Guardar solo despues de validar tambien la cabecera saliente. */
    save_blob("/usr/data/diag/carsetup.sent.bin", msg + h, m);
    car111_clear();
    car_pending_cid = cid;
    car_pending_fd = s111_cur_fd;
    car_pending_cseq = cseq;
    *out = msg;
    *outn = h + m;
    mark4("S111 inyectado clen=", clen, " nuevo=", m);
    return 1;
}

#endif /* !NO_S111_REWRITE */

#ifndef OBSERVE_HOST

/* Escribe TODO el buffer (socket bloqueante).  Devolver un parcial al llamante
 * haria que la app reintentase el resto de SU buffer y el flujo se rompiese.
 * Solo lo usa el camino de reescritura, asi que va con el. */
#ifndef NO_S111_REWRITE
static int write_all(int fd, const char *p, int n)
{
    int done = 0, r;
    while (done < n) {
        r = real_write(fd, p + done, (unsigned)(n - done));
        if (r <= 0) return done > 0 ? done : r;
        done += r;
    }
    return done;
}
/* SETUP propio del cuadro, en CONEXION PROPIA.
 *
 * Nunca se escribe ni se lee el socket de la app: por ahi va el 110 y usarlo
 * dejo el HMI en negro (viaje del 17-11: `S111 vc sin respuesta=0`).  El
 * intento va en un proceso aparte con su propio socket al mismo RTSP del
 * HMI, una sola vez por arranque.  El dataPort que conceda se deja en
 * /usr/data/diag/car111.port y el padre, que si ve las tramas del 110,
 * arranca el espejo.  Si no hay respuesta o no hay puerto, el 110 no se
 * entera de nada. */
#define VC_111_CID  VC111_PROBE_CID
#define VC_111_UUID "b7e6c5a0-2222-4000-8000-000000000002"
#define VC_PORTPATH "/usr/data/diag/car111.port"

static void vc_drop_fds(void)
{
    int fd;
    for (fd = 3; fd < 256; ++fd) sys1(SYS_close, fd);
}

/* Hijo: socket propio al RTSP del HMI, un SETUP /NoUse con type 111, leer
 * su respuesta y dejar el puerto en disco.  No vuelve. */
static void s111_car_child(void)
{
    static char req[VC_BODY_MAX * 2 + 200];
    static unsigned char body[VC_BODY_MAX * 2];
    static unsigned char rbuf[1024];
    struct { long sec, usec; } tv;
    char *p, num[12];
    int m, n, fd, hl = 0, got = 0, tries, clen = -1, i, hfound = 0, total, k;
    unsigned p110 = 0, p111 = 0;

    vc_drop_fds();
    /* Espera a que la sesion del 110 este asentada antes de aparecer por el
     * RTSP con una conexion nueva. */
    sys3(SYS_poll, 0, 0, 5000);

    m = s111_build_vc((const unsigned char *)vc_body, vc_len, body,
                      (int)sizeof body, VC_111_UUID, VC_111_CID);
    if (m <= 0) { s111_note("S111 vc build=", m); sys1(SYS_exit, 1); }
    fd = io111_connect_ep(&vc_ep, vc_rtsp_port);
    if (fd < 0) { s111_note("S111 vc connect=", (int)vc_rtsp_port); sys1(SYS_exit, 1); }

    /* Sonda barata en la conexion propia: si el HMI contesta a /info es que
     * acepta una segunda conexion y se puede seguir; si calla, el intento del
     * 111 sera inutil y no se manda nada. */
    p = put(req, "GET /info RTSP/1.0\r\nCSeq: 60000\r\n\r\n");
    if (io111_write(fd, req, (size_t)(p - req)) != (int)(p - req)) {
        s111_note("S111 vc info write=", 0);
        sys1(SYS_exit, 1);
    }
    n = (int)io111_read(fd, rbuf, sizeof rbuf, 600);
    s111_note("S111 vc info=", n > 0 ? n : 0);
    if (n <= 0) sys1(SYS_exit, 1);

    got = 0;
    hfound = 0;
    clen = -1;
    p = req;
    p = put(p, "SETUP /NoUse RTSP/1.0\r\nCSeq: 60001\r\nContent-Length: ");
    p = putu(p, (unsigned)m);
    p = put(p, "\r\nContent-Type: application/x-apple-binary-plist\r\n\r\n");
    hl = (int)(p - req);
    for (i = 0; i < m; ++i) req[hl + i] = (char)body[i];
    total = hl + m;
    if (io111_write(fd, req, (size_t)total) != total) {
        s111_note("S111 vc write=", total);
        sys1(SYS_exit, 1);
    }

    tv.sec = 0;
    tv.usec = 400000;                 /* SO_RCVTIMEO: 400 ms por lectura */
    sys6(SYS_setsockopt, fd, SOL_SOCKET, 20, (long)&tv, (long)sizeof tv);
    for (tries = 0; tries < 4 && got < (int)sizeof rbuf; ++tries) {
        n = (int)io111_read(fd, rbuf + got, (size_t)((int)sizeof rbuf - got), 400);
        if (n <= 0) break;
        got += n;
        for (i = 3; i < got; ++i)
            if (rbuf[i-3] == '\r' && rbuf[i-2] == '\n' &&
                rbuf[i-1] == '\r' && rbuf[i] == '\n') {
                hfound = 1;
                hl = i + 1;
                break;
            }
        if (hfound) {
            clen = hdr_int((const char *)rbuf, (unsigned)hl, "content-length", 14);
            if (clen > 0 && got >= hl + clen) break;
        }
    }
    if (!hfound || clen <= 0 || got < hl + clen) {
        s111_note("S111 vc sin respuesta=", got);
        sys1(SYS_exit, 1);
    }
    if (!s111_ports(rbuf + hl, clen, &p110, &p111)) {
        s111_note("S111 vc sin puerto=", got);
        sys1(SYS_exit, 1);
    }
    s111_note("S111 vc tipo111 puerto=", (int)p111);
    if (!p111) sys1(SYS_exit, 1);

    /* Dejar el puerto para el padre, que es quien ve las tramas del 110. */
    k = 0;
    {
        unsigned v = p111;
        char t[10];
        int q = 0;
        while (v) { t[q++] = (char)('0' + v % 10); v /= 10; }
        while (q) num[k++] = t[--q];
    }
    num[k++] = 0x0a;
    {
        int f = (int)sys3(SYS_open, (long)VC_PORTPATH, 0x241, 420);
        if (f >= 0) { sys3(SYS_write, f, (long)num, k); sys1(SYS_close, f); }
    }
    sys1(SYS_exit, 0);
}

/* Padre: guarda cuerpo y peer, y lanza el intento UNA vez. */
static int s111_record(int fd, const char *body, int clen)
{
    unsigned char sa[128];
    int len = (int)sizeof sa, i, rc;

    if (clen <= 0 || clen > (int)sizeof vc_body) return 0;
    for (i = 0; i < clen; ++i) vc_body[i] = body[i];
    vc_len = clen;
    if (vc_tried) return 1;
    if (fd < 0) return 0;
    /* getpeername no mueve ni un byte del flujo: solo lee el sockaddr. */
    if (sys3(SYS_getpeername, fd, (long)sa, (long)&len) != 0) {
        s111_note("S111 vc sin peer len=", clen);
        return 0;
    }
    if (plan111_peer(sa, (size_t)len, &vc_ep) != 0 || vc_ep.port == 0) {
        s111_note("S111 vc peer raro len=", len);
        return 0;
    }
    vc_rtsp_port = vc_ep.port;
    vc_tried = 1;
    s111_note("S111 vc intento rtsp=", (int)vc_rtsp_port);
    rc = sys1(SYS_fork, 0);
    if (rc == 0) s111_car_child();          /* no vuelve */
    if (rc < 0) { s111_note("S111 vc fork=", rc); vc_tried = 0; }
    return 1;
}

/* Padre: si el hijo dejo un dataPort, arrancar el espejo sobre el socket de
 * datos del 110 (su peer es el mismo HMI, con otro puerto). */
static void mir_poll_port(int fd)
{
    char b[16];
    int n, i, v = 0, f;

    if (mir_fd >= 0 || !mir_p110) return;
    f = (int)sys3(SYS_open, (long)VC_PORTPATH, 0, 0);
    if (f < 0) return;
    n = (int)sys3(SYS_read, f, (long)b, (long)sizeof b - 1);
    sys1(SYS_close, f);
    if (n <= 0) return;
    for (i = 0; i < n && b[i] >= '0' && b[i] <= '9'; ++i) v = v * 10 + (b[i] - '0');
    if (v <= 0 || v > 65535) return;
    sys1(SYS_unlink, (long)VC_PORTPATH);   /* una sola vez */
    mir_start(fd, (unsigned)v, (unsigned)mir_p110);
}
/* --- /info hacia el telefono --------------------------------------------
 *
 * El cuadro NO se inventa aqui: se traslada el descriptor que publica el
 * coche.  Para eso hacen falta dos cosas que llegan por el trafico con el HMI
 * y solo se pueden copiar al verlas pasar:
 *   - el /info del coche, que trae `displays[]` con la entrada `type` 111 y
 *     todas sus `viewAreas`;
 *   - su respuesta de SETUP, que trae `enabledFeatures`, o sea las capabilities
 *     que el receptor ACEPTA (altScreen / viewAreas).
 * Las dos van en el sentido IN (respuestas del HMI a la app) y se guardan aqui,
 * en el unico sitio que conoce los limites exactos de cada cuerpo.  Se
 * reescribe SOLO la respuesta que SALE hacia el telefono; lo que entra del
 * coche no se toca.
 *
 * Sin captura del coche, `p111_info` no cambia nada: preferimos el /info stock
 * a anunciar una pantalla que el coche no ha declarado. */
#define INF_MAX 16384
static char inf_new[INF_MAX];     /* cuerpo nuevo */
static char inf_out[INF_MAX];     /* mensaje nuevo */



/* Posicion del primer digito del Content-Length y cuantos digitos tiene. */
static int cl_digits(const char *b, int h, int *nd)
{
    static const char name[14] = { 'c','o','n','t','e','n','t','-','l','e','n','g','t','h' };
    int i = 0, s, e, k, p, d;

    while (i < h) {
        s = i;
        while (i < h && b[i] != 0x0a) i++;
        e = i;
        if (e > s && b[e - 1] == 0x0d) e--;
        for (k = 0; k < 14 && s + k < e; k++)
            if (lower(b[s + k]) != name[k]) break;
        if (k == 14 && s + k < e && b[s + k] == ':') {
            p = s + k + 1;
            while (p < e && b[p] == ' ') p++;
            d = 0;
            while (p + d < e && b[p + d] >= '0' && b[p + d] <= '9') d++;
            if (d > 0) { *nd = d; return p; }
        }
    }
    return -1;
}

/* Interruptor sin reinstalar: con /usr/data/diag/phoneinfo.off presente el
 * /info sale tal cual, como el stock. */
static int inf_off(void)
{
    int f = (int)sys3(SYS_open, (long)"/usr/data/diag/phoneinfo.off", 0, 0);
    if (f < 0) return 0;
    sys1(SYS_close, f);
    return 1;
}

static int info_rewrite(const char *b, int len, char **out, int *outn)
{
    int h = -1, i, clen, m, p, dold = 0, dnew = 0, v, n, k;

    if (len < 256 || !starts_with(b, "RTSP/1.0 2")) return 0;
    if (inf_off()) return 0;
#ifndef OBSERVE_HOST
    /* Solo banco: un .so con el codigo no puede anunciar el cuadro a un
     * iPhone real sin que alguien ponga la marca a proposito. */
    if (!s111_path_ok("/usr/data/diag/car111.bench")) return 0;
#endif
    if (!car_blen) return 0;          /* sin descriptor del coche no se toca */
    for (i = 0; i + 3 < len; ++i)
        if (b[i] == '\r' && b[i + 1] == '\n' &&
            b[i + 2] == '\r' && b[i + 3] == '\n') { h = i + 4; break; }
    if (h < 0 || h > 4000) return 0;
    clen = hdr_int(b, (unsigned)h, "content-length", 14);
    if (clen <= 0 || h + clen != len) return 0;    /* partido: no se toca */
    if (clen < 64 || !starts_with(b + h, "bplist00")) return 0;
    if (!s111_has(b + h, clen, "displays", 8)) return 0;
    /* El cuerpo nuevo se construye UNA vez: su longitud manda en el
     * Content-Length y se escribe despues del mismo.  Antes se llamaba dos
     * veces (contar digitos y luego copiar el cuerpo). */
    m = p111_info((const unsigned char *)b + h, clen,
                  (const unsigned char *)car_info, car_blen, car_tokens,
                  (unsigned char *)inf_new, INF_MAX);
    if (m <= 0) return 0;
    p = cl_digits(b, h, &dold);
    if (p < 0 || p + dold > h) return 0;
    for (v = m; v > 0; v /= 10) dnew++;
    if (dnew <= 0 || dnew > dold) return 0;   /* el CL tiene que caber       */
    n = 0;
    for (k = 0; k < p; k++) inf_out[n++] = b[k];
    v = m;                                    /* `m` se conserva: es la len  */
    for (k = dnew - 1; k >= 0; --k) { inf_out[n + k] = (char)('0' + v % 10); v /= 10; }
    n += dnew;
    for (k = p + dold; k < h; k++) inf_out[n++] = b[k];
    if (n + m > INF_MAX) return 0;
    for (k = 0; k < m; k++) inf_out[n + k] = inf_new[k];
    n += m;
    *out = inf_out;
    *outn = n;
    s111_note("PHONE info cuadro anunciado=", m);
    return 1;
}

/* Un solo punto de entrada para las dos reescrituras. */
static int proto_rewrite(const char *b, int len, char **out, int *outn)
{
    if (s111_rewrite(b, len, out, outn)) return 1;
    return info_rewrite(b, len, out, outn);
}
#endif /* !NO_S111_REWRITE */

int write(int fd, const void *buf, unsigned len)
{
    int r, e;
#ifndef NO_S111_REWRITE
    char *nb;
    int nl;
#endif
    if (!real_write) return fallback_result(sys3(SYS_write, fd, (long)buf, len));
#ifndef NO_S111_REWRITE
    s111_cur_fd = fd;
        if (proto_rewrite((const char *)buf, (int)len, &nb, &nl)) {
        r = write_all(fd, nb, nl);
        e = en();
        if (r == nl) r = (int)len;    /* la app pidio len: eso se da por escrito */
        assemble(1, fd, (const char *)buf, (int)len);   /* se registra lo previsto */
        modesdbg_sample();
        set_en(e);
        return r;
    }
#endif
    r = real_write(fd, buf, len);
    e = en();
    if (r > 0) {
        assemble(1, fd, (const char *)buf, r);   /* solo lectura del buffer */
        mir_feed(fd, buf, r);
    }
    modesdbg_sample();   /* la app escribe logs constantemente: muestreo seguro */
    set_en(e);           /* despues del muestreo: antes, el muestreo pisaba errno */
    return r;
}

int writev(int fd, const struct iovec_ *iov, int cnt)
{
    int r, e;
    if (!real_writev) return fallback_result(sys3(SYS_writev, fd, (long)iov, cnt));
#ifndef NO_S111_REWRITE
    /* El SETUP de pantalla con el HMI sale por AQUI, no por write()/send():
     * el viaje solo dejo volcados `H ... dir=OUT` sin ninguna linea S111, que
     * es exactamente lo que pasa cuando el mensaje no cruza los dos ganchos
     * donde vivia la reescritura.  Los iovecs se juntan en un buffer (solo
     * para reescribir; si no aplica, se reenvia el writev original tal cual) y
     * si la reescritura aplica, sale el mensaje nuevo completo. */
    {
        char *nb = 0;
        int nl = 0, total = 0;
        if (s111_flatten(iov, cnt, &total) &&
            (s111_cur_fd = fd, proto_rewrite(s111_flat, total, &nb, &nl))) {
            r = write_all(fd, nb, nl);
            e = en();
            if (r == nl) r = total;
            note_iov(fd, iov, cnt, total);
            modesdbg_sample();
            set_en(e);
            return r;
        }
    }
#endif
    r = real_writev(fd, iov, cnt);
    e = en();
    if (r > 0) note_iov(fd, iov, cnt, r);
    modesdbg_sample();
    set_en(e);
    return r;
}

int sendmsg(int fd, const struct msghdr_ *msg, int flags)
{
    int r, e;
    if (!real_sendmsg) return fallback_result(sys3(SYS_sendmsg, fd, (long)msg, flags));
#ifndef NO_S111_REWRITE
    if (msg) {
        char *nb = 0;
        int nl = 0, total = 0;
        if (s111_flatten(msg->iov, (int)msg->iovlen, &total) &&
            (s111_cur_fd = fd, proto_rewrite(s111_flat, total, &nb, &nl))) {
            r = write_all(fd, nb, nl);
            e = en();
            if (r == nl) r = total;
            note_iov(fd, msg->iov, (int)msg->iovlen, total);
            modesdbg_sample();
            set_en(e);
            return r;
        }
    }
#endif
    r = real_sendmsg(fd, msg, flags);
    e = en();
    if (r > 0 && msg) note_iov(fd, msg->iov, (int)msg->iovlen, r);
    set_en(e);
    return r;
}

int sendto(int fd, const void *buf, unsigned len, int flags, const void *to, unsigned tolen)
{
    int r, e, lp, pp;
    if (!real_sendto) return fallback_result(sys_raw6(SYS_sendto, fd, (long)buf, len, flags,
                                                      (long)to, tolen));
    r = real_sendto(fd, buf, len, flags, to, tolen);
    e = en();
    if (r > 0) assemble(1, fd, (const char *)buf, r);
    if (r < 0 && armed) {
        probe(fd, &lp, &pp);
        ev("SENDTO_ERR", fd, lp, pp, r, e);
    }
    set_en(e);
    return r;
}

int shutdown(int fd, int how)
{
    int r, e, lp, pp;
    if (!real_shutdown) return fallback_result(sys2(SYS_shutdown, fd, how));
    if (armed) {
        e = en();
        probe(fd, &lp, &pp);
        ev_lr("SHUTDOWN", fd, lp, pp, how, 0, __builtin_return_address(0));
        set_en(e);
    }
    r = real_shutdown(fd, how);
    e = en();
    if (armed) { ev_lr("SHUTDOWN_RET", fd, how, 0, r, r < 0 ? e : 0, __builtin_return_address(0)); set_en(e); }
    return r;
}

int close(int fd)
{
    int r, e, lp, pp;
    if (!real_close) return fallback_result(sys1(SYS_close, fd));

    if (armed) {
        /* los puertos solo se pueden leer ANTES de cerrar */
        int saved = en();
        probe(fd, &lp, &pp);
        set_en(saved);
        if (pp >= 0) ev_lr("CLOSE", fd, lp, pp, 0, 0, __builtin_return_address(0));
        else if (verbose && verbose_budget-- > 0) ev("CLOSE_NOSOCK", fd, lp, 0, 0, 0);
    }
    r = real_close(fd);
    e = en();
    if (r < 0 && armed) { ev("CLOSE_ERR", fd, 0, 0, r, e); set_en(e); }
    if (r == 0) assemble_reset(fd);
    return r;
}

/* --- autoprueba (solo con observe.selftest) ------------------------------ */
/* Ejercita el camino real: accept, send, recv, EOF y close sobre TCP en
 * loopback, con errno centinela.  Comprueba que errno del llamante no se
 * altera en el camino de exito, que en el de error llega el errno de la libc,
 * y que los puertos se leen (sin ellos el analisis no serviria). */
static void selftest(void)
{
    int ls, cs, as_, r, bad = 0, saved, lp, pp, plen;
    unsigned short port;
    char buf[64];
    struct { unsigned short f; unsigned short p; unsigned char a[4]; unsigned char z[8]; } sa;
    static const int SENTINEL = 4242;
    int i;

    mark0("SELFTEST inicio (errno centinela 4242)");

    ls = (int)sys3(SYS_socket, AF_INET, SOCK_STREAM, 0);
    if (ls < 0) { mark2("SELFTEST socket errno=", en()); return; }

    for (i = 0; i < (int)sizeof(sa); i++) ((char *)&sa)[i] = 0;
    sa.f = AF_INET; sa.p = 0;
    ((unsigned char *)sa.a)[0] = 127;
    ((unsigned char *)sa.a)[3] = 1;

    if (sys3(SYS_bind, ls, (long)&sa, (long)sizeof(sa)) != 0) {
        mark2("SELFTEST bind errno=", en());
        sys1(SYS_close, ls);
        return;
    }
    sys2(SYS_listen, ls, 4);

    plen = (int)sizeof(sa);
    if (sys3(SYS_getsockname, ls, (long)&sa, (long)&plen) != 0) {
        mark2("SELFTEST getsockname errno=", en());
        sys1(SYS_close, ls);
        return;
    }
    /* el puerto viene en orden de red dentro del campo p */
    port = (unsigned short)(((unsigned char *)&sa.p)[0] << 8 | ((unsigned char *)&sa.p)[1]);
    sa.p = (unsigned short)((port >> 8) | (port << 8));   /* htons */

    cs = (int)sys3(SYS_socket, AF_INET, SOCK_STREAM, 0);
    if (cs < 0 || sys3(SYS_connect, cs, (long)&sa, (long)sizeof(sa)) != 0) {
        mark2("SELFTEST connect errno=", en());
        sys1(SYS_close, ls);
        return;
    }

    set_en(SENTINEL);
    as_ = accept(ls, 0, 0);                    /* nuestro hook */
    saved = en();
    lp = probe_port(as_, 0);
    pp = probe_port(as_, 1);
    set_en(SENTINEL);
    mark4("SELFTEST accept fd=", as_, " errno_preserved=", saved == SENTINEL);
    mark4("SELFTEST puertos local=", lp, " remoto=", pp);
    if (as_ < 0 || saved != SENTINEL || lp != (int)port || pp <= 0) bad++;
    if (as_ < 0) {
        sys1(SYS_close, cs);
        sys1(SYS_close, ls);
        mark2("SELFTEST RESULTADO fallos=", bad);
        return;
    }

    /* primera transferencia = linea de protocolo, para probar la grabadora */
    set_en(SENTINEL);
    r = send(cs, "GET /info HTTP/1.1\r\n", 20, 0);
    saved = en();
    mark4("SELFTEST send ret=", r, " errno_preserved=", saved == SENTINEL);
    if (r != 20 || saved != SENTINEL) bad++;

    set_en(SENTINEL);
    r = recv(as_, buf, 20, 0);
    saved = en();
    mark4("SELFTEST recv ret=", r, " errno_preserved=", saved == SENTINEL);
    if (r != 20 || saved != SENTINEL) bad++;

    set_en(SENTINEL);
    r = send(as_, "RTSP/1.0 200 OK\r\n", 17, 0);
    saved = en();
    mark4("SELFTEST reply ret=", r, " errno_preserved=", saved == SENTINEL);
    if (r != 17 || saved != SENTINEL) bad++;

    set_en(SENTINEL);
    r = recv(cs, buf, 17, 0);
    saved = en();
    mark4("SELFTEST reply-in ret=", r, " errno_preserved=", saved == SENTINEL);
    if (r != 17 || saved != SENTINEL) bad++;

    set_en(SENTINEL);
    r = close(cs);                              /* cierra el extremo cliente */
    saved = en();
    mark4("SELFTEST close ret=", r, " errno_preserved=", saved == SENTINEL);
    if (r != 0 || saved != SENTINEL) bad++;

    r = recv(as_, buf, 4, 0);                   /* debe dar 0 -> RECV_EOF */
    mark2("SELFTEST eof ret=", r);
    if (r != 0) bad++;

    /* camino de error: al llamante debe llegarle el errno de la libc */
    set_en(SENTINEL);
    r = recv(-1, buf, 4, 0);
    saved = en();
    mark4("SELFTEST recv(fd malo) ret=", r, " errno=", saved);
    if (r != -1 || saved == 0 || saved == SENTINEL) bad++;

    close(as_);
    sys1(SYS_close, ls);
    mark2("SELFTEST RESULTADO fallos=", bad);
    mark0(bad ? "SELFTEST VEREDICTO REVISAR" : "SELFTEST VEREDICTO OK");
}

/* --- constructor --------------------------------------------------------- */

static int running_sdDongle(void)
{
    char buf[128];
    long n; int i;
    static const char tail[] = "sdDongle";
    n = sys3(SYS_readlink, (long)"/proc/self/exe", (long)buf, (long)sizeof(buf) - 1);
    if (n <= 0) return 0;
    buf[n] = '\0';
    if (n < 8) return 0;
    for (i = 0; i < 8; i++) if (buf[n - 8 + i] != tail[i]) return 0;
    return 1;
}

__attribute__((constructor)) static void observe_init(void)
{
    int fd, test;

    /* Resolucion anticipada: fuera de la ruta de la llamada. */
    real_accept   = (accept_fn)dlsym(RTLD_NEXT, "accept");
    real_recv     = (recv_fn)dlsym(RTLD_NEXT, "recv");
    real_recvfrom = (recvfrom_fn)dlsym(RTLD_NEXT, "recvfrom");
    real_send     = (send_fn)dlsym(RTLD_NEXT, "send");
    real_sendto   = (sendto_fn)dlsym(RTLD_NEXT, "sendto");
    real_shutdown = (shutdown_fn)dlsym(RTLD_NEXT, "shutdown");
    real_close    = (close_fn)dlsym(RTLD_NEXT, "close");
    real_write    = (write_fn)dlsym(RTLD_NEXT, "write");
    real_read     = (read_fn)dlsym(RTLD_NEXT, "read");
    real_writev   = (writev_fn)dlsym(RTLD_NEXT, "writev");
    real_sendmsg  = (sendmsg_fn)dlsym(RTLD_NEXT, "sendmsg");

    if (!running_sdDongle()) return;   /* chrt u otros: no registrar nada */

    fd = (int)sys3(SYS_open, (long)FLAGPATH, 0, 0);
    armed = fd >= 0;
    if (fd >= 0) sys1(SYS_close, fd);

    errno_p = __errno_location();
    if (!armed || !errno_p) { armed = 0; return; }

    mark0("SHIM ver=" BUILD_TAG);
#ifndef NO_S111_REWRITE
    mir_own_enabled = s111_path_ok("/usr/data/diag/hu111.own");
#endif

    if (!real_accept || !real_recv || !real_recvfrom || !real_send ||
        !real_sendto || !real_shutdown || !real_close || !real_write || !real_read) {
        mark4("SHIM sin simbolos real_accept=", real_accept != 0,
              " real_close=", real_close != 0);
        armed = 0;                      /* no interponer nada a medias */
        return;
    }
    /* writev/sendmsg son opcionales: si faltan, esas dos vias no se ven, pero
     * el resto del observador funciona igual (no se degrada a ciegas). */
    if (!real_writev || !real_sendmsg)
        mark4("SHIM sin writev=", real_writev == 0, " sendmsg=", real_sendmsg == 0);

    fd = (int)sys3(SYS_open, (long)VERBPATH, 0, 0);
    verbose = fd >= 0;
    if (fd >= 0) sys1(SYS_close, fd);

    fd = (int)sys3(SYS_open, (long)PROTOPATH, 0, 0);
    proto_capture = proto = fd >= 0;
    if (fd >= 0) sys1(SYS_close, fd);
    /* La negociacion 111 depende del ensamblador para leer capabilities y
     * correlacionar la respuesta del coche. No depender del marcador de
     * diagnostico observe.proto cuando hu111 esta activo. */
#ifndef NO_S111_REWRITE
    if (s111_file_exists()) proto = 1;
#endif

    mark2("SHIM up pid=", (int)sys1(SYS_getpid, 0));
    car_bench_load();               /* banco: descriptor y tokens sin coche */
    mark0("SHIM pasivo: reenvia a la libc y conserva errno");
    if (proto) mark0("SHIM protocolo activo; volcado completo solo con observe.proto");

    fd = (int)sys3(SYS_open, (long)TESTPATH, 0, 0);
    test = fd >= 0;
    if (fd >= 0) sys1(SYS_close, fd);
    if (test) selftest();
}
#endif /* !OBSERVE_HOST */
