/* huinfo.c - observacion acotada de mensajes RTSP/HTTP para AK3918.
 *
 * El perfil de produccion usa NO_ALT111_SETUP: la rama antigua de inyeccion
 * queda excluida. Este observador no implementa la negociacion Type111.
 *
 * huinfo.on arma la captura. Los wrappers exportados siguen resolviendo y
 * reenviando a libc cuando esta desarmada; un simbolo no resuelto produce
 * error, no un fallback que no se haya implementado.
 *
 * Los bins y resultados se guardan en /usr/data/diag/capture111. En un
 * directorio fresco y controlado hay 12 slots genericos y 4 reservados a una
 * respuesta plist 200 correlacionada con GET /info por fd y CSeq, a una
 * respuesta 200 saliente al telefono con displays validado o a un SETUP
 * entrante del telefono que solicite un stream de tipo numerico 111. Cada slot
 * usa O_EXCL, no se reutiliza tras un fallo y admite hasta 30720 bytes.
 * Con 16 registros de 512 bytes: maximo 499712 bytes de nuevos datos
 * persistentes, sin contar metadatos JFFS2 u otros escritores.
 *
 * La correlacion no acredita identidad, autenticacion ni recepcion del
 * mensaje: los hooks salientes observan antes de send/write. El acumulador
 * sigue siendo unico por proceso: un try-lock sin espera serializa las
 * observaciones; si esta ocupado se omite solo la captura de esa llamada.
 * Los callbacks reales se invocan fuera del cerrojo y errno es por hilo.
 * Las capturas deben validarse en el PC.
 * El diagnostico general va a RAM, con un guard de 32768 bytes que puede
 * competir entre procesos. Ver docs/CAPTURA_HUINFO_ACOTADA.md.
 */
typedef unsigned int u32;
typedef unsigned long usize;

#ifndef BUILD_TAG
#define BUILD_TAG "unknown"
#endif

#define SYS_read           3
#define SYS_write          4
#define SYS_open           5
#define SYS_close          6
#define SYS_lseek         19
#define SYS_mkdir         39
#define SYS_clock_gettime 263
#define SYS_getsockname   286

#define CLOCK_MONOTONIC 1

#ifdef HUINFO_HOST
/* Variante para probar la logica en el PC: ver native/test_huinfo.c. */
/* En el PC todo lo que escribe el shim va a .tmp/, fuera del arbol del repo. */
#define LOGPATH   ".tmp/huinfo_test/huinfo.log"
#define CAPTUREDIR ".tmp/huinfo_test/capture111"
#define DUMPFMT   CAPTUREDIR "/huinfo_"
#define RESULTPATH CAPTUREDIR "/capture.results"
#define FLAGPATH  ".tmp/huinfo_test/huinfo.on"
#define FLAGALT   ".tmp/huinfo_test/alt111.on"
#define FLAGALTOFF ".tmp/huinfo_test/alt111.off"
#else
#define LOGDIR    "/tmp/type111-huinfo"
#define LOGPATH   LOGDIR "/capture.log"
#define CAPTUREDIR "/usr/data/diag/capture111"
#define DUMPFMT   CAPTUREDIR "/huinfo_"
#define RESULTPATH CAPTUREDIR "/capture.results"
#define FLAGPATH  "/usr/data/diag/huinfo.on"
#define FLAGALT   "/usr/data/diag/alt111.on"
#define FLAGALTOFF "/usr/data/diag/alt111.off"
#endif

/* Banderas de open(): los valores de Linux no valen en el CRT de Windows. */
#ifdef HUINFO_HOST
#define OPEN_APPEND (_O_WRONLY | _O_CREAT | _O_APPEND | _O_BINARY)
#define OPEN_TRUNC  (_O_WRONLY | _O_CREAT | _O_TRUNC  | _O_BINARY)
#define OPEN_EXCL   (_O_WRONLY | _O_CREAT | _O_EXCL | _O_BINARY)
#define OPEN_WRITE  (_O_WRONLY | _O_CREAT | _O_BINARY)
#else
#define OPEN_APPEND 0x441   /* O_WRONLY|O_CREAT|O_APPEND */
#define OPEN_TRUNC  0x241   /* O_WRONLY|O_CREAT|O_TRUNC  */
#define OPEN_EXCL   0x0c1   /* O_WRONLY|O_CREAT|O_EXCL   */
#define OPEN_WRITE  0x041   /* O_WRONLY|O_CREAT          */
#endif

/* Argumento de syscall: en ARM es `long`; en el PC es un puntero de 64 bits. */
#ifdef HUINFO_HOST
typedef long long sarg;
#else
typedef long sarg;
#endif

#define MAXFD   64
#define CAPSZ   65536
#include "altinfo.h"

#define MINSZ   512        /* por debajo de esto es ruido de RTSP            */
/* File names are global filesystem slots, retained across forks/restarts.
 * Twelve generic slots cannot consume the four reserved phone INFO/displays slots.
 * The size bound includes HTTP/RTSP headers, not just the plist body. */
#define MAXDUMP 16
#define MAXCAR 12
#define MAXBODY 30720
#define RESULT_RECORD 512
#define MAXLOG 32768
#define HDRLINE 90         /* chars de la primera linea que van al log       */
#define HOLDMS  1500       /* ventana para seguir acumulando un cuerpo       */

extern void *dlsym(void *handle, const char *name);
extern int *__errno_location(void);
#define RTLD_NEXT ((void *)-1L)

typedef int (*send_fn)(int, const void *, unsigned, int);
typedef int (*sendto_fn)(int, const void *, unsigned, int, const void *, unsigned);
typedef int (*write_fn)(int, const void *, unsigned);
typedef int (*recv_fn)(int, void *, unsigned, int);
typedef int (*recvfrom_fn)(int, void *, unsigned, int, void *, void *);
typedef int (*read_fn)(int, void *, unsigned);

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

static send_fn     real_send;
static sendto_fn   real_sendto;
static write_fn    real_write;
static writev_fn   real_writev;
static sendmsg_fn  real_sendmsg;
static recv_fn     real_recv;
static recvfrom_fn real_recvfrom;
static read_fn     real_read;

static int armed;
static volatile int state_busy;
static int alt_on;                /* 1 = pedir tambien el flujo del cuadro   */
static int alt_pending = -1;      /* fd donde toca inyectar el SETUP 111     */
static int alt_n;                 /* SETUPs del cuadro enviados              */
static int alt_cseq;              /* CSeq que llevan (para ver su respuesta) */

/* --- syscalls (ARM EABI v5) --------------------------------------------- */

#ifdef HUINFO_HOST
#include <fcntl.h>
#include <io.h>
#include <time.h>
#include <errno.h>
#include <direct.h>

/* En el PC no hay dlsym(RTLD_NEXT) ni __errno_location glibc, y ademas los
 * ganchos read/write de este fichero tapan a los de la libc: por eso aqui se
 * usan las funciones _open/_read/_write/_close del CRT (no recursan). */
static _Thread_local int errno_h;
static int host_write_fail_after = -1;
static int host_capture_fd = -1;
int *__errno_location(void) { return &errno_h; }
void *dlsym(void *handle, const char *name) { (void)handle; (void)name; return 0; }

static long sys6(sarg n, sarg a, sarg b, sarg c, sarg d, sarg e)
{
    (void)d; (void)e;
    switch (n) {
    case SYS_open: {
        int r = _open((const char *)a, (int)b, (unsigned)c);
        return r < 0 ? -errno : r;
    }
    case SYS_write:
        if ((int)a == host_capture_fd && host_write_fail_after >= 0) {
            if (!host_write_fail_after) return -5;
            if (c > host_write_fail_after) c = host_write_fail_after;
            host_write_fail_after -= (int)c;
        }
        return _write((int)a, (const void *)b, (unsigned)c);
    case SYS_lseek: return _lseek((int)a, (long)b, (int)c);
    case SYS_mkdir: {
        int r = _mkdir((const char *)a);
        return r < 0 ? -errno : r;
    }
    case SYS_read:   return _read((int)a, (void *)b, (unsigned)c);
    case SYS_close:  return _close((int)a);
    case 20:         return 0;
    case SYS_clock_gettime: {
        struct timespec ts;
        struct { int sec; long nsec; } *o = (void *)b;
        if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return -1;
        o->sec = (int)ts.tv_sec;
        o->nsec = ts.tv_nsec;
        return 0;
    }
    }
    return -1;
}
#else
static long sys6(sarg n, sarg a, sarg b, sarg c, sarg d, sarg e)
{
    register long r0 __asm__("r0") = a;
    register long r1 __asm__("r1") = b;
    register long r2 __asm__("r2") = c;
    register long r3 __asm__("r3") = d;
    register long r4 __asm__("r4") = e;
    register long r7 __asm__("r7") = n;
    __asm__ volatile("svc 0" : "+r"(r0)
                     : "r"(r1), "r"(r2), "r"(r3), "r"(r4), "r"(r7) : "memory");
    return r0;
}
#endif
static long sys1(sarg n, sarg a) { return sys6(n, a, 0, 0, 0, 0); }
static long sys2(sarg n, sarg a, sarg b) { return sys6(n, a, b, 0, 0, 0); }
static long sys3(sarg n, sarg a, sarg b, sarg c) { return sys6(n, a, b, c, 0, 0); }

/* errno belongs to the calling thread, not the constructor's thread. */
static int en(void) { int *p = __errno_location(); return p ? *p : 0; }
static void set_en(int v) { int *p = __errno_location(); if (p) *p = v; }

/* Never wait on the process-wide capture accumulator. An occupied lock only
 * skips observation; every wrapper still forwards the original libc call.
 * ARM926EJ-S supports SWP; avoid ARMv6 atomics or libc helper dependencies. */
static int state_trylock(void)
{
#ifdef HUINFO_HOST
    return __atomic_exchange_n(&state_busy, 1, __ATOMIC_ACQUIRE) == 0;
#else
    int old, one = 1;
    __asm__ volatile("swp %0, %1, [%2]"
                     : "=&r"(old) : "r"(one), "r"(&state_busy) : "memory");
    return old == 0;
#endif
}

static void state_unlock(void)
{
#ifdef HUINFO_HOST
    __atomic_store_n(&state_busy, 0, __ATOMIC_RELEASE);
#else
    int old, zero = 0;
    __asm__ volatile("swp %0, %1, [%2]"
                     : "=&r"(old) : "r"(zero), "r"(&state_busy) : "memory");
    (void)old;
#endif
}

#ifdef HUINFO_HOST
/* El PC no tiene getsockname: el test declara que fds son fichero. */
static unsigned char host_nosock[MAXFD];
static int is_sock(int fd) { return fd >= 0 && fd < MAXFD && !host_nosock[fd]; }
#else
/* 1 = el fd es un socket.  read() se usa para sockets y para ficheros, asi que
 * antes de fiarse hay que preguntarlo: getsockname da ENOTSOCK en un fichero.
 * Se guarda errno porque el que llama acaba de leer bien. */
static long sys4(sarg n, sarg a, sarg b, sarg c, sarg d) { return sys6(n, a, b, c, d, 0); }
static int is_sock(int fd)
{
    char sa[32];
    long hl = 32;
    int saved = en(), r;
    r = sys4(SYS_getsockname, fd, (sarg)sa, (sarg)&hl, 0) == 0;
    set_en(saved);
    return r;
}
#endif

/* --- utilidades sin libc -------------------------------------------------- */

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

static char *put2(char *p, int v)
{
    if (v < 0) v = 0;
    *p++ = (char)('0' + (v / 10) % 10);
    *p++ = (char)('0' + v % 10);
    return p;
}

static unsigned now_ms(void)
{
    struct { int sec; long nsec; } ts;
    if (sys2(SYS_clock_gettime, CLOCK_MONOTONIC, (sarg)&ts) != 0) return 0;
    return (unsigned)ts.sec * 1000u + (unsigned)(ts.nsec / 1000000L);
}

static void logln(char *buf, int n)
{
#ifdef TYPE111_QUIET
    return;
#endif
    int fd = (int)sys3(SYS_open, (sarg)LOGPATH, OPEN_APPEND, 0644);
    if (fd < 0) return;
    /* Auxiliary log is RAM only. The check+append can race between processes;
     * only the persistent slot/result budget below is strictly global. */
    {
        long size = sys3(SYS_lseek, fd, 0, 2);
        if (size >= 0 && n > 0 && n <= MAXLOG && size <= MAXLOG - n)
            sys3(SYS_write, fd, (sarg)buf, n);
    }
    sys1(SYS_close, fd);
}

static int memeq_n(const char *a, const char *b, int n)
{
    int i;
    for (i = 0; i < n; i++) if (a[i] != b[i]) return 0;
    return 1;
}

/* busca `needle` en [p, p+n); devuelve indice o -1 */
static int find_str(const char *p, int n, const char *needle, int nl)
{
    int i;
    if (nl <= 0 || n < nl) return -1;
    for (i = 0; i <= n - nl; i++)
        if (memeq_n(p + i, needle, nl)) return i;
    return -1;
}

static char lower(char c) { return (c >= 'A' && c <= 'Z') ? (char)(c + 32) : c; }

/* busca una cabecera por nombre (case-insensitive) al principio de hdr */
static int hdr_value(const char *hdr, int hn, const char *name, int nl, char *out, int on)
{
    int i, k;
    for (i = 0; i + nl + 1 < hn; i++) {
        if (i > 0 && hdr[i - 1] != '\n') continue;
        for (k = 0; k < nl; k++) if (lower(hdr[i + k]) != name[k]) break;
        if (k != nl || hdr[i + nl] != ':') continue;
        i += nl + 1;
        while (i < hn && (hdr[i] == ' ' || hdr[i] == '\t')) i++;
        k = 0;
        while (i < hn && hdr[i] != '\r' && hdr[i] != '\n' && k < on - 1) out[k++] = hdr[i++];
        out[k] = 0;
        return k;
    }
    return -1;
}

static int to_uint(const char *s)
{
    int v = 0;
    while (*s >= '0' && *s <= '9') v = v * 10 + (*s++ - '0');
    return v;
}

/* --- estado de la captura ------------------------------------------------- */

static char cap[CAPSZ];
static int  cap_fd = -2;      /* -2 = libre, -1 = reservado                */
static int  cap_len;
static int  cap_req;          /* 1 = es una PETICION (/setup, /info)       */
static int  cap_plist;        /* 1 = cuerpo acumulado sin cabeceras HTTP   */
static int  cap_hdr;          /* longitud de cabeceras, 0 = aun sin \r\n\r\n */
static int  cap_clen = -1;    /* Content-Length, -1 desconocido            */
static int  cap_chunked;
static int  cap_trunc;
static int  cap_dec;          /* 1 = ya se miraron las cabeceras           */
static int  cap_skip;         /* 1 = mensaje sin cuerpo plist: se tira     */
static int cap_info_response; /* matching incoming GET /info + CSeq +200 */
static int cap_reply_cseq = -1;
static unsigned cap_deadline;

static int  dumpn;                  /* ficheros escritos: tope y nombre      */
static int  dumpskip;               /* descartes por tamano                  */
/* El telefono es el unico par que manda peticiones (SETUP, POST, GET) al
 * dongle; el coche solo responde.  Se marca el fd, no el numero de socket. */
static unsigned char fd_phone[MAXFD];
static unsigned char fd_info_pending[MAXFD];
static unsigned fd_info_cseq[MAXFD];

/* No O_TRUNC, unlink or rename: even a failed partial write owns its slot.
 * A process/fork has no local counter that can reset the filesystem budget. */
static int capture_claim_slot(int reserved, int *slot)
{
    int pass, i, first, last;
    char path[128];
    *slot = -1;
    for (pass = 0; pass < (reserved ? 2 : 1); ++pass) {
        first = reserved && pass == 0 ? MAXCAR : 0;
        last = reserved && pass == 0 ? MAXDUMP : MAXCAR;
        for (i = first; i < last; ++i) {
            char *p = put(path, DUMPFMT);
            long fd;
            p = put2(p, i); p = put(p, ".bin"); *p = 0;
            fd = sys3(SYS_open, (sarg)path, OPEN_EXCL, 0644);
            if (fd >= 0) { *slot = i; return (int)fd; }
            if (fd != -17 /* EEXIST */) return -2;
        }
    }
    return -1;
}

static int capture_write_slot(int fd, const char *data, int n)
{
    int off = 0, ok = n >= 0 && n <= MAXBODY;
#ifdef HUINFO_HOST
    host_capture_fd = fd;
#endif
    while (ok && off < n) {
        long w = sys3(SYS_write, fd, (sarg)(data + off), n - off);
        if (w <= 0 || w > n - off) ok = 0;
        else off += (int)w;
    }
#ifdef HUINFO_HOST
    host_capture_fd = -1;
#endif
    if (sys1(SYS_close, fd) != 0) ok = 0;
    return ok && off == n ? 0 : -1;
}

/* One fixed result record per successfully claimed filesystem slot. Distinct
 * owners open independent fds and write disjoint offsets; max size is 8192 B.
 * A result-write failure is also noted in the bounded auxiliary RAM log. */
static int capture_record(int slot, const char *line, int n)
{
    char record[RESULT_RECORD];
    int i, off = 0, ok = 1, fd;
    if (slot < 0 || slot >= MAXDUMP || n <= 0 || n >= RESULT_RECORD) return -1;
    for (i = 0; i < RESULT_RECORD; ++i) record[i] = ' ';
    for (i = 0; i < n; ++i) record[i] = line[i] == '\n' ? ' ' : line[i];
    record[RESULT_RECORD - 1] = '\n';
    fd = (int)sys3(SYS_open, (sarg)RESULTPATH, OPEN_WRITE, 0644);
    if (fd < 0) return -1;
    if (sys3(SYS_lseek, fd, slot * RESULT_RECORD, 0) != slot * RESULT_RECORD) ok = 0;
    while (ok && off < RESULT_RECORD) {
        long w = sys3(SYS_write, fd, (sarg)(record + off), RESULT_RECORD - off);
        if (w <= 0 || w > RESULT_RECORD - off) ok = 0;
        else off += (int)w;
    }
    if (sys1(SYS_close, fd) != 0) ok = 0;
    return ok && off == RESULT_RECORD ? 0 : -1;
}

static void cap_reset(void)
{
    cap_fd = -2; cap_len = 0; cap_req = 0; cap_plist = 0; cap_hdr = 0;
    cap_clen = -1; cap_chunked = 0; cap_trunc = 0; cap_deadline = 0;
    cap_dec = 0; cap_skip = 0; cap_info_response = 0; cap_reply_cseq = -1;
}

/* Resume el plist capturado: cuantas pantallas trae, si una es el cuadro y si
 * el diccionario raiz lleva `altScreen`.  Es lo que decide si el /info que el
 * dongle manda al iPhone publica o no el descriptor del 111. */
static char *describe_plist(char *p)
{
    long off;
    if (cap_len < 40)
        return p;
    off = altinfo_find_bplist((const uint8_t *)cap, (size_t)cap_len);
    if (off < 0)
        return p;
    {
        altinfo_screen sc;
        int i, n = 0;
        for (i = 0; i < 4; i++) {
            if (altinfo_display((const uint8_t *)cap, (size_t)cap_len, i, &sc))
                break;
            n++;
        }
        p = put(p, " screens="); p = puti(p, n);
        if (n > 1 && altinfo_display((const uint8_t *)cap, (size_t)cap_len, 1, &sc) == 0 &&
            altinfo_is_cluster(&sc)) {
            p = put(p, " cluster="); p = puti(p, (int)sc.width);
            *p++ = 'x';
            p = puti(p, (int)sc.height);
        }
        p = put(p, " altScreen=");
        p = puti(p, altinfo_has_key((const uint8_t *)cap, (size_t)cap_len, "altScreen"));
    }
    return p;
}

/* Content-selected evidence does not imply a matching GET /info.  Some phone
 * requests have no CSeq. Keep that independent of strict cap_info_response.
 * Only a complete, nonchunked 200 response with a parsed first display may
 * consume a reserved slot; classify neither raw plist nor requests as such. */
static int capture_phone_displays(void)
{
    altinfo_screen screen;
    if (cap_fd < 0 || cap_fd >= MAXFD || !fd_phone[cap_fd] || cap_req != 2 ||
        cap_hdr < 12 || cap_clen < 40 || cap_chunked || cap_trunc ||
        cap_len - cap_hdr != cap_clen || cap[8] != ' ' ||
        cap[9] != '2' || cap[10] != '0' || cap[11] != '0' ||
        !(memeq_n(cap, "HTTP/1.", 7) || memeq_n(cap, "RTSP/1.", 7))) return 0;
    return altinfo_display((const uint8_t *)(cap + cap_hdr), (size_t)cap_clen,
                           0, &screen) == 0;
}

static int capture_phone_setup111(void)
{
    if (cap_fd < 0 || cap_fd >= MAXFD || !fd_phone[cap_fd] || cap_req != 1 ||
        cap_hdr < 7 || cap_clen < 40 || cap_chunked || cap_trunc ||
        cap_len - cap_hdr != cap_clen || !memeq_n(cap, "SETUP ", 6)) return 0;
    return altinfo_has_stream_type((const uint8_t *)(cap + cap_hdr),
                                   (size_t)cap_clen, 111);
}

static int info_cseq(const char *,int);
/* No plaintext rewrite: submit complete control and correlated HU SETUP
 * frames to the sibling native shim, which validates peer/lease/UUID. This
 * happens even when the diagnostic capture file slots have been exhausted. */
static void native_control_frame(void)
{
#if defined(__arm__) && !defined(HUINFO_HOST)
    typedef void(*setup_fn)(int,const unsigned char*,unsigned,unsigned,int);
    static setup_fn setup;
    int sequence;
    if(cap_fd<0||cap_fd>=MAXFD||cap_hdr<=0||cap_chunked||cap_trunc||
       cap_clen<40||cap_clen>4096||cap_len-cap_hdr!=cap_clen)return;
    sequence=info_cseq(cap,cap_hdr);if(sequence<0)return;
    if(!setup)setup=(setup_fn)dlsym((void*)0,"native111_hu_setup");
    if(setup&&cap_req==2&&cap_hdr>=21&&memeq_n(cap,"SETUP / RTSP/1.0\r\n",18))
        setup(cap_fd,(const unsigned char*)cap+cap_hdr,(unsigned)cap_clen,(unsigned)sequence,0);
    if(setup&&cap_req==0&&cap_hdr>=17&&memeq_n(cap,"RTSP/1.0 200 OK\r\n",17))
        setup(cap_fd,(const unsigned char*)cap+cap_hdr,(unsigned)cap_clen,(unsigned)sequence,1);
#endif
}

static void cap_finish(const char *why)
{
    char b[512]; char *p;
    int fd0 = cap_fd, min, slot = -1, displays_observed, setup111_observed;
    if (cap_fd < 0) return;
    native_control_frame();
#ifdef TYPE111_QUIET
    cap_reset();
    return;
#endif
    displays_observed = capture_phone_displays();
    setup111_observed = capture_phone_setup111();
    /* con cabeceras es un mensaje RTSP/HTTP de verdad: los plists pequenos
     * del telefono (69-85 B, los `streams`) son justo lo que se busca. */
    min = cap_hdr ? 40 : MINSZ;
    p = put(b, "t="); p = putu(p, now_ms());
    p = put(p, " DUMP "); p = put(p, why);
    p = put(p, " fd="); p = puti(p, fd0);
    p = put(p, " len="); p = puti(p, cap_len);
    p = put(p, " hdr="); p = puti(p, cap_hdr);
    p = put(p, " plist="); p = puti(p, cap_plist);
    p = put(p, " req="); p = puti(p, cap_req);   /* 0=resp 1=req 2=resp saliente */
    p = put(p, " clen="); p = puti(p, cap_clen);
    if (cap_trunc) p = put(p, " TRUNCADO");
    if (cap_len < min) {
        dumpskip++;
        p = put(p, " (pequeno, no se guarda)");
    } else if (cap_len > MAXBODY) {
        p = put(p, " (sin fichero: oversized)");
    } else {
        int fd = capture_claim_slot(cap_info_response || displays_observed || setup111_observed, &slot);
        if (fd == -1) {
            p = put(p, fd_phone[fd0] ? " (sin fichero: tope generico/info)"
                                    : " (sin fichero: tope coche)");
        } else if (fd < 0) {
            p = put(p, " (sin fichero: OPEN_FAIL)");
        } else {
            int result = capture_write_slot(fd, cap, cap_len);
            p = put(p, " file="); p = put2(p, slot);
            p = put(p, result == 0 ? " status=OK" : " status=FAIL");
            if (result == 0) dumpn++;
        }
    }
    p = put(p, " info_match="); p = puti(p, cap_info_response);
    p = put(p, " displays_observed="); p = puti(p, displays_observed);
    p = put(p, " type111_setup_observed="); p = puti(p, setup111_observed);
    p = put(p, " cseq="); p = puti(p, cap_reply_cseq);
    p = describe_plist(p);
    p = put(p, fd_phone[fd0] ? " role=phone" : " role=car");
    *p++ = '\n';
    logln(b, (int)(p - b));
    if (slot >= 0 && capture_record(slot, b, (int)(p - b)) != 0) {
        char failed[] = "CAPTURE RESULT_RECORD_FAIL\n";
        logln(failed, (int)sizeof failed - 1);
    }
    /* El SETUP de pantalla que la app manda al coche lleva solo el flujo 110.
     * Aqui se apunta el descriptor para pedir tambien el del cuadro (111) en
     * cuanto el envio de la app termine, para no adelantarse a su mensaje. */
    if (cap_req == 2 && cap_hdr && alt_on && cap_len >= 12 &&
        memeq_n(cap, "SETUP /NoUse", 12))
        alt_pending = fd0;
    cap_reset();
}

/* Mira si hay que cerrar por tiempo: se llama al principio de cada evento. */
static void cap_tick(void)
{
    if (cap_fd < 0 || !cap_deadline) return;
    if ((int)(now_ms() - cap_deadline) >= 0) cap_finish("ventana");
}

static void cap_parse_hdr(void)
{
    char v[32];
    int i = find_str(cap, cap_len, "\r\n\r\n", 4);
    if (i < 0) return;
    cap_hdr = i + 4;
    if (hdr_value(cap, cap_hdr, "content-length", 14, v, sizeof v) > 0) cap_clen = to_uint(v);
    if (hdr_value(cap, cap_hdr, "transfer-encoding", 17, v, sizeof v) > 0) {
        int k;
        for (k = 0; v[k]; k++) v[k] = lower(v[k]);
        if (find_str(v, k, "chunked", 7) >= 0) cap_chunked = 1;
    }
}

/* Fin real de un plist: en binario lo dice el trailer de 32 B al final
 * (6 bytes libres, tamano de offset, tamano de referencia, numObjects(8),
 * topObject(8), offsetTableOffset(8)); en XML, el cierre </plist>.
 * Sin esto la captura no cerraba nunca: los plists de estadisticas de AirPlay
 * (sinkOverflowDropFPS...) llegaban cada segundo y se acumulaban hasta 64 KB,
 * inflando el log y haciendo que el vigilante podara justo la parte util. */
static int be(const unsigned char *p, int n)
{
    int i, v = 0;
    for (i = 0; i < n; i++) v = (v << 8) | p[i];
    return v;
}

/* Devuelve donde acaba el plist (bytes validos desde el principio del
 * buffer) o 0 si aun no esta entero. Se busca en todo el buffer y no solo al
 * final porque el recv siguiente suele traer ya los plists de estadisticas
 * pegados detras, y entonces el trailer no esta en la cola sino a mitad. */
static int plist_done(void)
{
    const unsigned char *t;
    int e, oi, ri, nobj, top, otab;
    if (cap_len < 40) return 0;
    if (cap[0] == 'b' && memeq_n(cap, "bplist00", 8)) {
        for (e = 40; e <= cap_len; e++) {
            int k, cero = 1;
            t = (const unsigned char *)(cap + e - 32);
            /* un trailer de bplist lleva 6 bytes a cero delante de los
             * tamanos: filtro barato para no analizar cada byte */
            for (k = 0; k < 6; k++) if (t[k]) { cero = 0; break; }
            if (!cero) continue;
            oi = t[6]; ri = t[7];
            if (oi < 1 || oi > 8 || ri < 1 || ri > 8) continue;
            nobj = be(t + 8, 8);
            top = be(t + 16, 8);
            otab = be(t + 24, 8);
            if (!nobj || top < 0 || top >= nobj) continue;
            if (otab < 8 || otab > e - 32) continue;
            if ((long)otab + (long)nobj * oi > e - 32) continue;
            /* el primer objeto de un bplist empieza siempre en el byte 8 */
            if (otab + oi <= cap_len && be((const unsigned char *)(cap + otab), oi) != 8) continue;
            return e;
        }
        return 0;
    }
    e = find_str(cap, cap_len, "</plist>", 8);
    return e < 0 ? 0 : e + 8;
}

/* Reservation is based on an observed request, not role=phone alone.
 * CSeq must be a non-negative decimal fitting signed int, without truncation.
 * This is fd/request correlation, not an authenticated-session identity. */
static int info_cseq(const char *p, int n)
{
    char value[32];
    unsigned v = 0;
    int i, length = hdr_value(p, n, "cseq", 4, value, sizeof value);
    if (length <= 0 || length >= (int)sizeof value - 1) return -1;
    for (i = 0; i < length; ++i) {
        unsigned d;
        if (value[i] < '0' || value[i] > '9') return -1;
        d = (unsigned)(value[i] - '0');
        if (v > (2147483647u - d) / 10u) return -1;
        v = v * 10u + d;
    }
    return (int)v;
}

static void info_track_request(int fd, const char *p, int n)
{
    int end, seq;
    if (fd < 0 || fd >= MAXFD || !fd_phone[fd]) return;
    fd_info_pending[fd] = 0;
    if (n < 10 || !memeq_n(p, "GET /info", 9) || (p[9] != ' ' && p[9] != '?')) return;
    end = find_str(p, n, "\r\n\r\n", 4);
    if (end < 0) return;
    seq = info_cseq(p, end + 4);
    if (seq < 0) return;
    fd_info_cseq[fd] = (unsigned)seq;
    fd_info_pending[fd] = 1;
}

/* Con las cabeceras ya leidas: deja una linea en el log con la primera linea
 * del mensaje (metodo/URL o estado) y decide si el cuerpo interesa.
 * Asi se ve TODA la conversacion RTSP -quien pide que a quien- aunque el
 * cuerpo no se guarde. */
static void cap_decide(void)
{
    char ct[64], fl[HDRLINE];
    int v, plist = 0, i;
    cap_dec = 1;
    if (cap_req == 1) info_track_request(cap_fd, cap, cap_hdr);
    cap_reply_cseq = info_cseq(cap, cap_hdr);
    v = hdr_value(cap, cap_hdr, "content-type", 12, ct, sizeof ct);
    if (v > 0) {
        int k;
        for (k = 0; k < v; k++) ct[k] = lower(ct[k]);
        if (find_str(ct, v, "plist", 5) >= 0) plist = 1;
    }
    if (cap_req == 2 && fd_phone[cap_fd] && fd_info_pending[cap_fd] &&
        cap_reply_cseq >= 0 && (unsigned)cap_reply_cseq == fd_info_cseq[cap_fd]) {
        fd_info_pending[cap_fd] = 0;
        cap_info_response = plist && cap_len >= 12 && cap[8] == ' ' &&
            cap[9] == '2' && cap[10] == '0' && cap[11] == '0' &&
            (memeq_n(cap, "HTTP/1.", 7) || memeq_n(cap, "RTSP/1.", 7));
    }
    i = 0;
    while (i < cap_len && i < HDRLINE - 1 && cap[i] != '\r' && cap[i] != '\n') i++;
    { int k; for (k = 0; k < i; k++) fl[k] = (cap[k] >= 32 && cap[k] < 127) ? cap[k] : '.'; }
    fl[i] = 0;
    {
        char b[240], cs[16]; char *p = put(b, "t=");
        int cseq = hdr_value(cap, cap_hdr, "cseq", 4, cs, sizeof cs) > 0 ? to_uint(cs) : -1;
        p = putu(p, now_ms());
        p = put(p, cap_req == 2 ? " OUT fd=" : " IN  fd=");
        p = puti(p, cap_fd);
        p = put(p, " cl="); p = puti(p, cap_clen);
        p = put(p, " cseq="); p = puti(p, cseq);
        p = put(p, plist ? " plist " : " ");
        p = put(p, fl);
        if (cseq == alt_cseq && alt_cseq) p = put(p, "  <- RESPUESTA AL SETUP DEL CUADRO");
        *p++ = '\n';
        logln(b, (int)(p - b));
    }
    /* solo se guarda cuerpo plist; el resto (video, keepalive) se tira */
    cap_skip = !(plist && (cap_chunked || cap_clen >= 40));
}

static void cap_check_done(void)
{
    if (cap_plist) {
        int e = plist_done();
        if (e > 0) { cap_len = e; cap_finish("plist_end"); return; }
        if (cap_len >= CAPSZ - 4096) { cap_trunc = 1; cap_finish("cap"); }
        return;
    }
    if (cap_hdr) {
        if (!cap_dec) cap_decide();
        if (cap_skip) { cap_reset(); return; }
        if (!cap_chunked && cap_clen >= 0 && cap_len - cap_hdr >= cap_clen) {
            cap_finish("cl"); return;
        }
        if (cap_chunked && cap_len >= 5 &&
            memeq_n(cap + cap_len - 5, "0\r\n\r\n", 5)) {
            cap_finish("chunked"); return;
        }
    }
    if (cap_len >= CAPSZ - 4096) { cap_trunc = 1; cap_finish("cap"); }
}

static void cap_append(const char *p, int n)
{
    if (n <= 0) return;
    if (cap_len + n > CAPSZ) { n = CAPSZ - cap_len; cap_trunc = 1; }
    {
        int i;
        for (i = 0; i < n; i++) cap[cap_len + i] = p[i];
    }
    cap_len += n;
    if (!cap_plist && !cap_hdr) cap_parse_hdr();
    cap_check_done();
}

/* Un buffer que empieza por "HTTP/1." o "RTSP/1." es una respuesta; si
 * empieza por un metodo (SETUP, GET_PARAMETER...) es una peticion.  Las dos
 * cosas son un mensaje nuevo y hay que cerrar lo que hubiera abierto. */
static int is_method(const char *p, int n)
{
    static const char *m[] = { "GET", "POST", "SETUP", "OPTIONS", "ANNOUNCE",
        "RECORD", "SET_PARAMETER", "GET_PARAMETER", "TEARDOWN", "FLUSH",
        "PAUSE", "PLAY", 0 };
    int i, k;
    for (i = 0; m[i]; i++) {
        for (k = 0; m[i][k]; k++) if (k >= n || p[k] != m[i][k]) break;
        if (m[i][k] == 0 && k < n && p[k] == ' ') return 1;
    }
    return 0;
}

/* Respuesta RTSP/HTTP (empieza por el estado), no una peticion. */
static int is_status(const char *p, int n)
{
    return n >= 7 && (memeq_n(p, "HTTP/1.", 7) || memeq_n(p, "RTSP/1.", 7));
}

static int starts_msg(const char *p, int n)
{
    return is_status(p, n) || is_method(p, n < 20 ? n : 20);
}

/* --- ganchos de entrada --------------------------------------------------- */

/* Descriptor map only: note the first bytes observed on each fd, as in the
 * stable v7 observer. Deliberately avoid per-packet counters and periodic log
 * writes on the real-time CarPlay receive path. */
static unsigned char fd_seen[MAXFD];

static void note_fd(int fd, const char *p, int n)
{
    char b[160], hex[24]; char *q;
    int i, k = n < 8 ? n : 8;
    if (fd_seen[fd]) return;
    fd_seen[fd] = 1;
    for (i = 0; i < k; i++) {
        static const char *hx = "0123456789abcdef";
        hex[i * 3] = hx[((unsigned char)p[i]) >> 4];
        hex[i * 3 + 1] = hx[((unsigned char)p[i]) & 15];
        hex[i * 3 + 2] = ' ';
    }
    hex[k ? k * 3 - 1 : 0] = 0;
    q = put(b, "t="); q = putu(q, now_ms());
    q = put(q, " FD nuevo="); q = puti(q, fd);
    q = put(q, " pid="); q = puti(q, (int)sys1(20 /*getpid*/, 0));
    q = put(q, " len="); q = puti(q, n);
    q = put(q, " '"); q = put(q, hex); q = put(q, "'");
    *q++ = '\n';
    logln(b, (int)(q - b));
}

static void note_in(int fd, const void *vp, int n)
{
    const char *p = (const char *)vp;
    int msg;
    if (!armed || fd < 0 || fd >= MAXFD || n <= 0) return;
    note_fd(fd, p, n);
    msg = starts_msg(p, n);
    /* Llega por read() tanto un socket como un fichero: se pregunta. */
    if (!fd_phone[fd] && msg && !is_status(p, n) && is_sock(fd)) fd_phone[fd] = 1;
    /* A complete GET /info can be tracked even while another fd owns cap. */
    if (msg && !is_status(p, n)) info_track_request(fd, p, n);
    cap_tick();
    if (cap_fd == fd) {
        /* continuacion del cuerpo que estabamos acumulando */
        if (msg) { cap_finish("siguiente"); return; }
        cap_append(p, n);
        if (cap_plist) cap_deadline = now_ms() + HOLDMS;
        return;
    }
    if (cap_fd >= 0 && cap_fd != fd && fd_phone[fd] && n >= 6 &&
        memeq_n(p, "SETUP ", 6)) {
        cap_trunc = 1;
        cap_finish("preempt_setup");
    }
    if (cap_fd >= 0) return;              /* hay otra captura en curso */
    /* cualquier mensaje RTSP/HTTP: la respuesta (RTSP/1.0 ...) o la peticion
     * (SETUP ... , GET ... , GET_PARAMETER ...).  Las respuestas son dir 0 y
     * las peticiones dir 1; el cuerpo plist es lo que se guarda. */
    if (msg) {
        cap_reset();
        cap_fd = fd;
        cap_req = is_status(p, n) ? 0 : 1;
        cap_append(p, n);
        cap_deadline = now_ms() + HOLDMS;
        return;
    }
    /* red de seguridad: cuerpo de plist suelto (asi llega el /info del HU) */
    {
        int i = find_str(p, n < 64 ? n : 64, "bplist0", 7);
        if (i < 0 && find_str(p, n < 64 ? n : 64, "<?xml", 5) >= 0) i = 0;
        if (i < 0) return;
        cap_reset();
        cap_fd = fd;
        cap_plist = 1;
        cap_append(p + i, n - i);
        cap_deadline = now_ms() + HOLDMS;
    }
}

/* Called only after real I/O; EOF and all capture arrays share the lock. */
static void observe_in(int fd, const void *buf, int n)
{
    if (!armed || n < 0 || !state_trylock()) return;
    if (n == 0) { if (cap_fd == fd) cap_finish("eof"); }
    else note_in(fd, buf, n);
    state_unlock();
}

int recv(int fd, void *buf, unsigned len, int flags)
{
    int saved = en(), r;
    if (!real_recv) return -1;
    set_en(saved);
    r = real_recv(fd, buf, len, flags);
    saved = en();
    observe_in(fd, buf, r);
    set_en(saved);
    return r;
}

int recvfrom(int fd, void *buf, unsigned len, int flags, void *from, void *flen)
{
    int saved = en(), r;
    if (!real_recvfrom) return -1;
    set_en(saved);
    r = real_recvfrom(fd, buf, len, flags, from, flen);
    saved = en();
    observe_in(fd, buf, r);
    set_en(saved);
    return r;
}

int read(int fd, void *buf, unsigned len)
{
    int saved = en(), r;
    if (!real_read) return -1;
    set_en(saved);
    r = real_read(fd, buf, len);
    saved = en();
    observe_in(fd, buf, r);
    set_en(saved);
    return r;
}

/* --- ganchos de salida: ver cuando se pide /info -------------------------- */

static void note_send(int fd, const char *p, int n)
{
    if (!armed || fd < 0 || fd >= MAXFD || n <= 0) return;
    cap_tick();
    /* Prefer a phone response even without CSeq. Body selection happens only
     * after complete headers/body: ordinary command replies cannot consume
     * the four reserved slots. The displaced generic sample is truncated. */
    if (cap_fd >= 0 && cap_fd != fd && fd_phone[fd] && starts_msg(p, n) &&
        (fd_info_pending[fd] || is_status(p, n))) {
        cap_trunc = 1;
        cap_finish("preempt_phone");
    }

    /* Continuacion de una respuesta que estabamos copiando al vuelo. */
    if (cap_fd == fd) { cap_append(p, n); return; }

    /* Lo que el dongle MANDA: el /info y el SETUP que van al telefono (ahi
     * esta la lista de pantallas que se le piden) y el SETUP que va al HU.
     * Se guarda igual que lo entrante, marcado OUT en el log. */
    if (cap_fd < 0 && starts_msg(p, n)) {
        cap_reset();
        cap_fd = fd;
        cap_req = 2;                 /* 2 = saliente */
        cap_append(p, n);
        cap_deadline = now_ms() + HOLDMS;
        return;
    }
}

/* --- SETUP del cuadro (type 111) ------------------------------------------
 *
 * El SETUP que la app manda al coche lleva un solo flujo, fijo a 110:
 *
 *   {'streams':[{'latencyMs':25,'uuid':'e5f7a68d-...','type':110,
 *                'streamConnectionID':<8 bytes>}]}
 *
 * y el coche contesta {'streams':[{'dataPort':6030,'type':110}]}.  Para el
 * cuadro hace falta el mismo mensaje con el uuid que el coche declara en
 * displays[1] de su /info y type 111.  El plist de abajo sale de
 * tools/gen_alt_setup.py: misma forma exacta que el 110 medido en el coche,
 * 167 B, solo cambian uuid (b7e6c5a0-... es el del cuadro) y type.
 *
 * Se manda aparte, con un CSeq alto (9000+) para no cruzarse con los de la
 * app, y solo si existe /usr/data/diag/alt111.on.  Sin ese fichero el gancho
 * no cambia ni un byte del trafico. */
#ifndef NO_ALT111_SETUP
static const unsigned char ALT_SETUP_PLIST[] = {
	0x62, 0x70, 0x6c, 0x69, 0x73, 0x74, 0x30, 0x30, 0xd1, 0x01, 0x02, 0x57,
	0x73, 0x74, 0x72, 0x65, 0x61, 0x6d, 0x73, 0xa1, 0x03, 0xd4, 0x04, 0x05,
	0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x59, 0x6c, 0x61, 0x74, 0x65, 0x6e,
	0x63, 0x79, 0x4d, 0x73, 0x54, 0x75, 0x75, 0x69, 0x64, 0x54, 0x74, 0x79,
	0x70, 0x65, 0x5f, 0x10, 0x12, 0x73, 0x74, 0x72, 0x65, 0x61, 0x6d, 0x43,
	0x6f, 0x6e, 0x6e, 0x65, 0x63, 0x74, 0x69, 0x6f, 0x6e, 0x49, 0x44, 0x10,
	0x19, 0x5f, 0x10, 0x24, 0x62, 0x37, 0x65, 0x36, 0x63, 0x35, 0x61, 0x30,
	0x2d, 0x32, 0x32, 0x32, 0x32, 0x2d, 0x34, 0x30, 0x30, 0x30, 0x2d, 0x38,
	0x30, 0x30, 0x30, 0x2d, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30,
	0x30, 0x30, 0x30, 0x32, 0x10, 0x6f, 0x13, 0x00, 0x00, 0xb7, 0xe6, 0xc5,
	0xa0, 0x00, 0x11, 0x08, 0x0b, 0x13, 0x15, 0x1e, 0x28, 0x2d, 0x32, 0x47,
	0x49, 0x70, 0x72, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x01, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x7b,
};

/* Manda el SETUP del cuadro por el mismo socket que la app.  Se llama justo
 * despues de que su SETUP haya salido, para no adelantarse. */
static void alt_flush(int fd)
{
    char m[320], b[180]; char *p = m, *q;
    const unsigned char *src = ALT_SETUP_PLIST;
    int n, i, r;
    if (alt_pending != fd) return;
    alt_pending = -1;
    if (!alt_on || !real_send) return;
    alt_cseq = 9000 + alt_n;
    alt_n++;
    p = put(p, "SETUP /NoUse RTSP/1.0\r\nCSeq: ");
    p = puti(p, alt_cseq);
    p = put(p, "\r\nContent-Length: ");
    p = puti(p, (int)sizeof ALT_SETUP_PLIST);
    p = put(p, "\r\nContent-Type: application/x-apple-binary-plist\r\n\r\n");
    for (i = 0; i < (int)sizeof ALT_SETUP_PLIST; i++) *p++ = (char)src[i];
    n = (int)(p - m);
    r = real_send(fd, m, n, 0);
    q = put(b, "t="); q = putu(q, now_ms());
    q = put(q, " ALT111 SETUP cuadro fd="); q = puti(q, fd);
    q = put(q, " cseq="); q = puti(q, alt_cseq);
    q = put(q, " len="); q = puti(q, n);
    q = put(q, r == n ? " enviado" : " FALLO");
    *q++ = '\n';
    logln(b, (int)(q - b));
}
#else
static void alt_flush(int fd) { (void)fd; }
#endif

int send(int fd, const void *buf, unsigned len, int flags)
{
    int saved = en(), r;
    if (!real_send) return -1;
    if (armed && state_trylock()) {
        note_send(fd, (const char *)buf, (int)len);
        state_unlock();
    }
    set_en(saved);
    r = real_send(fd, buf, len, flags);
    saved = en();
    if (r >= 0 && armed) alt_flush(fd);
    set_en(saved);
    return r;
}

int sendto(int fd, const void *buf, unsigned len, int flags, const void *to, unsigned tolen)
{
    int saved = en();
    if (!real_sendto) return -1;
    if (armed && state_trylock()) {
        note_send(fd, (const char *)buf, (int)len);
        state_unlock();
    }
    set_en(saved);
    return real_sendto(fd, buf, len, flags, to, tolen);
}

int write(int fd, const void *buf, unsigned len)
{
    int saved = en(), r;
    if (!real_write) return -1;
    if (armed && state_trylock()) {
        note_send(fd, (const char *)buf, (int)len);
        state_unlock();
    }
    set_en(saved);
    r = real_write(fd, buf, len);
    saved = en();
    if (r >= 0 && armed) alt_flush(fd);
    set_en(saved);
    return r;
}

int writev(int fd, const struct iovec_ *iov, int cnt)
{
    int saved = en(), r, k;
    if (!real_writev) return -1;
    /* One observation transaction covers every vector; no other hook can
     * mix its capture bytes between this message's header and body. */
    if (armed && iov && cnt > 0 && state_trylock()) {
        for (k = 0; k < cnt; k++)
            note_send(fd, (const char *)iov[k].base, (int)iov[k].len);
        state_unlock();
    }
    set_en(saved);
    r = real_writev(fd, iov, cnt);
    saved = en();
    if (r >= 0 && armed) alt_flush(fd);
    set_en(saved);
    return r;
}

int sendmsg(int fd, const struct msghdr_ *msg, int flags)
{
    int saved = en(), k;
    if (!real_sendmsg) return -1;
    if (armed && msg && msg->iov && msg->iovlen > 0 && state_trylock()) {
        for (k = 0; k < (int)msg->iovlen; k++)
            note_send(fd, (const char *)msg->iov[k].base, (int)msg->iov[k].len);
        state_unlock();
    }
    set_en(saved);
    return real_sendmsg(fd, msg, flags);
}

/* Called only by the opt-in, anchor-checked native INFO serialization hook.
 * No socket fd or on-wire HTTP headers are known at this point. Keep these
 * bytes separate from send/write observations and do not claim delivery. */
static char *native_capture_hex(char *p, unsigned value)
{
    static const char digits[] = "0123456789abcdef";
    int shift;
    p = put(p, "0x");
    for (shift = 28; shift >= 0; shift -= 4) *p++ = digits[(value >> shift) & 15];
    return p;
}

__attribute__((used,noinline)) static void native_info_capture(
    const char *body, int len, unsigned conn, unsigned session)
{
#ifdef TYPE111_QUIET
    return;
#endif
    int saved = en(), slot = -1, fd, result;
    char line[RESULT_RECORD], *p;
    if (!armed || !body || len < 40 || len > MAXBODY ||
        !memeq_n(body, "bplist00", 8) || !state_trylock()) {
        set_en(saved);
        return;
    }
    fd = capture_claim_slot(1, &slot);
    if (fd >= 0) {
        result = capture_write_slot(fd, body, len);
        p = put(line, "t="); p = putu(p, now_ms());
        p = put(p, " DUMP native_info fd=-1 len="); p = puti(p, len);
        p = put(p, " hdr=0 plist=1 req=2 clen="); p = puti(p, len);
        p = put(p, " file="); p = put2(p, slot);
        p = put(p, result == 0 ? " status=OK" : " status=FAIL");
        p = put(p, " info_match=0 displays_observed=0 type111_setup_observed=0");
        p = put(p, " cseq=-1 native_info=1 native_caller=0x0005c594 conn=");
        p = native_capture_hex(p, conn);
        p = put(p, " session="); p = native_capture_hex(p, session);
        p = put(p, " role=phone_native\n");
        logln(line, (int)(p - line));
        if (capture_record(slot, line, (int)(p - line)) != 0) {
            char failed[] = "CAPTURE RESULT_RECORD_FAIL\n";
            logln(failed, (int)sizeof failed - 1);
        }
        if (result == 0) ++dumpn;
    }
    state_unlock();
    set_en(saved);
}

/* --- constructor ---------------------------------------------------------- */

static int exists(const char *path)
{
    int fd = (int)sys3(SYS_open, (sarg)path, 0 /*O_RDONLY*/, 0);
    if (fd < 0) return 0;
    sys1(SYS_close, fd);
    return 1;
}

#ifndef HUINFO_HOST
#include "nativeinfo111.h"
#endif

__attribute__((constructor)) static void huinfo_init(void)
{
    armed = exists(FLAGPATH);
#ifdef NO_ALT111_SETUP
    alt_on = 0;
#else
    alt_on = exists(FLAGALT) && !exists(FLAGALTOFF);
#endif
    real_send     = (send_fn)dlsym(RTLD_NEXT, "send");
    real_sendto   = (sendto_fn)dlsym(RTLD_NEXT, "sendto");
    real_write    = (write_fn)dlsym(RTLD_NEXT, "write");
    real_writev   = (writev_fn)dlsym(RTLD_NEXT, "writev");
    real_sendmsg  = (sendmsg_fn)dlsym(RTLD_NEXT, "sendmsg");
    real_recv     = (recv_fn)dlsym(RTLD_NEXT, "recv");
    real_recvfrom = (recvfrom_fn)dlsym(RTLD_NEXT, "recvfrom");
    real_read     = (read_fn)dlsym(RTLD_NEXT, "read");

#ifdef TYPE111_QUIET
    /* Keep the essential RTSP observer; no capture directory or capture hook. */
    if (!real_recv || !real_read) armed = 0;
    return;
#endif
    /* Desarmar la captura conserva el reenvio a libc de todos los wrappers. */
    if (!armed) return;
#ifndef HUINFO_HOST
    /* downfile.cgi removes loose files in /tmp during maintenance uploads.
     * A dedicated RAM directory retains this bounded diagnostic until reboot. */
    {
        long r = sys3(SYS_mkdir, (sarg)LOGDIR, 0700, 0);
        if (r < 0 && r != -17 /* EEXIST */) { armed = 0; return; }
    }
#endif
    {
        long r = sys3(SYS_mkdir, (sarg)CAPTUREDIR, 0755, 0);
        if (r < 0 && r != -17 /* EEXIST */) {
            char failed[] = "CAPTURE DIRECTORY_FAIL\n";
            armed = 0;
            logln(failed, (int)sizeof failed - 1);
            return;
        }
    }

    {
        char b[120]; char *p = put(b, "t=");
        p = putu(p, now_ms());
        p = put(p, " SHIM huinfo v7 build=" BUILD_TAG " armado pid=");
        p = puti(p, (int)sys1(20 /*getpid*/, 0));
        *p++ = '\n';
        logln(b, (int)(p - b));
    }
    if (!real_recv || !real_read) {
        armed = 0;
        {
            char b[80]; char *p = put(b, "t=");
            p = putu(p, now_ms());
            p = put(p, " DESARMADO: dlsym fallo\n");
            logln(b, (int)(p - b));
        }
    }
#ifndef HUINFO_HOST
    if (armed) {
        int native_result = nativeinfo111_init();
        char b[96]; char *p = put(b, "t=");
        p = putu(p, now_ms());
        p = put(p, " NATIVE_INFO_INIT rc="); p = puti(p, native_result);
        *p++ = '\n';
        logln(b, (int)(p - b));
    }
#endif
}
