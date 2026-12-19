/* modesdbg.c - muestreador de los globales de modos/pantallas de sdDongle.
 *
 * Por que existe: la captura demuestra que el iPhone cierra la conexion justo
 * despues del SETUP, pero el canal va cifrado (HAP) y la grabadora de sockets
 * no ve el contenido del /info ni del SETUP.  Lo que SI se puede leer sin
 * tocar la app son los globales donde el binario guarda los modos que publica
 * y la lista de pantallas.
 *
 * El ejecutable es ET_EXEC (e_type=2), asi que los globales estan en
 * direcciones fijas; no hay ASLR que resolver.  Los nombres salen de .dynsym.
 *
 * Solo lectura: este modulo no escribe ni modifica nada del proceso.
 *
 * Se arma con /usr/data/diag/modes.on; deja /usr/data/diag/modes.log.
 * Muestrea como maximo cada 100 ms, y solo escribe cuando algo cambia.
 */
typedef unsigned int u32;
typedef int s32;

#include "logcap.h"

#define SYS_read           3
#define SYS_write          4
#define SYS_open           5
#define SYS_close          6
#define SYS_clock_gettime 263

#define O_RDONLY   0
#define O_WRONLY   1
#define O_CREAT   0100
#define O_APPEND  02000
#define CLOCK_MONOTONIC 1

#define LOGPATH  "/usr/data/diag/modes.log"
#define FLAGPATH "/usr/data/diag/modes.on"

/* Globales exportados (de .dynsym del binario instalado). */
#define A_CPS     0x13ed90u /* gCarplayModeState      8 x int */
#define A_CPSPRE  0x13edb0u /* gCarplayModeStatePre   8 x int */
#define A_CLI     0x13efa4u /* gClientInitialModes   13 x int */
#define A_RAW     0x13f1b8u /* gInitialModesRaw      13 x int */
#define A_WL      0x13f190u /* gWifiCarplayMode       8 x int */
#define A_SD      0x13f1fcu /* gScreenDisplays        puntero */
#define A_SUPVA   0x13deb4u /* gSupportsViewAreas     byte */
#define A_ACTVA   0x139a18u /* gActiveViewArea        puntero */
#define A_INIVA   0x139a1cu /* gInitialViewArea       puntero */
#define A_NIGHT   0x13f24cu /* gNightMode             int */
#define A_CHG     0x13de70u /* gAirplayModeChangeCount int */

struct snap {
    /* cpspre (gCarplayModeStatePre) se excluye del cambio: se refresca en cada
       ciclo y haria que se escribiese una linea cada 100 ms sin informacion. */
    u32 cps[8], cli[13], raw[13], wl[8];
    u32 sd, supva, actva, iniva, night, chg;
};

static struct snap last;
static int have_last;
static int announced;
static unsigned last_sample;
static int flag_state = -1;      /* -1 sin comprobar, 0 sin freno, 1 armado */
static unsigned flag_check;

#ifdef MODESDBG_HOST
extern long modesdbg_host_sys6(long, long, long, long, long, long);
#define sys6 modesdbg_host_sys6
#else
static long sys6(long n, long a, long b, long c, long d, long e)
{
    register long r0 __asm__("r0") = a;
    register long r1 __asm__("r1") = b;
    register long r2 __asm__("r2") = c;
    register long r3 __asm__("r3") = d;
    register long r4 __asm__("r4") = e;
    register long r7 __asm__("r7") = n;
    __asm__ volatile("svc #0" : "+r"(r0)
                     : "r"(r1), "r"(r2), "r"(r3), "r"(r4), "r"(r7) : "memory");
    return r0;
}
#endif

static int file_exists(const char *p)
{
    int fd = (int)sys6(SYS_open, (long)p, O_RDONLY, 0, 0, 0);
    if (fd < 0) return 0;
    sys6(SYS_close, fd, 0, 0, 0, 0);
    return 1;
}

static unsigned now_ms(void)
{
    struct { int s, ns; } ts;
    if (sys6(SYS_clock_gettime, CLOCK_MONOTONIC, (long)&ts, 0, 0, 0) < 0) return 0;
    return (unsigned)ts.s * 1000u + (unsigned)(ts.ns / 1000000);
}

struct mode_line {
    char *data;
    unsigned size, cap;
    int overflow;
};

static void line_char(struct mode_line *w, char c)
{
    if (w->size < w->cap) w->data[w->size++] = c;
    else w->overflow = 1;
}

static void put(struct mode_line *w, const char *s)
{
    while (*s) line_char(w, *s++);
}

static void puth(struct mode_line *w, u32 v, int digits)
{
    static const char H[] = "0123456789abcdef";
    int i;
    for (i = digits - 1; i >= 0; i--) line_char(w, H[(v >> (i * 4)) & 0xf]);
}

/* The complete line is 458 bytes, or 554 with ten display words. Every write
 * is bounded independently so future fields cannot overrun the destination. */
#define MODES_LINE_CAP 576u
static int modesdbg_format(char *dst, unsigned cap, const struct snap *cur,
                           const volatile u32 *display)
{
    struct mode_line w;
    int i;
    if (!dst || !cur) return -1;
    w.data = dst; w.size = 0; w.cap = cap; w.overflow = 0;
    put(&w, "M cps=");
    for (i = 0; i < 8; i++) { puth(&w, cur->cps[i], 8); line_char(&w, ' '); }
    put(&w, "cli=");
    for (i = 0; i < 13; i++) { puth(&w, cur->cli[i], 8); line_char(&w, ' '); }
    put(&w, "raw=");
    for (i = 0; i < 13; i++) { puth(&w, cur->raw[i], 8); line_char(&w, ' '); }
    put(&w, "wl=");
    for (i = 0; i < 8; i++) { puth(&w, cur->wl[i], 8); line_char(&w, ' '); }
    put(&w, "sd="); puth(&w, cur->sd, 8);
    put(&w, " va="); puth(&w, cur->supva & 0xff, 2);
    put(&w, " act="); puth(&w, cur->actva, 8);
    put(&w, " ini="); puth(&w, cur->iniva, 8);
    put(&w, " nm="); puth(&w, cur->night & 0xff, 2);
    put(&w, " chg="); puth(&w, cur->chg, 8);
    if (display) {
        put(&w, " sdd[");
        for (i = 0; i < 10; i++) { puth(&w, display[i], 8); line_char(&w, ' '); }
        put(&w, "]");
    }
    line_char(&w, '\n');
    return w.overflow ? -1 : (int)w.size;
}

static void read_words(u32 addr, u32 *out, int n)
{
    volatile u32 *p = (volatile u32 *)addr;
    int i;
    /* volatile: sin esto LLVM reconoce el bucle y emite una llamada a memcpy,
     * que el .so no puede importar (se enlaza -nostdlib). */
    for (i = 0; i < n; i++) ((volatile u32 *)out)[i] = p[i];
}

/* Copia campo a campo: una asignacion de estructura completa hace que LLVM
 * emita memcpy, que este .so no puede importar (-nostdlib). */
static void copy_snap(struct snap *d, const struct snap *s)
{
    int i;
    for (i = 0; i < 8; i++)  d->cps[i] = s->cps[i];
    for (i = 0; i < 13; i++) d->cli[i] = s->cli[i];
    for (i = 0; i < 13; i++) d->raw[i] = s->raw[i];
    for (i = 0; i < 8; i++)  d->wl[i]  = s->wl[i];
    d->sd = s->sd; d->supva = s->supva; d->actva = s->actva;
    d->iniva = s->iniva; d->night = s->night; d->chg = s->chg;
}

static int same(u32 *a, u32 *b, int n)
{
    int i;
    for (i = 0; i < n; i++) if (a[i] != b[i]) return 0;
    return 1;
}

void modesdbg_sample(void)
{
    struct snap cur;
    unsigned t = now_ms();
    u32 sd;
    int i;

    /* El flag se revisa como mucho cada 2 s: abrir un fichero en la ruta de
       recv/send no es gratis. */
    if (flag_state < 0 || t - flag_check > 2000u) {
        flag_check = t;
        flag_state = file_exists(FLAGPATH);
    }
    if (!flag_state) return;

    if (have_last && t - last_sample < 100u) return;
    last_sample = t;

    read_words(A_CPS, cur.cps, 8);
    read_words(A_CLI, cur.cli, 13);
    read_words(A_RAW, cur.raw, 13);
    read_words(A_WL, cur.wl, 8);
    cur.sd    = *(volatile u32 *)A_SD;
    cur.supva = *(volatile u32 *)A_SUPVA;
    cur.actva = *(volatile u32 *)A_ACTVA;
    cur.iniva = *(volatile u32 *)A_INIVA;
    cur.night = *(volatile u32 *)A_NIGHT;
    cur.chg   = *(volatile u32 *)A_CHG;

    /* En reposo todo esta a cero (no hay sesion): no se escribe nada, para no
       llenar /usr/data en espera del viaje. */
    {
        int zeros = (cur.sd == 0);
        for (i = 0; i < 8 && zeros; i++) if (cur.cps[i]) zeros = 0;
        for (i = 0; i < 13 && zeros; i++) if (cur.cli[i] || cur.raw[i]) zeros = 0;
        for (i = 0; i < 8 && zeros; i++) if (cur.wl[i]) zeros = 0;
        if (zeros) {
            /* Una sola linea de presencia por proceso, para saber en la captura
               que el muestreador estaba armado aunque no hubiera sesion. */
            if (!announced) {
                int fd0;
                static const char msg[] = "M idle (globales a cero)\n";
                announced = 1;
                fd0 = (int)sys6(SYS_open, (long)LOGPATH, O_WRONLY | O_CREAT | O_APPEND, 0644, 0, 0);
                if (fd0 >= 0) {
                    if (logcap(fd0)) logcap_mark(fd0);
                    sys6(SYS_write, fd0, (long)msg, sizeof msg - 1, 0, 0);
                    sys6(SYS_close, fd0, 0, 0, 0, 0);
                }
            }
            copy_snap(&last, &cur); have_last = 1; return;
        }
    }

    if (have_last) {
        /* Solo interesan los campos con significado.  Se comparan uno a uno:
           comparar la estructura entera incluye bits de relleno que cambian y
           harian escribir una linea cada 100 ms. */
        if (same(cur.cps, last.cps, 8) && same(cur.cli, last.cli, 13) &&
            same(cur.raw, last.raw, 13) && same(cur.wl, last.wl, 8) &&
            cur.sd == last.sd && (cur.supva & 0xff) == (last.supva & 0xff) &&
            cur.actva == last.actva && cur.iniva == last.iniva &&
            (cur.night & 0xff) == (last.night & 0xff) &&
            cur.chg == last.chg)
            return;
    }

    sd = cur.sd;
    {
        char bbuf[MODES_LINE_CAP];
        const volatile u32 *display = 0;
        int fd, len;
        /* Contenido de la lista de pantallas, si el puntero es plausible. */
        if (sd > 0x1000u && sd < 0x20000000u) {
            display = (const volatile u32 *)(sd & ~3u);
        }
        len = modesdbg_format(bbuf, sizeof bbuf, &cur, display);
        if (len < 0) return;
        fd = (int)sys6(SYS_open, (long)LOGPATH, O_WRONLY | O_CREAT | O_APPEND, 0644, 0, 0);
        if (fd >= 0) {
            if (logcap(fd)) logcap_mark(fd);
            sys6(SYS_write, fd, (long)bbuf, len, 0, 0);
            sys6(SYS_close, fd, 0, 0, 0, 0);
        }
    }
    copy_snap(&last, &cur);
    have_last = 1;
}
