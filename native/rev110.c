/* rev110.so - desbloquea el /info de AirPlay hacia el iPhone (type 110).
 *
 * QUE PASA (comprobado en los dos binarios del aparato):
 *
 *   El manejador del /info de AirPlay comprueba, antes de contestar, la
 *   propiedad "sys.reverse.carplay.connect.state" (la pone el dongle al
 *   completar el enlace inverso con el head unit).  Si vale 1, imprime
 *   "reverse connectted,error srcvers,return !!!!" y SALE SIN CONTESTAR:
 *
 *     OTA 2026-10-08  (md5 072a49a3..., el que corre hoy en /usr/local/lib)
 *       0x78dd8  ldr  r0, = "sys.reverse.carplay.connect.state"
 *       0x78ddc  mov  r1, #0
 *       0x78de0  add  r0, pc, r0
 *       0x78de4  bl   prop_get_int
 *       0x78de8  cmp  r0, #1
 *       0x78dec  bne  0x78e00        <- si NO es 1, contesta normalmente
 *       0x78df0  ldr  r0, = "reverse connectted,error srcvers,return !!!!"
 *       0x78df8  bl   puts
 *       0x78dfc  b    0x7917c        <- epilogo: sale sin contestar
 *
 *     firmware 2026-08-13 (md5 61063f91..., /usr/bin/sdDongle)
 *       0x7b290 ... mismo codigo, guard en 0x7b2a4, salida en 0x7b634
 *
 *   O sea: en el coche, justo cuando el HMI ya esta enlazado, el dongle deja
 *   de contestar el /info al iPhone; el iPhone se queda sin descripcion del
 *   receptor, la sesion AirPlay muere en decenas de milisegundos y el video
 *   del 110 no vuelve a arrancar.  En banco (sin HMI) el estado es 0 y por eso
 *   el /info si se contesta.
 *
 * QUE HACE ESTE SHIM
 *
 *   - prueba las dos anclas (OTA y firmware de fabrica) y usa la que coincide;
 *   - cambia SOLO la instruccion del guard:
 *        bne 0x78e00 (0x1a000003)  ->  b 0x78e00 (0xea000003)
 *     es decir, contesta el /info tambien con el HMI enlazado;
 *   - nada mas: no toca propiedades, ni cadenas, ni el resto del flujo.
 *
 * CUANDO ACTUA
 *
 *   Se aplica siempre que el lanzador lo precargue (shim.one o shim.always).
 *   Si existe /usr/data/diag/rev110.off no se toca nada: es el freno de mano.
 *   Deja constancia en /usr/data/diag/rev110.log.
 *
 * MARCHA ATRAS
 *
 *   tocar /usr/data/diag/rev110.off y reiniciar, o desinstalar el lanzador
 *   (installer/install.sh remove).  El firmware de fabrica no se toca en
 *   disco: el parche vive solo en memoria del proceso.
 *
 * Senal de que actuo, en el log de la app: desaparece la linea
 * "reverse connectted,error srcvers,return !!!!".
 *
 * Sin libc: solo syscalls (uClibc-ng, .so enlazado con -nostdlib).
 */
typedef unsigned int u32;

#define SYS_write     4
#define SYS_open      5
#define SYS_close     6
#define SYS_getpid   20
#define SYS_readlink 85
#define SYS_mprotect 125

#define LOGPATH  "/usr/data/diag/rev110.log"
#define OFFPATH  "/usr/data/diag/rev110.off"

#include "logcap.h"

#define GUARD_W0   0xe59f03d8u   /* ldr r0, [pc, #0x3d8]  (nombre de prop)  */
#define GUARD_W1   0xe3a01000u   /* mov r1, #0            (valor por def.)  */
#define GUARD_W2   0xe08f0000u   /* add r0, pc, r0                          */
#define GUARD_W4   0xe3500001u   /* cmp r0, #1                              */
#define GUARD_W5   0x1a000003u   /* bne <seguir>                            */
#define GUARD_NEW  0xea000003u   /* b   <seguir> (mismo destino, sin cond.) */

struct site {
    u32 va;          /* primera instruccion del guard              */
    u32 bl;          /* `bl prop_get_int` de ese binario           */
    u32 skip_to;     /* a donde salta el guard cuando rechaza      */
};

static const struct site SITES[2] = {
    { 0x00078dd8u, 0xebfe7c36u, 0x0007917cu },   /* OTA 072a49a3 */
    { 0x0007b290u, 0xebfe7324u, 0x0007b634u },   /* fabrica 61063f91 */
};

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

static char *put(char *p, const char *s)
{
    while (*s) *p++ = *s++;
    return p;
}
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

static void logln(char *buf, int n)
{
#ifdef TYPE111_QUIET
    return;
#endif
    int fd = sys3(SYS_open, (int)LOGPATH, 0x441 /*WRONLY|CREAT|APPEND*/, 0644);
    if (fd < 0) return;
    if (logcap(fd)) logcap_mark(fd);
    sys3(SYS_write, fd, (int)buf, n);
    sys1(SYS_close, fd);
}

static void logu(const char *a, unsigned v)
{
#ifdef TYPE111_QUIET
    return;
#endif
    char buf[128];
    char *p = put(buf, a);
    p = putu(p, v);
    *p++ = '\n';
    logln(buf, (int)(p - buf));
}

static void log3u(const char *a, unsigned v, const char *b, unsigned w)
{
#ifdef TYPE111_QUIET
    return;
#endif
    char buf[160];
    char *p = put(buf, a);
    p = puthex(p, v);
    p = put(p, b);
    p = puthex(p, w);
    *p++ = '\n';
    logln(buf, (int)(p - buf));
}

static void log_hex(const char *a, unsigned v)
{
#ifdef TYPE111_QUIET
    return;
#endif
    char buf[96];
    char *p = put(buf, a);
    p = puthex(p, v);
    *p++ = '\n';
    logln(buf, (int)(p - buf));
}

static void log0(const char *a)
{
#ifdef TYPE111_QUIET
    return;
#endif
    char buf[128];
    char *p = put(buf, a);
    *p++ = '\n';
    logln(buf, (int)(p - buf));
}

/* El lanzador hace `LD_PRELOAD=... chrt -f 50 sdDongle`, asi que el .so se
 * carga primero en chrt, donde la direccion del guard no existe y leerla
 * mataria el proceso (y con el, el arranque de la app).  Solo actuamos si el
 * ejecutable actual es sdDongle. */
static int running_sdDongle(void)
{
    char buf[128];
    static const char tail[] = "sdDongle";
    int n, i;

    n = sys3(SYS_readlink, (int)"/proc/self/exe", (int)buf, (int)sizeof(buf) - 1);
    if (n <= 0) return 0;
    buf[n] = '\0';
    if (n < 8) return 0;
    for (i = 0; i < 8; i++)
        if (buf[n - 8 + i] != tail[i]) return 0;
    return 1;
}

static const struct site *matches(volatile u32 *p, const struct site *s)
{
    if (p[0] != GUARD_W0 || p[1] != GUARD_W1 || p[2] != GUARD_W2 ||
        p[3] != s->bl || p[4] != GUARD_W4 || p[5] != GUARD_W5)
        return 0;
    return s;
}

__attribute__((constructor)) static void rev110_init(void)
{
    const struct site *hit = 0;
    volatile u32 *p;
    int fd, rc, i;

    if (!running_sdDongle()) return;   /* chrt u otro proceso: no tocar nada */

#ifdef REV110_REQUIRE_ON
    fd = sys3(SYS_open, (int)"/usr/data/diag/rev110.on", 0, 0);
    if (fd < 0) return;
    sys1(SYS_close, fd);
#endif

    fd = sys3(SYS_open, (int)OFFPATH, 0 /*O_RDONLY*/, 0);
    if (fd >= 0) {                     /* freno de mano puesto */
        sys1(SYS_close, fd);
        log0("REV110 omitido: existe rev110.off");
        return;
    }

    logu("REV110 shim up pid=", (unsigned)sys1(SYS_getpid, 0));
    for (i = 0; i < 2 && !hit; i++) {
        p = (volatile u32 *)SITES[i].va;
        hit = matches(p, &SITES[i]);
    }
    if (!hit) {
        log_hex("REV110 ANCLAS DISTINTAS: no se toca nada w0=",
                ((volatile u32 *)(SITES[0].va))[0]);
        return;
    }
    log3u("REV110 anclas ok en ", hit->va, " guard en ", hit->va + 0x14u);
    p = (volatile u32 *)hit->va;
    log_hex("REV110 w5 (antes)=", p[5]);

    rc = sys3(SYS_mprotect, (int)(hit->va & ~0xfffu), 0x1000, 7 /*RWX*/);
    if (rc != 0) { logu("REV110 mprotect fallo=", (unsigned)(-rc)); return; }
    p[5] = GUARD_NEW;
    sys3(SYS_mprotect, (int)(hit->va & ~0xfffu), 0x1000, 5 /*R-X*/);

    log_hex("REV110 w5 (despues)=", p[5]);
    log0("REV110 listo: el /info se contesta aunque el HMI este enlazado");
}
