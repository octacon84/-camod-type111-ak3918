/* SPDX-License-Identifier: GPL-3.0-or-later
 *
 * keepdisp.c - conserva el array displays del cache nativo del OTA.
 * El getter 0x3b210 lee /tmp/nativeDict.plist hacia la celda 0x13c1b0 y,
 * cuando le piden displays, poda el array (con dos entradas, elimina la segunda).
 * El log "delete display config item" pertenece a ese getter: no demuestra
 * edicion de un plist entrante del iPhone ni causa de cierre de CarPlay.
 *
 * El parche optativo salta desde 0x3b38c al lookup/return 0x3b2c4. El destino
 * antiguo 0x3b454 evitaba el borrado pero devolvia NOTFOUND y forzaba fallback;
 * no entregaba el array conservado. Ahora el getter retiene y devuelve su
 * mismo valor de displays sin podarlo. No crea descriptores ni negocia 111.
 *
 * keepdisp.off gana; sin keepdisp.on no se escribe nada. No activar mientras
 * el receptor/relay 111 no pueda atender lo que pudiera anunciarse. Se fijan
 * las anclas de entrada y lookup/retain del OTA conocido; la instalacion
 * comprueba aparte el hash completo de la app.
 */
typedef unsigned int u32;

#define SYS_write      4
#define SYS_open       5
#define SYS_close      6
#define SYS_readlink  85
#define SYS_mprotect 125
#define SYS_cacheflush 0x0f0002

#define LOGPATH  "/usr/data/diag/dispfix.log"
#define ONPATH   "/usr/data/diag/keepdisp.on"
#define OFFPATH  "/usr/data/diag/keepdisp.off"

#define CMP_VA   0x0003b388u   /* cmp r0, #0                  */
#define BEQ_VA   0x0003b38cu   /* beq 0x3b454 (stock)         */
#define NEXT_VA  0x0003b390u   /* ldr r0, [pc,#0x498]         */
#define BEQ_W    0x0a000030u
#define SKIP_W   0xeaffffccu   /* b 0x3b2c4: lookup/return displays */
#define LOOKUP_VA 0x0003b2c4u
#define LOOKUP_W0 0xe1a01004u  /* mov r1,r4 */
#define LOOKUP_W1 0xe5950000u  /* ldr r0,[r5] */
#define LOOKUP_W2 0xeb0120fau  /* bl 0x836bc */
#define LOOKUP_W3 0xe2504000u  /* subs r4,r0,#0 */
#define RETAIN_VA 0x0003b7ecu
#define RETAIN_W  0xeb011d20u  /* bl 0x82c74 */

#ifndef BUILD_TAG
#define BUILD_TAG "dev"
#endif

static int sys5(int n, int a, int b, int c, int d, int e)
{
    register int r0 __asm__("r0") = a;
    register int r1 __asm__("r1") = b;
    register int r2 __asm__("r2") = c;
    register int r3 __asm__("r3") = d;
    register int r4 __asm__("r4") = e;
    register int r7 __asm__("r7") = n;
    __asm__ volatile("svc 0" : "+r"(r0), "+r"(r1), "+r"(r2), "+r"(r3), "+r"(r4), "+r"(r7)
                     : : "memory", "cc");
    return r0;
}
static int sys1(int n, int a) { return sys5(n, a, 0, 0, 0, 0); }
static int sys3(int n, int a, int b, int c) { return sys5(n, a, b, c, 0, 0); }

static char *put(char *p, const char *s) { while (*s) *p++ = *s++; return p; }
static char *puthex(char *p, unsigned v)
{
    static const char hx[] = "0123456789abcdef";
    int i;
    *p++ = '0'; *p++ = 'x';
    for (i = 28; i >= 0; i -= 4) *p++ = hx[(v >> i) & 15];
    return p;
}

static int exists(const char *path)
{
    int fd = sys3(SYS_open, (int)path, 0, 0);
    if (fd < 0) return 0;
    sys1(SYS_close, fd);
    return 1;
}

static void log_line(const char *a, unsigned v, const char *b, unsigned w)
{
#ifdef TYPE111_QUIET
    return;
#endif
    char buf[192];
    char *p = put(buf, "DISPFIX ");
    p = put(p, a);
    if (v != 0xffffffffu) p = puthex(p, v);
    if (b) { p = put(p, b); if (w != 0xffffffffu) p = puthex(p, w); }
    *p++ = '\n';
    {
        int fd = sys3(SYS_open, (int)LOGPATH, 0x441, 0644);
        if (fd >= 0) { sys3(SYS_write, fd, (int)buf, (int)(p - buf)); sys1(SYS_close, fd); }
    }
}

static void log0(const char *a)
{
#ifdef TYPE111_QUIET
    return;
#endif
    log_line(a, 0xffffffffu, 0, 0xffffffffu);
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

__attribute__((constructor)) static void keepdisp_init(void)
{
    volatile u32 *cmp = (volatile u32 *)CMP_VA;
    volatile u32 *beq = (volatile u32 *)BEQ_VA;
    volatile u32 *next = (volatile u32 *)NEXT_VA;
    volatile u32 *lookup = (volatile u32 *)LOOKUP_VA;

    if (!running_sdDongle()) return;
    if (exists(OFFPATH)) return;
    if (!exists(ONPATH)) return;

    if (cmp[0] != 0xe3500000u || beq[0] != BEQ_W || next[0] != 0xe59f0498u) {
        log_line("ANCHOR MISMATCH cmp=", cmp[0], " beq=", beq[0]);
        return;
    }
    if (lookup[0] != LOOKUP_W0 || lookup[1] != LOOKUP_W1 ||
        lookup[2] != LOOKUP_W2 || lookup[3] != LOOKUP_W3 ||
        *(volatile u32 *)RETAIN_VA != RETAIN_W) {
        log0("ANCHOR MISMATCH lookup/retain");
        return;
    }
    if (sys3(SYS_mprotect, (int)(BEQ_VA & ~0xfffu), 0x1000, 7) != 0) {
        log0("mprotect failed");
        return;
    }
    beq[0] = SKIP_W;
    if (sys3(SYS_cacheflush, BEQ_VA, BEQ_VA + 4, 0) != 0) {
        beq[0] = BEQ_W;
        sys3(SYS_cacheflush, BEQ_VA, BEQ_VA + 4, 0);
        sys3(SYS_mprotect, (int)(BEQ_VA & ~0xfffu), 0x1000, 5);
        log0("cacheflush failed: original instruction restored");
        return;
    }
    if (sys3(SYS_mprotect, (int)(BEQ_VA & ~0xfffu), 0x1000, 5) != 0) {
        beq[0] = BEQ_W;
        sys3(SYS_cacheflush, BEQ_VA, BEQ_VA + 4, 0);
        sys3(SYS_mprotect, (int)(BEQ_VA & ~0xfffu), 0x1000, 5);
        log0("mprotect rx failed: original instruction restored");
        return;
    }

    log0("ver=" BUILD_TAG);
    log_line("armed at=", BEQ_VA, " ahora=", (unsigned)beq[0]);
}
