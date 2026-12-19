/* logcap.h - tope de tamano para los logs del shim en /usr/data (jffs2).
 *
 * Los .so del shim escriben con O_APPEND y sin limite: en una sesion larga
 * observe.log llega a cientos de KB y /usr/data solo tiene ~2,8 MB libres (la
 * app corre con chrt -f 50 en un solo nucleo, asi que ademas cuesta CPU).
 *
 * logcap(fd) mira el tamano con lseek(fd, 0, SEEK_END) y, si pasa de
 * LOGCAP_MAX, lo deja a cero con ftruncate.  Se llama justo despues de abrir
 * con O_APPEND, antes de escribir: el write cae en el nuevo final (0) y el
 * fichero nunca crece mas de LOGCAP_MAX + una linea.
 *
 * Solo ARM (los .so son ARM EABI5, sin libc).  En un build de host
 * (OBSERVE_HOST, x86) queda como no-op para no romper las pruebas de PC.
 */
#ifndef LOGCAP_H
#define LOGCAP_H

/* 256 KiB por fichero: con cinco logs son 1,25 MB como maximo en un
 * /usr/data de 4,2 MB (~3 MB libres), y deja sitio de sobra para una sesion
 * larga en el coche sin que el recorte se coma el principio de la captura. */
#ifndef LOGCAP_MAX
#define LOGCAP_MAX 262144u      /* 256 KiB por fichero */
#endif

#if defined(__arm__)

#define LC_SYS_write      4
#define LC_SYS_lseek     19
#define LC_SYS_ftruncate 93

/* `svc` cambia CPSR y el kernel puede tocar r1-r3, asi que todos van como
 * lectura-escritura y se declaran los clobbers: si no, GCC puede colocar un
 * salto condicional justo despues del svc y usar banderas ya viejas. */
static inline int lc_sys(int n, int a, int b, int c)
{
    register int r0 __asm__("r0") = a;
    register int r1 __asm__("r1") = b;
    register int r2 __asm__("r2") = c;
    register int r3 __asm__("r3") = 0;
    register int r7 __asm__("r7") = n;
    __asm__ volatile("svc 0"
                     : "+r"(r0), "+r"(r1), "+r"(r2), "+r"(r3), "+r"(r7)
                     :
                     : "memory", "cc");
    return r0;
}

/* 1 si recorto el fichero (util para dejar una marca), 0 si no hacia falta. */
static inline int logcap(int fd)
{
    if (fd < 0) return 0;
    if (lc_sys(LC_SYS_lseek, fd, 0, 2 /*SEEK_END*/) <= (int)LOGCAP_MAX) return 0;
    lc_sys(LC_SYS_ftruncate, fd, 0, 0);
    return 1;
}

/* Deja una linea que explica por que el fichero empieza vacio. */
static inline void logcap_mark(int fd)
{
    static const char m[] = "# log recortado por tope de tamano\n";
    if (fd >= 0) lc_sys(LC_SYS_write, fd, (int)m, (int)sizeof(m) - 1);
}

#else

static inline int logcap(int fd) { (void)fd; return 0; }
static inline void logcap_mark(int fd) { (void)fd; }

#endif

#endif /* LOGCAP_H */
