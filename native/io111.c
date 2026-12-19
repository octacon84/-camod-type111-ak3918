/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Sockets por syscall directa para ARM EABI v5 (AK3918). */
#include "io111.h"
#include "plan111.h"

#if !defined(__arm__)
#error "io111.c usa las syscalls de ARM; en el PC se prueba con test_e2e_sockets"
#endif

#define SYS_close           6
#define SYS_poll          168
#define SYS_socket        281
#define SYS_bind          282
#define SYS_connect       283
#define SYS_listen        284
#define SYS_accept        285
#define SYS_getsockname   286
#define SYS_send          289
#define SYS_recv          291
#define SYS_setsockopt    294
#define SYS_clock_gettime 263
#define SYS_sched_setscheduler 156

#define AF_INET      2
#define AF_INET6    10
#define SOCK_STREAM  1
#define SOL_SOCKET   1
#define SO_REUSEADDR 2
#define IPPROTO_IPV6 41
#define IPV6_V6ONLY  26
#define POLLIN       0x001
#define CLOCK_MONOTONIC 1
#define SCHED_OTHER  0

struct sockaddr_in_ {
    uint16_t family;
    uint16_t port;      /* orden de red */
    uint32_t addr;      /* orden de red */
    uint8_t zero[8];
};

struct sockaddr_in6_ {
    uint16_t family;
    uint16_t port;      /* orden de red */
    uint32_t flowinfo;
    uint8_t addr[16];
    uint32_t scope;
};

struct pollfd_ {
    int fd;
    short events;
    short revents;
};

struct sched_param_ {
    int priority;
};

static long sys5(long n, long a, long b, long c, long d, long e)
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

static long sys1(long n, long a) { return sys5(n, a, 0, 0, 0, 0); }
static long sys3(long n, long a, long b, long c) { return sys5(n, a, b, c, 0, 0); }

unsigned io111_now_ms(void)
{
    struct { int sec; long nsec; } ts;
    if (sys3(SYS_clock_gettime, CLOCK_MONOTONIC, (long)&ts, 0) != 0) return 0;
    return (unsigned)ts.sec * 1000u + (unsigned)(ts.nsec / 1000000L);
}

void io111_close(int fd)
{
    if (fd >= 0) sys1(SYS_close, fd);
}

/* IPv6 dual-stack: el iPhone puede conectar por la link-local fe80:: del
 * dongle, y con un socket AF_INET6 + V6ONLY=0 entran las dos familias. */
static int listen6(uint16_t *port)
{
    struct sockaddr_in6_ a;
    int fd, one = 1, zero = 0;
    unsigned i;

    fd = (int)sys3(SYS_socket, AF_INET6, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    sys5(SYS_setsockopt, fd, SOL_SOCKET, SO_REUSEADDR, (long)&one, 4);
    /* Si el kernel no lo soporta se ignora: en Linux el valor por defecto ya
     * es dual-stack. */
    sys5(SYS_setsockopt, fd, IPPROTO_IPV6, IPV6_V6ONLY, (long)&zero, 4);

    for (i = 0; i < sizeof a; ++i) ((uint8_t *)&a)[i] = 0;
    a.family = AF_INET6;
    a.port = 0;
    if (sys3(SYS_bind, fd, (long)&a, sizeof a) != 0) { io111_close(fd); return -1; }
    if (sys3(SYS_listen, fd, 4, 0) != 0) { io111_close(fd); return -1; }
    {
        unsigned alen = sizeof a;
        if (sys3(SYS_getsockname, fd, (long)&a, (long)&alen) != 0) {
            io111_close(fd);
            return -1;
        }
    }
    *port = (uint16_t)((a.port >> 8) | (a.port << 8));
    return fd;
}

int io111_listen(uint16_t *port)
{
    struct sockaddr_in_ a;
    int fd, one = 1;
    unsigned i;

    if (!port) return -1;
    *port = 0;

    fd = listen6(port);
    if (fd >= 0) return fd;

    fd = (int)sys3(SYS_socket, AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    /* El firmware puede reusar el puerto tras un reinicio del canal. */
    sys5(SYS_setsockopt, fd, SOL_SOCKET, SO_REUSEADDR, (long)&one, 4);

    for (i = 0; i < sizeof a.zero; ++i) a.zero[i] = 0;
    a.family = AF_INET;
    a.port = 0;            /* efimero */
    a.addr = 0;            /* INADDR_ANY */
    if (sys3(SYS_bind, fd, (long)&a, sizeof a) != 0) { io111_close(fd); return -1; }
    if (sys3(SYS_listen, fd, 4, 0) != 0) { io111_close(fd); return -1; }

    {
        unsigned alen = sizeof a;
        if (sys3(SYS_getsockname, fd, (long)&a, (long)&alen) != 0) {
            io111_close(fd);
            return -1;
        }
    }
    /* htons sin libc. */
    *port = (uint16_t)((a.port >> 8) | (a.port << 8));
    return fd;
}

int io111_connect_ep(const struct plan111_ep *ep, uint16_t port)
{
    int fd;

    if (!ep || !port) return -1;
    if (ep->family == AF_INET6) {
        struct sockaddr_in6_ a;
        unsigned i;
        for (i = 0; i < sizeof a; ++i) ((uint8_t *)&a)[i] = 0;
        a.family = AF_INET6;
        a.port = (uint16_t)((port >> 8) | (port << 8));
        for (i = 0; i < 16; ++i) a.addr[i] = ep->addr[i];
        a.scope = ep->scope;
        fd = (int)sys3(SYS_socket, AF_INET6, SOCK_STREAM, 0);
        if (fd < 0) return -1;
        if (sys3(SYS_connect, fd, (long)&a, sizeof a) != 0) {
            io111_close(fd);
            return -1;
        }
        return fd;
    }
    if (ep->family == AF_INET) {
        uint32_t addr = ((uint32_t)ep->addr[0]) |
                        ((uint32_t)ep->addr[1] << 8) |
                        ((uint32_t)ep->addr[2] << 16) |
                        ((uint32_t)ep->addr[3] << 24);
        return io111_connect(addr, port);
    }
    return -1;
}

static int wait_fd(int fd, short events, long timeout_ms)
{
    struct pollfd_ p;
    long rc;
    p.fd = fd;
    p.events = events;
    p.revents = 0;
    rc = sys3(SYS_poll, (long)&p, 1, timeout_ms);
    if (rc == 0) return 0;
    if (rc < 0) return -1;
    return 1;
}

int io111_accept(int listener, long timeout_ms)
{
    int ready;
    if (listener < 0) return -1;
    ready = wait_fd(listener, POLLIN, timeout_ms);
    if (ready == 0) return -2;
    if (ready < 0) return -1;
    return (int)sys3(SYS_accept, listener, 0, 0);
}

long io111_read(int fd, void *buf, size_t len, long timeout_ms)
{
    int ready;
    long n;
    if (fd < 0) return -1;
    ready = wait_fd(fd, POLLIN, timeout_ms);
    if (ready == 0) return -2;
    if (ready < 0) return -1;
    n = sys5(SYS_recv, fd, (long)buf, (long)len, 0, 0);
    return n;
}

long io111_write(int fd, const void *buf, size_t len)
{
    long n;
    if (fd < 0) return -1;
    n = sys5(SYS_send, fd, (long)buf, (long)len, 0, 0);
    return n;
}

int io111_connect(uint32_t addr_be, uint16_t port)
{
    struct sockaddr_in_ a;
    int fd;
    unsigned i;

    fd = (int)sys3(SYS_socket, AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    for (i = 0; i < sizeof a.zero; ++i) a.zero[i] = 0;
    a.family = AF_INET;
    /* htons sin libc. */
    a.port = (uint16_t)((port >> 8) | (port << 8));
    a.addr = addr_be;
    if (sys3(SYS_connect, fd, (long)&a, sizeof a) != 0) { io111_close(fd); return -1; }
    return fd;
}

int io111_drop_realtime(void)
{
    struct sched_param_ p;
    p.priority = 0;
    return (int)sys3(SYS_sched_setscheduler, 0, SCHED_OTHER, (long)&p);
}
