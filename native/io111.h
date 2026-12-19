/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Sockets del canal 111 para el AK3918, por syscalls directas (sin libc).
 *
 * El aparato es uClibc 1.0.31 y el .so se enlaza con -nostdlib, asi que no se
 * puede llamar a socket()/accept() de la libc: se usan los numeros de syscall
 * de ARM EABI v5.  Son las mismas llamadas que hace el resto del proyecto
 * (read/write/open/close/clock_gettime) y no dependen de ninguna libreria.
 */
#ifndef IO111_H
#define IO111_H

#include <stddef.h>
#include <stdint.h>

/* Descriptor de escucha con puerto efimero, dual-stack cuando el kernel lo
 * permite (AF_INET6 + IPV6_V6ONLY=0, que tambien acepta IPv4 mapeada) y si no
 * IPv4.  Devuelve el fd y el puerto real, o -1. */
int io111_listen(uint16_t *port);

/* Conexion a una direccion validada por el llamante (IPv4 o IPv6). */
struct plan111_ep;
int io111_connect_ep(const struct plan111_ep *ep, uint16_t port);
/* -2 = nadie conecto en el plazo; -1 = error; >=0 = fd aceptado. */
int io111_accept(int listener, long timeout_ms);
/* >0 bytes, 0 = EOF, -1 = error, -2 = plazo agotado. */
long io111_read(int fd, void *buf, size_t len, long timeout_ms);
long io111_write(int fd, const void *buf, size_t len);
void io111_close(int fd);
unsigned io111_now_ms(void);

/* Conexion al dataPort 111 del coche (IPv4 en orden de red). */
int io111_connect(uint32_t addr_be, uint16_t port);

/* El hijo del relay no debe heredar chrt -f 50: en un solo nucleo dejaria sin
 * CPU a la app.  Devuelve 0 si pudo pasar a SCHED_OTHER. */
int io111_drop_realtime(void);

#endif
