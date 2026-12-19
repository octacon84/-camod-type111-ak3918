/* SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Descriptor de la segunda pantalla (type 111) a partir del `/info` del HU.
 *
 * El coche declara el cuadro dentro del array `displays` de su `/info`
 * (capturado en `logs/huinfo.prev_03.bin`, 6552 B de cuerpo):
 *
 *   displays[0]  800x480  fps 30  features 8   uuid e5f7a68d-...   (110)
 *   displays[1]  1010x376 fps 60  features 10  uuid b7e6c5a0-...
 *                type 111, primaryInputDevice 3, initialViewArea 3,
 *                initialURL maps:/car/instrumentcluster?..., 5 viewAreas
 *
 * El sdDongle no lo lee (su bucle se queda en `displays[0]`) y por eso el
 * `/info` que manda al iPhone no lleva geometria del cuadro: iOS no crea el
 * flujo 111.  Este modulo extrae esa entrada del plist binario real y la sabe
 * volver a emitir como plist independiente, que es lo que hay que publicar.
 *
 * Sin libc ni VFP: solo stdint/stddef y bucles de bytes (va tambien al .so del
 * aparato, enlazado con -nostdlib).
 */
#ifndef ALTINFO_H
#define ALTINFO_H

#include <stddef.h>
#include <stdint.h>

#define ALTINFO_UUID 37
#define ALTINFO_URL  128
#define ALTINFO_MAX_VIEWS 8

typedef struct {
    uint32_t width, height;
    uint32_t origin_x, origin_y;
    uint32_t safe_w, safe_h, safe_x, safe_y;
} altinfo_view;

typedef struct {
    int present;
    int type;                   /* 110/111, 0 si la entrada no trae `type` */
    char uuid[ALTINFO_UUID];
    char initial_url[ALTINFO_URL];
    uint32_t width, height, fps, features;
    int32_t primary_input;
    int32_t initial_view_area;
    int views;
    altinfo_view view[ALTINFO_MAX_VIEWS];
} altinfo_screen;

/* Offset del primer `bplist00` en `p`, o -1.  El volcado trae cabeceras RTSP
 * delante del cuerpo. */
long altinfo_find_bplist(const uint8_t *p, size_t length);

/* Rellena `out` con `displays[index]` del cuerpo `p` (sin cabeceras).
 * Devuelve 0, -1 si el plist no se entiende, -2 si no hay tal entrada. */
int altinfo_display(const uint8_t *p, size_t length, int index, altinfo_screen *out);

/* Rellena `out` con el diccionario raiz de un plist que ya ES la pantalla
 * (lo que emite altinfo_emit, o el altScreen que se publique al iPhone). */
int altinfo_from_plist(const uint8_t *p, size_t length, altinfo_screen *out);

/* 1 si el diccionario raiz del plist trae la clave `key` (p. ej. `altScreen`). */
int altinfo_has_key(const uint8_t *p, size_t length, const char *key);

/* 1 si la entrada trae `type` 111. */
int altinfo_is_cluster(const altinfo_screen *s);

/* Emite `s` como plist binario cuyo objeto raiz es el diccionario de la
 * pantalla (las mismas claves que trae el coche).  Devuelve los bytes
 * escritos o -1 si no cabe en `cap`. */
long altinfo_emit(const altinfo_screen *s, uint8_t *out, size_t cap);

/* 1 if a complete binary plist has streams with numeric type. */
int altinfo_has_stream_type(const uint8_t *p, size_t length, uint32_t type);

#endif
