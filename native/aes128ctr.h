/* SPDX-License-Identifier: GPL-3.0-or-later */
/* AES-128 en modo CTR para el tramo dongle -> coche del type 111.
 *
 * Solo hace falta la direccion de cifrado: CTR cifra y descifra con la misma
 * operacion.  Sin libc y sin tablas de 4 KB: la S-box son 256 bytes, que es lo
 * que admite un .so enlazado con -nostdlib para uClibc 1.0.31.
 *
 * El contador es de 128 bits en big endian sobre el bloque IV completo
 * (el ultimo byte incrementa primero y el acarreo sube).  aes128ctr_crypt se
 * puede llamar en trozos: mantiene el keystream pendiente y el contador, que es
 * lo que necesita un flujo continuo de frames.
 */
#ifndef AES128CTR_H
#define AES128CTR_H

#include <stddef.h>
#include <stdint.h>

#define AES128CTR_BLOCK 16u
#define AES128CTR_ROUND_KEYS 176u

struct aes128ctr {
    uint8_t round_keys[AES128CTR_ROUND_KEYS];
    uint8_t counter[AES128CTR_BLOCK];
    uint8_t stream[AES128CTR_BLOCK];
    size_t used;
    uint64_t blocks;
    int failed;
};

/* key: 16 bytes, iv: 16 bytes.  Ambos se copian.  Devuelve 0. */
int aes128ctr_init(struct aes128ctr *ctx, const uint8_t key[16],
    const uint8_t iv[16]);

/* Cifra/descifra `length` bytes.  in y out pueden coincidir.  Devuelve 0, o -1
 * si los argumentos no valen.  Un contexto agotado (2^128 bloques) falla en
 * vez de reutilizar keystream. */
int aes128ctr_crypt(struct aes128ctr *ctx, const uint8_t *in, uint8_t *out,
    size_t length);

/* Borra claves, contador y keystream pendiente. */
void aes128ctr_wipe(struct aes128ctr *ctx);

/* Bloque de cifrado suelto, para las pruebas KAT. */
void aes128_encrypt_block(const uint8_t round_keys[AES128CTR_ROUND_KEYS],
    const uint8_t in[16], uint8_t out[16]);
void aes128_expand_key(uint8_t round_keys[AES128CTR_ROUND_KEYS],
    const uint8_t key[16]);

#endif
