/* SPDX-License-Identifier: GPL-3.0-or-later */
/* ChaCha20 with 64-bit block counter and 64-bit nonce, with padded AEAD
 * Poly1305 framing as used by the AK3918 screen receiver. */
#ifndef ALT111_CHACHA64_H
#define ALT111_CHACHA64_H

#include <stddef.h>
#include <stdint.h>

#define ALT111_CHACHA64_KEY_SIZE 32u
#define ALT111_CHACHA64_NONCE_SIZE 8u
#define ALT111_CHACHA64_TAG_SIZE 16u

/* Authenticated decryption: output is untouched unless the tag verifies.
 * AAD commonly is the 128-byte screen header. Return 0 on success, -1 on
 * invalid arguments/authentication failure. Input/output may alias. */
int alt111_chacha64_open(const uint8_t key[ALT111_CHACHA64_KEY_SIZE],
    const uint8_t nonce[ALT111_CHACHA64_NONCE_SIZE],
    const uint8_t *aad, size_t aad_len, const uint8_t *ciphertext,
    size_t ciphertext_len, const uint8_t tag[ALT111_CHACHA64_TAG_SIZE],
    uint8_t *plaintext);

/* Encrypt and append the 16-byte tag. Capacity must hold plaintext_len+16.
 * Return 0 on success, -1 on invalid arguments/capacity overflow. */
int alt111_chacha64_seal(const uint8_t key[ALT111_CHACHA64_KEY_SIZE],
    const uint8_t nonce[ALT111_CHACHA64_NONCE_SIZE],
    const uint8_t *aad, size_t aad_len, const uint8_t *plaintext,
    size_t plaintext_len, uint8_t *ciphertext_and_tag, size_t capacity);

#endif
