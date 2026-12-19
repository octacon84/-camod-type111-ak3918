/* SPDX-License-Identifier: GPL-3.0-or-later */
/* ChaCha20 with a 64-bit counter and 64-bit nonce, and the padded
 * Poly1305 AEAD layout used by the AK3918 screen receiver. */
#include "chacha64.h"

#include <limits.h>

static uint32_t load32(const uint8_t *p)
{
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 |
           (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

static void store32(uint8_t *p, uint32_t x)
{
    p[0] = (uint8_t)x; p[1] = (uint8_t)(x >> 8);
    p[2] = (uint8_t)(x >> 16); p[3] = (uint8_t)(x >> 24);
}

static void store64(uint8_t *p, uint64_t x)
{
    unsigned i;
    for (i = 0; i < 8; ++i) p[i] = (uint8_t)(x >> (8 * i));
}

static uint32_t rotl32(uint32_t x, unsigned n)
{
    return (x << n) | (x >> (32 - n));
}

#define QR(a,b,c,d) do { \
    a += b; d ^= a; d = rotl32(d, 16); \
    c += d; b ^= c; b = rotl32(b, 12); \
    a += b; d ^= a; d = rotl32(d, 8);  \
    c += d; b ^= c; b = rotl32(b, 7);  \
} while (0)

static void chacha_block(const uint8_t key[32], uint64_t counter,
    const uint8_t nonce[8], uint8_t out[64])
{
    static const uint32_t sigma[4] = {
        0x61707865u, 0x3320646eu, 0x79622d32u, 0x6b206574u
    };
    uint32_t x[16], w[16];
    unsigned i;
    x[0] = sigma[0]; x[1] = sigma[1]; x[2] = sigma[2]; x[3] = sigma[3];
    for (i = 0; i < 8; ++i) x[4 + i] = load32(key + 4 * i);
    x[12] = (uint32_t)counter; x[13] = (uint32_t)(counter >> 32);
    x[14] = load32(nonce); x[15] = load32(nonce + 4);
    for (i = 0; i < 16; ++i) w[i] = x[i];
    for (i = 0; i < 10; ++i) {
        QR(w[0],w[4],w[8],w[12]); QR(w[1],w[5],w[9],w[13]);
        QR(w[2],w[6],w[10],w[14]); QR(w[3],w[7],w[11],w[15]);
        QR(w[0],w[5],w[10],w[15]); QR(w[1],w[6],w[11],w[12]);
        QR(w[2],w[7],w[8],w[13]); QR(w[3],w[4],w[9],w[14]);
    }
    for (i = 0; i < 16; ++i) store32(out + 4 * i, w[i] + x[i]);
}
#undef QR

static void chacha_xor(const uint8_t key[32], const uint8_t nonce[8],
    const uint8_t *in, uint8_t *out, size_t n)
{
    uint8_t block[64];
    uint64_t counter = 1;
    size_t take, i;
    while (n) {
        chacha_block(key, counter++, nonce, block);
        take = n < sizeof block ? n : sizeof block;
        for (i = 0; i < take; ++i) out[i] = in[i] ^ block[i];
        in += take; out += take; n -= take;
    }
}

/* 26-bit-limb Poly1305, adapted from the public-domain poly1305-donna
 * arithmetic layout. All inputs are encoded as byte strings. */
struct poly1305 {
    uint32_t r[5], h[5], pad[4];
    uint8_t buf[16];
    size_t used;
};

static void poly_init(struct poly1305 *st, const uint8_t key[32])
{
    uint32_t t0 = load32(key), t1 = load32(key + 4);
    uint32_t t2 = load32(key + 8), t3 = load32(key + 12);
    st->r[0] = t0 & 0x3ffffff;
    st->r[1] = ((t0 >> 26) | (t1 << 6)) & 0x3ffff03;
    st->r[2] = ((t1 >> 20) | (t2 << 12)) & 0x3ffc0ff;
    st->r[3] = ((t2 >> 14) | (t3 << 18)) & 0x3f03fff;
    st->r[4] = (t3 >> 8) & 0x00fffff;
    st->h[0] = st->h[1] = st->h[2] = st->h[3] = st->h[4] = 0;
    st->pad[0] = load32(key + 16); st->pad[1] = load32(key + 20);
    st->pad[2] = load32(key + 24); st->pad[3] = load32(key + 28);
    st->used = 0;
}

static void poly_block(struct poly1305 *st, const uint8_t m[16], uint32_t hibit)
{
    uint32_t t0 = load32(m), t1 = load32(m + 4);
    uint32_t t2 = load32(m + 8), t3 = load32(m + 12);
    uint32_t h0 = st->h[0] + (t0 & 0x3ffffff);
    uint32_t h1 = st->h[1] + (((t0 >> 26) | (t1 << 6)) & 0x3ffffff);
    uint32_t h2 = st->h[2] + (((t1 >> 20) | (t2 << 12)) & 0x3ffffff);
    uint32_t h3 = st->h[3] + (((t2 >> 14) | (t3 << 18)) & 0x3ffffff);
    uint32_t h4 = st->h[4] + ((t3 >> 8) | hibit);
    uint32_t r0 = st->r[0], r1 = st->r[1], r2 = st->r[2];
    uint32_t r3 = st->r[3], r4 = st->r[4];
    uint32_t s1 = r1 * 5, s2 = r2 * 5, s3 = r3 * 5, s4 = r4 * 5;
    uint64_t d0 = (uint64_t)h0*r0 + (uint64_t)h1*s4 + (uint64_t)h2*s3 + (uint64_t)h3*s2 + (uint64_t)h4*s1;
    uint64_t d1 = (uint64_t)h0*r1 + (uint64_t)h1*r0 + (uint64_t)h2*s4 + (uint64_t)h3*s3 + (uint64_t)h4*s2;
    uint64_t d2 = (uint64_t)h0*r2 + (uint64_t)h1*r1 + (uint64_t)h2*r0 + (uint64_t)h3*s4 + (uint64_t)h4*s3;
    uint64_t d3 = (uint64_t)h0*r3 + (uint64_t)h1*r2 + (uint64_t)h2*r1 + (uint64_t)h3*r0 + (uint64_t)h4*s4;
    uint64_t d4 = (uint64_t)h0*r4 + (uint64_t)h1*r3 + (uint64_t)h2*r2 + (uint64_t)h3*r1 + (uint64_t)h4*r0;
    uint32_t c;
    c = (uint32_t)(d0 >> 26); st->h[0] = (uint32_t)d0 & 0x3ffffff; d1 += c;
    c = (uint32_t)(d1 >> 26); st->h[1] = (uint32_t)d1 & 0x3ffffff; d2 += c;
    c = (uint32_t)(d2 >> 26); st->h[2] = (uint32_t)d2 & 0x3ffffff; d3 += c;
    c = (uint32_t)(d3 >> 26); st->h[3] = (uint32_t)d3 & 0x3ffffff; d4 += c;
    c = (uint32_t)(d4 >> 26); st->h[4] = (uint32_t)d4 & 0x3ffffff;
    st->h[0] += c * 5;
    c = st->h[0] >> 26; st->h[0] &= 0x3ffffff; st->h[1] += c;
}

static void poly_update(struct poly1305 *st, const uint8_t *m, size_t n)
{
    size_t take, i;
    if (st->used) {
        take = 16 - st->used;
        if (take > n) take = n;
        for (i = 0; i < take; ++i) st->buf[st->used + i] = m[i];
        st->used += take; m += take; n -= take;
        if (st->used < 16) return;
        poly_block(st, st->buf, 1u << 24); st->used = 0;
    }
    while (n >= 16) { poly_block(st, m, 1u << 24); m += 16; n -= 16; }
    if (n) {
        st->used = n;
        for (i = 0; i < n; ++i) st->buf[i] = m[i];
    }
}

static void poly_final(struct poly1305 *st, uint8_t tag[16])
{
    uint32_t h0,h1,h2,h3,h4,c,g0,g1,g2,g3,g4,mask,nmask;
    uint64_t f;
    if (st->used) {
        st->buf[st->used] = 1;
        while (++st->used < 16) st->buf[st->used] = 0;
        poly_block(st, st->buf, 0);
    }
    h0=st->h[0]; h1=st->h[1]; h2=st->h[2]; h3=st->h[3]; h4=st->h[4];
    c=h1>>26; h1&=0x3ffffff; h2+=c; c=h2>>26; h2&=0x3ffffff; h3+=c;
    c=h3>>26; h3&=0x3ffffff; h4+=c; c=h4>>26; h4&=0x3ffffff; h0+=c*5;
    c=h0>>26; h0&=0x3ffffff; h1+=c;
    g0=h0+5; c=g0>>26; g0&=0x3ffffff; g1=h1+c; c=g1>>26; g1&=0x3ffffff;
    g2=h2+c; c=g2>>26; g2&=0x3ffffff; g3=h3+c; c=g3>>26; g3&=0x3ffffff;
    g4=h4+c-(1u<<26);
    mask=(g4>>31)-1u; nmask=~mask;
    h0=(h0&nmask)|(g0&mask); h1=(h1&nmask)|(g1&mask);
    h2=(h2&nmask)|(g2&mask); h3=(h3&nmask)|(g3&mask); h4=(h4&nmask)|(g4&mask);
    h0=(h0)|(h1<<26); h1=(h1>>6)|(h2<<20); h2=(h2>>12)|(h3<<14); h3=(h3>>18)|(h4<<8);
    f=(uint64_t)h0+st->pad[0]; store32(tag,(uint32_t)f);
    f=(uint64_t)h1+st->pad[1]+(f>>32); store32(tag+4,(uint32_t)f);
    f=(uint64_t)h2+st->pad[2]+(f>>32); store32(tag+8,(uint32_t)f);
    f=(uint64_t)h3+st->pad[3]+(f>>32); store32(tag+12,(uint32_t)f);
    { volatile uint8_t *p=(volatile uint8_t *)st; size_t i; for(i=0;i<sizeof *st;i++) p[i]=0; }
}

static void aead_tag(const uint8_t key[32], const uint8_t nonce[8],
    const uint8_t *aad, size_t aad_len, const uint8_t *cipher, size_t cipher_len,
    uint8_t tag[16])
{
    uint8_t block[64], lengths[16];
    struct poly1305 st;
    chacha_block(key, 0, nonce, block);
    poly_init(&st, block);
    /* OTA 0x99f64 and 0x9a170 pad each span to a 16-byte boundary;
     * 0x9a190..0x9a200 append the two little-endian lengths. */
    static const uint8_t zero[16] = {0};
    store64(lengths, (uint64_t)aad_len); store64(lengths + 8, (uint64_t)cipher_len);
    if (aad_len) poly_update(&st, aad, aad_len);
    if (aad_len & 15u) poly_update(&st, zero, 16u - (aad_len & 15u));
    if (cipher_len) poly_update(&st, cipher, cipher_len);
    if (cipher_len & 15u) poly_update(&st, zero, 16u - (cipher_len & 15u));
    poly_update(&st, lengths, sizeof lengths);
    poly_final(&st, tag);
    { volatile uint8_t *p=block; size_t i; for(i=0;i<sizeof block;i++) p[i]=0; }
}

int alt111_chacha64_open(const uint8_t key[32], const uint8_t nonce[8],
    const uint8_t *aad, size_t aad_len, const uint8_t *ciphertext,
    size_t ciphertext_len, const uint8_t tag[16], uint8_t *plaintext)
{
    uint8_t expected[16];
    unsigned diff = 0, i;
    if (!key || !nonce || (!aad && aad_len) || (!ciphertext && ciphertext_len) ||
        (!plaintext && ciphertext_len) || !tag) return -1;
    aead_tag(key, nonce, aad, aad_len, ciphertext, ciphertext_len, expected);
    for (i = 0; i < 16; ++i) diff |= (unsigned)(expected[i] ^ tag[i]);
    { volatile uint8_t *p=expected; for(i=0;i<sizeof expected;i++) p[i]=0; }
    if (diff) return -1;
    if (ciphertext_len) chacha_xor(key, nonce, ciphertext, plaintext, ciphertext_len);
    return 0;
}

int alt111_chacha64_seal(const uint8_t key[32], const uint8_t nonce[8],
    const uint8_t *aad, size_t aad_len, const uint8_t *plaintext,
    size_t plaintext_len, uint8_t *out, size_t capacity)
{
    if (!key || !nonce || (!aad && aad_len) || (!plaintext && plaintext_len) ||
        !out || plaintext_len > SIZE_MAX - 16 || capacity < plaintext_len + 16) return -1;
    if (plaintext_len) chacha_xor(key, nonce, plaintext, out, plaintext_len);
    aead_tag(key, nonce, aad, aad_len, out, plaintext_len, out + plaintext_len);
    return 0;
}
