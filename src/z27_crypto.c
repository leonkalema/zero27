/* Zero 27 - SHA-256, HMAC-SHA256 and HKDF-SHA256 (32-byte output).
 * Reference code. Not hardened against side channels.
 * SPDX-License-Identifier: Apache-2.0
 */
#include "z27_crypto.h"

#include <string.h>

#define BLOCK_LEN 64

typedef struct {
    uint32_t h[8];
    uint8_t buf[BLOCK_LEN];
    size_t buf_len;
    uint64_t total_len;
} sha_ctx;

static const uint32_t K[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1,
    0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
    0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
    0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
    0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
    0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
    0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
    0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
    0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
};

static uint32_t rotr(uint32_t x, unsigned n)
{
    return (x >> n) | (x << (32 - n));
}

static void sha_block(sha_ctx *c, const uint8_t *p)
{
    uint32_t w[64];
    uint32_t s[8];
    int i;

    for (i = 0; i < 16; i++) {
        w[i] = ((uint32_t)p[4 * i] << 24) | ((uint32_t)p[4 * i + 1] << 16) |
               ((uint32_t)p[4 * i + 2] << 8) | (uint32_t)p[4 * i + 3];
    }
    for (i = 16; i < 64; i++) {
        uint32_t s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    memcpy(s, c->h, sizeof s);
    for (i = 0; i < 64; i++) {
        uint32_t e1 = rotr(s[4], 6) ^ rotr(s[4], 11) ^ rotr(s[4], 25);
        uint32_t ch = (s[4] & s[5]) ^ (~s[4] & s[6]);
        uint32_t t1 = s[7] + e1 + ch + K[i] + w[i];
        uint32_t e0 = rotr(s[0], 2) ^ rotr(s[0], 13) ^ rotr(s[0], 22);
        uint32_t maj = (s[0] & s[1]) ^ (s[0] & s[2]) ^ (s[1] & s[2]);
        uint32_t t2 = e0 + maj;
        s[7] = s[6];
        s[6] = s[5];
        s[5] = s[4];
        s[4] = s[3] + t1;
        s[3] = s[2];
        s[2] = s[1];
        s[1] = s[0];
        s[0] = t1 + t2;
    }
    for (i = 0; i < 8; i++) {
        c->h[i] += s[i];
    }
}

static void sha_init(sha_ctx *c)
{
    static const uint32_t h0[8] = {
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
    };
    memcpy(c->h, h0, sizeof h0);
    c->buf_len = 0;
    c->total_len = 0;
}

static void sha_update(sha_ctx *c, const uint8_t *p, size_t len)
{
    c->total_len += len;
    while (len > 0) {
        size_t n = BLOCK_LEN - c->buf_len;
        if (n > len) {
            n = len;
        }
        memcpy(c->buf + c->buf_len, p, n);
        c->buf_len += n;
        p += n;
        len -= n;
        if (c->buf_len == BLOCK_LEN) {
            sha_block(c, c->buf);
            c->buf_len = 0;
        }
    }
}

static void sha_final(sha_ctx *c, uint8_t out[Z27_HASH_LEN])
{
    uint64_t bits = c->total_len * 8;
    uint8_t pad[BLOCK_LEN + 8] = { 0x80 };
    uint8_t len_be[8];
    size_t pad_len = (c->buf_len < 56) ? (56 - c->buf_len) : (120 - c->buf_len);
    int i;

    for (i = 0; i < 8; i++) {
        len_be[i] = (uint8_t)(bits >> (56 - 8 * i));
    }
    sha_update(c, pad, pad_len);
    sha_update(c, len_be, 8);
    for (i = 0; i < 8; i++) {
        out[4 * i] = (uint8_t)(c->h[i] >> 24);
        out[4 * i + 1] = (uint8_t)(c->h[i] >> 16);
        out[4 * i + 2] = (uint8_t)(c->h[i] >> 8);
        out[4 * i + 3] = (uint8_t)c->h[i];
    }
    memset(c, 0, sizeof *c);
}

void z27_sha256(const uint8_t *msg, size_t len, uint8_t out[Z27_HASH_LEN])
{
    sha_ctx c;

    sha_init(&c);
    sha_update(&c, msg, len);
    sha_final(&c, out);
}

/* HMAC over m1 || m2. m2 may have length 0. */
static void hmac2(const uint8_t *key, size_t key_len,
                  const uint8_t *m1, size_t m1_len,
                  const uint8_t *m2, size_t m2_len,
                  uint8_t out[Z27_HASH_LEN])
{
    uint8_t k[BLOCK_LEN] = { 0 };
    uint8_t pad[BLOCK_LEN];
    uint8_t inner[Z27_HASH_LEN];
    sha_ctx c;
    int i;

    if (key_len > BLOCK_LEN) {
        z27_sha256(key, key_len, k);
    } else if (key_len > 0) {
        memcpy(k, key, key_len);
    }

    for (i = 0; i < BLOCK_LEN; i++) {
        pad[i] = k[i] ^ 0x36;
    }
    sha_init(&c);
    sha_update(&c, pad, BLOCK_LEN);
    sha_update(&c, m1, m1_len);
    sha_update(&c, m2, m2_len);
    sha_final(&c, inner);

    for (i = 0; i < BLOCK_LEN; i++) {
        pad[i] = k[i] ^ 0x5c;
    }
    sha_init(&c);
    sha_update(&c, pad, BLOCK_LEN);
    sha_update(&c, inner, Z27_HASH_LEN);
    sha_final(&c, out);

    memset(k, 0, sizeof k);
    memset(pad, 0, sizeof pad);
    memset(inner, 0, sizeof inner);
}

void z27_hmac_sha256(const uint8_t *key, size_t key_len,
                     const uint8_t *msg, size_t msg_len,
                     uint8_t out[Z27_HASH_LEN])
{
    hmac2(key, key_len, msg, msg_len, msg, 0, out);
}

void z27_hkdf_sha256_32(const uint8_t *salt, size_t salt_len,
                        const uint8_t *ikm, size_t ikm_len,
                        const uint8_t *info, size_t info_len,
                        uint8_t out[Z27_HASH_LEN])
{
    static const uint8_t one = 0x01;
    uint8_t prk[Z27_HASH_LEN];

    z27_hmac_sha256(salt, salt_len, ikm, ikm_len, prk);    /* extract */
    hmac2(prk, sizeof prk, info, info_len, &one, 1, out);  /* expand, T(1) */
    memset(prk, 0, sizeof prk);
}
