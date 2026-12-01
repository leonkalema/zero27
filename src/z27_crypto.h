/* Zero 27 - SHA-256, HMAC-SHA256 and HKDF-SHA256 (32-byte output).
 * Reference code. Not hardened against side channels.
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef Z27_CRYPTO_H
#define Z27_CRYPTO_H

#include <stddef.h>
#include <stdint.h>

#define Z27_HASH_LEN 32

void z27_sha256(const uint8_t *msg, size_t len, uint8_t out[Z27_HASH_LEN]);

void z27_hmac_sha256(const uint8_t *key, size_t key_len,
                     const uint8_t *msg, size_t msg_len,
                     uint8_t out[Z27_HASH_LEN]);

/* HKDF-SHA256 (RFC 5869), fixed 32-byte output. */
void z27_hkdf_sha256_32(const uint8_t *salt, size_t salt_len,
                        const uint8_t *ikm, size_t ikm_len,
                        const uint8_t *info, size_t info_len,
                        uint8_t out[Z27_HASH_LEN]);

#endif
