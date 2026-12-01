/* Zero 27 - UDS SecurityAccess (0x27) with per-ECU keys and HMAC-SHA256.
 * Reference module for SPEC.md v0.1. Draft. Not tested on hardware.
 * SPDX-License-Identifier: Apache-2.0
 */
#include "zero27.h"

#include <string.h>

#include "z27_crypto.h"

#define Z27_VERSION 0x01
#define MSG_LEN (6 + 1 + 1 + Z27_SEED_LEN + Z27_TESTER_ID_LEN)

static int level_ok(uint8_t level)
{
    return level != 0 && (level & 1u) == 1u;
}

void z27_derive_ecu_key(const uint8_t k_master[Z27_KEY_LEN],
                        const uint8_t *ecu_id, size_t ecu_id_len,
                        uint8_t k_ecu_out[Z27_KEY_LEN])
{
    static const uint8_t salt[] = { 'z', 'e', 'r', 'o', '2', '7', '-', 'v', '1' };

    z27_hkdf_sha256_32(salt, sizeof salt, k_master, Z27_KEY_LEN,
                       ecu_id, ecu_id_len, k_ecu_out);
}

void z27_compute_mac(const uint8_t k_ecu[Z27_KEY_LEN], uint8_t level,
                     const uint8_t seed[Z27_SEED_LEN],
                     const uint8_t tester_id[Z27_TESTER_ID_LEN],
                     uint8_t mac_out[Z27_MAC_LEN])
{
    uint8_t msg[MSG_LEN];

    memcpy(msg, "zero27", 6);
    msg[6] = Z27_VERSION;
    msg[7] = level;
    memcpy(msg + 8, seed, Z27_SEED_LEN);
    memcpy(msg + 8 + Z27_SEED_LEN, tester_id, Z27_TESTER_ID_LEN);
    z27_hmac_sha256(k_ecu, Z27_KEY_LEN, msg, sizeof msg, mac_out);
}

/* Two independent constant-time checks. Both must agree before the ECU unlocks. */
static uint8_t ct_diff(const uint8_t *a, const uint8_t *b, size_t n)
{
    volatile uint8_t d = 0;
    size_t i;

    for (i = 0; i < n; i++) {
        d |= (uint8_t)(a[i] ^ b[i]);
    }
    return d; /* 0x00 when equal */
}

static uint8_t ct_same(const uint8_t *a, const uint8_t *b, size_t n)
{
    volatile uint8_t s = 0xFF;
    size_t i;

    for (i = n; i > 0; i--) {
        s &= (uint8_t)~(a[i - 1] ^ b[i - 1]);
    }
    return s; /* 0xFF when equal */
}

z27_result z27_init(z27_ctx *ctx, const z27_platform *p)
{
    if (ctx == NULL || p == NULL || p->rng == NULL || p->fail_count_read == NULL ||
        p->fail_count_write == NULL || p->now_ms == NULL || p->k_ecu == NULL) {
        return Z27_ERR_PARAM;
    }
    memset(ctx, 0, sizeof *ctx);
    ctx->p = p;
    /* The delay survives a reset or power cycle. */
    if (p->fail_count_read() >= Z27_MAX_FAILS) {
        ctx->delay_active = 1;
        ctx->delay_start = p->now_ms();
    }
    return Z27_OK;
}

z27_result z27_request_seed(z27_ctx *ctx, uint8_t level, uint8_t seed_out[Z27_SEED_LEN])
{
    static const uint8_t zeros[Z27_SEED_LEN] = { 0 };
    uint8_t fresh[Z27_SEED_LEN];

    if (ctx == NULL || ctx->p == NULL || seed_out == NULL || !level_ok(level)) {
        return Z27_ERR_PARAM;
    }

    /* A new request always drops the old seed and the old unlock. */
    ctx->seed_valid = 0;
    ctx->unlocked_level = 0;

    if (ctx->delay_active) {
        if ((uint32_t)(ctx->p->now_ms() - ctx->delay_start) < Z27_DELAY_MS) {
            return Z27_ERR_DELAY;
        }
        ctx->delay_active = 0;
    }

    if (ctx->p->rng(fresh, sizeof fresh) != 0) {
        return Z27_ERR_RNG;
    }
    /* Cheap sanity checks. They do not prove the random source is good. */
    if (memcmp(fresh, zeros, sizeof fresh) == 0 ||
        memcmp(fresh, ctx->seed, sizeof fresh) == 0) {
        return Z27_ERR_RNG;
    }

    memcpy(ctx->seed, fresh, sizeof fresh);
    ctx->seed_level = level;
    ctx->seed_time = ctx->p->now_ms();
    ctx->seed_valid = 1;
    memcpy(seed_out, fresh, sizeof fresh);
    return Z27_OK;
}

z27_result z27_send_key(z27_ctx *ctx, uint8_t level, const uint8_t *data, size_t len)
{
    uint8_t expected[Z27_MAC_LEN];
    const uint8_t *tester_id = data;
    const uint8_t *mac;
    uint32_t fails;
    uint8_t d;
    uint8_t s;

    if (ctx == NULL || ctx->p == NULL || data == NULL || len != Z27_KEY_DATA_LEN) {
        return Z27_ERR_PARAM;
    }
    mac = data + Z27_TESTER_ID_LEN;

    if (!ctx->seed_valid) {
        return Z27_ERR_SEQUENCE;
    }
    ctx->seed_valid = 0; /* single use, whatever happens next */

    if (level != ctx->seed_level ||
        (uint32_t)(ctx->p->now_ms() - ctx->seed_time) > Z27_SEED_TIMEOUT_MS) {
        return Z27_ERR_SEQUENCE;
    }

    /* Count the attempt before the compare. A power cut during the compare
       then costs the attacker one attempt. */
    fails = ctx->p->fail_count_read();
    if (fails < UINT32_MAX) {
        ctx->p->fail_count_write(fails + 1);
    }

    z27_compute_mac(ctx->p->k_ecu, level, ctx->seed, tester_id, expected);
    d = ct_diff(expected, mac, Z27_MAC_LEN);
    s = ct_same(expected, mac, Z27_MAC_LEN);
    memset(expected, 0, sizeof expected);

    if (d == 0x00 && s == 0xFF) {
        ctx->p->fail_count_write(0);
        ctx->unlocked_level = level;
        memcpy(ctx->tester_id, tester_id, Z27_TESTER_ID_LEN);
        return Z27_OK;
    }

    if (fails + 1 >= Z27_MAX_FAILS || fails == UINT32_MAX) {
        ctx->delay_active = 1;
        ctx->delay_start = ctx->p->now_ms();
    }
    return Z27_ERR_INVALID_KEY;
}

void z27_on_session_change(z27_ctx *ctx)
{
    if (ctx != NULL) {
        ctx->seed_valid = 0;
        ctx->unlocked_level = 0;
    }
}

int z27_is_unlocked(const z27_ctx *ctx, uint8_t level)
{
    return ctx != NULL && level != 0 && ctx->unlocked_level == level;
}
