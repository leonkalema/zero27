/* Zero 27 - UDS SecurityAccess (0x27) with per-ECU keys and HMAC-SHA256.
 * Reference module for SPEC.md v0.1. Draft. Not tested on hardware.
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef ZERO27_H
#define ZERO27_H

#include <stddef.h>
#include <stdint.h>

#define Z27_KEY_LEN        32
#define Z27_SEED_LEN       16
#define Z27_TESTER_ID_LEN  8
#define Z27_MAC_LEN        32
#define Z27_KEY_DATA_LEN   (Z27_TESTER_ID_LEN + Z27_MAC_LEN) /* sendKey data */

/* Reference defaults. SPEC.md fixes the rules, not these numbers. */
#define Z27_MAX_FAILS        3u
#define Z27_DELAY_MS         10000u
#define Z27_SEED_TIMEOUT_MS  5000u

typedef enum {
    Z27_OK = 0,
    Z27_ERR_PARAM,        /* bad pointer, level or length */
    Z27_ERR_RNG,          /* random source failed or repeated */
    Z27_ERR_DELAY,        /* attempt delay is running */
    Z27_ERR_SEQUENCE,     /* no valid seed for this sendKey */
    Z27_ERR_INVALID_KEY   /* MAC mismatch */
} z27_result;

/* Hooks the integrator provides. */
typedef struct {
    int (*rng)(uint8_t *out, size_t len);       /* returns 0 on success */
    uint32_t (*fail_count_read)(void);          /* from non-volatile memory */
    void (*fail_count_write)(uint32_t value);   /* to non-volatile memory */
    uint32_t (*now_ms)(void);                   /* monotonic, may wrap */
    const uint8_t *k_ecu;                       /* Z27_KEY_LEN bytes.
                                                   In production the key stays in the HSM
                                                   and the HMAC runs there. */
} z27_platform;

typedef struct {
    const z27_platform *p;
    uint8_t seed[Z27_SEED_LEN];
    uint8_t seed_level;
    uint8_t seed_valid;
    uint32_t seed_time;
    uint8_t delay_active;
    uint32_t delay_start;
    uint8_t unlocked_level;                     /* 0 = locked */
    uint8_t tester_id[Z27_TESTER_ID_LEN];       /* of the last successful unlock */
} z27_ctx;

/* ECU side. Call z27_init at every boot. State is RAM only, so a reset locks the ECU. */
z27_result z27_init(z27_ctx *ctx, const z27_platform *p);

/* level is the requestSeed sub-function: odd and non-zero. */
z27_result z27_request_seed(z27_ctx *ctx, uint8_t level, uint8_t seed_out[Z27_SEED_LEN]);

/* data is tester_id || mac, Z27_KEY_DATA_LEN bytes. level is the same value as in requestSeed. */
z27_result z27_send_key(z27_ctx *ctx, uint8_t level, const uint8_t *data, size_t len);

/* Call on every diagnostic session change. Drops the seed and the unlock. */
void z27_on_session_change(z27_ctx *ctx);

int z27_is_unlocked(const z27_ctx *ctx, uint8_t level);

/* Backend side. Shown here as the reference for the HSM implementation. */
void z27_derive_ecu_key(const uint8_t k_master[Z27_KEY_LEN],
                        const uint8_t *ecu_id, size_t ecu_id_len,
                        uint8_t k_ecu_out[Z27_KEY_LEN]);

void z27_compute_mac(const uint8_t k_ecu[Z27_KEY_LEN], uint8_t level,
                     const uint8_t seed[Z27_SEED_LEN],
                     const uint8_t tester_id[Z27_TESTER_ID_LEN],
                     uint8_t mac_out[Z27_MAC_LEN]);

#endif
