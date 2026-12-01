/* Zero 27 - PC unit tests. Vectors were generated with Python hashlib/hmac.
 * SPDX-License-Identifier: Apache-2.0
 */
#include <setjmp.h>
#include <stdio.h>
#include <string.h>

#include "z27_crypto.h"
#include "zero27.h"

static int checks = 0;
static int failures = 0;

#define CHECK(cond)                                                        \
    do {                                                                   \
        checks++;                                                          \
        if (!(cond)) {                                                     \
            failures++;                                                    \
            printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);         \
        }                                                                  \
    } while (0)

/* ---- helpers ---- */

static int hex_eq(const uint8_t *buf, size_t len, const char *hex)
{
    static const char digits[] = "0123456789abcdef";
    size_t i;

    if (strlen(hex) != 2 * len) {
        return 0;
    }
    for (i = 0; i < len; i++) {
        if (hex[2 * i] != digits[buf[i] >> 4] || hex[2 * i + 1] != digits[buf[i] & 15]) {
            return 0;
        }
    }
    return 1;
}

/* ---- fake platform ---- */

static uint32_t fake_time;
static uint32_t fake_nvm;
static uint8_t rng_counter;
static int rng_mode; /* 0 = fresh bytes, 1 = fail, 2 = zeros, 3 = repeat */
static int cut_power_on_write;
static jmp_buf power_cut;
static uint8_t k_ecu[Z27_KEY_LEN];

static int fake_rng(uint8_t *out, size_t len)
{
    size_t i;

    if (rng_mode == 1) {
        return -1;
    }
    if (rng_mode == 2) {
        memset(out, 0, len);
        return 0;
    }
    if (rng_mode != 3) {
        rng_counter++;
    }
    for (i = 0; i < len; i++) {
        out[i] = (uint8_t)(rng_counter * 31u + i * 7u + 1u);
    }
    return 0;
}

static uint32_t fake_nvm_read(void)
{
    return fake_nvm;
}

static void fake_nvm_write(uint32_t v)
{
    fake_nvm = v;
    if (cut_power_on_write) {
        cut_power_on_write = 0;
        longjmp(power_cut, 1);
    }
}

static uint32_t fake_now(void)
{
    return fake_time;
}

static const z27_platform plat = {
    fake_rng, fake_nvm_read, fake_nvm_write, fake_now, k_ecu
};

static const uint8_t TESTER[Z27_TESTER_ID_LEN] = { 1, 2, 3, 4, 5, 6, 7, 8 };

static void fresh(z27_ctx *ctx)
{
    fake_time = 1000;
    fake_nvm = 0;
    rng_counter = 0;
    rng_mode = 0;
    cut_power_on_write = 0;
    CHECK(z27_init(ctx, &plat) == Z27_OK);
}

/* What the backend does: answer a seed. */
static void answer(uint8_t level, const uint8_t *seed, uint8_t data[Z27_KEY_DATA_LEN])
{
    memcpy(data, TESTER, Z27_TESTER_ID_LEN);
    z27_compute_mac(k_ecu, level, seed, TESTER, data + Z27_TESTER_ID_LEN);
}

/* ---- crypto vectors ---- */

static void test_crypto(void)
{
    uint8_t out[32];
    uint8_t key[131];
    uint8_t a1000[1000];
    uint8_t salt[13];
    uint8_t ikm[22];
    uint8_t info[10];
    size_t i;

    z27_sha256((const uint8_t *)"abc", 3, out);
    CHECK(hex_eq(out, 32, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"));
    z27_sha256((const uint8_t *)"", 0, out);
    CHECK(hex_eq(out, 32, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"));
    z27_sha256((const uint8_t *)"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq", 56, out);
    CHECK(hex_eq(out, 32, "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"));
    memset(a1000, 'a', sizeof a1000);
    z27_sha256(a1000, sizeof a1000, out);
    CHECK(hex_eq(out, 32, "41edece42d63e8d9bf515a9ba6932e1c20cbc9f5a5d134645adb5db1b9737ea3"));

    /* RFC 4231 test cases 1, 2 and 6 */
    memset(key, 0x0b, 20);
    z27_hmac_sha256(key, 20, (const uint8_t *)"Hi There", 8, out);
    CHECK(hex_eq(out, 32, "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"));
    z27_hmac_sha256((const uint8_t *)"Jefe", 4,
                    (const uint8_t *)"what do ya want for nothing?", 28, out);
    CHECK(hex_eq(out, 32, "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"));
    memset(key, 0xaa, 131);
    z27_hmac_sha256(key, 131,
                    (const uint8_t *)"Test Using Larger Than Block-Size Key - Hash Key First", 54, out);
    CHECK(hex_eq(out, 32, "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"));

    /* RFC 5869 test case 1, first 32 bytes of the output */
    for (i = 0; i < sizeof salt; i++) {
        salt[i] = (uint8_t)i;
    }
    memset(ikm, 0x0b, sizeof ikm);
    for (i = 0; i < sizeof info; i++) {
        info[i] = (uint8_t)(0xf0 + i);
    }
    z27_hkdf_sha256_32(salt, sizeof salt, ikm, sizeof ikm, info, sizeof info, out);
    CHECK(hex_eq(out, 32, "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf"));
}

static void test_protocol_vectors(void)
{
    uint8_t k_master[Z27_KEY_LEN];
    uint8_t seed[Z27_SEED_LEN];
    uint8_t ke[Z27_KEY_LEN];
    uint8_t mac[Z27_MAC_LEN];
    size_t i;

    for (i = 0; i < sizeof k_master; i++) {
        k_master[i] = (uint8_t)i;
    }
    for (i = 0; i < sizeof seed; i++) {
        seed[i] = (uint8_t)(0xa0 + i);
    }
    z27_derive_ecu_key(k_master, (const uint8_t *)"ECU-SN-000123", 13, ke);
    CHECK(hex_eq(ke, 32, "e0b12fdb4e2ab9c84d0c31a9553ea7618b31f880476a8347d410fe1ac1bfdccf"));
    z27_compute_mac(ke, 0x01, seed, TESTER, mac);
    CHECK(hex_eq(mac, 32, "b3420994fc9e67a02fcbd1698befa31615f0ff82a8889bc3a2cf3fccd55209ed"));

    /* Two ECUs never share a key. */
    z27_derive_ecu_key(k_master, (const uint8_t *)"ECU-SN-000124", 13, mac);
    CHECK(memcmp(ke, mac, 32) != 0);

    memcpy(k_ecu, ke, sizeof k_ecu); /* key for the protocol tests below */
}

/* ---- protocol behaviour ---- */

static void test_happy_path(void)
{
    z27_ctx ctx;
    uint8_t seed[Z27_SEED_LEN];
    uint8_t data[Z27_KEY_DATA_LEN];

    fresh(&ctx);
    CHECK(!z27_is_unlocked(&ctx, 0x01));
    CHECK(z27_request_seed(&ctx, 0x01, seed) == Z27_OK);
    answer(0x01, seed, data);
    CHECK(z27_send_key(&ctx, 0x01, data, sizeof data) == Z27_OK);
    CHECK(z27_is_unlocked(&ctx, 0x01));
    CHECK(!z27_is_unlocked(&ctx, 0x03));
    CHECK(memcmp(ctx.tester_id, TESTER, Z27_TESTER_ID_LEN) == 0);
    CHECK(fake_nvm == 0);

    z27_on_session_change(&ctx);
    CHECK(!z27_is_unlocked(&ctx, 0x01));
}

static void test_bad_parameters(void)
{
    z27_ctx ctx;
    uint8_t seed[Z27_SEED_LEN];
    uint8_t data[Z27_KEY_DATA_LEN] = { 0 };

    fresh(&ctx);
    CHECK(z27_init(NULL, &plat) == Z27_ERR_PARAM);
    CHECK(z27_request_seed(&ctx, 0x00, seed) == Z27_ERR_PARAM);
    CHECK(z27_request_seed(&ctx, 0x02, seed) == Z27_ERR_PARAM);
    CHECK(z27_request_seed(&ctx, 0x01, seed) == Z27_OK);
    CHECK(z27_send_key(&ctx, 0x01, data, sizeof data - 1) == Z27_ERR_PARAM);
    CHECK(z27_send_key(&ctx, 0x01, NULL, sizeof data) == Z27_ERR_PARAM);
    CHECK(!z27_is_unlocked(&ctx, 0x01));
}

/* THREATS.md 1: seeds must be fresh, a captured answer must not work twice. */
static void test_seed_and_replay(void)
{
    z27_ctx ctx;
    uint8_t seed1[Z27_SEED_LEN];
    uint8_t seed2[Z27_SEED_LEN];
    uint8_t data[Z27_KEY_DATA_LEN];

    fresh(&ctx);
    CHECK(z27_request_seed(&ctx, 0x01, seed1) == Z27_OK);
    answer(0x01, seed1, data);
    CHECK(z27_send_key(&ctx, 0x01, data, sizeof data) == Z27_OK);

    /* Same answer again without a new seed. */
    CHECK(z27_send_key(&ctx, 0x01, data, sizeof data) == Z27_ERR_SEQUENCE);

    /* Same answer against a new seed. */
    CHECK(z27_request_seed(&ctx, 0x01, seed2) == Z27_OK);
    CHECK(memcmp(seed1, seed2, Z27_SEED_LEN) != 0);
    CHECK(!z27_is_unlocked(&ctx, 0x01)); /* new request drops the unlock */
    CHECK(z27_send_key(&ctx, 0x01, data, sizeof data) == Z27_ERR_INVALID_KEY);
    CHECK(!z27_is_unlocked(&ctx, 0x01));

    /* Broken random source. */
    rng_mode = 1;
    CHECK(z27_request_seed(&ctx, 0x01, seed1) == Z27_ERR_RNG);
    rng_mode = 2;
    CHECK(z27_request_seed(&ctx, 0x01, seed1) == Z27_ERR_RNG);
    rng_mode = 0;
    fake_nvm = 0;
    CHECK(z27_request_seed(&ctx, 0x01, seed1) == Z27_OK);
    rng_mode = 3; /* returns the previous seed again */
    CHECK(z27_request_seed(&ctx, 0x01, seed2) == Z27_ERR_RNG);
    answer(0x01, seed1, data);
    CHECK(z27_send_key(&ctx, 0x01, data, sizeof data) == Z27_ERR_SEQUENCE);
}

/* THREATS.md 2: a reset between requestSeed and sendKey leaves the ECU locked. */
static void test_reset_between_seed_and_key(void)
{
    z27_ctx ctx;
    uint8_t seed[Z27_SEED_LEN];
    uint8_t data[Z27_KEY_DATA_LEN];

    fresh(&ctx);
    CHECK(z27_request_seed(&ctx, 0x01, seed) == Z27_OK);
    answer(0x01, seed, data);
    CHECK(z27_init(&ctx, &plat) == Z27_OK); /* reset */
    CHECK(z27_send_key(&ctx, 0x01, data, sizeof data) == Z27_ERR_SEQUENCE);
    CHECK(!z27_is_unlocked(&ctx, 0x01));

    /* Reset after a successful unlock locks again. */
    CHECK(z27_request_seed(&ctx, 0x01, seed) == Z27_OK);
    answer(0x01, seed, data);
    CHECK(z27_send_key(&ctx, 0x01, data, sizeof data) == Z27_OK);
    CHECK(z27_init(&ctx, &plat) == Z27_OK);
    CHECK(!z27_is_unlocked(&ctx, 0x01));
}

/* THREATS.md 3 and 8: attempt limit, delay, and both survive a power cycle. */
static void test_lockout(void)
{
    z27_ctx ctx;
    uint8_t seed[Z27_SEED_LEN];
    uint8_t data[Z27_KEY_DATA_LEN];
    unsigned i;

    fresh(&ctx);
    for (i = 0; i < Z27_MAX_FAILS; i++) {
        CHECK(z27_request_seed(&ctx, 0x01, seed) == Z27_OK);
        answer(0x01, seed, data);
        data[Z27_KEY_DATA_LEN - 1] ^= 0x01;
        CHECK(z27_send_key(&ctx, 0x01, data, sizeof data) == Z27_ERR_INVALID_KEY);
        CHECK(fake_nvm == i + 1);
    }
    CHECK(z27_request_seed(&ctx, 0x01, seed) == Z27_ERR_DELAY);

    /* Power cycle does not clear the counter or the delay. */
    CHECK(z27_init(&ctx, &plat) == Z27_OK);
    CHECK(fake_nvm == Z27_MAX_FAILS);
    CHECK(z27_request_seed(&ctx, 0x01, seed) == Z27_ERR_DELAY);
    fake_time += Z27_DELAY_MS - 1;
    CHECK(z27_request_seed(&ctx, 0x01, seed) == Z27_ERR_DELAY);
    fake_time += 1;
    CHECK(z27_request_seed(&ctx, 0x01, seed) == Z27_OK);

    /* One more failure after the delay starts the delay again at once. */
    answer(0x01, seed, data);
    data[Z27_TESTER_ID_LEN] ^= 0x80;
    CHECK(z27_send_key(&ctx, 0x01, data, sizeof data) == Z27_ERR_INVALID_KEY);
    CHECK(z27_request_seed(&ctx, 0x01, seed) == Z27_ERR_DELAY);

    /* A correct answer after the delay clears the counter. */
    fake_time += Z27_DELAY_MS;
    CHECK(z27_request_seed(&ctx, 0x01, seed) == Z27_OK);
    answer(0x01, seed, data);
    CHECK(z27_send_key(&ctx, 0x01, data, sizeof data) == Z27_OK);
    CHECK(fake_nvm == 0);
}

/* THREATS.md 3: the attempt is counted before the compare runs. */
static void test_power_cut_during_check(void)
{
    static z27_ctx ctx;
    static uint8_t seed[Z27_SEED_LEN];
    static uint8_t data[Z27_KEY_DATA_LEN];

    fresh(&ctx);
    CHECK(z27_request_seed(&ctx, 0x01, seed) == Z27_OK);
    answer(0x01, seed, data);
    data[20] ^= 0x10;

    if (setjmp(power_cut) == 0) {
        cut_power_on_write = 1;
        (void)z27_send_key(&ctx, 0x01, data, sizeof data);
        CHECK(0); /* not reached: power is cut at the counter write */
    }
    CHECK(fake_nvm == 1);
    CHECK(z27_init(&ctx, &plat) == Z27_OK);
    CHECK(!z27_is_unlocked(&ctx, 0x01));
}

/* Seed timeout, level binding, tester binding, clock wrap. */
static void test_bindings(void)
{
    z27_ctx ctx;
    uint8_t seed[Z27_SEED_LEN];
    uint8_t data[Z27_KEY_DATA_LEN];

    fresh(&ctx);

    /* Seed expires. */
    CHECK(z27_request_seed(&ctx, 0x01, seed) == Z27_OK);
    answer(0x01, seed, data);
    fake_time += Z27_SEED_TIMEOUT_MS + 1;
    CHECK(z27_send_key(&ctx, 0x01, data, sizeof data) == Z27_ERR_SEQUENCE);

    /* Answer for level 1 sent for level 3. */
    CHECK(z27_request_seed(&ctx, 0x01, seed) == Z27_OK);
    answer(0x01, seed, data);
    CHECK(z27_send_key(&ctx, 0x03, data, sizeof data) == Z27_ERR_SEQUENCE);

    /* Seed asked for level 3, answer computed for level 1. */
    CHECK(z27_request_seed(&ctx, 0x03, seed) == Z27_OK);
    answer(0x01, seed, data);
    CHECK(z27_send_key(&ctx, 0x03, data, sizeof data) == Z27_ERR_INVALID_KEY);
    CHECK(!z27_is_unlocked(&ctx, 0x03));

    /* Tester id changed after the backend answered. */
    CHECK(z27_request_seed(&ctx, 0x01, seed) == Z27_OK);
    answer(0x01, seed, data);
    data[0] ^= 0x01;
    CHECK(z27_send_key(&ctx, 0x01, data, sizeof data) == Z27_ERR_INVALID_KEY);

    /* Session change drops a pending seed. */
    fake_nvm = 0;
    CHECK(z27_init(&ctx, &plat) == Z27_OK);
    CHECK(z27_request_seed(&ctx, 0x01, seed) == Z27_OK);
    answer(0x01, seed, data);
    z27_on_session_change(&ctx);
    CHECK(z27_send_key(&ctx, 0x01, data, sizeof data) == Z27_ERR_SEQUENCE);

    /* The clock wraps between requestSeed and sendKey. */
    fake_time = 0xFFFFFFF0u;
    CHECK(z27_request_seed(&ctx, 0x01, seed) == Z27_OK);
    answer(0x01, seed, data);
    fake_time += 0x20;
    CHECK(z27_send_key(&ctx, 0x01, data, sizeof data) == Z27_OK);
}

/* THREATS.md 8: every single-bit change of the MAC is rejected. */
static void test_every_bit_matters(void)
{
    z27_ctx ctx;
    uint8_t seed[Z27_SEED_LEN];
    uint8_t data[Z27_KEY_DATA_LEN];
    size_t bit;
    int accepted = 0;

    fresh(&ctx);
    for (bit = 0; bit < 8 * Z27_MAC_LEN; bit++) {
        fake_nvm = 0;
        CHECK(z27_init(&ctx, &plat) == Z27_OK);
        if (z27_request_seed(&ctx, 0x01, seed) != Z27_OK) {
            accepted = -1;
            break;
        }
        answer(0x01, seed, data);
        data[Z27_TESTER_ID_LEN + bit / 8] ^= (uint8_t)(1u << (bit % 8));
        if (z27_send_key(&ctx, 0x01, data, sizeof data) != Z27_ERR_INVALID_KEY) {
            accepted++;
        }
    }
    CHECK(accepted == 0);
}

int main(void)
{
    test_crypto();
    test_protocol_vectors();
    test_happy_path();
    test_bad_parameters();
    test_seed_and_replay();
    test_reset_between_seed_and_key();
    test_lockout();
    test_power_cut_during_check();
    test_bindings();
    test_every_bit_matters();

    printf("%d checks, %d failures\n", checks, failures);
    return failures == 0 ? 0 : 1;
}
