/* SPDX-License-Identifier: Apache-2.0 */
#include <ooa/ooa.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define ooa_user_platform ooa_default_platform

static int test_failed_line;
#define CHECK(condition) do { if (!(condition)) { test_failed_line = __LINE__; goto end; } } while (0)

static int ooa_fail_random(void *ctx, uint8_t *out, size_t len)
{
    (void)ctx;
    (void)out;
    (void)len;
    return -1;
}

static void *ooa_fail_allocate(void *ctx, size_t len)
{
    (void)ctx;
    (void)len;
    return NULL;
}

static int ooa_all_zero(const uint8_t *p, size_t len)
{
    uint8_t aggregate = 0;
    size_t i;
    for (i = 0; i < len; i++)
        aggregate |= p[i];
    return aggregate == 0;
}

static int test_level(int level)
{
    const ooa_platform *base = ooa_user_platform();
    ooa_platform fail_rng = *base;
    ooa_platform fail_alloc = *base;
    size_t pk_len = ooa_public_key_size(level);
    size_t sk_len = ooa_secret_key_size(level);
    size_t ct_len = ooa_ciphertext_size(level);
    uint8_t *pk = (uint8_t *)malloc(pk_len);
    uint8_t *sk = (uint8_t *)malloc(sk_len);
    uint8_t *pk2 = (uint8_t *)malloc(pk_len);
    uint8_t *sk2 = (uint8_t *)malloc(sk_len);
    uint8_t *ct = (uint8_t *)malloc(ct_len);
    uint8_t *ct2 = (uint8_t *)malloc(ct_len);
    uint8_t ss[32], ss2[32], ss_bad[32];
    uint8_t seed[64], entropy[32];
    uint8_t saved, saved2;
    int ret = 0;

    fail_rng.random = ooa_fail_random;
    fail_alloc.allocate = ooa_fail_allocate;
    CHECK(pk != NULL && sk != NULL && pk2 != NULL && sk2 != NULL
          && ct != NULL && ct2 != NULL);
    memset(pk, 0xa5, pk_len);
    memset(sk, 0xa5, sk_len);
    CHECK(ooa_keypair(level, pk, pk_len, sk, sk_len, &fail_rng) == OOA_ERR_RNG);
    CHECK(ooa_all_zero(pk, pk_len) && ooa_all_zero(sk, sk_len));
    CHECK(ooa_keypair(level, pk, pk_len, sk, sk_len, base) == OOA_OK);
    CHECK(ooa_encapsulate(level, ct, ct_len, ss, sizeof(ss), pk, pk_len, base)
          == OOA_OK);
    CHECK(ooa_decapsulate(level, ss2, sizeof(ss2), ct, ct_len, sk, sk_len, base)
          == OOA_OK);
    CHECK(memcmp(ss, ss2, sizeof(ss)) == 0);

    CHECK(base->random(base->ctx, seed, sizeof(seed)) == 0);
    CHECK(base->random(base->ctx, entropy, sizeof(entropy)) == 0);
    CHECK(ooa_keypair_derand(level, pk, pk_len, sk, sk_len, seed, base) == OOA_OK);
    CHECK(ooa_keypair_derand(level, pk2, pk_len, sk2, sk_len, seed, base) == OOA_OK);
    CHECK(memcmp(pk, pk2, pk_len) == 0 && memcmp(sk, sk2, sk_len) == 0);
    CHECK(ooa_encapsulate_derand(level, ct, ct_len, ss, sizeof(ss), pk, pk_len,
                                 entropy, base) == OOA_OK);
    CHECK(ooa_encapsulate_derand(level, ct2, ct_len, ss2, sizeof(ss2), pk2, pk_len,
                                 entropy, base) == OOA_OK);
    CHECK(memcmp(ct, ct2, ct_len) == 0 && memcmp(ss, ss2, sizeof(ss)) == 0);

    saved = ct[0];
    ct[0] ^= 1;
    CHECK(ooa_decapsulate(level, ss_bad, sizeof(ss_bad), ct, ct_len, sk, sk_len,
                          base) == OOA_OK);
    CHECK(memcmp(ss_bad, ss, sizeof(ss_bad)) != 0);
    ct[0] = saved;

    saved = pk[0];
    saved2 = pk[1];
    pk[0] = 0xff;
    pk[1] |= 0x0f;
    memset(ct, 0xa5, ct_len);
    memset(ss_bad, 0xa5, sizeof(ss_bad));
    CHECK(ooa_encapsulate_derand(level, ct, ct_len, ss_bad, sizeof(ss_bad),
                                 pk, pk_len, entropy, base) == OOA_ERR_INVALID);
    CHECK(ooa_all_zero(ct, ct_len) && ooa_all_zero(ss_bad, sizeof(ss_bad)));
    pk[0] = saved;
    pk[1] = saved2;
    CHECK(ooa_keypair_derand(level, pk, pk_len, sk, sk_len, seed, base) == OOA_OK);

    sk[sk_len - 64] ^= 1;
    memset(ss_bad, 0xa5, sizeof(ss_bad));
    CHECK(ooa_decapsulate(level, ss_bad, sizeof(ss_bad), ct, ct_len, sk, sk_len,
                          base) == OOA_ERR_INVALID);
    CHECK(ooa_all_zero(ss_bad, sizeof(ss_bad)));
    sk[sk_len - 64] ^= 1;

    CHECK(ooa_keypair(level, pk, pk_len, pk, pk_len, base) == OOA_ERR_INVALID);
    CHECK(ooa_keypair(level, pk, pk_len - 1, sk, sk_len, base) == OOA_ERR_INVALID);
    CHECK(ooa_encapsulate_derand(level, ct, ct_len, ct, 32, pk, pk_len,
                                 entropy, base) == OOA_ERR_INVALID);
    CHECK(ooa_decapsulate(level, ct, 32, ct, ct_len, sk, sk_len, base)
          == OOA_ERR_INVALID);
    CHECK(ooa_decapsulate(level, ss_bad, sizeof(ss_bad), ct, ct_len - 1,
                          sk, sk_len, base) == OOA_ERR_INVALID);
    CHECK(ooa_public_key_size(1) == 0 && ooa_secret_key_size(1) == 0
          && ooa_ciphertext_size(1) == 0 && ooa_shared_secret_size() == 32);

    memset(pk, 0xa5, pk_len);
    memset(sk, 0xa5, sk_len);
    CHECK(ooa_keypair_derand(level, pk, pk_len, sk, sk_len, seed, &fail_rng)
          == OOA_ERR_RNG);
    CHECK(ooa_all_zero(pk, pk_len) && ooa_all_zero(sk, sk_len));
    CHECK(ooa_keypair_derand(level, pk, pk_len, sk, sk_len, seed, &fail_alloc)
          == OOA_ERR_NOMEM);
    CHECK(ooa_all_zero(pk, pk_len) && ooa_all_zero(sk, sk_len));
    memset(ct, 0xa5, ct_len);
    memset(ss_bad, 0xa5, sizeof(ss_bad));
    CHECK(ooa_encapsulate(level, ct, ct_len, ss_bad, sizeof(ss_bad), pk, pk_len,
                          &fail_rng) == OOA_ERR_RNG);
    CHECK(ooa_all_zero(ct, ct_len) && ooa_all_zero(ss_bad, sizeof(ss_bad)));
    CHECK(ooa_encapsulate_derand(level, ct, ct_len, ss_bad, sizeof(ss_bad),
                                 pk, pk_len, entropy, &fail_alloc) == OOA_ERR_NOMEM);
    CHECK(ooa_all_zero(ct, ct_len) && ooa_all_zero(ss_bad, sizeof(ss_bad)));
    CHECK(ooa_decapsulate(level, ss_bad, sizeof(ss_bad), ct, ct_len, sk, sk_len,
                          &fail_alloc) == OOA_ERR_NOMEM);
    CHECK(ooa_all_zero(ss_bad, sizeof(ss_bad)));
    ret = 1;

end:
    free(pk);
    free(sk);
    free(pk2);
    free(sk2);
    free(ct);
    free(ct2);
    return ret;
}

typedef struct ooa_tracker {
    const ooa_platform *base;
    size_t calls;
    size_t fail_at;
    size_t live;
} ooa_tracker;

static void *ooa_track_allocate(void *ctx, size_t len)
{
    ooa_tracker *tracker = (ooa_tracker *)ctx;
    void *ptr;

    if (tracker->calls++ == tracker->fail_at)
        return NULL;
    ptr = tracker->base->allocate(tracker->base->ctx, len);
    if (ptr != NULL)
        tracker->live++;
    return ptr;
}

static void ooa_track_deallocate(void *ctx, void *ptr, size_t len)
{
    ooa_tracker *tracker = (ooa_tracker *)ctx;
    if (ptr != NULL)
        tracker->live--;
    tracker->base->deallocate(tracker->base->ctx, ptr, len);
}

static int test_alloc_failures(void)
{
    ooa_tracker tracker;
    ooa_platform platform;
    int ret = 0;

    memset(&tracker, 0, sizeof(tracker));
    tracker.base = ooa_user_platform();
    platform.ctx = &tracker;
    platform.random = tracker.base->random;
    platform.allocate = ooa_track_allocate;
    platform.deallocate = ooa_track_deallocate;
    for (tracker.fail_at = 0; tracker.fail_at < 512; tracker.fail_at++) {
        int status;
        tracker.calls = 0;
        tracker.live = 0;
        status = ooa_selftest(&platform);
        CHECK(status == OOA_OK || status == OOA_ERR_NOMEM);
        CHECK(tracker.live == 0);
        if (status == OOA_OK)
            return 1;
    }
end:
    return ret;
}

int main(void)
{
    int levels[3] = { OOA_MLKEM512, OOA_MLKEM768, OOA_MLKEM1024 };
    size_t i;

    if (ooa_selftest(ooa_user_platform()) != OOA_OK) {
        fprintf(stderr, "OOA known-answer selftest failed\n");
        return 1;
    }
    if (!test_alloc_failures()) {
        fprintf(stderr, "OOA allocation-failure cleanup failed at test line %d\n",
                test_failed_line);
        return 1;
    }
    for (i = 0; i < 3; i++) {
        if (!test_level(levels[i])) {
            fprintf(stderr, "OOA level %d failed at test line %d\n",
                    levels[i], test_failed_line);
            return 1;
        }
    }
    puts("OOA: ML-KEM-512/768/1024 KAT, roundtrip and failure tests passed");
    return 0;
}
