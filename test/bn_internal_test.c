/*
 * Copyright 1995-2021 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */
#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <ctype.h>

#include <openssl/bn.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/rand.h>
#include "internal/nelem.h"
#include "internal/numbers.h"
#include "testutil.h"
#include "bn_prime.h"
#include "crypto/bn.h"
#include "bn_local.h"

#define RADIX28_TEST_MAX_LIMBS 40

static BN_ULONG radix28_test_word(int i, int pattern, int salt)
{
    uint64_t x = 0x9e3779b97f4a7c15ULL * (uint64_t)(i + 1)
        + 0xbf58476d1ce4e5b9ULL * (uint64_t)(salt + 1);

    switch (pattern) {
    case 0:
        return 0;
    case 1:
        return BN_MASK2;
    case 2:
        return (i & 1) != 0 ? BN_MASK2 : 0;
    case 3:
        return (BN_ULONG)1 << ((i * 28 + salt) % BN_BITS2);
    default:
        x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9ULL;
        x = (x ^ (x >> 27)) * 0x94d049bb133111ebULL;
        return (BN_ULONG)(x ^ (x >> 31)) & BN_MASK2;
    }
}

static int test_bn_radix28(void)
{
    BN_ULONG a[RADIX28_TEST_MAX_LIMBS], b[RADIX28_TEST_MAX_LIMBS];
    BN_ULONG expected[2 * RADIX28_TEST_MAX_LIMBS];
    BN_ULONG actual[2 * RADIX28_TEST_MAX_LIMBS];
    BN_CTX *c = BN_CTX_new();
    int na, nb, pattern, i;

    if (!TEST_ptr(c))
        return 0;

    for (na = 1; na <= RADIX28_TEST_MAX_LIMBS; na++) {
        nb = (na * 13) % RADIX28_TEST_MAX_LIMBS + 1;
        for (pattern = 0; pattern < 5; pattern++) {
            for (i = 0; i < na; i++)
                a[i] = radix28_test_word(i, pattern, na);
            for (i = 0; i < nb; i++)
                b[i] = radix28_test_word(i, pattern, nb + 17);
            memset(expected, 0, sizeof(expected));
            memset(actual, 0xa5, sizeof(actual));
            bn_mul_normal(expected, a, na, b, nb);
            if (!TEST_true(ossl_bn_mul_radix28(actual, na + nb,
                                               a, na, b, nb, c))
                || !TEST_mem_eq(actual, (na + nb) * sizeof(*actual),
                                expected, (na + nb) * sizeof(*expected))) {
                TEST_info("radix28 mismatch: na=%d nb=%d pattern=%d",
                          na, nb, pattern);
                BN_CTX_free(c);
                return 0;
            }
        }
    }
    BN_CTX_free(c);
    return 1;
}

static int test_bn_radix28_aliases(void)
{
    BN_CTX *c = BN_CTX_new();
    BIGNUM *a = BN_new(), *b = BN_new();
    BIGNUM *expected = BN_new(), *out = BN_new();
    int ret = 0;

    if (!TEST_ptr(c) || !TEST_ptr(a) || !TEST_ptr(b)
        || !TEST_ptr(expected) || !TEST_ptr(out)
        || !TEST_true(BN_rand(a, 1024, BN_RAND_TOP_ONE, BN_RAND_BOTTOM_ODD))
        || !TEST_true(BN_rand(b, 777, BN_RAND_TOP_ONE, BN_RAND_BOTTOM_ODD)))
        goto err;
    BN_set_negative(b, 1);

    if (!TEST_true(BN_mul(expected, a, b, c))
        || !TEST_true(BN_copy(out, a))
        || !TEST_true(BN_mul(out, out, b, c))
        || !TEST_BN_eq(out, expected)
        || !TEST_true(BN_copy(out, b))
        || !TEST_true(BN_mul(out, a, out, c))
        || !TEST_BN_eq(out, expected)
        || !TEST_true(BN_sqr(expected, a, c))
        || !TEST_true(BN_copy(out, a))
        || !TEST_true(BN_sqr(out, out, c))
        || !TEST_BN_eq(out, expected))
        goto err;
    ret = 1;
err:
    BN_free(a);
    BN_free(b);
    BN_free(expected);
    BN_free(out);
    BN_CTX_free(c);
    return ret;
}

static BN_CTX *ctx;

static int test_is_prime_enhanced(void)
{
    int ret;
    int status = 0;
    BIGNUM *bn = NULL;

    ret = TEST_ptr(bn = BN_new())
        /* test passing a prime returns the correct status */
        && TEST_true(BN_set_word(bn, 11))
        /* return extra parameters related to composite */
        && TEST_true(ossl_bn_miller_rabin_is_prime(bn, 10, ctx, NULL, 1,
            &status))
        && TEST_int_eq(status, BN_PRIMETEST_PROBABLY_PRIME);
    BN_free(bn);
    return ret;
}

static int composites[] = {
    9, 21, 77, 81, 265
};

static int test_is_composite_enhanced(int id)
{
    int ret;
    int status = 0;
    BIGNUM *bn = NULL;

    ret = TEST_ptr(bn = BN_new())
        /* negative tests for different composite numbers */
        && TEST_true(BN_set_word(bn, composites[id]))
        && TEST_true(ossl_bn_miller_rabin_is_prime(bn, 10, ctx, NULL, 1,
            &status))
        && TEST_int_ne(status, BN_PRIMETEST_PROBABLY_PRIME);

    BN_free(bn);
    return ret;
}

/* Test that multiplying all the small primes from 3 to 751 equals a constant.
 * This test is mainly used to test that both 32 and 64 bit are correct.
 */
static int test_bn_small_factors(void)
{
    int ret = 0, i;
    BIGNUM *b = NULL;

    if (!(TEST_ptr(b = BN_new()) && TEST_true(BN_set_word(b, 3))))
        goto err;

    for (i = 1; i < NUMPRIMES; i++) {
        prime_t p = primes[i];
        if (p > 3 && p <= 751 && !BN_mul_word(b, p))
            goto err;
        if (p > 751)
            break;
    }
    ret = TEST_BN_eq(ossl_bn_get0_small_factors(), b);
err:
    BN_free(b);
    return ret;
}

int setup_tests(void)
{
    if (!TEST_ptr(ctx = BN_CTX_new()))
        return 0;

    ADD_TEST(test_is_prime_enhanced);
    ADD_ALL_TESTS(test_is_composite_enhanced, (int)OSSL_NELEM(composites));
    ADD_TEST(test_bn_small_factors);
    ADD_TEST(test_bn_radix28);
    ADD_TEST(test_bn_radix28_aliases);

    return 1;
}

void cleanup_tests(void)
{
    BN_CTX_free(ctx);
}
