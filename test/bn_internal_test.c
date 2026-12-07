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

static int radix28_set_limbs(BIGNUM *v, const BN_ULONG *words, int n)
{
    if (bn_wexpand(v, n) == NULL)
        return 0;
    if (n > 0)
        memcpy(v->d, words, (size_t)n * sizeof(*words));
    v->top = n;
    v->neg = 0;
    bn_correct_top(v);
    return 1;
}

static int test_bn_radix28_addsub_div(void)
{
    BN_ULONG aw[RADIX28_TEST_MAX_LIMBS], bw[RADIX28_TEST_MAX_LIMBS];
    BN_CTX *c = BN_CTX_new();
    BIGNUM *a = BN_new(), *b = BN_new(), *x = BN_new(), *y = BN_new();
    BIGNUM *q1 = BN_new(), *r1 = BN_new(), *q2 = BN_new(), *r2 = BN_new();
    int na, nb, pattern, i, ret = 0;

    if (!TEST_ptr(c) || !TEST_ptr(a) || !TEST_ptr(b) || !TEST_ptr(x)
        || !TEST_ptr(y) || !TEST_ptr(q1) || !TEST_ptr(r1) || !TEST_ptr(q2)
        || !TEST_ptr(r2))
        goto err;

    for (na = 1; na <= RADIX28_TEST_MAX_LIMBS; na++) {
        nb = (na * 13) % RADIX28_TEST_MAX_LIMBS + 1;
        for (pattern = 0; pattern < 5; pattern++) {
            BIGNUM *aa = a, *bb = b;

            for (i = 0; i < na; i++)
                aw[i] = radix28_test_word(i, pattern, na);
            for (i = 0; i < nb; i++)
                bw[i] = radix28_test_word(i, pattern, nb + 19);
            if (!TEST_true(radix28_set_limbs(a, aw, na))
                || !TEST_true(radix28_set_limbs(b, bw, nb))
                || !TEST_true(ossl_bn_uadd_reference(x, a, b))
                || !TEST_true(BN_uadd(y, a, b))
                || !TEST_BN_eq(x, y))
                goto err;
            if (!TEST_true(BN_copy(y, a))
                || !TEST_true(BN_uadd(y, y, b))
                || !TEST_BN_eq(x, y)
                || !TEST_true(BN_copy(y, b))
                || !TEST_true(BN_uadd(y, a, y))
                || !TEST_BN_eq(x, y))
                goto err;

            if (BN_ucmp(aa, bb) < 0) {
                aa = b;
                bb = a;
            }
            if (!TEST_true(ossl_bn_usub_reference(x, aa, bb))
                || !TEST_true(BN_usub(y, aa, bb))
                || !TEST_BN_eq(x, y)
                || !TEST_true(BN_copy(y, aa))
                || !TEST_true(BN_usub(y, y, bb))
                || !TEST_BN_eq(x, y)) {
                TEST_info("add/sub mismatch: na=%d nb=%d pattern=%d",
                          na, nb, pattern);
                goto err;
            }
        }
    }

    for (na = 1; na <= 12; na++) {
        nb = (na * 7) % 12 + 1;
        for (pattern = 0; pattern < 5; pattern++) {
            for (i = 0; i < na; i++)
                aw[i] = radix28_test_word(i, pattern, na + 31);
            for (i = 0; i < nb; i++)
                bw[i] = radix28_test_word(i, pattern, nb + 47);
            bw[nb - 1] |= 1;
            if (!TEST_true(radix28_set_limbs(a, aw, na))
                || !TEST_true(radix28_set_limbs(b, bw, nb)))
                goto err;
            a->neg = pattern & 1;
            b->neg = (pattern >> 1) & 1;

            if (!TEST_true(bn_div_fixed_top(q1, r1, a, b, c))
                || !TEST_true(bn_div_fixed_top_reference(q2, r2, a, b, c))
                || !TEST_int_eq(q1->top, q2->top)
                || !TEST_int_eq(r1->top, r2->top)
                || !TEST_int_eq(q1->neg, q2->neg)
                || !TEST_int_eq(r1->neg, r2->neg)
                || !TEST_mem_eq(q1->d, (size_t)q1->top * sizeof(*q1->d),
                                q2->d, (size_t)q2->top * sizeof(*q2->d))
                || !TEST_mem_eq(r1->d, (size_t)r1->top * sizeof(*r1->d),
                                r2->d, (size_t)r2->top * sizeof(*r2->d))
                || !TEST_true(BN_div(q1, r1, a, b, c))) {
                TEST_info("division mismatch: na=%d nb=%d pattern=%d",
                          na, nb, pattern);
                fprintf(stderr, "num=");
                BN_print_fp(stderr, a);
                fprintf(stderr, "\ndivisor=");
                BN_print_fp(stderr, b);
                fprintf(stderr, "\n");
                goto err;
            }
            bn_correct_top(q2);
            bn_correct_top(r2);
            if (!TEST_BN_eq(q1, q2) || !TEST_BN_eq(r1, r2))
                goto err;

            if (!TEST_true(BN_copy(x, a))
                || !TEST_true(BN_div(x, y, x, b, c))
                || !TEST_BN_eq(x, q1) || !TEST_BN_eq(y, r1)
                || !TEST_true(BN_copy(y, b))
                || !TEST_true(BN_div(x, y, a, y, c))
                || !TEST_BN_eq(x, q1) || !TEST_BN_eq(y, r1)) {
                TEST_info("division alias mismatch: na=%d nb=%d pattern=%d",
                          na, nb, pattern);
                goto err;
            }
        }
    }
    ret = 1;
err:
    BN_free(a);
    BN_free(b);
    BN_free(x);
    BN_free(y);
    BN_free(q1);
    BN_free(r1);
    BN_free(q2);
    BN_free(r2);
    BN_CTX_free(c);
    return ret;
}

static int test_bn_radix28_mod_addsub(void)
{
    BN_ULONG aw[12], bw[12], mw[12];
    BIGNUM *a = BN_new(), *b = BN_new(), *m = BN_new();
    BIGNUM *x = BN_new(), *y = BN_new();
    int mt, pattern, i, ret = 0;

    if (!TEST_ptr(a) || !TEST_ptr(b) || !TEST_ptr(m)
        || !TEST_ptr(x) || !TEST_ptr(y))
        goto err;

    for (mt = 1; mt <= 12; mt++) {
        for (pattern = 0; pattern < 5; pattern++) {
            for (i = 0; i < mt; i++) {
                aw[i] = radix28_test_word(i, pattern, mt + 61)
                    & (BN_MASK2 >> 1);
                bw[i] = radix28_test_word(i, pattern, mt + 79)
                    & (BN_MASK2 >> 1);
                mw[i] = radix28_test_word(i, pattern, mt + 97);
            }
            mw[mt - 1] |= (BN_ULONG)1 << (BN_BITS2 - 1);
            if (!TEST_true(radix28_set_limbs(a, aw, mt))
                || !TEST_true(radix28_set_limbs(b, bw, mt))
                || !TEST_true(radix28_set_limbs(m, mw, mt))
                || !TEST_true(bn_mod_add_fixed_top_reference(x, a, b, m))
                || !TEST_true(bn_mod_add_fixed_top(y, a, b, m))
                || !TEST_int_eq(x->top, y->top)
                || !TEST_int_eq(x->neg, y->neg)
                || !TEST_mem_eq(x->d, (size_t)x->top * sizeof(*x->d),
                                y->d, (size_t)y->top * sizeof(*y->d)))
                goto err;
            if (!TEST_true(BN_copy(y, a))
                || !TEST_true(bn_mod_add_fixed_top(y, y, b, m))
                || !TEST_mem_eq(x->d, (size_t)x->top * sizeof(*x->d),
                                y->d, (size_t)y->top * sizeof(*y->d))
                || !TEST_true(BN_copy(y, b))
                || !TEST_true(bn_mod_add_fixed_top(y, a, y, m))
                || !TEST_mem_eq(x->d, (size_t)x->top * sizeof(*x->d),
                                y->d, (size_t)y->top * sizeof(*y->d)))
                goto err;
            bn_correct_top(x);
            if (!TEST_true(BN_mod_add_quick(y, a, b, m))
                || !TEST_BN_eq(x, y))
                goto err;

            if (!TEST_true(bn_mod_sub_fixed_top_reference(x, a, b, m))
                || !TEST_true(bn_mod_sub_fixed_top(y, a, b, m))
                || !TEST_int_eq(x->top, y->top)
                || !TEST_int_eq(x->neg, y->neg)
                || !TEST_mem_eq(x->d, (size_t)x->top * sizeof(*x->d),
                                y->d, (size_t)y->top * sizeof(*y->d)))
                goto err;
            if (!TEST_true(BN_copy(y, a))
                || !TEST_true(bn_mod_sub_fixed_top(y, y, b, m))
                || !TEST_mem_eq(x->d, (size_t)x->top * sizeof(*x->d),
                                y->d, (size_t)y->top * sizeof(*y->d))
                || !TEST_true(BN_copy(y, b))
                || !TEST_true(bn_mod_sub_fixed_top(y, a, y, m))
                || !TEST_mem_eq(x->d, (size_t)x->top * sizeof(*x->d),
                                y->d, (size_t)y->top * sizeof(*y->d)))
                goto err;
            bn_correct_top(x);
            if (!TEST_true(BN_mod_sub_quick(y, a, b, m))
                || !TEST_BN_eq(x, y))
                goto err;

            if (!TEST_true(bn_wexpand(a, mt + 1)))
                goto err;
            a->d[mt] = 0;
            a->top = mt + 1;
            a->flags |= BN_FLG_FIXED_TOP;
            if (!TEST_true(bn_mod_add_fixed_top_reference(x, a, b, m))
                || !TEST_true(bn_mod_add_fixed_top(y, a, b, m))
                || !TEST_mem_eq(x->d, (size_t)x->top * sizeof(*x->d),
                                y->d, (size_t)y->top * sizeof(*y->d))
                || !TEST_true(bn_mod_sub_fixed_top_reference(x, a, b, m))
                || !TEST_true(bn_mod_sub_fixed_top(y, a, b, m))
                || !TEST_mem_eq(x->d, (size_t)x->top * sizeof(*x->d),
                                y->d, (size_t)y->top * sizeof(*y->d))) {
                TEST_info("padded modular mismatch: top=%d pattern=%d",
                          mt, pattern);
                goto err;
            }
        }
    }
    ret = 1;
err:
    BN_free(a);
    BN_free(b);
    BN_free(m);
    BN_free(x);
    BN_free(y);
    return ret;
}

static int test_bn_radix28_shifts(void)
{
    static const int shifts[] = {
        0, 1, 27, 28, 29, BN_BITS2 - 1, BN_BITS2, BN_BITS2 + 1,
        2 * BN_BITS2 + 3, 12 * BN_BITS2
    };
    BN_ULONG aw[12];
    BIGNUM *a = BN_new(), *x = BN_new(), *y = BN_new();
    int at, pattern, i;
    size_t s;
    int ret = 0;

    if (!TEST_ptr(a) || !TEST_ptr(x) || !TEST_ptr(y))
        goto err;
    for (at = 0; at <= 8; at++) {
        for (pattern = 0; pattern < 5; pattern++) {
            for (i = 0; i < at; i++)
                aw[i] = radix28_test_word(i, pattern, at + 113);
            if (!TEST_true(radix28_set_limbs(a, aw, at)))
                goto err;
            a->neg = pattern & 1;
            for (s = 0; s < OSSL_NELEM(shifts); s++) {
                int n = shifts[s];

                if (!TEST_true(bn_lshift_fixed_top(x, a, n))
                    || !TEST_true(bn_lshift_fixed_top_reference(y, a, n))
                    || !TEST_int_eq(x->top, y->top)
                    || !TEST_int_eq(x->neg, y->neg)
                    || !TEST_int_eq(x->flags & BN_FLG_FIXED_TOP,
                                    y->flags & BN_FLG_FIXED_TOP)
                    || !TEST_mem_eq(x->d, (size_t)x->top * sizeof(*x->d),
                                    y->d, (size_t)y->top * sizeof(*y->d))
                    || !TEST_true(BN_copy(x, a))
                    || !TEST_true(bn_lshift_fixed_top(x, x, n))
                    || !TEST_mem_eq(x->d, (size_t)x->top * sizeof(*x->d),
                                    y->d, (size_t)y->top * sizeof(*y->d))) {
                    TEST_info("left shift mismatch: top=%d shift=%d pattern=%d",
                              at, n, pattern);
                    goto err;
                }
                bn_correct_top(y);
                if (!TEST_true(BN_lshift(x, a, n)) || !TEST_BN_eq(x, y))
                    goto err;

                if (!TEST_true(bn_rshift_fixed_top(x, a, n))
                    || !TEST_true(bn_rshift_fixed_top_reference(y, a, n))
                    || !TEST_int_eq(x->top, y->top)
                    || !TEST_int_eq(x->neg, y->neg)
                    || !TEST_int_eq(x->flags & BN_FLG_FIXED_TOP,
                                    y->flags & BN_FLG_FIXED_TOP)
                    || !TEST_mem_eq(x->d, (size_t)x->top * sizeof(*x->d),
                                    y->d, (size_t)y->top * sizeof(*y->d))
                    || !TEST_true(BN_copy(x, a))
                    || !TEST_true(bn_rshift_fixed_top(x, x, n))
                    || !TEST_mem_eq(x->d, (size_t)x->top * sizeof(*x->d),
                                    y->d, (size_t)y->top * sizeof(*y->d))) {
                    TEST_info("right shift mismatch: top=%d shift=%d pattern=%d",
                              at, n, pattern);
                    goto err;
                }
                bn_correct_top(y);
                if (!TEST_true(BN_rshift(x, a, n)) || !TEST_BN_eq(x, y))
                    goto err;
            }
        }
    }
    ret = 1;
err:
    BN_free(a);
    BN_free(x);
    BN_free(y);
    return ret;
}

static int test_bn_radix28_montgomery(void)
{
    BN_CTX *ctx = BN_CTX_new();
    BN_MONT_CTX *mont = BN_MONT_CTX_new();
    BIGNUM *n = BN_new(), *x = BN_new(), *y = BN_new(), *a = BN_new();
    BIGNUM *r1 = BN_new(), *r2 = BN_new(), *out1 = BN_new(), *out2 = BN_new();
    BIGNUM *alias = BN_new(), *expected = BN_new(), *xm = BN_new(), *ym = BN_new();
    int nl, iteration, i, ret = 0;

    if (!TEST_ptr(ctx) || !TEST_ptr(mont) || !TEST_ptr(n) || !TEST_ptr(x)
        || !TEST_ptr(y) || !TEST_ptr(a) || !TEST_ptr(r1) || !TEST_ptr(r2)
        || !TEST_ptr(out1) || !TEST_ptr(out2) || !TEST_ptr(alias)
        || !TEST_ptr(expected) || !TEST_ptr(xm) || !TEST_ptr(ym))
        goto err;
    for (nl = 1; nl <= 8; nl++) {
        if (!TEST_true(BN_rand(n, nl * BN_BITS2, BN_RAND_TOP_ONE,
                               BN_RAND_BOTTOM_ODD))
            || !TEST_true(BN_MONT_CTX_set(mont, n, ctx)))
            goto err;
        for (iteration = 0; iteration < 24; iteration++) {
            if (!TEST_true(BN_rand_range(x, n)) || !TEST_true(BN_rand_range(y, n)))
                goto err;
            if (iteration == 0)
                BN_zero(x);
            else if (iteration == 1 && (!TEST_true(BN_copy(x, n))
                                        || !TEST_true(BN_sub_word(x, 1))))
                goto err;
            if (!TEST_true(bn_mul_fixed_top(a, x, y, ctx))
                || !TEST_true(BN_copy(r1, a)) || !TEST_true(BN_copy(r2, a))
                || !TEST_true(BN_copy(alias, a)))
                goto err;
            if (iteration & 1) {
                r1->neg = r2->neg = alias->neg = 1;
            }
            if (!TEST_true(ossl_bn_from_mont_word_reference(out1, r1, mont))
                || !TEST_true(ossl_bn_from_mont_radix28(out2, r2, mont))
                || !TEST_int_eq(out1->top, nl) || !TEST_int_eq(out2->top, nl)
                || !TEST_int_eq(out1->neg, out2->neg)
                || !TEST_int_eq(BN_get_flags(out2, BN_FLG_FIXED_TOP),
                                           BN_FLG_FIXED_TOP)) {
                TEST_info("Montgomery status mismatch: words=%d iteration=%d",
                          nl, iteration);
                goto err;
            }
            for (i = 0; i < nl; i++)
                if (!TEST_uint64_t_eq(out1->d[i], out2->d[i])) {
                    TEST_info("Montgomery limb mismatch: words=%d iteration=%d limb=%d",
                              nl, iteration, i);
                    goto err;
                }
            if (!TEST_true(bn_from_mont_fixed_top(alias, alias, mont, ctx))
                || !TEST_BN_eq(alias, out2))
                goto err;
            if (!(iteration & 1)) {
                if (!TEST_true(BN_to_montgomery(xm, x, mont, ctx))
                    || !TEST_true(BN_to_montgomery(ym, y, mont, ctx))
                    || !TEST_true(BN_mod_mul_montgomery(out2, xm, ym, mont, ctx))
                    || !TEST_true(BN_from_montgomery(out2, out2, mont, ctx))
                    || !TEST_true(BN_mod_mul(expected, x, y, n, ctx))
                    || !TEST_BN_eq(out2, expected)) {
                    TEST_info("public Montgomery mismatch: words=%d iteration=%d",
                              nl, iteration);
                    goto err;
                }
            }
        }
        if (!TEST_true(BN_set_word(y, 0x10001))
            || !TEST_true(BN_mod_exp_mont_consttime(out1, x, y, n, ctx, mont))
            || !TEST_true(BN_mod_exp_simple(out2, x, y, n, ctx))
            || !TEST_BN_eq(out1, out2)) {
            TEST_info("constant-time exponent mismatch: words=%d", nl);
            goto err;
        }
        if (!TEST_true(ossl_bn_mod_exp_mont_word_reference(
                           out1, x->top > 0 ? x->d[0] : 0, y, n, ctx, NULL))
            || !TEST_true(BN_mod_exp_mont_word(
                              out2, x->top > 0 ? x->d[0] : 0, y, n, ctx, NULL))
            || !TEST_BN_eq(out1, out2)) {
            TEST_info("word exponent mismatch: words=%d", nl);
            goto err;
        }
    }
    ret = 1;
err:
    BN_CTX_free(ctx);
    BN_MONT_CTX_free(mont);
    BN_free(n);
    BN_free(x);
    BN_free(y);
    BN_free(a);
    BN_free(r1);
    BN_free(r2);
    BN_free(out1);
    BN_free(out2);
    BN_free(alias);
    BN_free(expected);
    BN_free(xm);
    BN_free(ym);
    return ret;
}

static int test_bn_word_exp_zero_context(void)
{
    BIGNUM *n = BN_new(), *p = BN_new(), *r = BN_new();
    int ret = 0;

    if (!TEST_ptr(n) || !TEST_ptr(p) || !TEST_ptr(r))
        goto err;
    BN_zero(p);
    if (!TEST_true(BN_set_word(n, 101))
        || !TEST_true(BN_mod_exp_mont_word(r, 5, p, n, NULL, NULL))
        || !TEST_true(BN_is_one(r)) || !TEST_true(BN_set_word(p, 3))
        || !TEST_true(BN_mod_exp_mont_word(r, 0, p, n, NULL, NULL))
        || !TEST_true(BN_is_zero(r)) || !TEST_true(BN_set_word(n, 100))
        || !TEST_false(BN_mod_exp_mont_word(r, 5, p, n, NULL, NULL)))
        goto err;
    ret = 1;
err:
    BN_free(n);
    BN_free(p);
    BN_free(r);
    return ret;
}

static int test_bn_radix28_gf2m(void)
{
    static const int degrees[] = { 8, 31, 32, 33, 63, 64, 65, 127, 128, 131, 163, 193 };
    BN_CTX *ctx = BN_CTX_new();
    BIGNUM *a = BN_new(), *b = BN_new(), *x = BN_new(), *y = BN_new();
    BIGNUM *z = BN_new(), *poly = BN_new();
    size_t d;
    int iteration, p[4], ret = 0;

    if (!TEST_ptr(ctx) || !TEST_ptr(a) || !TEST_ptr(b) || !TEST_ptr(x)
        || !TEST_ptr(y) || !TEST_ptr(z) || !TEST_ptr(poly))
        goto err;
    for (d = 0; d < OSSL_NELEM(degrees); d++) {
        p[0] = degrees[d];
        p[1] = degrees[d] / 3;
        p[2] = 0;
        p[3] = -1;
        if (!TEST_true(BN_GF2m_arr2poly(p, poly)))
            goto err;
        for (iteration = 0; iteration < 12; iteration++) {
            if (!TEST_true(BN_rand(a, 2 * degrees[d] + 17, BN_RAND_TOP_ANY,
                               BN_RAND_BOTTOM_ANY))
                || !TEST_true(BN_rand(b, 2 * degrees[d] + 9, BN_RAND_TOP_ANY,
                                BN_RAND_BOTTOM_ANY)))
                goto err;
            if (iteration == 0)
                BN_zero(a);
            if (!TEST_true(ossl_bn_gf2m_add_reference(x, a, b))
                || !TEST_true(BN_GF2m_add(y, a, b)) || !TEST_BN_eq(x, y)
                || !TEST_true(ossl_bn_gf2m_mod_reference(x, a, p))
                || !TEST_true(BN_GF2m_mod_arr(y, a, p)) || !TEST_BN_eq(x, y)
                || !TEST_true(BN_copy(z, a)) || !TEST_true(BN_GF2m_mod_arr(z, z, p))
                || !TEST_BN_eq(z, y) || !TEST_true(BN_copy(a, y))
                || !TEST_true(BN_GF2m_mod_arr(b, b, p))
                || !TEST_true(ossl_bn_gf2m_mul_reference(x, a, b, p, ctx))
                || !TEST_true(BN_GF2m_mod_mul_arr(y, a, b, p, ctx))
                || !TEST_BN_eq(x, y)
                || !TEST_true(BN_GF2m_mod_mul(z, a, b, poly, ctx))
                || !TEST_BN_eq(z, y)
                || !TEST_true(BN_copy(z, a))
                || !TEST_true(BN_GF2m_mod_mul_arr(z, z, b, p, ctx))
                || !TEST_BN_eq(z, y)
                || !TEST_true(ossl_bn_gf2m_sqr_reference(x, a, p, ctx))
                || !TEST_true(BN_GF2m_mod_sqr_arr(y, a, p, ctx))
                || !TEST_BN_eq(x, y)) {
                TEST_info("GF2m mismatch: degree=%d iteration=%d",
                          degrees[d], iteration);
                goto err;
            }
        }
    }
    ret = 1;
err:
    BN_CTX_free(ctx);
    BN_free(a);
    BN_free(b);
    BN_free(x);
    BN_free(y);
    BN_free(z);
    BN_free(poly);
    return ret;
}

static int test_bn_radix28_nist(void)
{
    typedef int (*nist_mod_fn)(BIGNUM *, const BIGNUM *, const BIGNUM *, BN_CTX *);
    static const nist_mod_fn reference[] = {
        ossl_bn_nist_mod_192_reference, ossl_bn_nist_mod_224_reference,
        ossl_bn_nist_mod_256_reference, ossl_bn_nist_mod_384_reference,
        ossl_bn_nist_mod_521_reference
    };
    static const nist_mod_fn current[] = {
        BN_nist_mod_192, BN_nist_mod_224, BN_nist_mod_256,
        BN_nist_mod_384, BN_nist_mod_521
    };
    static const int bits[] = { 192, 224, 256, 384, 521 };
    BN_CTX *ctx = BN_CTX_new();
    BIGNUM *a = BN_new(), *x = BN_new(), *y = BN_new(), *z = BN_new();
    const BIGNUM *field;
    size_t f;
    int iteration, ret = 0;

    if (!TEST_ptr(ctx) || !TEST_ptr(a) || !TEST_ptr(x) || !TEST_ptr(y)
        || !TEST_ptr(z))
        goto err;
    for (f = 0; f < OSSL_NELEM(bits); f++) {
        switch (bits[f]) {
        case 192:
            field = BN_get0_nist_prime_192();
            break;
        case 224:
            field = BN_get0_nist_prime_224();
            break;
        case 256:
            field = BN_get0_nist_prime_256();
            break;
        case 384:
            field = BN_get0_nist_prime_384();
            break;
        default:
            field = BN_get0_nist_prime_521();
            break;
        }
        for (iteration = 0; iteration < 12; iteration++) {
            if (!TEST_true(BN_rand(a, 2 * bits[f] - 2, BN_RAND_TOP_ANY,
                               BN_RAND_BOTTOM_ANY)))
                goto err;
            if (iteration == 0)
                BN_zero(a);
            else if (iteration == 1 && !TEST_true(BN_copy(a, field)))
                goto err;
            if (iteration == 2)
                BN_set_negative(a, 1);
            if (!TEST_true(reference[f](x, a, field, ctx))
                || !TEST_true(current[f](y, a, field, ctx))
                || !TEST_BN_eq(x, y) || !TEST_true(BN_copy(z, a))
                || !TEST_true(current[f](z, z, field, ctx))
                || !TEST_BN_eq(z, y)) {
                TEST_info("NIST reduction mismatch: bits=%d iteration=%d",
                          bits[f], iteration);
                goto err;
            }
        }
    }
    ret = 1;
err:
    BN_CTX_free(ctx);
    BN_free(a);
    BN_free(x);
    BN_free(y);
    BN_free(z);
    return ret;
}

static int test_bn_radix28_words(void)
{
    static const BN_ULONG words[] = {
        0, 1, 2, 3, 0x10000001,
        (BN_ULONG)1 << (BN_BITS2 - 1), BN_MASK2
    };
    BN_ULONG aw[12], rx, ry;
    BIGNUM *a = BN_new(), *x = BN_new(), *y = BN_new();
    int at, pattern, i, ret = 0;
    size_t s;

    if (!TEST_ptr(a) || !TEST_ptr(x) || !TEST_ptr(y))
        goto err;
    for (at = 0; at <= 8; at++) {
        for (pattern = 0; pattern < 5; pattern++) {
            for (i = 0; i < at; i++)
                aw[i] = radix28_test_word(i, pattern, at + 137);
            if (!TEST_true(radix28_set_limbs(a, aw, at)))
                goto err;
            a->neg = at != 0 ? pattern & 1 : 0;
            for (s = 0; s < OSSL_NELEM(words); s++) {
                BN_ULONG w = words[s];

                if (!TEST_true(BN_copy(x, a)) || !TEST_true(BN_copy(y, a))
                    || !TEST_true(ossl_bn_add_word_reference(x, w))
                    || !TEST_true(BN_add_word(y, w))
                    || !TEST_BN_eq(x, y) || !TEST_int_eq(x->neg, y->neg)
                    || !TEST_true(BN_copy(x, a)) || !TEST_true(BN_copy(y, a))
                    || !TEST_true(ossl_bn_sub_word_reference(x, w))
                    || !TEST_true(BN_sub_word(y, w))
                    || !TEST_BN_eq(x, y) || !TEST_int_eq(x->neg, y->neg)
                    || !TEST_true(BN_copy(x, a)) || !TEST_true(BN_copy(y, a))
                    || !TEST_true(ossl_bn_mul_word_reference(x, w))
                    || !TEST_true(BN_mul_word(y, w))
                    || !TEST_BN_eq(x, y) || !TEST_int_eq(x->neg, y->neg)) {
                    TEST_info("word arithmetic mismatch: top=%d pattern=%d index=%d",
                              at, pattern, (int)s);
                    goto err;
                }
                if (!TEST_true(BN_copy(x, a)) || !TEST_true(BN_copy(y, a)))
                    goto err;
                rx = ossl_bn_div_word_reference(x, w);
                ry = BN_div_word(y, w);
                if (!TEST_uint64_t_eq(rx, ry) || !TEST_BN_eq(x, y)
                    || !TEST_int_eq(x->neg, y->neg)
                    || !TEST_uint64_t_eq(ossl_bn_mod_word_reference(a, w),
                                         BN_mod_word(a, w))) {
                    TEST_info("word division mismatch: top=%d pattern=%d index=%d",
                              at, pattern, (int)s);
                    goto err;
                }
            }
        }
    }
    ret = 1;
err:
    BN_free(a);
    BN_free(x);
    BN_free(y);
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
    ADD_TEST(test_bn_radix28_addsub_div);
    ADD_TEST(test_bn_radix28_mod_addsub);
    ADD_TEST(test_bn_radix28_shifts);
    ADD_TEST(test_bn_radix28_words);
    ADD_TEST(test_bn_radix28_montgomery);
    ADD_TEST(test_bn_word_exp_zero_context);
    ADD_TEST(test_bn_radix28_gf2m);
    ADD_TEST(test_bn_radix28_nist);

    return 1;
}

void cleanup_tests(void)
{
    BN_CTX_free(ctx);
}
