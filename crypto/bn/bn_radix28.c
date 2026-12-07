/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#include <stdint.h>
#include "internal/cryptlib.h"
#include "bn_local.h"

#define OSSL_BN_RADIX28_BITS 28
#define OSSL_BN_RADIX28_MASK ((((BN_ULONG)1) << OSSL_BN_RADIX28_BITS) - 1)

static int radix28_digit_count(int limbs, size_t *count)
{
    size_t bits;

    if (limbs <= 0
        || (size_t)limbs > (SIZE_MAX - (OSSL_BN_RADIX28_BITS - 1)) / BN_BITS2)
        return 0;
    bits = (size_t)limbs * BN_BITS2;
    *count = (bits + OSSL_BN_RADIX28_BITS - 1) / OSSL_BN_RADIX28_BITS;
    return *count <= INT_MAX;
}

static void radix28_import(BN_ULONG *dst, size_t ndigits,
                           const BN_ULONG *src, int nlimbs)
{
    size_t k;

    for (k = 0; k < ndigits; k++) {
        size_t bit = k * OSSL_BN_RADIX28_BITS;
        size_t limb = bit / BN_BITS2;
        unsigned int offset = (unsigned int)(bit % BN_BITS2);
        uint64_t value = 0;

        if (limb < (size_t)nlimbs) {
            value = (uint64_t)src[limb] >> offset;
            if (offset + OSSL_BN_RADIX28_BITS > BN_BITS2
                && limb + 1 < (size_t)nlimbs)
                value |= (uint64_t)src[limb + 1] << (BN_BITS2 - offset);
        }
        dst[k] = (BN_ULONG)value & OSSL_BN_RADIX28_MASK;
    }
}

static int radix28_export(BN_ULONG *dst, int nlimbs,
                          const BN_ULONG *src, size_t ndigits)
{
    size_t k;

    memset(dst, 0, (size_t)nlimbs * sizeof(*dst));
    for (k = 0; k < ndigits; k++) {
        size_t bit = k * OSSL_BN_RADIX28_BITS;
        size_t limb = bit / BN_BITS2;
        unsigned int offset = (unsigned int)(bit % BN_BITS2);
        BN_ULONG high;

        if (limb >= (size_t)nlimbs) {
            if (src[k] != 0)
                return 0;
            continue;
        }
        dst[limb] |= (BN_ULONG)((uint64_t)src[k] << offset) & BN_MASK2;
        if (offset + OSSL_BN_RADIX28_BITS <= BN_BITS2)
            continue;
        high = (BN_ULONG)((uint64_t)src[k] >> (BN_BITS2 - offset));
        if (limb + 1 >= (size_t)nlimbs) {
            if (high != 0)
                return 0;
        } else {
            dst[limb + 1] |= high;
        }
    }
    return 1;
}

/*
 * Multiply canonical OpenSSL limbs through a normalized radix-2^28 domain.
 * Each digit occupies one BN_ULONG but only its low 28 bits are significant.
 * The output may alias either input: both inputs are imported before export.
 */
int ossl_bn_mul_radix28(BN_ULONG *r, int rn,
                        const BN_ULONG *a, int na,
                        const BN_ULONG *b, int nb, BN_CTX *ctx)
{
    BIGNUM *ad = NULL, *bd = NULL, *rd = NULL;
    size_t an, bn, rn28;
    size_t i, j;
    int ret = 0;

    if (r == NULL || a == NULL || b == NULL || ctx == NULL
        || na <= 0 || nb <= 0 || na > INT_MAX - nb || rn != na + nb
        || !radix28_digit_count(na, &an) || !radix28_digit_count(nb, &bn)
        || an > (size_t)INT_MAX - bn)
        return 0;
    rn28 = an + bn;

    BN_CTX_start(ctx);
    ad = BN_CTX_get(ctx);
    bd = BN_CTX_get(ctx);
    rd = BN_CTX_get(ctx);
    if (ad == NULL || bd == NULL || rd == NULL
        || bn_wexpand(ad, (int)an) == NULL
        || bn_wexpand(bd, (int)bn) == NULL
        || bn_wexpand(rd, (int)rn28) == NULL)
        goto end;

    radix28_import(ad->d, an, a, na);
    radix28_import(bd->d, bn, b, nb);
    memset(rd->d, 0, rn28 * sizeof(*rd->d));

    for (i = 0; i < an; i++) {
        uint64_t carry = 0;

        for (j = 0; j < bn; j++) {
            uint64_t t = (uint64_t)ad->d[i] * bd->d[j]
                + rd->d[i + j] + carry;

            rd->d[i + j] = (BN_ULONG)t & OSSL_BN_RADIX28_MASK;
            carry = t >> OSSL_BN_RADIX28_BITS;
        }
        rd->d[i + bn] = (BN_ULONG)carry;
    }

    if (!radix28_export(r, rn, rd->d, rn28)) {
        ERR_raise(ERR_LIB_BN, BN_R_BIGNUM_TOO_LONG);
        goto end;
    }
    ret = 1;

end:
    if (ad != NULL && ad->d != NULL)
        OPENSSL_cleanse(ad->d, (size_t)ad->dmax * sizeof(*ad->d));
    if (bd != NULL && bd->d != NULL)
        OPENSSL_cleanse(bd->d, (size_t)bd->dmax * sizeof(*bd->d));
    if (rd != NULL && rd->d != NULL)
        OPENSSL_cleanse(rd->d, (size_t)rd->dmax * sizeof(*rd->d));
    BN_CTX_end(ctx);
    return ret;
}

static void radix28_clear(BIGNUM *v)
{
    if (v != NULL && v->d != NULL)
        OPENSSL_cleanse(v->d, (size_t)v->dmax * sizeof(*v->d));
}

static int radix28_addsub(BIGNUM *r, const BIGNUM *a, const BIGNUM *b,
                          int subtract)
{
    BN_ULONG *ad = NULL, *bd = NULL, *rd = NULL;
    size_t ndigits, rn28, i;
    int atop, btop, rn, ret = 0;

    if (r == NULL || a == NULL || b == NULL)
        return 0;
    atop = a->top;
    btop = b->top;
    if (atop < 0 || btop < 0 || (subtract && atop < btop)) {
        ERR_raise(ERR_LIB_BN, BN_R_ARG2_LT_ARG3);
        return 0;
    }
    if (atop == 0 && btop == 0) {
        BN_zero(r);
        return 1;
    }

    rn = subtract ? atop : (atop > btop ? atop : btop);
    if (!subtract && rn == INT_MAX)
        return 0;
    if (!subtract)
        rn++;
    if (!radix28_digit_count(subtract ? atop : rn - 1, &ndigits)
        || !radix28_digit_count(rn, &rn28)
        || (!subtract && rn28 <= ndigits))
        return 0;

    ad = OPENSSL_malloc_array(ndigits, sizeof(*ad));
    bd = OPENSSL_malloc_array(ndigits, sizeof(*bd));
    rd = OPENSSL_malloc_array(rn28, sizeof(*rd));
    if (ad == NULL || bd == NULL || rd == NULL)
        goto end;

    radix28_import(ad, ndigits, a->d, atop);
    radix28_import(bd, ndigits, b->d, btop);
    memset(rd, 0, rn28 * sizeof(*rd));

    if (subtract) {
        uint64_t borrow = 0;

        for (i = 0; i < ndigits; i++) {
            uint64_t av = ad[i];
            uint64_t bv = (uint64_t)bd[i] + borrow;

            rd[i] = (BN_ULONG)(av - bv) & OSSL_BN_RADIX28_MASK;
            borrow = av < bv;
        }
    } else {
        uint64_t carry = 0;

        for (i = 0; i < ndigits; i++) {
            uint64_t t = (uint64_t)ad[i] + bd[i] + carry;

            rd[i] = (BN_ULONG)t & OSSL_BN_RADIX28_MASK;
            carry = t >> OSSL_BN_RADIX28_BITS;
        }
        rd[ndigits] = (BN_ULONG)carry;
    }

    if (bn_wexpand(r, rn) == NULL)
        goto end;
    if (!radix28_export(r->d, rn, rd, rn28)) {
        ERR_raise(ERR_LIB_BN, BN_R_BIGNUM_TOO_LONG);
        goto end;
    }
    r->top = rn;
    r->neg = 0;
    bn_correct_top(r);
    bn_pollute(r);
    ret = 1;

end:
    OPENSSL_clear_free(ad, ndigits * sizeof(*ad));
    OPENSSL_clear_free(bd, ndigits * sizeof(*bd));
    OPENSSL_clear_free(rd, rn28 * sizeof(*rd));
    return ret;
}

int ossl_bn_uadd_radix28(BIGNUM *r, const BIGNUM *a, const BIGNUM *b)
{
    return radix28_addsub(r, a, b, 0);
}

int ossl_bn_usub_radix28(BIGNUM *r, const BIGNUM *a, const BIGNUM *b)
{
    return radix28_addsub(r, a, b, 1);
}

static BN_ULONG radix28_extract(const BN_ULONG *src, size_t n, size_t bit)
{
    size_t digit = bit / OSSL_BN_RADIX28_BITS;
    unsigned int offset = (unsigned int)(bit % OSSL_BN_RADIX28_BITS);
    uint64_t v;

    if (digit >= n)
        return 0;
    v = src[digit] >> offset;
    if (offset != 0 && digit + 1 < n)
        v |= (uint64_t)src[digit + 1] << (OSSL_BN_RADIX28_BITS - offset);
    return (BN_ULONG)v & OSSL_BN_RADIX28_MASK;
}

int ossl_bn_lshift_radix28(BIGNUM *r, const BIGNUM *a, int n)
{
    BN_ULONG *ad = NULL, *rd = NULL;
    size_t an, rn28, i, nd;
    unsigned int lb;
    int nw, rtop, neg, ret = 0;

    if (r == NULL || a == NULL || n < 0 || a->top < 0)
        return 0;
    nw = n / BN_BITS2;
    if (a->top > INT_MAX - nw - 1)
        return 0;
    rtop = a->top + nw + 1;
    neg = a->neg;
    nd = (size_t)n / OSSL_BN_RADIX28_BITS;
    lb = (unsigned int)n % OSSL_BN_RADIX28_BITS;
    if (a->top == 0)
        an = 1;
    else if (!radix28_digit_count(a->top, &an))
        return 0;
    if (!radix28_digit_count(rtop, &rn28))
        return 0;
    ad = OPENSSL_malloc_array(an, sizeof(*ad));
    rd = OPENSSL_malloc_array(rn28, sizeof(*rd));
    if (ad == NULL || rd == NULL)
        goto end;
    if (a->top == 0)
        ad[0] = 0;
    else
        radix28_import(ad, an, a->d, a->top);
    for (i = 0; i < rn28; i++) {
        size_t src;
        uint64_t v = 0;

        if (i < nd) {
            rd[i] = 0;
            continue;
        }
        src = i - nd;
        if (src < an)
            v = (uint64_t)ad[src] << lb;
        if (lb != 0 && src > 0 && src - 1 < an)
            v |= ad[src - 1] >> (OSSL_BN_RADIX28_BITS - lb);
        rd[i] = (BN_ULONG)v & OSSL_BN_RADIX28_MASK;
    }
    if (bn_wexpand(r, rtop) == NULL)
        goto end;
    if (!radix28_export(r->d, rtop, rd, rn28)) {
        ERR_raise(ERR_LIB_BN, BN_R_BIGNUM_TOO_LONG);
        goto end;
    }
    r->top = rtop;
    r->neg = neg;
    r->flags |= BN_FLG_FIXED_TOP;
    ret = 1;
end:
    OPENSSL_clear_free(ad, an * sizeof(*ad));
    OPENSSL_clear_free(rd, rn28 * sizeof(*rd));
    return ret;
}

int ossl_bn_rshift_radix28(BIGNUM *r, const BIGNUM *a, int n)
{
    BN_ULONG *ad = NULL, *rd = NULL;
    size_t an, rn28, i, shift;
    int nw, rtop, neg, ret = 0;

    if (r == NULL || a == NULL || n < 0 || a->top < 0)
        return 0;
    nw = n / BN_BITS2;
    if (nw >= a->top) {
        BN_zero(r);
        return 1;
    }
    rtop = a->top - nw;
    neg = a->neg;
    shift = (size_t)n;
    if (!radix28_digit_count(a->top, &an)
        || !radix28_digit_count(rtop, &rn28))
        return 0;
    ad = OPENSSL_malloc_array(an, sizeof(*ad));
    rd = OPENSSL_malloc_array(rn28, sizeof(*rd));
    if (ad == NULL || rd == NULL)
        goto end;
    radix28_import(ad, an, a->d, a->top);
    for (i = 0; i < rn28; i++)
        rd[i] = radix28_extract(ad, an,
                                i * OSSL_BN_RADIX28_BITS + shift);
    if (bn_wexpand(r, rtop) == NULL)
        goto end;
    if (!radix28_export(r->d, rtop, rd, rn28)) {
        ERR_raise(ERR_LIB_BN, BN_R_BIGNUM_TOO_LONG);
        goto end;
    }
    r->top = rtop;
    r->neg = neg;
    r->flags |= BN_FLG_FIXED_TOP;
    ret = 1;
end:
    OPENSSL_clear_free(ad, an * sizeof(*ad));
    OPENSSL_clear_free(rd, rn28 * sizeof(*rd));
    return ret;
}

int ossl_bn_mod_add_radix28(BIGNUM *r, const BIGNUM *a, const BIGNUM *b,
                            const BIGNUM *m)
{
    BN_ULONG *ad = NULL, *bd = NULL, *md = NULL, *sd = NULL, *td = NULL;
    size_t nd, rn, i;
    uint64_t carry = 0, borrow = 0;
    BN_ULONG select;
    int mtop, ret = 0;

    if (r == NULL || a == NULL || b == NULL || m == NULL
        || a->top < 0 || b->top < 0 || m->top <= 0
        || !radix28_digit_count(m->top, &nd) || nd == SIZE_MAX)
        return 0;
    mtop = m->top;
    rn = nd + 1;
    ad = OPENSSL_malloc_array(nd, sizeof(*ad));
    bd = OPENSSL_malloc_array(nd, sizeof(*bd));
    md = OPENSSL_malloc_array(nd, sizeof(*md));
    sd = OPENSSL_malloc_array(rn, sizeof(*sd));
    td = OPENSSL_malloc_array(rn, sizeof(*td));
    if (ad == NULL || bd == NULL || md == NULL || sd == NULL || td == NULL)
        goto end;

    radix28_import(ad, nd, a->d, a->top);
    radix28_import(bd, nd, b->d, b->top);
    radix28_import(md, nd, m->d, mtop);
    for (i = 0; i < nd; i++) {
        uint64_t t = (uint64_t)ad[i] + bd[i] + carry;

        sd[i] = (BN_ULONG)t & OSSL_BN_RADIX28_MASK;
        carry = t >> OSSL_BN_RADIX28_BITS;
    }
    sd[nd] = (BN_ULONG)carry;

    for (i = 0; i < rn; i++) {
        uint64_t sv = sd[i];
        uint64_t mv = (i < nd ? md[i] : 0) + borrow;

        td[i] = (BN_ULONG)(sv - mv) & OSSL_BN_RADIX28_MASK;
        borrow = sv < mv;
    }
    select = (BN_ULONG)0 - (BN_ULONG)(1 - borrow);
    for (i = 0; i < rn; i++)
        sd[i] = (sd[i] & ~select) | (td[i] & select);

    if (bn_wexpand(r, mtop) == NULL)
        goto end;
    if (!radix28_export(r->d, mtop, sd, rn)) {
        ERR_raise(ERR_LIB_BN, BN_R_BIGNUM_TOO_LONG);
        goto end;
    }
    r->top = mtop;
    r->flags |= BN_FLG_FIXED_TOP;
    r->neg = 0;
    ret = 1;
end:
    OPENSSL_clear_free(ad, nd * sizeof(*ad));
    OPENSSL_clear_free(bd, nd * sizeof(*bd));
    OPENSSL_clear_free(md, nd * sizeof(*md));
    OPENSSL_clear_free(sd, rn * sizeof(*sd));
    OPENSSL_clear_free(td, rn * sizeof(*td));
    return ret;
}

int ossl_bn_mod_sub_radix28(BIGNUM *r, const BIGNUM *a, const BIGNUM *b,
                            const BIGNUM *m)
{
    BN_ULONG *ad = NULL, *bd = NULL, *md = NULL, *rd = NULL;
    size_t nd, i;
    uint64_t borrow = 0;
    int pass, mtop, ret = 0;

    if (r == NULL || a == NULL || b == NULL || m == NULL
        || a->top < 0 || b->top < 0 || m->top <= 0
        || !radix28_digit_count(m->top, &nd))
        return 0;
    mtop = m->top;
    ad = OPENSSL_malloc_array(nd, sizeof(*ad));
    bd = OPENSSL_malloc_array(nd, sizeof(*bd));
    md = OPENSSL_malloc_array(nd, sizeof(*md));
    rd = OPENSSL_malloc_array(nd, sizeof(*rd));
    if (ad == NULL || bd == NULL || md == NULL || rd == NULL)
        goto end;

    radix28_import(ad, nd, a->d, a->top);
    radix28_import(bd, nd, b->d, b->top);
    radix28_import(md, nd, m->d, mtop);
    for (i = 0; i < nd; i++) {
        uint64_t av = ad[i];
        uint64_t bv = (uint64_t)bd[i] + borrow;

        rd[i] = (BN_ULONG)(av - bv) & OSSL_BN_RADIX28_MASK;
        borrow = av < bv;
    }
    for (pass = 0; pass < 2; pass++) {
        BN_ULONG mask = (BN_ULONG)0 - (BN_ULONG)borrow;
        uint64_t carry = 0;

        for (i = 0; i < nd; i++) {
            uint64_t mv = md[i] & mask;
            uint64_t t = (uint64_t)rd[i] + mv + carry;

            rd[i] = (BN_ULONG)t & OSSL_BN_RADIX28_MASK;
            carry = t >> OSSL_BN_RADIX28_BITS;
        }
        borrow -= carry;
    }

    if (bn_wexpand(r, mtop) == NULL)
        goto end;
    if (!radix28_export(r->d, mtop, rd, nd)) {
        ERR_raise(ERR_LIB_BN, BN_R_BIGNUM_TOO_LONG);
        goto end;
    }
    r->top = mtop;
    r->flags |= BN_FLG_FIXED_TOP;
    r->neg = 0;
    ret = 1;
end:
    OPENSSL_clear_free(ad, nd * sizeof(*ad));
    OPENSSL_clear_free(bd, nd * sizeof(*bd));
    OPENSSL_clear_free(md, nd * sizeof(*md));
    OPENSSL_clear_free(rd, nd * sizeof(*rd));
    return ret;
}

static void radix28_divide(const BN_ULONG *nd, size_t nn,
                           const BN_ULONG *dd, size_t dn,
                           BN_ULONG *qd, BN_ULONG *rd, BN_ULONG *td);

int ossl_bn_mul_word_radix28(BIGNUM *a, BN_ULONG w)
{
    BN_ULONG *ad = NULL, *wd = NULL, *rd = NULL;
    size_t an, wn = (BN_BITS2 + OSSL_BN_RADIX28_BITS - 1)
        / OSSL_BN_RADIX28_BITS;
    size_t rn28, i, j;
    int rn, neg, ret = 0;

    if (a == NULL || a->top < 0)
        return 0;
    if (a->top == 0)
        return 1;
    if ((w &= BN_MASK2) == 0) {
        BN_zero(a);
        return 1;
    }
    if (a->top == INT_MAX || !radix28_digit_count(a->top, &an))
        return 0;
    rn = a->top + 1;
    neg = a->neg;
    rn28 = an + wn;
    ad = OPENSSL_malloc_array(an, sizeof(*ad));
    wd = OPENSSL_malloc_array(wn, sizeof(*wd));
    rd = OPENSSL_malloc_array(rn28, sizeof(*rd));
    if (ad == NULL || wd == NULL || rd == NULL)
        goto end;
    radix28_import(ad, an, a->d, a->top);
    radix28_import(wd, wn, &w, 1);
    memset(rd, 0, rn28 * sizeof(*rd));
    for (i = 0; i < an; i++) {
        uint64_t carry = 0;

        for (j = 0; j < wn; j++) {
            uint64_t t = (uint64_t)ad[i] * wd[j] + rd[i + j] + carry;

            rd[i + j] = (BN_ULONG)t & OSSL_BN_RADIX28_MASK;
            carry = t >> OSSL_BN_RADIX28_BITS;
        }
        rd[i + wn] = (BN_ULONG)carry;
    }
    if (bn_wexpand(a, rn) == NULL)
        goto end;
    if (!radix28_export(a->d, rn, rd, rn28)) {
        ERR_raise(ERR_LIB_BN, BN_R_BIGNUM_TOO_LONG);
        goto end;
    }
    a->top = rn;
    a->neg = neg;
    bn_correct_top(a);
    ret = 1;
end:
    OPENSSL_clear_free(ad, an * sizeof(*ad));
    OPENSSL_clear_free(wd, wn * sizeof(*wd));
    OPENSSL_clear_free(rd, rn28 * sizeof(*rd));
    return ret;
}

BN_ULONG ossl_bn_div_word_radix28(const BIGNUM *a, BN_ULONG w, int modify)
{
    BN_ULONG *nd = NULL, *dd = NULL, *qd = NULL, *rd = NULL, *td = NULL;
    size_t an, wn = (BN_BITS2 + OSSL_BN_RADIX28_BITS - 1)
        / OSSL_BN_RADIX28_BITS;
    size_t rn = wn + 1, i;
    BN_ULONG rem = (BN_ULONG)-1;
    int neg = 0;

    if (a == NULL || a->top < 0)
        return rem;
    if ((w &= BN_MASK2) == 0)
        return rem;
    if (a->top == 0)
        return 0;
    if (!radix28_digit_count(a->top, &an))
        return rem;
    nd = OPENSSL_malloc_array(an, sizeof(*nd));
    dd = OPENSSL_malloc_array(wn, sizeof(*dd));
    qd = OPENSSL_malloc_array(an, sizeof(*qd));
    rd = OPENSSL_malloc_array(rn, sizeof(*rd));
    td = OPENSSL_malloc_array(rn, sizeof(*td));
    if (nd == NULL || dd == NULL || qd == NULL || rd == NULL || td == NULL)
        goto end;
    radix28_import(nd, an, a->d, a->top);
    radix28_import(dd, wn, &w, 1);
    radix28_divide(nd, an, dd, wn, qd, rd, td);

    rem = 0;
    for (i = wn; i-- > 0;)
        rem = (rem << OSSL_BN_RADIX28_BITS) | rd[i];
    if (modify) {
        BIGNUM *out = (BIGNUM *)a;

        neg = a->neg;
        if (bn_wexpand(out, a->top) == NULL
            || !radix28_export(out->d, a->top, qd, an)) {
            rem = (BN_ULONG)-1;
            goto end;
        }
        out->top = a->top;
        out->neg = neg;
        bn_correct_top(out);
    }
end:
    OPENSSL_clear_free(nd, an * sizeof(*nd));
    OPENSSL_clear_free(dd, wn * sizeof(*dd));
    OPENSSL_clear_free(qd, an * sizeof(*qd));
    OPENSSL_clear_free(rd, rn * sizeof(*rd));
    OPENSSL_clear_free(td, rn * sizeof(*td));
    return rem;
}

static void radix28_divide(const BN_ULONG *nd, size_t nn,
                           const BN_ULONG *dd, size_t dn,
                           BN_ULONG *qd, BN_ULONG *rd, BN_ULONG *td)
{
    size_t rn = dn + 1, bit, i;

    memset(qd, 0, nn * sizeof(*qd));
    memset(rd, 0, rn * sizeof(*rd));
    for (bit = nn * OSSL_BN_RADIX28_BITS; bit-- > 0;) {
        size_t digit = bit / OSSL_BN_RADIX28_BITS;
        unsigned int offset = (unsigned int)(bit % OSSL_BN_RADIX28_BITS);
        uint64_t carry = (nd[digit] >> offset) & 1;
        uint64_t borrow = 0;
        BN_ULONG select;

        for (i = 0; i < rn; i++) {
            uint64_t next = rd[i] >> (OSSL_BN_RADIX28_BITS - 1);

            rd[i] = (BN_ULONG)(((uint64_t)rd[i] << 1) | carry)
                & OSSL_BN_RADIX28_MASK;
            carry = next;
        }
        for (i = 0; i < rn; i++) {
            uint64_t rv = rd[i];
            uint64_t sub = (i < dn ? dd[i] : 0) + borrow;

            td[i] = (BN_ULONG)(rv - sub) & OSSL_BN_RADIX28_MASK;
            borrow = rv < sub;
        }
        select = (BN_ULONG)0 - (BN_ULONG)(1 - borrow);
        for (i = 0; i < rn; i++)
            rd[i] = (rd[i] & ~select) | (td[i] & select);
        qd[digit] |= (BN_ULONG)(1 - borrow) << offset;
    }
}

/*
 * Fixed-length long division in the radix-2^28 domain.  The trip counts and
 * memory accesses depend only on the public limb lengths, not on input values.
 * Each iteration shifts one bit into the remainder and conditionally subtracts
 * the divisor with a mask.  This intentionally trades speed for a simple
 * fixed-top contract and avoids native variable-time division instructions.
 */
int ossl_bn_div_radix28(BIGNUM *dv, BIGNUM *rm, const BIGNUM *num,
                        const BIGNUM *divisor, BN_CTX *ctx)
{
    BIGNUM *nd = NULL, *dd = NULL, *qd = NULL, *rd = NULL, *td = NULL;
    size_t nn, dn, rn;
    int qtop, divtop, num_neg, divisor_neg, ret = 0;

    if (num == NULL || divisor == NULL || ctx == NULL
        || num->top < 0 || divisor->top <= 0)
        return 0;
    if (divisor->d[divisor->top - 1] == 0) {
        ERR_raise(ERR_LIB_BN, BN_R_NOT_INITIALIZED);
        return 0;
    }
    if (num->top == 0)
        nn = 1;
    else if (!radix28_digit_count(num->top, &nn))
        return 0;
    if (!radix28_digit_count(divisor->top, &dn) || dn == SIZE_MAX)
        return 0;
    rn = dn + 1;
    qtop = num->top >= divisor->top ? num->top - divisor->top + 1 : 1;

    num_neg = num->neg;
    divisor_neg = divisor->neg;
    divtop = divisor->top;
    BN_CTX_start(ctx);
    nd = BN_CTX_get(ctx);
    dd = BN_CTX_get(ctx);
    qd = BN_CTX_get(ctx);
    rd = BN_CTX_get(ctx);
    td = BN_CTX_get(ctx);
    if (nd == NULL || dd == NULL || qd == NULL || rd == NULL || td == NULL
        || nn > (size_t)INT_MAX || dn > (size_t)INT_MAX
        || rn > (size_t)INT_MAX
        || bn_wexpand(nd, (int)nn) == NULL
        || bn_wexpand(dd, (int)dn) == NULL
        || bn_wexpand(qd, (int)nn) == NULL
        || bn_wexpand(rd, (int)rn) == NULL
        || bn_wexpand(td, (int)rn) == NULL)
        goto end;

    if (num->top == 0)
        memset(nd->d, 0, nn * sizeof(*nd->d));
    else
        radix28_import(nd->d, nn, num->d, num->top);
    radix28_import(dd->d, dn, divisor->d, divisor->top);
    radix28_divide(nd->d, nn, dd->d, dn, qd->d, rd->d, td->d);

    if (dv != NULL) {
        if (bn_wexpand(dv, qtop) == NULL)
            goto end;
        if (!radix28_export(dv->d, qtop, qd->d, nn)) {
            ERR_raise(ERR_LIB_BN, BN_R_BIGNUM_TOO_LONG);
            goto end;
        }
        dv->top = qtop;
        dv->neg = num_neg ^ divisor_neg;
        dv->flags |= BN_FLG_FIXED_TOP;
    }
    if (rm != NULL) {
        if (bn_wexpand(rm, divtop) == NULL)
            goto end;
        if (!radix28_export(rm->d, divtop, rd->d, rn)) {
            ERR_raise(ERR_LIB_BN, BN_R_BIGNUM_TOO_LONG);
            goto end;
        }
        rm->top = divtop;
        rm->neg = num_neg;
        rm->flags |= BN_FLG_FIXED_TOP;
    }
    ret = 1;

end:
    radix28_clear(nd);
    radix28_clear(dd);
    radix28_clear(qd);
    radix28_clear(rd);
    radix28_clear(td);
    BN_CTX_end(ctx);
    return ret;
}

int ossl_bn_from_mont_radix28(BIGNUM *ret, BIGNUM *r, BN_MONT_CTX *mont)
{
    BIGNUM av, *n = &mont->N;
    BN_ULONG *t = NULL, *nd = NULL, *diff = NULL;
    uint64_t cur, carry;
    BN_ULONG n0, n0d[3];
    BN_ULONG md[3], borrow, mask, nv;
    size_t tn, nn, allocn, i, j, k;
    int nl = n->top, mi, ok = 0;
    const int qword = BN_BITS2 / 28;
    const int rbits = BN_BITS2 % 28;

    if (nl == 0) {
        ret->top = 0;
        return 1;
    }
    if (r->top < 0 || nl > INT_MAX / (2 * BN_BITS2) - 1
        || !radix28_digit_count(nl, &nn)
        || !radix28_digit_count(2 * nl, &tn))
        return 0;
    tn += 4;
    allocn = tn + 4;
    if (allocn > SIZE_MAX / sizeof(*t) || nn > SIZE_MAX / sizeof(*nd))
        return 0;
    t = OPENSSL_zalloc(allocn * sizeof(*t));
    nd = OPENSSL_zalloc(nn * sizeof(*nd));
    diff = OPENSSL_malloc(tn * sizeof(*diff));
    if (t == NULL || nd == NULL || diff == NULL)
        goto err;

    av = *r;
    if (av.top > 2 * nl)
        av.top = 2 * nl;
    radix28_import(t, tn, av.d, av.top);
    radix28_import(nd, nn, n->d, nl);
    n0 = mont->n0[0];
    n0d[0] = n0 & OSSL_BN_RADIX28_MASK;
    n0d[1] = (n0 >> 28) & OSSL_BN_RADIX28_MASK;
#if BN_BITS2 == 64
    n0d[2] = (n0 >> 56) & 0xff;
#else
    n0d[2] = 0;
#endif

    for (i = 0; i < (size_t)nl; i++) {
        carry = 0;
        for (mi = 0; mi < 3; mi++) {
            cur = carry;
            for (j = 0; j <= (size_t)mi; j++)
                cur += (uint64_t)t[j] * n0d[mi - (int)j];
            md[mi] = cur & OSSL_BN_RADIX28_MASK;
            carry = cur >> 28;
        }
#if BN_BITS2 == 64
        md[2] &= 0xff;
#else
        md[1] &= 0x0f;
        md[2] = 0;
#endif
        for (mi = 0; mi < 3; mi++) {
            carry = 0;
            for (j = 0; j < nn; j++) {
                cur = (uint64_t)nd[j] * md[mi] + t[mi + j] + carry;
                t[mi + j] = (uint32_t)cur & OSSL_BN_RADIX28_MASK;
                carry = cur >> 28;
            }
            for (k = (size_t)mi + nn; k < tn; k++) {
                cur = (uint64_t)t[k] + carry;
                t[k] = (uint32_t)cur & OSSL_BN_RADIX28_MASK;
                carry = cur >> 28;
            }
        }
        for (j = 0; j < tn; j++) {
            k = j + (size_t)qword;
            t[j] = ((t[k] >> rbits) | (t[k + 1] << (28 - rbits)))
                & OSSL_BN_RADIX28_MASK;
        }
    }

    borrow = 0;
    for (i = 0; i < tn; i++) {
        nv = i < nn ? nd[i] : 0;
        cur = (uint64_t)t[i] - nv - borrow;
        diff[i] = (uint32_t)cur & OSSL_BN_RADIX28_MASK;
        borrow = (uint32_t)((cur >> 63) & 1);
    }
    mask = 0U - borrow;
    for (i = 0; i < tn; i++)
        t[i] = (t[i] & mask) | (diff[i] & ~mask);

    if (bn_wexpand(ret, nl) == NULL)
        goto err;
    if (!radix28_export(ret->d, nl, t, tn)) {
        ERR_raise(ERR_LIB_BN, BN_R_BIGNUM_TOO_LONG);
        goto err;
    }
    ret->top = nl;
    ret->flags |= BN_FLG_FIXED_TOP;
    ret->neg = r->neg ^ n->neg;
    ok = 1;

err:
    OPENSSL_clear_free(t, allocn * sizeof(*t));
    OPENSSL_clear_free(nd, nn * sizeof(*nd));
    OPENSSL_clear_free(diff, tn * sizeof(*diff));
    return ok;
}

int ossl_bn_gf2m_add_radix28(BIGNUM *r, const BIGNUM *a, const BIGNUM *b)
{
    BN_ULONG *ad = NULL, *bd = NULL;
    size_t rn, i;
    int top, ret = 0;

    if (r == NULL || a == NULL || b == NULL || a->top < 0 || b->top < 0)
        return 0;
    top = a->top > b->top ? a->top : b->top;
    if (top == 0) {
        BN_zero(r);
        return 1;
    }
    if (!radix28_digit_count(top, &rn))
        return 0;
    ad = OPENSSL_malloc_array(rn, sizeof(*ad));
    bd = OPENSSL_malloc_array(rn, sizeof(*bd));
    if (ad == NULL || bd == NULL)
        goto err;
    radix28_import(ad, rn, a->d, a->top);
    radix28_import(bd, rn, b->d, b->top);
    for (i = 0; i < rn; i++)
        ad[i] ^= bd[i];
    if (bn_wexpand(r, top) == NULL || !radix28_export(r->d, top, ad, rn))
        goto err;
    r->top = top;
    r->neg = 0;
    bn_correct_top(r);
    ret = 1;
err:
    OPENSSL_clear_free(ad, rn * sizeof(*ad));
    OPENSSL_clear_free(bd, rn * sizeof(*bd));
    return ret;
}

int ossl_bn_gf2m_mod_radix28(BIGNUM *r, const BIGNUM *a, const int p[])
{
    BN_ULONG *ad = NULL;
    size_t an;
    int bit, k, rtop, ret = 0;

    if (r == NULL || a == NULL || p == NULL || a->top < 0 || p[0] < 0
        || p[0] > INT_MAX - BN_BITS2 + 1)
        return 0;
    if (p[0] == 0) {
        BN_zero(r);
        return 1;
    }
    for (k = 1; p[k] != 0; k++) {
        if (p[k] <= 0 || p[k] >= p[0]
            || (k > 1 && p[k] >= p[k - 1]))
            return 0;
    }
    if (!radix28_digit_count(a->top > 0 ? a->top : 1, &an))
        return 0;
    ad = OPENSSL_malloc_array(an, sizeof(*ad));
    if (ad == NULL)
        goto err;
    radix28_import(ad, an, a->d, a->top);
    for (bit = BN_num_bits(a) - 1; bit >= p[0]; bit--) {
        size_t digit = (size_t)bit / OSSL_BN_RADIX28_BITS;
        unsigned int offset = (unsigned int)bit % OSSL_BN_RADIX28_BITS;

        if (((ad[digit] >> offset) & 1) == 0)
            continue;
        ad[digit] &= ~((BN_ULONG)1 << offset);
        for (k = 0; p[k] != 0; k++) {
            int target = bit - p[0] + (k == 0 ? 0 : p[k]);
            size_t td = (size_t)target / OSSL_BN_RADIX28_BITS;
            unsigned int to = (unsigned int)target % OSSL_BN_RADIX28_BITS;

            ad[td] ^= (BN_ULONG)1 << to;
        }
    }
    rtop = (p[0] + BN_BITS2 - 1) / BN_BITS2;
    if (bn_wexpand(r, rtop) == NULL || !radix28_export(r->d, rtop, ad, an))
        goto err;
    r->top = rtop;
    r->neg = 0;
    bn_correct_top(r);
    ret = 1;
err:
    OPENSSL_clear_free(ad, an * sizeof(*ad));
    return ret;
}

int ossl_bn_gf2m_mul_radix28(BIGNUM *r, const BIGNUM *a, const BIGNUM *b,
                             const int p[], BN_CTX *ctx)
{
    BN_ULONG *ad = NULL, *bd = NULL, *rd = NULL;
    BIGNUM *s = NULL;
    size_t an, bn, rn, i, j;
    int bit, ztop, ret = 0;

    if (r == NULL || a == NULL || b == NULL || p == NULL || ctx == NULL
        || a->top < 0 || b->top < 0 || a->top > INT_MAX - b->top - 1)
        return 0;
    if (!radix28_digit_count(a->top > 0 ? a->top : 1, &an)
        || !radix28_digit_count(b->top > 0 ? b->top : 1, &bn)
        || an > SIZE_MAX - bn - 1)
        return 0;
    rn = an + bn + 1;
    if (rn > SIZE_MAX / sizeof(*rd))
        return 0;
    ztop = a->top + b->top + 1;
    ad = OPENSSL_malloc_array(an, sizeof(*ad));
    bd = OPENSSL_malloc_array(bn, sizeof(*bd));
    rd = OPENSSL_zalloc(rn * sizeof(*rd));
    if (ad == NULL || bd == NULL || rd == NULL)
        goto err;
    radix28_import(ad, an, a->d, a->top);
    radix28_import(bd, bn, b->d, b->top);
    for (i = 0; i < an; i++) {
        for (bit = 0; bit < OSSL_BN_RADIX28_BITS; bit++) {
            if (((ad[i] >> bit) & 1) == 0)
                continue;
            for (j = 0; j < bn; j++) {
                rd[i + j] ^= (bd[j] << bit) & OSSL_BN_RADIX28_MASK;
                if (bit != 0)
                    rd[i + j + 1] ^= bd[j] >> (OSSL_BN_RADIX28_BITS - bit);
            }
        }
    }
    BN_CTX_start(ctx);
    s = BN_CTX_get(ctx);
    if (s == NULL || bn_wexpand(s, ztop) == NULL
        || !radix28_export(s->d, ztop, rd, rn))
        goto end;
    s->top = ztop;
    s->neg = 0;
    bn_correct_top(s);
    ret = ossl_bn_gf2m_mod_radix28(r, s, p);
end:
    radix28_clear(s);
    BN_CTX_end(ctx);
err:
    OPENSSL_clear_free(ad, an * sizeof(*ad));
    OPENSSL_clear_free(bd, bn * sizeof(*bd));
    OPENSSL_clear_free(rd, rn * sizeof(*rd));
    return ret;
}
