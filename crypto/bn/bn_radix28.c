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
        uint64_t value = (uint64_t)src[limb] >> offset;

        if (offset + OSSL_BN_RADIX28_BITS > BN_BITS2
            && limb + 1 < (size_t)nlimbs)
            value |= (uint64_t)src[limb + 1] << (BN_BITS2 - offset);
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
