/* SPDX-License-Identifier: Apache-2.0 */
#include "ooa_internal.h"

#define OOA_DECLARE_LEVEL(level)                                                   \
    int OOA_MLKEM##level##_keypair_derand(uint8_t *, uint8_t *,                  \
                                          const uint8_t *, void *);               \
    int OOA_MLKEM##level##_enc_derand(uint8_t *, uint8_t *, const uint8_t *,     \
                                      const uint8_t *, void *);                    \
    int OOA_MLKEM##level##_dec(uint8_t *, const uint8_t *, const uint8_t *,      \
                               void *)

OOA_DECLARE_LEVEL(512);
OOA_DECLARE_LEVEL(768);
OOA_DECLARE_LEVEL(1024);

typedef int (*ooa_keypair_fn)(uint8_t *, uint8_t *, const uint8_t *, void *);
typedef int (*ooa_encap_fn)(uint8_t *, uint8_t *, const uint8_t *,
                            const uint8_t *, void *);
typedef int (*ooa_decap_fn)(uint8_t *, const uint8_t *, const uint8_t *, void *);

typedef struct ooa_variant {
    int parameter_set;
    size_t pk_len;
    size_t sk_len;
    size_t ct_len;
    ooa_keypair_fn keypair;
    ooa_encap_fn encap;
    ooa_decap_fn decap;
} ooa_variant;

static const ooa_variant ooa_variants[] = {
    { OOA_MLKEM512, 800, 1632, 768, OOA_MLKEM512_keypair_derand,
      OOA_MLKEM512_enc_derand, OOA_MLKEM512_dec },
    { OOA_MLKEM768, 1184, 2400, 1088, OOA_MLKEM768_keypair_derand,
      OOA_MLKEM768_enc_derand, OOA_MLKEM768_dec },
    { OOA_MLKEM1024, 1568, 3168, 1568, OOA_MLKEM1024_keypair_derand,
      OOA_MLKEM1024_enc_derand, OOA_MLKEM1024_dec }
};

static const ooa_variant *ooa_lookup(int parameter_set)
{
    size_t i;

    for (i = 0; i < sizeof(ooa_variants) / sizeof(ooa_variants[0]); i++) {
        if (ooa_variants[i].parameter_set == parameter_set)
            return &ooa_variants[i];
    }
    return NULL;
}

static int ooa_map_error(int error)
{
    switch (error) {
    case 0:
        return OOA_OK;
    case -2:
        return OOA_ERR_NOMEM;
    case -3:
        return OOA_ERR_RNG;
    case -4:
    case -5:
        return OOA_ERR_INVALID;
    case -6:
        return OOA_ERR_PCT;
    default:
        return OOA_ERR_CRYPTO;
    }
}

int ooa_platform_ready(const ooa_platform *platform, int need_random)
{
    return platform != NULL && platform->allocate != NULL
        && platform->deallocate != NULL
        && (!need_random || platform->random != NULL);
}

static int ooa_overlap(const void *a, size_t a_len, const void *b, size_t b_len)
{
    uintptr_t a_start = (uintptr_t)a;
    uintptr_t b_start = (uintptr_t)b;

    if (a_len == 0 || b_len == 0)
        return 0;
    if (a_start > UINTPTR_MAX - a_len || b_start > UINTPTR_MAX - b_len)
        return 1;
    return a_start < b_start + b_len && b_start < a_start + a_len;
}

static int ooa_distinct3(const void *a, size_t a_len, const void *b,
                         size_t b_len, const void *c, size_t c_len)
{
    return !ooa_overlap(a, a_len, b, b_len)
        && !ooa_overlap(a, a_len, c, c_len)
        && !ooa_overlap(b, b_len, c, c_len);
}

size_t ooa_public_key_size(int parameter_set)
{
    const ooa_variant *v = ooa_lookup(parameter_set);
    return v == NULL ? 0 : v->pk_len;
}

size_t ooa_secret_key_size(int parameter_set)
{
    const ooa_variant *v = ooa_lookup(parameter_set);
    return v == NULL ? 0 : v->sk_len;
}

size_t ooa_ciphertext_size(int parameter_set)
{
    const ooa_variant *v = ooa_lookup(parameter_set);
    return v == NULL ? 0 : v->ct_len;
}

size_t ooa_shared_secret_size(void)
{
    return 32;
}

static int ooa_keypair_derand_pct(const ooa_variant *v, uint8_t *pk,
                                  uint8_t *sk, const uint8_t seed[64],
                                  const uint8_t pct_entropy[32],
                                  const ooa_platform *platform)
{
    uint8_t *ct = NULL;
    uint8_t ss_enc[32] = { 0 };
    uint8_t ss_dec[32] = { 0 };
    int ret = OOA_ERR_NOMEM;

    ct = (uint8_t *)ooa_platform_alloc((void *)platform, v->ct_len);
    if (ct == NULL)
        goto end;
    ret = ooa_map_error(v->keypair(pk, sk, seed, (void *)platform));
    if (ret != OOA_OK)
        goto end;
    ret = ooa_map_error(v->encap(ct, ss_enc, pk, pct_entropy, (void *)platform));
    if (ret == OOA_OK)
        ret = ooa_map_error(v->decap(ss_dec, ct, sk, (void *)platform));
    /* A freshly generated key failing validation is a PCT failure, not an
     * attacker-supplied-key error. Preserve only resource failures. */
    if (ret != OOA_OK && ret != OOA_ERR_NOMEM && ret != OOA_ERR_RNG)
        ret = OOA_ERR_PCT;
    if (ret == OOA_OK && !ooa_ct_equal(ss_enc, ss_dec, sizeof(ss_enc)))
        ret = OOA_ERR_PCT;

end:
    if (ret != OOA_OK) {
        ooa_cleanse(pk, v->pk_len);
        ooa_cleanse(sk, v->sk_len);
    }
    ooa_cleanse(ss_enc, sizeof(ss_enc));
    ooa_cleanse(ss_dec, sizeof(ss_dec));
    ooa_platform_free((void *)platform, ct, v->ct_len);
    return ret;
}

int ooa_keypair_derand(int parameter_set, uint8_t *pk, size_t pk_len,
                       uint8_t *sk, size_t sk_len, const uint8_t seed[64],
                       const ooa_platform *platform)
{
    const ooa_variant *v = ooa_lookup(parameter_set);
    uint8_t pct_entropy[32] = { 0 };
    int ret;

    if (v == NULL || !ooa_platform_ready(platform, 1) || pk == NULL || sk == NULL
        || seed == NULL || pk_len != v->pk_len || sk_len != v->sk_len
        || !ooa_distinct3(pk, pk_len, sk, sk_len, seed, 64))
        return OOA_ERR_INVALID;
    ret = ooa_random(platform, pct_entropy, sizeof(pct_entropy));
    if (ret == OOA_OK)
        ret = ooa_keypair_derand_pct(v, pk, sk, seed, pct_entropy, platform);
    if (ret != OOA_OK) {
        ooa_cleanse(pk, pk_len);
        ooa_cleanse(sk, sk_len);
    }
    ooa_cleanse(pct_entropy, sizeof(pct_entropy));
    return ret;
}

int ooa_keypair(int parameter_set, uint8_t *pk, size_t pk_len,
                uint8_t *sk, size_t sk_len, const ooa_platform *platform)
{
    const ooa_variant *v = ooa_lookup(parameter_set);
    uint8_t seed[64] = { 0 };
    int ret;

    if (v == NULL || !ooa_platform_ready(platform, 1) || pk == NULL || sk == NULL
        || pk_len != v->pk_len || sk_len != v->sk_len
        || ooa_overlap(pk, pk_len, sk, sk_len))
        return OOA_ERR_INVALID;
    ret = ooa_random(platform, seed, sizeof(seed));
    if (ret == OOA_OK)
        ret = ooa_keypair_derand(parameter_set, pk, pk_len, sk, sk_len,
                                 seed, platform);
    if (ret != OOA_OK) {
        ooa_cleanse(pk, pk_len);
        ooa_cleanse(sk, sk_len);
    }
    ooa_cleanse(seed, sizeof(seed));
    return ret;
}

int ooa_encapsulate_derand(int parameter_set, uint8_t *ct, size_t ct_len,
                           uint8_t *ss, size_t ss_len, const uint8_t *pk,
                           size_t pk_len, const uint8_t entropy[32],
                           const ooa_platform *platform)
{
    const ooa_variant *v = ooa_lookup(parameter_set);
    int ret;

    if (v == NULL || !ooa_platform_ready(platform, 0) || ct == NULL || ss == NULL
        || pk == NULL || entropy == NULL || ct_len != v->ct_len || ss_len != 32
        || pk_len != v->pk_len
        || ooa_overlap(ct, ct_len, ss, ss_len)
        || ooa_overlap(ct, ct_len, pk, pk_len)
        || ooa_overlap(ss, ss_len, pk, pk_len)
        || ooa_overlap(ct, ct_len, entropy, 32)
        || ooa_overlap(ss, ss_len, entropy, 32))
        return OOA_ERR_INVALID;
    ret = ooa_map_error(v->encap(ct, ss, pk, entropy, (void *)platform));
    if (ret != OOA_OK) {
        ooa_cleanse(ct, ct_len);
        ooa_cleanse(ss, ss_len);
    }
    return ret;
}

int ooa_encapsulate(int parameter_set, uint8_t *ct, size_t ct_len,
                    uint8_t *ss, size_t ss_len, const uint8_t *pk,
                    size_t pk_len, const ooa_platform *platform)
{
    uint8_t entropy[32] = { 0 };
    int ret;

    if (ooa_lookup(parameter_set) == NULL || !ooa_platform_ready(platform, 1))
        return OOA_ERR_INVALID;
    ret = ooa_random(platform, entropy, sizeof(entropy));
    if (ret == OOA_OK)
        ret = ooa_encapsulate_derand(parameter_set, ct, ct_len, ss, ss_len,
                                     pk, pk_len, entropy, platform);
    if (ret != OOA_OK) {
        const ooa_variant *v = ooa_lookup(parameter_set);
        if (ct != NULL && ct_len == v->ct_len)
            ooa_cleanse(ct, ct_len);
        if (ss != NULL && ss_len == 32)
            ooa_cleanse(ss, ss_len);
    }
    ooa_cleanse(entropy, sizeof(entropy));
    return ret;
}

int ooa_decapsulate(int parameter_set, uint8_t *ss, size_t ss_len,
                    const uint8_t *ct, size_t ct_len, const uint8_t *sk,
                    size_t sk_len, const ooa_platform *platform)
{
    const ooa_variant *v = ooa_lookup(parameter_set);
    int ret;

    if (v == NULL || !ooa_platform_ready(platform, 0) || ss == NULL || ct == NULL
        || sk == NULL || ss_len != 32 || ct_len != v->ct_len
        || sk_len != v->sk_len
        || !ooa_distinct3(ss, ss_len, ct, ct_len, sk, sk_len))
        return OOA_ERR_INVALID;
    ret = ooa_map_error(v->decap(ss, ct, sk, (void *)platform));
    if (ret != OOA_OK)
        ooa_cleanse(ss, ss_len);
    return ret;
}
