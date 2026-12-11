// SPDX-License-Identifier: Apache-2.0
#include <linux/module.h>
#include <linux/string.h>
#include <ooa/ooa.h>

static int __init ooa_consumer_test_init(void)
{
    const ooa_platform *platform = ooa_kernel_platform();
    size_t pk_len = ooa_public_key_size(OOA_MLKEM512);
    size_t sk_len = ooa_secret_key_size(OOA_MLKEM512);
    size_t ct_len = ooa_ciphertext_size(OOA_MLKEM512);
    uint8_t seed[64] = { 0 }, entropy[32] = { 0 };
    uint8_t ss_enc[32] = { 0 }, ss_dec[32] = { 0 };
    uint8_t *pk = NULL, *sk = NULL, *ct = NULL;
    int ret = -EINVAL;

    if (platform == NULL || pk_len != 800 || sk_len != 1632 || ct_len != 768
        || ooa_shared_secret_size() != sizeof(ss_enc))
        goto end;
    pk = platform->allocate(platform->ctx, pk_len);
    sk = platform->allocate(platform->ctx, sk_len);
    ct = platform->allocate(platform->ctx, ct_len);
    if (pk == NULL || sk == NULL || ct == NULL)
        goto end;
    if (ooa_keypair(OOA_MLKEM512, pk, pk_len, sk, sk_len, platform) != OOA_OK
        || ooa_encapsulate(OOA_MLKEM512, ct, ct_len, ss_enc, sizeof(ss_enc),
                           pk, pk_len, platform) != OOA_OK
        || ooa_decapsulate(OOA_MLKEM512, ss_dec, sizeof(ss_dec), ct, ct_len,
                           sk, sk_len, platform) != OOA_OK
        || memcmp(ss_enc, ss_dec, sizeof(ss_enc)) != 0)
        goto end;
    if (ooa_keypair_derand(OOA_MLKEM512, pk, pk_len, sk, sk_len, seed,
                           platform) != OOA_OK
        || ooa_encapsulate_derand(OOA_MLKEM512, ct, ct_len, ss_enc,
                                  sizeof(ss_enc), pk, pk_len, entropy,
                                  platform) != OOA_OK
        || ooa_decapsulate(OOA_MLKEM512, ss_dec, sizeof(ss_dec), ct, ct_len,
                           sk, sk_len, platform) != OOA_OK
        || memcmp(ss_enc, ss_dec, sizeof(ss_enc)) != 0
        || ooa_selftest(platform) != OOA_OK)
        goto end;
    ret = 0;
end:
    memzero_explicit(ss_enc, sizeof(ss_enc));
    memzero_explicit(ss_dec, sizeof(ss_dec));
    if (platform != NULL) {
        platform->deallocate(platform->ctx, ct, ct_len);
        platform->deallocate(platform->ctx, sk, sk_len);
        platform->deallocate(platform->ctx, pk, pk_len);
    }
    if (ret != 0)
        pr_err("ooa_consumer_test: external public ABI test failed\n");
    return ret;
}

static void __exit ooa_consumer_test_exit(void)
{
}

module_init(ooa_consumer_test_init);
module_exit(ooa_consumer_test_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("OOA external kernel ABI consumer test");
