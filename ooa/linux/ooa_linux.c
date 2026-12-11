// SPDX-License-Identifier: Apache-2.0
#include <linux/module.h>
#include <linux/random.h>
#include <linux/slab.h>
#include <ooa/ooa.h>

static int ooa_linux_random(void *ctx, uint8_t *out, size_t len)
{
    (void)ctx;
    if (out == NULL && len != 0)
        return -1;
    /* Wait for CRNG readiness; callers of the default adapter may sleep. */
    get_random_bytes_wait(out, (size_t)len);
    return 0;
}

static void *ooa_linux_allocate(void *ctx, size_t len)
{
    (void)ctx;
    return len == 0 ? NULL : kmalloc(len, GFP_KERNEL);
}

static void ooa_linux_deallocate(void *ctx, void *ptr, size_t len)
{
    (void)ctx;
    kfree_sensitive(ptr);
    (void)len;
}

static const ooa_platform ooa_linux_default = {
    NULL, ooa_linux_random, ooa_linux_allocate, ooa_linux_deallocate
};

const ooa_platform *ooa_kernel_platform(void)
{
    return &ooa_linux_default;
}

/* Public module ABI; all ML-KEM/Keccak implementation symbols stay hidden. */
EXPORT_SYMBOL_GPL(ooa_public_key_size);
EXPORT_SYMBOL_GPL(ooa_secret_key_size);
EXPORT_SYMBOL_GPL(ooa_ciphertext_size);
EXPORT_SYMBOL_GPL(ooa_shared_secret_size);
EXPORT_SYMBOL_GPL(ooa_keypair);
EXPORT_SYMBOL_GPL(ooa_keypair_derand);
EXPORT_SYMBOL_GPL(ooa_encapsulate);
EXPORT_SYMBOL_GPL(ooa_encapsulate_derand);
EXPORT_SYMBOL_GPL(ooa_decapsulate);
EXPORT_SYMBOL_GPL(ooa_selftest);
EXPORT_SYMBOL_GPL(ooa_kernel_platform);

static int __init ooa_linux_init(void)
{
    int ret = ooa_selftest(&ooa_linux_default);

    if (ret != OOA_OK) {
        pr_err("ooa: ML-KEM selftest failed (%d)\n", ret);
        return -EINVAL;
    }
    pr_info("ooa: ML-KEM-512/768/1024 selftests passed\n");
    return 0;
}

static void __exit ooa_linux_exit(void)
{
}

module_init(ooa_linux_init);
module_exit(ooa_linux_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("OOA portable FIPS 203 ML-KEM service");
MODULE_AUTHOR("OOA");
