/* SPDX-License-Identifier: Apache-2.0 */
#include "ooa_internal.h"

#define OOA_ALLOC_ALIGNMENT 32u
#define OOA_ALLOC_OVERHEAD (OOA_ALLOC_ALIGNMENT + sizeof(void *))

void ooa_cleanse(void *ptr, size_t len)
{
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    size_t i;

    if (ptr == NULL)
        return;
    for (i = 0; i < len; i++)
        p[i] = 0;
}

int ooa_random(const ooa_platform *platform, uint8_t *out, size_t len)
{
    if (platform == NULL || platform->random == NULL
        || (out == NULL && len != 0))
        return OOA_ERR_INVALID;
    if (platform->random(platform->ctx, out, len) != 0) {
        ooa_cleanse(out, len);
        return OOA_ERR_RNG;
    }
    return OOA_OK;
}

void *ooa_platform_alloc(void *ctx, size_t len)
{
    const ooa_platform *platform = (const ooa_platform *)ctx;
    uint8_t *base, *aligned;
    uintptr_t address;
    size_t total;

    if (platform == NULL || platform->allocate == NULL
        || platform->deallocate == NULL || len > SIZE_MAX - OOA_ALLOC_OVERHEAD)
        return NULL;
    total = len + OOA_ALLOC_OVERHEAD;
    base = (uint8_t *)platform->allocate(platform->ctx, total);
    if (base == NULL)
        return NULL;
    ooa_cleanse(base, total);
    address = (uintptr_t)base + sizeof(void *);
    address = (address + (OOA_ALLOC_ALIGNMENT - 1))
              & ~(uintptr_t)(OOA_ALLOC_ALIGNMENT - 1);
    aligned = (uint8_t *)address;
    ((void **)aligned)[-1] = base;
    return aligned;
}

void ooa_platform_free(void *ctx, void *ptr, size_t len)
{
    const ooa_platform *platform = (const ooa_platform *)ctx;
    uint8_t *base;
    size_t total;

    if (platform == NULL || ptr == NULL || platform->deallocate == NULL
        || len > SIZE_MAX - OOA_ALLOC_OVERHEAD)
        return;
    base = (uint8_t *)((void **)ptr)[-1];
    total = len + OOA_ALLOC_OVERHEAD;
    ooa_cleanse(base, total);
    platform->deallocate(platform->ctx, base, total);
}

int ooa_ct_equal(const uint8_t *a, const uint8_t *b, size_t len)
{
    uint8_t difference = 0;
    size_t i;

    if (a == NULL || b == NULL)
        return 0;
    for (i = 0; i < len; i++)
        difference |= (uint8_t)(a[i] ^ b[i]);
    return difference == 0;
}
