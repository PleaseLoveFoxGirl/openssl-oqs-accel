/* SPDX-License-Identifier: Apache-2.0 */
#include <ntddk.h>
#include <bcrypt.h>
#include <ooa/ooa.h>

#define OOA_POOL_TAG 'aooO'

static int ooa_wdk_random(void *ctx, uint8_t *out, size_t len)
{
    (void)ctx;
    if (KeGetCurrentIrql() != PASSIVE_LEVEL
        || len > MAXULONG || (out == NULL && len != 0))
        return -1;
    return BCryptGenRandom(NULL, out, (ULONG)len,
                           BCRYPT_USE_SYSTEM_PREFERRED_RNG) >= 0 ? 0 : -1;
}

static void *ooa_wdk_allocate(void *ctx, size_t len)
{
    (void)ctx;
    if (KeGetCurrentIrql() != PASSIVE_LEVEL)
        return NULL;
    return len == 0 ? NULL : ExAllocatePool2(POOL_FLAG_NON_PAGED, len,
                                             OOA_POOL_TAG);
}

static void ooa_wdk_deallocate(void *ctx, void *ptr, size_t len)
{
    (void)ctx;
    (void)len;
    if (ptr != NULL)
        ExFreePool2(ptr, OOA_POOL_TAG, NULL, 0);
}

static const ooa_platform ooa_wdk_default = {
    NULL, ooa_wdk_random, ooa_wdk_allocate, ooa_wdk_deallocate
};

const ooa_platform *ooa_windows_kernel_platform(void)
{
    return &ooa_wdk_default;
}

static VOID ooa_wdk_unload(PDRIVER_OBJECT driver)
{
    (void)driver;
    /* No devices, globals with mutable state, or outstanding requests. */
}

NTSTATUS DriverEntry(PDRIVER_OBJECT driver, PUNICODE_STRING registry_path)
{
    int ret;

    (void)registry_path;
    /* DriverEntry runs at PASSIVE_LEVEL; no crypto is performed in DllMain. */
    driver->DriverUnload = ooa_wdk_unload;
    ret = ooa_selftest(&ooa_wdk_default);
    return ret == OOA_OK ? STATUS_SUCCESS : STATUS_INVALID_IMAGE_HASH;
}
