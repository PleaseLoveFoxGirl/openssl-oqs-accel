/* SPDX-License-Identifier: Apache-2.0 */
/* Deliberately no guard: mlkem-native includes this once per parameter set. */
#include <ooa/ooa.h>

#define MLK_CONFIG_NO_ASM
#define MLK_CONFIG_SERIAL_FIPS202_ONLY
#define MLK_CONFIG_NO_RANDOMIZED_API
#define MLK_CONFIG_EXTERNAL_API_QUALIFIER OOA_HIDDEN
#define MLK_CONFIG_INTERNAL_API_QUALIFIER OOA_HIDDEN
#define MLK_CONFIG_FIPS202_CUSTOM_HEADER "ooa_fips202.h"
#define MLK_CONFIG_CONTEXT_PARAMETER
#define MLK_CONFIG_CONTEXT_PARAMETER_TYPE void *

OOA_HIDDEN void *ooa_platform_alloc(void *ctx, size_t len);
OOA_HIDDEN void ooa_platform_free(void *ctx, void *ptr, size_t len);

#define MLK_CONFIG_CUSTOM_ALLOC_FREE
#define MLK_CUSTOM_ALLOC(v, T, N, context) \
    T *v = (T *)ooa_platform_alloc((context), sizeof(T) * (N))
#define MLK_CUSTOM_FREE(v, T, N, context) \
    ooa_platform_free((context), (v), sizeof(T) * (N))

#define MLK_CONFIG_CUSTOM_ZEROIZE
static inline void mlk_zeroize(void *ptr, size_t len)
{
    volatile uint8_t *p = (volatile uint8_t *)ptr;

    while (len-- != 0)
        *p++ = 0;
}

#if defined(__KERNEL__)
# include <linux/string.h>
#else
# include <string.h>
#endif
#define MLK_CONFIG_CUSTOM_MEMCPY
#define MLK_CONFIG_CUSTOM_MEMSET
#define mlk_memcpy memcpy
#define mlk_memset memset
