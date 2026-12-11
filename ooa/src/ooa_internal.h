/* SPDX-License-Identifier: Apache-2.0 */
#ifndef OOA_INTERNAL_H
#define OOA_INTERNAL_H

#include <ooa/ooa.h>
#if defined(__KERNEL__)
# include <linux/string.h>
#else
# include <string.h>
#endif

OOA_HIDDEN int ooa_platform_ready(const ooa_platform *platform, int need_random);
OOA_HIDDEN void *ooa_platform_alloc(void *ctx, size_t len);
OOA_HIDDEN void ooa_platform_free(void *ctx, void *ptr, size_t len);
OOA_HIDDEN void ooa_cleanse(void *ptr, size_t len);
OOA_HIDDEN int ooa_random(const ooa_platform *platform, uint8_t *out,
                          size_t len);
OOA_HIDDEN int ooa_ct_equal(const uint8_t *a, const uint8_t *b, size_t len);

#endif
