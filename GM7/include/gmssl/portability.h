/* SPDX-License-Identifier: Apache-2.0 */
#ifndef GMSSL_PORTABILITY_H
#define GMSSL_PORTABILITY_H

#ifdef __KERNEL__
#include <linux/types.h>
#include <linux/stddef.h>
#include <linux/string.h>
#include <linux/limits.h>
typedef struct _IO_FILE FILE; /* declarations only; no stdio in kernel code */
#ifndef UINT16_C
#define UINT16_C(c) c##U
#endif
#ifndef UINT32_C
#define UINT32_C(c) c##U
#endif
#ifndef UINT64_C
#define UINT64_C(c) c##ULL
#endif
#ifndef UINT32_MAX
#define UINT32_MAX ((uint32_t)~0U)
#endif
#ifndef UINT64_MAX
#define UINT64_MAX ((uint64_t)~0ULL)
#endif
#ifndef SIZE_MAX
#define SIZE_MAX ((size_t)~0UL)
#endif
#elif defined(_KERNEL_MODE)
#include <ntddk.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <limits.h>
typedef struct _IO_FILE FILE;
#ifndef UINT64_C
#define UINT64_C(c) c##ULL
#endif
#ifndef UINT64_MAX
#define UINT64_MAX ((uint64_t)~0ULL)
#endif
#else
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#endif

#endif
