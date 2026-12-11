/* SPDX-License-Identifier: Apache-2.0 */
/* The WDK provides a kernel CRT but deliberately no kernel stdint.h. */
#ifndef OOA_WDK_STDINT_H
#define OOA_WDK_STDINT_H
#include <ntdef.h>

typedef INT8 int8_t;
typedef UINT8 uint8_t;
typedef INT16 int16_t;
typedef UINT16 uint16_t;
typedef INT32 int32_t;
typedef UINT32 uint32_t;
typedef INT64 int64_t;
typedef UINT64 uint64_t;
typedef LONG_PTR intptr_t;
typedef ULONG_PTR uintptr_t;

#define INT8_MIN (-127 - 1)
#define INT8_MAX 127
#define UINT8_MAX 0xffU
#define INT16_MIN (-32767 - 1)
#define INT16_MAX 32767
#define UINT16_MAX 0xffffU
#define INT32_MIN (-2147483647 - 1)
#define INT32_MAX 2147483647
#define UINT32_MAX 0xffffffffU
#define INT64_MIN (-9223372036854775807i64 - 1)
#define INT64_MAX 9223372036854775807i64
#define UINT64_MAX 0xffffffffffffffffui64
#define INTPTR_MIN ((intptr_t)(~(uintptr_t)0 ^ (~(uintptr_t)0 >> 1)))
#define INTPTR_MAX ((intptr_t)(~(uintptr_t)0 >> 1))
#define UINTPTR_MAX (~(uintptr_t)0)
#define SIZE_MAX UINTPTR_MAX

#endif
