/* SPDX-License-Identifier: Apache-2.0 */
#ifndef OOA_H
#define OOA_H

#if defined(__KERNEL__)
# include <linux/types.h>
# include <linux/stddef.h>
# include <linux/limits.h>
typedef u8 uint8_t;
typedef u16 uint16_t;
typedef u32 uint32_t;
typedef u64 uint64_t;
typedef s16 int16_t;
typedef s32 int32_t;
typedef s64 int64_t;
typedef unsigned long uintptr_t;
# ifndef INT16_MAX
#  define INT16_MAX 32767
#  define INT16_MIN (-32767 - 1)
#  define UINT16_MAX 65535U
#  define INT32_MAX 2147483647
#  define INT32_MIN (-2147483647 - 1)
#  define UINT32_MAX 4294967295U
# endif
#else
# include <stddef.h>
# include <stdint.h>
#endif

#if defined(__KERNEL__)
/* Public kernel services remain visible for EXPORT_SYMBOL_GPL; internals do not. */
# if defined(__GNUC__) || defined(__clang__)
#  define OOA_HIDDEN __attribute__((visibility("hidden")))
#  define OOA_API __attribute__((visibility("default")))
# else
#  define OOA_HIDDEN
#  define OOA_API
# endif
#elif defined(_WIN32)
# define OOA_HIDDEN
# if defined(OOA_BUILD_DLL) || defined(OOA_BUILD_DRIVER)
#  define OOA_API __declspec(dllexport)
# elif defined(OOA_USE_DLL) || defined(OOA_USE_DRIVER)
#  define OOA_API __declspec(dllimport)
# else
#  define OOA_API
# endif
#elif defined(__GNUC__) || defined(__clang__)
# define OOA_HIDDEN __attribute__((visibility("hidden")))
# define OOA_API __attribute__((visibility("default")))
#else
# define OOA_HIDDEN
# define OOA_API
#endif

#ifdef __cplusplus
extern "C" {
#endif

enum ooa_parameter_set {
    OOA_MLKEM512 = 512,
    OOA_MLKEM768 = 768,
    OOA_MLKEM1024 = 1024
};

enum ooa_status {
    OOA_OK = 0,
    OOA_ERR_INVALID = -1,
    OOA_ERR_RNG = -2,
    OOA_ERR_NOMEM = -3,
    OOA_ERR_PCT = -4,
    OOA_ERR_CRYPTO = -5
};

/* random returns 0 on success; allocate returns NULL on failure.
 * Both allocation callbacks are mandatory. Buffers must be exactly sized,
 * non-overlapping, and outputs are zeroed after any correctly-sized failure. */
typedef struct ooa_platform {
    void *ctx;
    int (*random)(void *ctx, uint8_t *out, size_t len);
    void *(*allocate)(void *ctx, size_t len);
    void (*deallocate)(void *ctx, void *ptr, size_t len);
} ooa_platform;

/* Minimal public C ABI. All Keccak/ML-KEM implementation symbols stay hidden. */
OOA_API size_t ooa_public_key_size(int parameter_set);
OOA_API size_t ooa_secret_key_size(int parameter_set);
OOA_API size_t ooa_ciphertext_size(int parameter_set);
OOA_API size_t ooa_shared_secret_size(void);

OOA_API int ooa_keypair(int parameter_set,
                           uint8_t *pk, size_t pk_len,
                           uint8_t *sk, size_t sk_len,
                           const ooa_platform *platform);
OOA_API int ooa_keypair_derand(int parameter_set,
                                  uint8_t *pk, size_t pk_len,
                                  uint8_t *sk, size_t sk_len,
                                  const uint8_t seed[64],
                                  const ooa_platform *platform);
OOA_API int ooa_encapsulate(int parameter_set,
                               uint8_t *ct, size_t ct_len,
                               uint8_t *ss, size_t ss_len,
                               const uint8_t *pk, size_t pk_len,
                               const ooa_platform *platform);
OOA_API int ooa_encapsulate_derand(int parameter_set,
                                      uint8_t *ct, size_t ct_len,
                                      uint8_t *ss, size_t ss_len,
                                      const uint8_t *pk, size_t pk_len,
                                      const uint8_t entropy[32],
                                      const ooa_platform *platform);
OOA_API int ooa_decapsulate(int parameter_set,
                               uint8_t *ss, size_t ss_len,
                               const uint8_t *ct, size_t ct_len,
                               const uint8_t *sk, size_t sk_len,
                               const ooa_platform *platform);

/* Fixed OpenSSL/FIPS203 interoperability vectors; allocation is still required. */
OOA_API int ooa_selftest(const ooa_platform *platform);
#if !defined(__KERNEL__) && !defined(OOA_WINDOWS_KERNEL)
/* CNG on Windows; getrandom with a safe /dev/urandom fallback on Linux. */
OOA_API const ooa_platform *ooa_default_platform(void);
#endif
#if defined(__KERNEL__)
/* Default adapter uses GFP_KERNEL: call only from sleepable kernel context. */
OOA_API const ooa_platform *ooa_kernel_platform(void);
#elif defined(OOA_WINDOWS_KERNEL)
/* Default adapter is PASSIVE_LEVEL-only; use a custom adapter otherwise. */
OOA_API const ooa_platform *ooa_windows_kernel_platform(void);
#endif

#ifdef __cplusplus
}
#endif
#endif
