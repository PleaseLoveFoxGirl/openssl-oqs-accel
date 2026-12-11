/* SPDX-License-Identifier: Apache-2.0 */
#include "ooa_internal.h"

#if defined(_WIN32)
#include <windows.h>
#include <bcrypt.h>
#include <limits.h>

static int ooa_user_random(void *ctx, uint8_t *out, size_t len)
{
    (void)ctx;
    if (len > ULONG_MAX || (out == NULL && len != 0))
        return -1;
    return BCryptGenRandom(NULL, out, (ULONG)len,
                           BCRYPT_USE_SYSTEM_PREFERRED_RNG) >= 0 ? 0 : -1;
}

static void *ooa_user_allocate(void *ctx, size_t len)
{
    (void)ctx;
    return len == 0 ? NULL : HeapAlloc(GetProcessHeap(), 0, len);
}

static void ooa_user_deallocate(void *ctx, void *ptr, size_t len)
{
    (void)ctx;
    (void)len;
    if (ptr != NULL)
        HeapFree(GetProcessHeap(), 0, ptr);
}

#elif defined(__linux__)
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <unistd.h>

static int ooa_user_random(void *ctx, uint8_t *out, size_t len)
{
    size_t done = 0;
    int fd = -1;

    (void)ctx;
    if (out == NULL && len != 0)
        return -1;
    while (done < len) {
        ssize_t n = getrandom(out + done, len - done, 0);
        if (n > 0) {
            done += (size_t)n;
            continue;
        }
        if (n < 0 && errno == EINTR)
            continue;
        /* EAGAIN may mean the CRNG is not initialized. Never fall back to a
         * potentially not-yet-seeded urandom instance in that case. */
        if (n < 0 && errno == ENOSYS)
            break;
        return -1;
    }
    if (done == len)
        return 0;
    do {
        fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    } while (fd < 0 && errno == EINTR);
    if (fd < 0)
        return -1;
    {
        struct stat st;

        if (fstat(fd, &st) != 0 || !S_ISCHR(st.st_mode)) {
            close(fd);
            return -1;
        }
    }
    while (done < len) {
        ssize_t n = read(fd, out + done, len - done);
        if (n > 0) {
            done += (size_t)n;
            continue;
        }
        if (n < 0 && errno == EINTR)
            continue;
        close(fd);
        return -1;
    }
    return close(fd) == 0 ? 0 : -1;
}

static void *ooa_user_allocate(void *ctx, size_t len)
{
    (void)ctx;
    return len == 0 ? NULL : malloc(len);
}

static void ooa_user_deallocate(void *ctx, void *ptr, size_t len)
{
    (void)ctx;
    (void)len;
    free(ptr);
}
#else
#error "Provide a platform adapter for this operating system"
#endif

static const ooa_platform ooa_user = {
    NULL, ooa_user_random, ooa_user_allocate, ooa_user_deallocate
};

const ooa_platform *ooa_default_platform(void)
{
    return &ooa_user;
}
