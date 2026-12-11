#ifndef _WIN32
#define _POSIX_C_SOURCE 200809L
#endif
#include "internal.h"
#include "pqseal.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifndef _WIN32
#include <unistd.h>
#endif
#ifdef _WIN32
#include <windows.h>
#include <accctrl.h>
#include <aclapi.h>
#include <direct.h>
#define rmdir _rmdir
#endif

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "unit failure at line %d: %s: %s\n", __LINE__, #x, pqseal_last_error()); return 1; } } while (0)

#ifdef _WIN32
static int private_acl(const char *path) {
    PSECURITY_DESCRIPTOR sd = NULL;
    PACL dacl = NULL;
    BOOL present = FALSE, defaulted = FALSE;
    PSID world = NULL;
    DWORD size = 0, revision = 0;
    SECURITY_DESCRIPTOR_CONTROL control = 0;
    int ok = 0;
    if (GetNamedSecurityInfoA(path, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, NULL, NULL, &dacl, NULL, &sd) != ERROR_SUCCESS ||
        !GetSecurityDescriptorDacl(sd, &present, &dacl, &defaulted) || !present || !dacl ||
        !GetSecurityDescriptorControl(sd, &control, &revision) || !(control & SE_DACL_PROTECTED)) goto done;
    if (CreateWellKnownSid(WinWorldSid, NULL, NULL, &size) || GetLastError() != ERROR_INSUFFICIENT_BUFFER) goto done;
    world = malloc(size);
    if (!world || !CreateWellKnownSid(WinWorldSid, NULL, world, &size)) goto done;
    for (DWORD i = 0; i < dacl->AceCount; i++) {
        ACCESS_ALLOWED_ACE *ace = NULL;
        if (!GetAce(dacl, i, (void **)&ace)) goto done;
        if (ace->Header.AceType == ACCESS_ALLOWED_ACE_TYPE && EqualSid(&ace->SidStart, world)) goto done;
    }
    ok = 1;
done:
    free(world);
    if (sd) LocalFree(sd);
    return ok;
}
#endif

static int make_dir(char *dir, size_t cap) {
#ifdef _WIN32
    char temp[MAX_PATH];
    DWORD n = GetTempPathA(sizeof(temp), temp);
    if (n == 0 || n >= sizeof(temp)) return 0;
    for (unsigned i = 0; i < 100; i++) {
        int r = snprintf(dir, cap, "%spqseal-unit-%lu-%u", temp, (unsigned long)GetCurrentProcessId(), i);
        if (r < 0 || (size_t)r >= cap) return 0;
        if (CreateDirectoryA(dir, NULL)) return 1;
        if (GetLastError() != ERROR_ALREADY_EXISTS) return 0;
    }
    return 0;
#else
    if ((size_t)snprintf(dir, cap, "/tmp/pqseal-unit-XXXXXX") >= cap) return 0;
    return mkdtemp(dir) != NULL;
#endif
}

int main(void) {
    unsigned char b[8];
    char dir[1024], path[1200];
    const unsigned char first[] = "first";
    const unsigned char second[] = "second";
    unsigned char *readback = NULL;
    size_t n = 0;
    int written;
    pq_put_u32(b, 0x01020304U);
    CHECK(b[0] == 1 && b[1] == 2 && b[2] == 3 && b[3] == 4);
    CHECK(pq_get_u32(b) == 0x01020304U);
    pq_put_u64(b, UINT64_C(0x0102030405060708));
    CHECK(pq_get_u64(b) == UINT64_C(0x0102030405060708));
    CHECK(PQSEAL_HEADER_SIZE == 1172U);
    CHECK(PQSEAL_PUBLIC_BLOB_SIZE == 1216U);
    CHECK(PQSEAL_PRIVATE_BLOB_SIZE == 2432U);
    CHECK(make_dir(dir, sizeof(dir)));
    written = snprintf(path, sizeof(path), "%s/output", dir);
    CHECK(written > 0 && (size_t)written < sizeof(path));
    CHECK(pq_write_atomic(path, first, sizeof(first), 0600) == 0);
#ifdef _WIN32
    CHECK(private_acl(path));
#endif
    CHECK(pq_write_atomic(path, second, sizeof(second), 0600) != 0);
    CHECK(pq_read_small_file(path, &readback, &n, 100) == 0);
    CHECK(n == sizeof(first) && memcmp(readback, first, n) == 0);
    free(readback);
    CHECK(unlink(path) == 0);
    CHECK(rmdir(dir) == 0);
    puts("unit: PASS");
    return 0;
}
