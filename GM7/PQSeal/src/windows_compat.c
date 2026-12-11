#ifdef _WIN32
#include "internal.h"
#include <windows.h>
#include <bcrypt.h>
#include <accctrl.h>
#include <aclapi.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>

static int wide_path(const char *path, WCHAR **out) {
    int n;
    *out = NULL;
    if (!path || !*path) { errno = EINVAL; return -1; }
    n = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, path, -1, NULL, 0);
    if (n <= 0) { errno = EINVAL; return -1; }
    *out = malloc((size_t)n * sizeof(WCHAR));
    if (!*out) { errno = ENOMEM; return -1; }
    if (MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, path, -1, *out, n) != n) {
        free(*out); *out = NULL; errno = EINVAL; return -1;
    }
    return 0;
}

static int handle_fd(HANDLE h, int inherit) {
    int fd = _open_osfhandle((intptr_t)h, _O_RDWR | _O_BINARY | (inherit ? 0 : _O_NOINHERIT));
    if (fd < 0) CloseHandle(h);
    return fd;
}

int pq_open_read_fd(const char *path) {
    WCHAR *wpath;
    HANDLE h;
    FILE_ATTRIBUTE_TAG_INFO tag;
    BY_HANDLE_FILE_INFORMATION info;
    int fd;
    if (wide_path(path, &wpath) != 0) return -1;
    h = CreateFileW(wpath, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING,
                    FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_SEQUENTIAL_SCAN, NULL);
    free(wpath);
    if (h == INVALID_HANDLE_VALUE) { errno = EACCES; return -1; }
    memset(&tag, 0, sizeof(tag)); memset(&info, 0, sizeof(info));
    if (!GetFileInformationByHandle(h, &info) || GetFileType(h) != FILE_TYPE_DISK ||
        (info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) ||
        !GetFileInformationByHandleEx(h, FileAttributeTagInfo, &tag, sizeof(tag)) ||
        (tag.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)) {
        CloseHandle(h); errno = EINVAL; return -1;
    }
    fd = _open_osfhandle((intptr_t)h, _O_RDONLY | _O_BINARY | _O_NOINHERIT);
    if (fd < 0) CloseHandle(h);
    return fd;
}

int pq_fd_size(int fd, uint64_t *size) {
    HANDLE h = (HANDLE)_get_osfhandle(fd);
    FILE_ATTRIBUTE_TAG_INFO tag;
    BY_HANDLE_FILE_INFORMATION info;
    if (h == INVALID_HANDLE_VALUE) return -1;
    memset(&tag, 0, sizeof(tag)); memset(&info, 0, sizeof(info));
    if (!GetFileInformationByHandle(h, &info) || GetFileType(h) != FILE_TYPE_DISK ||
        (info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) ||
        !GetFileInformationByHandleEx(h, FileAttributeTagInfo, &tag, sizeof(tag)) ||
        (tag.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)) return -1;
    *size = ((uint64_t)info.nFileSizeHigh << 32) | info.nFileSizeLow;
    return 0;
}

int pq_fchmod(int fd, int mode) {
    HANDLE process = GetCurrentProcess(), token = NULL, h = (HANDLE)_get_osfhandle(fd);
    PTOKEN_USER user = NULL;
    PSID system_sid = NULL, world_sid = NULL;
    PACL acl = NULL;
    DWORD needed = 0, acl_size, error;
    int rc = -1;
    if (h == INVALID_HANDLE_VALUE || (mode & ~0777) != 0) { errno = EINVAL; return -1; }
    if (!OpenProcessToken(process, TOKEN_QUERY, &token)) return -1;
    if (GetTokenInformation(token, TokenUser, NULL, 0, &needed) || GetLastError() != ERROR_INSUFFICIENT_BUFFER) goto done;
    user = malloc(needed);
    if (!user || !GetTokenInformation(token, TokenUser, user, needed, &needed)) goto done;
    acl_size = sizeof(ACL) + 3u * (sizeof(ACCESS_ALLOWED_ACE) - sizeof(DWORD)) +
               GetLengthSid(user->User.Sid);
    needed = 0;
    if (!CreateWellKnownSid(WinLocalSystemSid, NULL, NULL, &needed)) {
        if (GetLastError() != ERROR_INSUFFICIENT_BUFFER) goto done;
        system_sid = malloc(needed);
        if (!system_sid || !CreateWellKnownSid(WinLocalSystemSid, NULL, system_sid, &needed)) goto done;
        acl_size += GetLengthSid(system_sid);
    }
    if (mode & 0004) {
        needed = 0;
        if (CreateWellKnownSid(WinWorldSid, NULL, NULL, &needed) || GetLastError() != ERROR_INSUFFICIENT_BUFFER) goto done;
        world_sid = malloc(needed);
        if (!world_sid || !CreateWellKnownSid(WinWorldSid, NULL, world_sid, &needed)) goto done;
        acl_size += GetLengthSid(world_sid);
    }
    acl = malloc(acl_size);
    if (!acl || !InitializeAcl(acl, acl_size, ACL_REVISION) ||
        !AddAccessAllowedAce(acl, ACL_REVISION, (mode & 0200) ? GENERIC_ALL : GENERIC_READ, user->User.Sid) ||
        !AddAccessAllowedAce(acl, ACL_REVISION, GENERIC_ALL, system_sid) ||
        (world_sid && !AddAccessAllowedAce(acl, ACL_REVISION, GENERIC_READ, world_sid))) goto done;
    error = SetSecurityInfo(h, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                            NULL, NULL, acl, NULL);
    if (error == ERROR_SUCCESS) rc = 0; else errno = EACCES;
done:
    free(acl); free(world_sid); free(system_sid); free(user);
    if (token) CloseHandle(token);
    return rc;
}

int pq_mkstemp(char *path) {
    static const char alphabet[] = "abcdefghijklmnopqrstuvwxyz0123456789";
    size_t length = path ? strlen(path) : 0;
    unsigned attempt;
    if (length < 6 || strcmp(path + length - 6, "XXXXXX") != 0) { errno = EINVAL; return -1; }
    for (attempt = 0; attempt < 100; attempt++) {
        unsigned char random[2];
        WCHAR *wpath;
        HANDLE h;
        int i, fd;
        for (i = 0; i < 6; i++) {
            uint16_t v;
            do {
                if (BCryptGenRandom(NULL, random, sizeof(random), BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) { errno = EIO; return -1; }
                v = (uint16_t)random[0] | ((uint16_t)random[1] << 8);
            } while (v >= 65520);
            path[length - 6 + i] = alphabet[v % 36];
        }
        if (wide_path(path, &wpath) != 0) return -1;
        h = CreateFileW(wpath, GENERIC_READ | GENERIC_WRITE | WRITE_DAC, 0, NULL, CREATE_NEW,
                        FILE_ATTRIBUTE_TEMPORARY | FILE_ATTRIBUTE_NOT_CONTENT_INDEXED |
                        FILE_FLAG_OPEN_REPARSE_POINT, NULL);
        free(wpath);
        if (h == INVALID_HANDLE_VALUE) {
            if (GetLastError() == ERROR_FILE_EXISTS) continue;
            errno = EACCES; return -1;
        }
        fd = handle_fd(h, 0);
        if (fd >= 0) return fd;
        return -1;
    }
    errno = EEXIST; return -1;
}

int pq_move_no_replace(const char *from, const char *to) {
    WCHAR *a, *b;
    int rc = -1;
    if (wide_path(from, &a) != 0) return -1;
    if (wide_path(to, &b) != 0) { free(a); return -1; }
    if (MoveFileExW(a, b, MOVEFILE_WRITE_THROUGH)) rc = 0;
    free(a); free(b); return rc;
}

int pq_unlink_utf8(const char *path) {
    WCHAR *wpath;
    int rc;
    if (wide_path(path, &wpath) != 0) return -1;
    rc = _wunlink(wpath); free(wpath); return rc;
}

char *getpass(const char *prompt) {
    static char buffer[1025];
    size_t used = 0;
    DWORD mode = 0, got;
    HANDLE input = GetStdHandle(STD_INPUT_HANDLE);
    BOOL console = input != INVALID_HANDLE_VALUE && input != NULL && GetConsoleMode(input, &mode);
    int overflow = 0;
    memset(buffer, 0, sizeof(buffer));
    if (input == INVALID_HANDLE_VALUE || input == NULL) return NULL;
    if (console && !SetConsoleMode(input, (mode & ~ENABLE_ECHO_INPUT) | ENABLE_LINE_INPUT)) return NULL;
    fputs(prompt, stderr); fflush(stderr);
    for (;;) {
        char c = 0;
        if (!ReadFile(input, &c, 1, &got, NULL) || got == 0 || c == '\n') break;
        if (c == '\r') continue;
        if (used == sizeof(buffer) - 1) overflow = 1;
        else buffer[used++] = c;
    }
    if (console) SetConsoleMode(input, mode);
    fputc('\n', stderr);
    if (used == 0 || overflow) { SecureZeroMemory(buffer, sizeof(buffer)); return NULL; }
    buffer[used] = 0; return buffer;
}
#endif
