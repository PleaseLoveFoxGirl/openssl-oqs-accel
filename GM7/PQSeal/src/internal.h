#ifndef PQSEAL_INTERNAL_H
#define PQSEAL_INTERNAL_H

#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#ifndef _WIN32
#ifndef O_BINARY
#define O_BINARY 0
#endif
#endif

#ifndef PQ_THREAD_LOCAL
# if defined(_MSC_VER)
#  define PQ_THREAD_LOCAL __declspec(thread)
# elif defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
#  define PQ_THREAD_LOCAL _Thread_local
# elif defined(__GNUC__) || defined(__clang__)
#  define PQ_THREAD_LOCAL __thread
# else
#  error "PQSeal requires C11 thread-local storage"
# endif
#endif

#ifdef _WIN32
#include <fcntl.h>
#include <io.h>
#include <sys/stat.h>
#ifdef _MSC_VER
typedef intptr_t ssize_t;
typedef int mode_t;
#endif
#define fdopen _fdopen
#define fileno _fileno
int pq_unlink_utf8(const char *path);
#define unlink pq_unlink_utf8
#define read(fd, buf, len) _read((fd), (buf), (unsigned int)(len))
#define close _close
#define strdup _strdup
#define fsync _commit
#ifndef S_IRUSR
#define S_IRUSR _S_IREAD
#define S_IWUSR _S_IWRITE
#endif
#ifndef O_NOFOLLOW
#define O_NOFOLLOW 0
#endif
#ifndef PATH_MAX
#define PATH_MAX 32768
#endif
int pq_mkstemp(char *path);
#define mkstemp pq_mkstemp
int pq_open_read_fd(const char *path);
int pq_fd_size(int fd, uint64_t *size);
int pq_fchmod(int fd, int mode);
int pq_move_no_replace(const char *from, const char *to);
#define fchmod(fd, mode) pq_fchmod((fd), (int)(mode))
char *getpass(const char *prompt);
#endif

void pq_set_error(const char *fmt, ...);
void pq_put_u32(unsigned char *p, uint32_t v);
void pq_put_u64(unsigned char *p, uint64_t v);
uint32_t pq_get_u32(const unsigned char *p);
uint64_t pq_get_u64(const unsigned char *p);

int pq_read_small_file(const char *path, unsigned char **data, size_t *length, size_t maximum);
int pq_write_atomic(const char *path, const unsigned char *data, size_t length, unsigned mode);

typedef struct {
    FILE *file;
    char *temporary;
    const char *target;
} pq_output;

int pq_output_open(pq_output *out, const char *target);
int pq_output_publish(pq_output *out);
void pq_output_abort(pq_output *out);

#endif
