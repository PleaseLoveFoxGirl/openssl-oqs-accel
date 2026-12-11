#ifndef GMSSL_SELFTEST_H
#define GMSSL_SELFTEST_H
#ifdef __cplusplus
extern "C" {
#endif
/* Returns 1 on success and 0 on failure; releases no diagnostic plaintext. */
int gm7_selftest(void);
#ifdef __cplusplus
}
#endif
#endif
