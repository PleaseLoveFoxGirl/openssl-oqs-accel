#ifndef GM7_INTERNAL_H
#define GM7_INTERNAL_H

#include <gmssl/portability.h>

static inline uint32_t gm7_load_be32(const uint8_t *p)
{
	return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16)
		| ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static inline uint64_t gm7_load_be64(const uint8_t *p)
{
	return ((uint64_t)gm7_load_be32(p) << 32) | gm7_load_be32(p + 4);
}

static inline void gm7_store_be32(uint8_t *p, uint32_t x)
{
	p[0] = (uint8_t)(x >> 24); p[1] = (uint8_t)(x >> 16);
	p[2] = (uint8_t)(x >> 8); p[3] = (uint8_t)x;
}

static inline void gm7_store_be64(uint8_t *p, uint64_t x)
{
	gm7_store_be32(p, (uint32_t)(x >> 32));
	gm7_store_be32(p + 4, (uint32_t)x);
}

static inline int gm7_hexval(char c)
{
	if(c>='0'&&c<='9')return c-'0';
	if(c>='a'&&c<='f')return c-'a'+10;
	if(c>='A'&&c<='F')return c-'A'+10;
	return -1;
}

static inline uint32_t gm7_rotl32(uint32_t x, unsigned int n)
{
	n &= 31;
	return (x << n) | (x >> ((32 - n) & 31));
}

static inline void gm7_cleanse(void *ptr, size_t len)
{
	volatile uint8_t *p = (volatile uint8_t *)ptr;
	while (len--) *p++ = 0;
}

static inline int gm7_secure_equal(const void *av, const void *bv, size_t len)
{
	const volatile uint8_t *a = (const volatile uint8_t *)av;
	const volatile uint8_t *b = (const volatile uint8_t *)bv;
	uint8_t diff = 0;
	while (len--) diff |= *a++ ^ *b++;
	return diff == 0;
}

#endif
