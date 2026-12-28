/* SPDX-License-Identifier: MIT */
/* Internal math, hash, and field interfaces shared across ecc_core sources. */
#ifndef ECC_INTERNAL_H
#define ECC_INTERNAL_H

#include "ecc_core.h"

/* Streaming SHA-256 context. */
typedef struct {
    uint32_t state[8];
    uint64_t total_len;
    uint8_t buf[64];
    size_t buf_len;
} ecc_sha256_ctx_t;

void ecc_sha256_init(ecc_sha256_ctx_t *ctx);
void ecc_sha256_update(ecc_sha256_ctx_t *ctx, const uint8_t *data, size_t len);
void ecc_sha256_final(ecc_sha256_ctx_t *ctx, uint8_t out[32]);

/* Streaming SHA-512 context. */
typedef struct {
    uint64_t state[8];
    uint64_t total_lo;
    uint64_t total_hi;
    uint8_t buf[128];
    size_t buf_len;
} ecc_sha512_ctx_t;

void ecc_sha512_init(ecc_sha512_ctx_t *ctx);
void ecc_sha512_update(ecc_sha512_ctx_t *ctx, const uint8_t *data, size_t len);
void ecc_sha512_final(ecc_sha512_ctx_t *ctx, uint8_t out[64]);

/* GF(2^255 - 19) element supporting both 10-limb and 5-limb backends. */
typedef struct {
    union {
        int32_t l10[10];
        uint64_t l5[5];
        int64_t l10_64[10];
    } u;
} ecc_fe25519_t;

void ecc_fe_zero(ecc_fe25519_t *h);
void ecc_fe_one(ecc_fe25519_t *h);
void ecc_fe_copy(ecc_fe25519_t *h, const ecc_fe25519_t *f);
void ecc_fe_frombytes(ecc_fe25519_t *h, const uint8_t s[32]);
void ecc_fe_tobytes(uint8_t s[32], const ecc_fe25519_t *h);
void ecc_fe_add(ecc_fe25519_t *h, const ecc_fe25519_t *f,
                const ecc_fe25519_t *g);
void ecc_fe_sub(ecc_fe25519_t *h, const ecc_fe25519_t *f,
                const ecc_fe25519_t *g);
void ecc_fe_neg(ecc_fe25519_t *h, const ecc_fe25519_t *f);
void ecc_fe_mul(ecc_fe25519_t *h, const ecc_fe25519_t *f,
                const ecc_fe25519_t *g);
void ecc_fe_sq(ecc_fe25519_t *h, const ecc_fe25519_t *f);
void ecc_fe_mul_a24(ecc_fe25519_t *h, const ecc_fe25519_t *f, uint32_t a24);
void ecc_fe_invert(ecc_fe25519_t *out, const ecc_fe25519_t *z);
void ecc_fe_pow22523(ecc_fe25519_t *out, const ecc_fe25519_t *z);
void ecc_fe_cswap(ecc_fe25519_t *f, ecc_fe25519_t *g, uint32_t b);
void ecc_fe_cmov(ecc_fe25519_t *f, const ecc_fe25519_t *g, uint32_t b);
int ecc_fe_isnegative(const ecc_fe25519_t *f);
int ecc_fe_isnonzero(const ecc_fe25519_t *f);

/* Ed25519 scalar arithmetic modulo L. */
void ecc_sc25519_reduce(uint8_t out[32], const uint8_t in[64]);
void ecc_sc25519_muladd(uint8_t out[32], const uint8_t a[32],
                        const uint8_t b[32], const uint8_t c[32]);
int ecc_sc25519_is_canonical(const uint8_t s[32]);

/* 256-bit unsigned integer in little-endian 64-bit limbs for NIST P-256. */
typedef struct {
    uint64_t w[4];
} ecc_u256_t;

extern const ecc_u256_t ECC_P256_P;
extern const ecc_u256_t ECC_P256_N;
extern const ecc_u256_t ECC_P256_HALF_N;
extern const ecc_u256_t ECC_P256_B;
extern const ecc_u256_t ECC_P256_GX;
extern const ecc_u256_t ECC_P256_GY;

void ecc_u256_from_be(ecc_u256_t *out, const uint8_t in[32]);
void ecc_u256_to_be(uint8_t out[32], const ecc_u256_t *in);
int ecc_u256_is_zero(const ecc_u256_t *a);
int ecc_u256_cmp(const ecc_u256_t *a, const ecc_u256_t *b);
uint32_t ecc_u256_get_bit(const ecc_u256_t *a, unsigned int bit);
void ecc_u256_cswap(ecc_u256_t *a, ecc_u256_t *b, uint32_t swap);

/* Field arithmetic modulo p_256 (standard domain [0, p-1]). */
void ecc_fp256_add(ecc_u256_t *out, const ecc_u256_t *a, const ecc_u256_t *b);
void ecc_fp256_sub(ecc_u256_t *out, const ecc_u256_t *a, const ecc_u256_t *b);
void ecc_fp256_mul(ecc_u256_t *out, const ecc_u256_t *a, const ecc_u256_t *b);
void ecc_fp256_sq(ecc_u256_t *out, const ecc_u256_t *a);
void ecc_fp256_inv(ecc_u256_t *out, const ecc_u256_t *a);

/* Scalar arithmetic modulo n_256 (standard domain [0, n-1]). */
void ecc_fn256_add(ecc_u256_t *out, const ecc_u256_t *a, const ecc_u256_t *b);
void ecc_fn256_sub(ecc_u256_t *out, const ecc_u256_t *a, const ecc_u256_t *b);
void ecc_fn256_mul(ecc_u256_t *out, const ecc_u256_t *a, const ecc_u256_t *b);
void ecc_fn256_inv(ecc_u256_t *out, const ecc_u256_t *a);
void ecc_fn256_reduce(ecc_u256_t *out, const ecc_u256_t *a);

#endif /* ECC_INTERNAL_H */
