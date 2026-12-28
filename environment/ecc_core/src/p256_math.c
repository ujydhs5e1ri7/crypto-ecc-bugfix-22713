/* SPDX-License-Identifier: MIT */
/* Constant-time 256-bit modular arithmetic for NIST P-256 (p_256 and n_256). */
#include "ecc_internal.h"

typedef unsigned __int128 p256_u128_t;

const ecc_u256_t ECC_P256_P = {{0xffffffffffffffffULL, 0x00000000ffffffffULL,
                                0x0000000000000000ULL, 0xffffffff00000001ULL}};
const ecc_u256_t ECC_P256_N = {{0xf3b9cac2fc632551ULL, 0xbce6faada7179e84ULL,
                                0xffffffffffffffffULL, 0xffffffff00000000ULL}};
const ecc_u256_t ECC_P256_HALF_N = {
    {0x79dce5617e3192a8ULL, 0xde737d56d38bcf42ULL, 0x7fffffffffffffffULL,
     0x7fffffff80000000ULL}};
const ecc_u256_t ECC_P256_B = {{0x3bce3c3e27d2604bULL, 0x651d06b0cc53b0f6ULL,
                                0xb3ebbd55769886bcULL, 0x5ac635d8aa3a93e7ULL}};
const ecc_u256_t ECC_P256_GX = {{0xf4a13945d898c296ULL, 0x77037d812deb33a0ULL,
                                 0xf8bce6e563a440f2ULL, 0x6b17d1f2e12c4247ULL}};
const ecc_u256_t ECC_P256_GY = {{0xcbb6406837bf51f5ULL, 0x2bce33576b315eceULL,
                                 0x8ee7eb4a7c0f9e16ULL, 0x4fe342e2fe1a7f9bULL}};

static const ecc_u256_t P256_R1_P = {
    {0x0000000000000001ULL, 0xffffffff00000000ULL, 0xffffffffffffffffULL,
     0x00000000fffffffeULL}};
static const ecc_u256_t P256_R2_P = {
    {0x0000000000000003ULL, 0xfffffffbffffffffULL, 0xfffffffffffffffeULL,
     0x00000004fffffffdULL}};
static const ecc_u256_t P256_R1_N = {
    {0x0c46353d039cdaafULL, 0x4319055258e8617bULL, 0x0000000000000000ULL,
     0x00000000ffffffffULL}};
static const ecc_u256_t P256_R2_N = {
    {0x83244c95be79eea2ULL, 0x4699799c49bd6fa6ULL, 0x2845b2392b6bec59ULL,
     0x66e12d94f3d95620ULL}};
static const uint64_t P256_P0_INV = 0x0000000000000001ULL;
static const uint64_t P256_N0_INV = 0xccd1c8aaee00bc4fULL;

void ecc_u256_from_be(ecc_u256_t *out, const uint8_t in[32]) {
    for (int i = 0; i < 4; ++i) {
        uint64_t v = 0ULL;
        const uint8_t *p = in + (size_t)(3 - i) * 8U;
        for (int j = 0; j < 8; ++j) {
            v = (v << 8) | (uint64_t)p[j];
        }
        out->w[i] = v;
    }
}

void ecc_u256_to_be(uint8_t out[32], const ecc_u256_t *in) {
    for (int i = 0; i < 4; ++i) {
        uint64_t v = in->w[3 - i];
        uint8_t *p = out + (size_t)i * 8U;
        for (int j = 7; j >= 0; --j) {
            p[j] = (uint8_t)v;
            v >>= 8;
        }
    }
}

int ecc_u256_is_zero(const ecc_u256_t *a) {
    uint64_t acc = a->w[0] | a->w[1] | a->w[2] | a->w[3];
    return acc == 0ULL ? 1 : 0;
}

int ecc_u256_cmp(const ecc_u256_t *a, const ecc_u256_t *b) {
    for (int i = 3; i >= 0; --i) {
        if (a->w[i] < b->w[i]) {
            return -1;
        }
        if (a->w[i] > b->w[i]) {
            return 1;
        }
    }
    return 0;
}

uint32_t ecc_u256_get_bit(const ecc_u256_t *a, unsigned int bit) {
    return (uint32_t)((a->w[bit / 64U] >> (bit % 64U)) & 1ULL);
}

void ecc_u256_cswap(ecc_u256_t *a, ecc_u256_t *b, uint32_t swap) {
    uint64_t mask = -(uint64_t)(swap & 1U);
    for (int i = 0; i < 4; ++i) {
        uint64_t d = (a->w[i] ^ b->w[i]) & mask;
        a->w[i] ^= d;
        b->w[i] ^= d;
    }
}

static void u256_cmov(ecc_u256_t *dst, const ecc_u256_t *src, uint32_t cond) {
    uint64_t mask = -(uint64_t)(cond & 1U);
    for (int i = 0; i < 4; ++i) {
        dst->w[i] = (dst->w[i] & ~mask) | (src->w[i] & mask);
    }
}

static uint64_t u256_add_raw(ecc_u256_t *out, const ecc_u256_t *a,
                             const ecc_u256_t *b) {
    p256_u128_t carry = 0U;
    for (int i = 0; i < 4; ++i) {
        carry += (p256_u128_t)a->w[i] + b->w[i];
        out->w[i] = (uint64_t)carry;
        carry >>= 64;
    }
    return (uint64_t)carry;
}

static uint64_t u256_sub_raw(ecc_u256_t *out, const ecc_u256_t *a,
                             const ecc_u256_t *b) {
    uint64_t borrow = 0ULL;
    for (int i = 0; i < 4; ++i) {
        p256_u128_t sub = (p256_u128_t)b->w[i] + borrow;
        out->w[i] = a->w[i] - (uint64_t)sub;
        borrow = ((p256_u128_t)a->w[i] < sub) ? 1ULL : 0ULL;
    }
    return borrow;
}

static void u256_mod_add(ecc_u256_t *out, const ecc_u256_t *a,
                         const ecc_u256_t *b, const ecc_u256_t *m) {
    ecc_u256_t sum;
    ecc_u256_t diff;
    uint64_t carry = u256_add_raw(&sum, a, b);
    uint64_t borrow = u256_sub_raw(&diff, &sum, m);
    uint32_t use_diff = (uint32_t)((carry != 0ULL) | (borrow == 0ULL));
    u256_cmov(&sum, &diff, use_diff);
    *out = sum;
}

static void u256_mod_sub(ecc_u256_t *out, const ecc_u256_t *a,
                         const ecc_u256_t *b, const ecc_u256_t *m) {
    ecc_u256_t diff;
    ecc_u256_t adj;
    uint64_t borrow = u256_sub_raw(&diff, a, b);
    (void)u256_add_raw(&adj, &diff, m);
    u256_cmov(&diff, &adj, (uint32_t)borrow);
    *out = diff;
}

static void u256_mont_mul(ecc_u256_t *out, const ecc_u256_t *a,
                          const ecc_u256_t *b, const ecc_u256_t *m,
                          uint64_t m0_inv) {
    uint64_t t[6] = {0ULL, 0ULL, 0ULL, 0ULL, 0ULL, 0ULL};
    for (int i = 0; i < 4; ++i) {
        p256_u128_t c = 0U;
        for (int j = 0; j < 4; ++j) {
            c += (p256_u128_t)a->w[j] * b->w[i] + t[j];
            t[j] = (uint64_t)c;
            c >>= 64;
        }
        c += t[4];
        t[4] = (uint64_t)c;
        t[5] = (uint64_t)(c >> 64);

        uint64_t q = t[0] * m0_inv;
        c = ((p256_u128_t)q * m->w[0] + t[0]) >> 64;
        for (int j = 1; j < 4; ++j) {
            c += (p256_u128_t)q * m->w[j] + t[j];
            t[j - 1] = (uint64_t)c;
            c >>= 64;
        }
        c += t[4];
        t[3] = (uint64_t)c;
        t[4] = t[5] + (uint64_t)(c >> 64);
    }
    ecc_u256_t res = {{t[0], t[1], t[2], t[3]}};
    ecc_u256_t diff;
    uint64_t borrow = u256_sub_raw(&diff, &res, m);
    uint32_t use_diff = (uint32_t)((t[4] != 0ULL) | (borrow == 0ULL));
    u256_cmov(&res, &diff, use_diff);
    *out = res;
}

static void u256_mod_inv(ecc_u256_t *out, const ecc_u256_t *a,
                         const ecc_u256_t *m, const ecc_u256_t *r1,
                         const ecc_u256_t *r2, uint64_t m0_inv) {
    ecc_u256_t exp;
    ecc_u256_t two = {{2ULL, 0ULL, 0ULL, 0ULL}};
    ecc_u256_t one = {{1ULL, 0ULL, 0ULL, 0ULL}};
    (void)u256_sub_raw(&exp, m, &two);

    ecc_u256_t base;
    ecc_u256_t acc = *r1;
    u256_mont_mul(&base, a, r2, m, m0_inv);
    for (int bit = 255; bit >= 0; --bit) {
        u256_mont_mul(&acc, &acc, &acc, m, m0_inv);
        ecc_u256_t prod;
        u256_mont_mul(&prod, &acc, &base, m, m0_inv);
        u256_cmov(&acc, &prod, ecc_u256_get_bit(&exp, (unsigned int)bit));
    }
    u256_mont_mul(out, &acc, &one, m, m0_inv);
}

void ecc_fp256_add(ecc_u256_t *out, const ecc_u256_t *a, const ecc_u256_t *b) {
    u256_mod_add(out, a, b, &ECC_P256_P);
}

void ecc_fp256_sub(ecc_u256_t *out, const ecc_u256_t *a, const ecc_u256_t *b) {
    u256_mod_sub(out, a, b, &ECC_P256_P);
}

void ecc_fp256_mul(ecc_u256_t *out, const ecc_u256_t *a, const ecc_u256_t *b) {
    ecc_u256_t am;
    u256_mont_mul(&am, a, &P256_R2_P, &ECC_P256_P, P256_P0_INV);
    u256_mont_mul(out, &am, b, &ECC_P256_P, P256_P0_INV);
}

void ecc_fp256_sq(ecc_u256_t *out, const ecc_u256_t *a) {
    ecc_fp256_mul(out, a, a);
}

void ecc_fp256_inv(ecc_u256_t *out, const ecc_u256_t *a) {
    u256_mod_inv(out, a, &ECC_P256_P, &P256_R1_P, &P256_R2_P, P256_P0_INV);
}

void ecc_fn256_add(ecc_u256_t *out, const ecc_u256_t *a, const ecc_u256_t *b) {
    u256_mod_add(out, a, b, &ECC_P256_N);
}

void ecc_fn256_sub(ecc_u256_t *out, const ecc_u256_t *a, const ecc_u256_t *b) {
    u256_mod_sub(out, a, b, &ECC_P256_N);
}

void ecc_fn256_mul(ecc_u256_t *out, const ecc_u256_t *a, const ecc_u256_t *b) {
    ecc_u256_t am;
    u256_mont_mul(&am, a, &P256_R2_N, &ECC_P256_N, P256_N0_INV);
    u256_mont_mul(out, &am, b, &ECC_P256_N, P256_N0_INV);
}

void ecc_fn256_inv(ecc_u256_t *out, const ecc_u256_t *a) {
    u256_mod_inv(out, a, &ECC_P256_N, &P256_R1_N, &P256_R2_N, P256_N0_INV);
}

void ecc_fn256_reduce(ecc_u256_t *out, const ecc_u256_t *a) {
    ecc_u256_t res = *a;
    ecc_u256_t diff;
    uint64_t borrow = u256_sub_raw(&diff, &res, &ECC_P256_N);
    u256_cmov(&res, &diff, (uint32_t)(borrow == 0ULL));
    *out = res;
}
