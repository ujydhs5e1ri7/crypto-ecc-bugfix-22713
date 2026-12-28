/* SPDX-License-Identifier: MIT */
/* Constant-time Ed25519 scalar arithmetic modulo L (RFC 8032). */
#include "ecc_internal.h"

#include <string.h>

typedef unsigned __int128 sc_u128_t;

/* L = 2^252 + 27742317777372353535851937790883648493 (little-endian limbs). */
static const uint64_t ED25519_L[4] = {
    0x5812631a5cf5d3edULL,
    0x14def9dea2f79cd6ULL,
    0x0000000000000000ULL,
    0x1000000000000000ULL,
};

static uint64_t load_le64(const uint8_t p[8]) {
    uint64_t v = 0ULL;
    for (int i = 7; i >= 0; --i) {
        v = (v << 8) | (uint64_t)p[i];
    }
    return v;
}

static void store_le64(uint8_t p[8], uint64_t v) {
    for (int i = 0; i < 8; ++i) {
        p[i] = (uint8_t)v;
        v >>= 8;
    }
}

static void sc_cond_sub_l(uint64_t acc[5]) {
    uint64_t diff[5];
    uint64_t borrow = 0ULL;
    for (int i = 0; i < 4; ++i) {
        sc_u128_t sub = (sc_u128_t)ED25519_L[i] + borrow;
        diff[i] = acc[i] - (uint64_t)sub;
        borrow = ((sc_u128_t)acc[i] < sub) ? 1ULL : 0ULL;
    }
    diff[4] = acc[4] - borrow;
    uint64_t underflow = (acc[4] < borrow) ? 1ULL : 0ULL;
    uint64_t mask = underflow - 1ULL; /* All 1s if acc >= L, else 0. */
    for (int i = 0; i < 5; ++i) {
        acc[i] = (acc[i] & ~mask) | (diff[i] & mask);
    }
}

static void sc_reduce_512(uint8_t out[32], const uint64_t x[8]) {
    uint64_t acc[5] = {0ULL, 0ULL, 0ULL, 0ULL, 0ULL};
    for (int bit = 511; bit >= 0; --bit) {
        uint64_t in_bit = (x[bit / 64] >> (unsigned int)(bit % 64)) & 1ULL;
        uint64_t carry = in_bit;
        for (int i = 0; i < 5; ++i) {
            uint64_t next_carry = acc[i] >> 63;
            acc[i] = (acc[i] << 1) | carry;
            carry = next_carry;
        }
        sc_cond_sub_l(acc);
    }
    for (int i = 0; i < 4; ++i) {
        store_le64(out + (size_t)i * 8U, acc[i]);
    }
}

void ecc_sc25519_reduce(uint8_t out[32], const uint8_t in[64]) {
    uint64_t x[8];
    for (int i = 0; i < 8; ++i) {
        x[i] = load_le64(in + (size_t)i * 8U);
    }
    sc_reduce_512(out, x);
}

void ecc_sc25519_muladd(uint8_t out[32], const uint8_t a[32],
                        const uint8_t b[32], const uint8_t c[32]) {
    uint64_t la[4];
    uint64_t lb[4];
    uint64_t lc[4];
    uint64_t prod[8] = {0ULL};

    for (int i = 0; i < 4; ++i) {
        la[i] = load_le64(a + (size_t)i * 8U);
        lb[i] = load_le64(b + (size_t)i * 8U);
        lc[i] = load_le64(c + (size_t)i * 8U);
    }

    for (int i = 0; i < 4; ++i) {
        sc_u128_t carry = 0U;
        for (int j = 0; j < 4; ++j) {
            carry += (sc_u128_t)la[i] * lb[j] + prod[i + j];
            prod[i + j] = (uint64_t)carry;
            carry >>= 64;
        }
        prod[i + 4] += (uint64_t)carry;
    }

    sc_u128_t add_carry = 0U;
    for (int i = 0; i < 4; ++i) {
        add_carry += (sc_u128_t)prod[i] + lc[i];
        prod[i] = (uint64_t)add_carry;
        add_carry >>= 64;
    }
    for (int i = 4; i < 8; ++i) {
        add_carry += prod[i];
        prod[i] = (uint64_t)add_carry;
        add_carry >>= 64;
    }

    sc_reduce_512(out, prod);
}

int ecc_sc25519_is_canonical(const uint8_t s[32]) {
    uint64_t v[4];
    for (int i = 0; i < 4; ++i) {
        v[i] = load_le64(s + (size_t)i * 8U);
    }
    uint64_t borrow = 0ULL;
    for (int i = 0; i < 4; ++i) {
        sc_u128_t sub = (sc_u128_t)ED25519_L[i] + borrow;
        borrow = ((sc_u128_t)v[i] < sub) ? 1ULL : 0ULL;
    }
    return (int)borrow; /* 1 iff s < L. */
}
