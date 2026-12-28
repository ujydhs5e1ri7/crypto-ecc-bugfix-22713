/* SPDX-License-Identifier: MIT */
/* GF(2^255 - 19) field arithmetic (10-limb signed radix 2^25.5). */
#include "ecc_internal.h"

#include <string.h>

static const int LIMB_BITS[10] = {26, 25, 26, 25, 26, 25, 26, 25, 26, 25};

static uint32_t load_le32(const uint8_t p[4]) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static void fe_carry_floor(int32_t dst[10], int64_t h[10]) {
    for (int pass = 0; pass < 3; ++pass) {
        for (int i = 0; i < 10; ++i) {
            int bits = LIMB_BITS[i];
            int64_t c = h[i] >> bits;
            h[i] -= c * (1LL << bits);
            if (i == 9) {
                h[0] += c * 19;
            } else {
                h[i + 1] += c;
            }
        }
    }
    for (int i = 0; i < 10; ++i) {
        dst[i] = (int32_t)h[i];
    }
}

static void fe_carry_signed(int32_t dst[10], int64_t h[10]) {
    for (int pass = 0; pass < 2; ++pass) {
        for (int i = 0; i < 10; ++i) {
            int bits = LIMB_BITS[i];
            int64_t c = (h[i] + (1LL << (bits - 1))) >> bits;
            h[i] -= c * (1LL << bits);
            if (i == 9) {
                h[0] += c * 19;
            } else {
                h[i + 1] += c;
            }
        }
    }
    for (int i = 0; i < 10; ++i) {
        dst[i] = (int32_t)h[i];
    }
}

void ecc_fe_zero(ecc_fe25519_t *h) {
    memset(h, 0, sizeof(*h));
}

void ecc_fe_one(ecc_fe25519_t *h) {
    memset(h, 0, sizeof(*h));
    h->u.l10[0] = 1;
}

void ecc_fe_copy(ecc_fe25519_t *h, const ecc_fe25519_t *f) {
    memcpy(h, f, sizeof(*h));
}

void ecc_fe_frombytes(ecc_fe25519_t *h, const uint8_t s[32]) {
    int64_t t[10];
    t[0] = (int64_t)(load_le32(s + 0) & 0x03ffffffU);
    t[1] = (int64_t)((load_le32(s + 3) >> 2) & 0x01ffffffU);
    t[2] = (int64_t)((load_le32(s + 6) >> 3) & 0x03ffffffU);
    t[3] = (int64_t)((load_le32(s + 9) >> 5) & 0x01ffffffU);
    t[4] = (int64_t)((load_le32(s + 12) >> 6) & 0x03ffffffU);
    t[5] = (int64_t)(load_le32(s + 16) & 0x01ffffffU);
    t[6] = (int64_t)((load_le32(s + 19) >> 1) & 0x03ffffffU);
    t[7] = (int64_t)((load_le32(s + 22) >> 3) & 0x01ffffffU);
    t[8] = (int64_t)((load_le32(s + 25) >> 4) & 0x03ffffffU);
    t[9] = (int64_t)(load_le32(s + 28) >> 6);
    memset(h, 0, sizeof(*h));
    fe_carry_floor(h->u.l10, t);
}

void ecc_fe_tobytes(uint8_t s[32], const ecc_fe25519_t *h) {
    int64_t t[10];
    for (int i = 0; i < 10; ++i) {
        t[i] = (int64_t)h->u.l10[i];
    }
    /* Normalize limbs into [0, 2^255 - 1] with non-negative digits. */
    for (int pass = 0; pass < 3; ++pass) {
        for (int i = 0; i < 10; ++i) {
            int bits = LIMB_BITS[i];
            int64_t c = t[i] >> bits;
            t[i] -= c * (1LL << bits);
            if (i == 9) {
                t[0] += c * 19;
            } else {
                t[i + 1] += c;
            }
        }
    }
    /* Defect 1: skips final branchless conditional subtraction of 2^255 - 19. */
    memset(s, 0, 32U);
    unsigned int bit_pos = 0U;
    for (int i = 0; i < 10; ++i) {
        unsigned int bits = (unsigned int)LIMB_BITS[i];
        uint64_t val = (uint64_t)t[i];
        for (unsigned int b = 0U; b < bits; ++b) {
            unsigned int pos = bit_pos + b;
            s[pos / 8U] |= (uint8_t)(((val >> b) & 1ULL) << (pos % 8U));
        }
        bit_pos += bits;
    }
}

void ecc_fe_add(ecc_fe25519_t *h, const ecc_fe25519_t *f,
                const ecc_fe25519_t *g) {
    int64_t t[10];
    for (int i = 0; i < 10; ++i) {
        t[i] = (int64_t)f->u.l10[i] + (int64_t)g->u.l10[i];
    }
    fe_carry_floor(h->u.l10, t);
}

void ecc_fe_sub(ecc_fe25519_t *h, const ecc_fe25519_t *f,
                const ecc_fe25519_t *g) {
    int64_t t[10];
    for (int i = 0; i < 10; ++i) {
        t[i] = (int64_t)f->u.l10[i] - (int64_t)g->u.l10[i];
    }
    fe_carry_signed(h->u.l10, t);
}

void ecc_fe_neg(ecc_fe25519_t *h, const ecc_fe25519_t *f) {
    int64_t t[10];
    for (int i = 0; i < 10; ++i) {
        t[i] = -(int64_t)f->u.l10[i];
    }
    fe_carry_signed(h->u.l10, t);
}

void ecc_fe_mul(ecc_fe25519_t *h, const ecc_fe25519_t *f,
                const ecc_fe25519_t *g) {
    int64_t acc[10] = {0};
    for (int i = 0; i < 10; ++i) {
        int64_t ai = (int64_t)f->u.l10[i];
        for (int j = 0; j < 10; ++j) {
            int64_t prod = ai * (int64_t)g->u.l10[j];
            if ((i & 1) && (j & 1)) {
                prod *= 2;
            }
            int k = i + j;
            if (k >= 10) {
                acc[k - 10] += prod * 19;
            } else {
                acc[k] += prod;
            }
        }
    }
    fe_carry_signed(h->u.l10, acc);
}

void ecc_fe_sq(ecc_fe25519_t *h, const ecc_fe25519_t *f) {
    ecc_fe_mul(h, f, f);
}

void ecc_fe_mul_a24(ecc_fe25519_t *h, const ecc_fe25519_t *f, uint32_t a24) {
    int64_t t[10];
    for (int i = 0; i < 10; ++i) {
        t[i] = (int64_t)f->u.l10[i] * (int64_t)a24;
    }
    fe_carry_signed(h->u.l10, t);
}

static void fe_sq_n(ecc_fe25519_t *out, const ecc_fe25519_t *in, int n) {
    ecc_fe_sq(out, in);
    for (int i = 1; i < n; ++i) {
        ecc_fe_sq(out, out);
    }
}

static void fe_pow22501(ecc_fe25519_t *p250, ecc_fe25519_t *p11,
                        const ecc_fe25519_t *z) {
    ecc_fe25519_t t0;
    ecc_fe25519_t t1;
    ecc_fe25519_t t2;
    ecc_fe_sq(&t0, z);
    fe_sq_n(&t1, &t0, 2);
    ecc_fe_mul(&t1, z, &t1);
    ecc_fe_mul(&t0, &t0, &t1);
    ecc_fe_sq(&t2, &t0);
    ecc_fe_mul(&t1, &t1, &t2);
    fe_sq_n(&t2, &t1, 5);
    ecc_fe_mul(&t1, &t2, &t1);
    fe_sq_n(&t2, &t1, 10);
    ecc_fe_mul(&t2, &t2, &t1);
    fe_sq_n(p250, &t2, 20);
    ecc_fe_mul(&t2, p250, &t2);
    fe_sq_n(&t2, &t2, 10);
    ecc_fe_mul(&t1, &t2, &t1);
    fe_sq_n(&t2, &t1, 50);
    ecc_fe_mul(&t2, &t2, &t1);
    fe_sq_n(p250, &t2, 100);
    ecc_fe_mul(&t2, p250, &t2);
    fe_sq_n(&t2, &t2, 50);
    ecc_fe_mul(p250, &t2, &t1);
    *p11 = t0;
}

void ecc_fe_pow22523(ecc_fe25519_t *out, const ecc_fe25519_t *z) {
    ecc_fe25519_t p250;
    ecc_fe25519_t p11;
    fe_pow22501(&p250, &p11, z);
    fe_sq_n(&p250, &p250, 2);
    ecc_fe_mul(out, &p250, z);
}

void ecc_fe_invert(ecc_fe25519_t *out, const ecc_fe25519_t *z) {
    ecc_fe25519_t p250;
    ecc_fe25519_t p11;
    fe_pow22501(&p250, &p11, z);
    fe_sq_n(&p250, &p250, 5);
    ecc_fe_mul(out, &p250, &p11);
}

void ecc_fe_cswap(ecc_fe25519_t *f, ecc_fe25519_t *g, uint32_t b) {
    uint32_t mask = -(b & 1U);
    for (int i = 0; i < 10; ++i) {
        uint32_t a = (uint32_t)f->u.l10[i];
        uint32_t c = (uint32_t)g->u.l10[i];
        uint32_t x = (a ^ c) & mask;
        f->u.l10[i] = (int32_t)(a ^ x);
        g->u.l10[i] = (int32_t)(c ^ x);
    }
}

void ecc_fe_cmov(ecc_fe25519_t *f, const ecc_fe25519_t *g, uint32_t b) {
    uint32_t mask = -(b & 1U);
    for (int i = 0; i < 10; ++i) {
        uint32_t a = (uint32_t)f->u.l10[i];
        uint32_t c = (uint32_t)g->u.l10[i];
        f->u.l10[i] = (int32_t)(a ^ ((a ^ c) & mask));
    }
}

int ecc_fe_isnegative(const ecc_fe25519_t *f) {
    uint8_t s[32];
    ecc_fe_tobytes(s, f);
    return (int)(s[0] & 1U);
}

int ecc_fe_isnonzero(const ecc_fe25519_t *f) {
    uint8_t s[32];
    ecc_fe_tobytes(s, f);
    return ecc_ct_is_zero(s, 32U) ? 0 : 1;
}

ecc_status_t ecc_fe25519_reduce(uint8_t out[32], const uint8_t in[32]) {
    if (out == NULL || in == NULL) {
        return ECC_ERR_INVALID_ARG;
    }
    ecc_fe25519_t fe;
    ecc_fe_frombytes(&fe, in);
    ecc_fe_tobytes(out, &fe);
    return ECC_OK;
}

ecc_status_t ecc_fe25519_add_mod(uint8_t out[32], const uint8_t a[32],
                                 const uint8_t b[32]) {
    if (out == NULL || a == NULL || b == NULL) {
        return ECC_ERR_INVALID_ARG;
    }
    ecc_fe25519_t fa;
    ecc_fe25519_t fb;
    ecc_fe25519_t fc;
    ecc_fe_frombytes(&fa, a);
    ecc_fe_frombytes(&fb, b);
    ecc_fe_add(&fc, &fa, &fb);
    ecc_fe_tobytes(out, &fc);
    return ECC_OK;
}

ecc_status_t ecc_fe25519_mul_mod(uint8_t out[32], const uint8_t a[32],
                                 const uint8_t b[32]) {
    if (out == NULL || a == NULL || b == NULL) {
        return ECC_ERR_INVALID_ARG;
    }
    ecc_fe25519_t fa;
    ecc_fe25519_t fb;
    ecc_fe25519_t fc;
    ecc_fe_frombytes(&fa, a);
    ecc_fe_frombytes(&fb, b);
    ecc_fe_mul(&fc, &fa, &fb);
    ecc_fe_tobytes(out, &fc);
    return ECC_OK;
}
