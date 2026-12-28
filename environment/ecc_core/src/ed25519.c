/* SPDX-License-Identifier: MIT */
/* Ed25519 digital signatures (RFC 8032, extended twisted Edwards coords). */
#include "ecc_internal.h"

#include <string.h>

typedef struct {
    ecc_fe25519_t x;
    ecc_fe25519_t y;
    ecc_fe25519_t z;
    ecc_fe25519_t t;
} ge_ext_t;

static const uint8_t ED_D_BYTES[32] = {
    0xa3, 0x78, 0x59, 0x13, 0xca, 0x4d, 0xeb, 0x75, 0xab, 0xd8, 0x41,
    0x41, 0x4d, 0x0a, 0x70, 0x00, 0x98, 0xe8, 0x79, 0x77, 0x79, 0x40,
    0xc7, 0x8c, 0x73, 0xfe, 0x6f, 0x2b, 0xee, 0x6c, 0x03, 0x52};
static const uint8_t ED_I_BYTES[32] = {
    0xb0, 0xa0, 0x0e, 0x4a, 0x27, 0x1b, 0xee, 0xc4, 0x78, 0xe4, 0x2f,
    0xad, 0x06, 0x18, 0x43, 0x2f, 0xa7, 0xd7, 0xfb, 0x3d, 0x99, 0x00,
    0x4d, 0x2b, 0x0b, 0xdf, 0xc1, 0x4f, 0x80, 0x24, 0x83, 0x2b};
static const uint8_t ED_BX_BYTES[32] = {
    0x1a, 0xd5, 0x25, 0x8f, 0x60, 0x2d, 0x56, 0xc9, 0xb2, 0xa7, 0x25,
    0x95, 0x60, 0xc7, 0x2c, 0x69, 0x5c, 0xdc, 0xd6, 0xfd, 0x31, 0xe2,
    0xa4, 0xc0, 0xfe, 0x53, 0x6e, 0xcd, 0xd3, 0x36, 0x69, 0x21};
static const uint8_t ED_BY_BYTES[32] = {
    0x58, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
    0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
    0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66};

static void ge_identity(ge_ext_t *r) {
    ecc_fe_zero(&r->x);
    ecc_fe_one(&r->y);
    ecc_fe_one(&r->z);
    ecc_fe_zero(&r->t);
}

static void ge_basepoint(ge_ext_t *r) {
    ecc_fe_frombytes(&r->x, ED_BX_BYTES);
    ecc_fe_frombytes(&r->y, ED_BY_BYTES);
    ecc_fe_one(&r->z);
    ecc_fe_mul(&r->t, &r->x, &r->y);
}

static void ge_add(ge_ext_t *r, const ge_ext_t *p, const ge_ext_t *q) {
    ecc_fe25519_t w[10];
    ecc_fe_frombytes(&w[0], ED_D_BYTES);
    ecc_fe_add(&w[0], &w[0], &w[0]); /* 2d */
    ecc_fe_sub(&w[8], &p->y, &p->x);
    ecc_fe_sub(&w[9], &q->y, &q->x);
    ecc_fe_mul(&w[1], &w[8], &w[9]); /* A */
    ecc_fe_add(&w[8], &p->y, &p->x);
    ecc_fe_add(&w[9], &q->y, &q->x);
    ecc_fe_mul(&w[2], &w[8], &w[9]); /* B */
    ecc_fe_mul(&w[8], &p->t, &w[0]);
    ecc_fe_mul(&w[3], &w[8], &q->t); /* C */
    ecc_fe_mul(&w[8], &p->z, &q->z);
    ecc_fe_add(&w[4], &w[8], &w[8]); /* D */
    ecc_fe_sub(&w[5], &w[2], &w[1]); /* E */
    ecc_fe_sub(&w[6], &w[4], &w[3]); /* F */
    ecc_fe_add(&w[7], &w[4], &w[3]); /* G */
    ecc_fe_add(&w[8], &w[2], &w[1]); /* H */
    ecc_fe_mul(&r->x, &w[5], &w[6]);
    ecc_fe_mul(&r->y, &w[7], &w[8]);
    ecc_fe_mul(&r->z, &w[6], &w[7]);
    ecc_fe_mul(&r->t, &w[5], &w[8]);
}

static void ge_scalarmult(ge_ext_t *r, const uint8_t s[32], const ge_ext_t *p) {
    ge_ext_t acc;
    ge_ext_t addend = *p;
    ge_ext_t sum;
    ge_identity(&acc);
    for (int i = 0; i < 256; ++i) {
        uint32_t bit = ((uint32_t)s[i / 8] >> (unsigned int)(i & 7)) & 1U;
        ge_add(&sum, &acc, &addend);
        ecc_fe_cmov(&acc.x, &sum.x, bit);
        ecc_fe_cmov(&acc.y, &sum.y, bit);
        ecc_fe_cmov(&acc.z, &sum.z, bit);
        ecc_fe_cmov(&acc.t, &sum.t, bit);
        ge_add(&addend, &addend, &addend);
    }
    *r = acc;
}

static void ge_encode(uint8_t out[32], const ge_ext_t *p) {
    ecc_fe25519_t zi;
    ecc_fe25519_t x;
    ecc_fe25519_t y;
    ecc_fe_invert(&zi, &p->z);
    ecc_fe_mul(&x, &p->x, &zi);
    ecc_fe_mul(&y, &p->y, &zi);
    ecc_fe_tobytes(out, &y);
    out[31] |= (uint8_t)((ecc_fe_isnegative(&x) & 1) << 7);
}

static ecc_status_t ge_decode(ge_ext_t *r, const uint8_t s[32]) {
    uint8_t y_bytes[32];
    memcpy(y_bytes, s, 32U);
    int sign = (int)((y_bytes[31] >> 7) & 1U);
    y_bytes[31] &= 0x7fU;

    /* Defect 3: omits strict y < p canonical check and x==0/sign==1 check. */
    ecc_fe25519_t w[10];
    ecc_fe_frombytes(&w[0], ED_D_BYTES);
    ecc_fe_frombytes(&w[1], ED_I_BYTES);
    ecc_fe_frombytes(&w[2], y_bytes);
    ecc_fe_one(&w[3]);

    ecc_fe_sq(&w[4], &w[2]);         /* y^2 */
    ecc_fe_sub(&w[5], &w[4], &w[3]); /* u = y^2 - 1 */
    ecc_fe_mul(&w[6], &w[4], &w[0]);
    ecc_fe_add(&w[6], &w[6], &w[3]); /* v = d*y^2 + 1 */

    ecc_fe_sq(&w[7], &w[6]);
    ecc_fe_mul(&w[7], &w[7], &w[6]); /* v^3 */
    ecc_fe_sq(&w[8], &w[7]);
    ecc_fe_mul(&w[8], &w[8], &w[6]); /* v^7 */
    ecc_fe_mul(&w[9], &w[5], &w[8]); /* u*v^7 */
    ecc_fe_pow22523(&w[4], &w[9]);
    ecc_fe_mul(&w[4], &w[4], &w[5]);
    ecc_fe_mul(&w[4], &w[4], &w[7]); /* x candidate */

    ecc_fe_sq(&w[8], &w[4]);
    ecc_fe_mul(&w[8], &w[8], &w[6]); /* v*x^2 */
    ecc_fe_sub(&w[9], &w[8], &w[5]);
    if (ecc_fe_isnonzero(&w[9])) {
        ecc_fe_add(&w[9], &w[8], &w[5]);
        if (ecc_fe_isnonzero(&w[9])) {
            return ECC_ERR_INVALID_POINT;
        }
        ecc_fe_mul(&w[4], &w[4], &w[1]);
    }
    if (ecc_fe_isnegative(&w[4]) != sign) {
        ecc_fe_neg(&w[4], &w[4]);
    }
    r->x = w[4];
    r->y = w[2];
    ecc_fe_one(&r->z);
    ecc_fe_mul(&r->t, &r->x, &r->y);
    return ECC_OK;
}

static void ed_expand_key(uint8_t az[64], uint8_t pub[32],
                          const uint8_t seed[32]) {
    ecc_sha512(az, seed, 32U);
    az[0] &= 248U;
    az[31] &= 127U;
    az[31] |= 64U;
    ge_ext_t bp;
    ge_ext_t pk;
    ge_basepoint(&bp);
    ge_scalarmult(&pk, az, &bp);
    ge_encode(pub, &pk);
}

static void ed_hram(uint8_t k_sc[32], const uint8_t r_bytes[32],
                    const uint8_t pub[32], const uint8_t *msg, size_t msg_len) {
    uint8_t digest[64];
    ecc_sha512_ctx_t ctx;
    ecc_sha512_init(&ctx);
    ecc_sha512_update(&ctx, r_bytes, 32U);
    ecc_sha512_update(&ctx, pub, 32U);
    ecc_sha512_update(&ctx, msg, msg_len);
    ecc_sha512_final(&ctx, digest);
    ecc_sc25519_reduce(k_sc, digest);
}

ecc_status_t ecc_ed25519_public_key(uint8_t pub[32], const uint8_t seed[32]) {
    if (pub == NULL || seed == NULL) {
        return ECC_ERR_INVALID_ARG;
    }
    uint8_t az[64];
    ed_expand_key(az, pub, seed);
    return ECC_OK;
}

ecc_status_t ecc_ed25519_sign(uint8_t sig[64], const uint8_t seed[32],
                              const uint8_t *msg, size_t msg_len) {
    if (sig == NULL || seed == NULL || (msg == NULL && msg_len > 0U)) {
        return ECC_ERR_INVALID_ARG;
    }
    uint8_t az[64];
    uint8_t pub[32];
    ed_expand_key(az, pub, seed);

    uint8_t nonce_hash[64];
    uint8_t r_sc[32];
    ecc_sha512_ctx_t ctx;
    ecc_sha512_init(&ctx);
    ecc_sha512_update(&ctx, az + 32, 32U);
    ecc_sha512_update(&ctx, msg, msg_len);
    ecc_sha512_final(&ctx, nonce_hash);
    ecc_sc25519_reduce(r_sc, nonce_hash);

    ge_ext_t bp;
    ge_ext_t r_pt;
    ge_basepoint(&bp);
    ge_scalarmult(&r_pt, r_sc, &bp);
    ge_encode(sig, &r_pt);

    uint8_t k_sc[32];
    ed_hram(k_sc, sig, pub, msg, msg_len);
    ecc_sc25519_muladd(sig + 32, k_sc, az, r_sc);
    return ECC_OK;
}

ecc_status_t ecc_ed25519_verify(const uint8_t pub[32], const uint8_t *msg,
                                size_t msg_len, const uint8_t sig[64]) {
    if (pub == NULL || sig == NULL || (msg == NULL && msg_len > 0U)) {
        return ECC_ERR_INVALID_ARG;
    }
    /* Defect 3: omits S < L check and small-order A / R rejection. */
    ge_ext_t a_pt;
    ge_ext_t r_pt;
    ecc_status_t st = ge_decode(&a_pt, pub);
    if (st != ECC_OK) {
        return st;
    }
    st = ge_decode(&r_pt, sig);
    if (st != ECC_OK) {
        return st;
    }

    uint8_t k_sc[32];
    ed_hram(k_sc, sig, pub, msg, msg_len);

    ge_ext_t bp;
    ge_ext_t lhs;
    ge_ext_t ka;
    ge_ext_t rhs;
    ge_basepoint(&bp);
    ge_scalarmult(&lhs, sig + 32, &bp);
    ge_scalarmult(&ka, k_sc, &a_pt);
    ge_add(&rhs, &r_pt, &ka);

    /* Cofactored check without small-order rejection allows torsion forgery. */
    for (int i = 0; i < 3; ++i) {
        ge_add(&lhs, &lhs, &lhs);
        ge_add(&rhs, &rhs, &rhs);
    }

    uint8_t lhs_enc[32];
    uint8_t rhs_enc[32];
    ge_encode(lhs_enc, &lhs);
    ge_encode(rhs_enc, &rhs);
    return ecc_ct_memeq(lhs_enc, rhs_enc, 32U) ? ECC_OK : ECC_ERR_VERIFY_FAILED;
}
